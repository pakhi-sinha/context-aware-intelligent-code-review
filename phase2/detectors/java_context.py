"""Bounded, syntax-aware Java security candidate rules (Java 8 grammar)."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from typing import Any

from ..interfaces import Detector
from ..models import Decision, Evidence, EvidenceGrade, Finding, SourceUnit

try:  # Kept local so a missing optional deployment install becomes a stage error.
    import javalang
    from javalang import tree as java_tree
except ImportError:  # pragma: no cover - exercised only in incomplete deployments
    javalang = None
    java_tree = None


MAX_JAVA_SOURCE_BYTES = 1_048_576
_SQL_WORD = re.compile(r"\b(?:select|insert|update|delete|merge|where|from|into)\b", re.IGNORECASE)
_SQL_RULE = "java_sql_string_concatenation"
_RUNTIME_RULE = "java_runtime_exec"
_PROCESS_BUILDER_RULE = "java_process_builder"
_OBJECT_STREAM_RULE = "java_objectinputstream_readobject"
_EXPLANATIONS = {
    _SQL_RULE: "A declared SQL API receives a query expression formed with string concatenation; attacker-controlled input flow and exploitability are not established.",
    _RUNTIME_RULE: "A Runtime.exec call launches a process; the origin and controllability of its command arguments are not established.",
    _PROCESS_BUILDER_RULE: "A ProcessBuilder construction is directly started; argument trust, authorization and impact remain unassessed.",
    _OBJECT_STREAM_RULE: "A declared ObjectInputStream reads an object; serialized-data provenance and exploitability are not established.",
}


class JavaDetectorError(RuntimeError):
    """Java parser, unsupported-syntax, or bounded-evidence construction error."""


def _type_name(value: Any) -> str:
    if value is None:
        return ""
    parts: list[str] = []
    current = value
    while current is not None:
        name = getattr(current, "name", None)
        if isinstance(name, str):
            parts.append(name)
        current = getattr(current, "sub_type", None)
    return ".".join(parts)


def _method_context(path: Sequence[Any]) -> tuple[str | None, str | None]:
    function_name = None
    class_name = None
    for item in path:
        if isinstance(item, getattr(java_tree, "MethodDeclaration", ())):
            function_name = item.name
        elif isinstance(item, getattr(java_tree, "ConstructorDeclaration", ())):
            function_name = item.name
        elif isinstance(item, getattr(java_tree, "ClassDeclaration", ())):
            class_name = item.name
    return function_name, class_name


def _variable_types(method: Any) -> dict[str, set[str]]:
    found: dict[str, set[str]] = defaultdict(set)
    for parameter in getattr(method, "parameters", ()) or ():
        name = getattr(parameter, "name", None)
        value = _type_name(getattr(parameter, "type", None))
        if isinstance(name, str) and value:
            found[name].add(value)
    if hasattr(method, "filter"):
        for _, declaration in method.filter(java_tree.LocalVariableDeclaration):
            value = _type_name(declaration.type)
            for declarator in declaration.declarators or ():
                if value:
                    found[declarator.name].add(value)
    return found


def _resolves_java_type(
    type_name: str, simple_name: str, qualified_name: str,
    imports: set[str], declared_types: set[str], *, implicit_java_lang: bool = False,
) -> bool:
    if type_name == qualified_name:
        return True
    if type_name != simple_name or simple_name in declared_types:
        return False
    explicit = {item for item in imports if not item.endswith(".*") and item.rsplit(".", 1)[-1] == simple_name}
    if explicit:
        return qualified_name in explicit
    package = qualified_name.rsplit(".", 1)[0]
    wildcard_packages = {item[:-2] for item in imports if item.endswith(".*")}
    matching_wildcards = wildcard_packages & {package}
    other_wildcards = {item for item in wildcard_packages if item != package}
    if matching_wildcards:
        # A second wildcard could introduce a same-named type; remain uncertain.
        return len(other_wildcards) == 0
    return implicit_java_lang and package == "java.lang"


def _is_java_type(
    type_names: set[str] | None, simple_name: str, qualified_name: str,
    imports: set[str], declared_types: set[str], *, implicit_java_lang: bool = False,
) -> bool:
    return bool(type_names) and len(type_names) == 1 and _resolves_java_type(
        next(iter(type_names)), simple_name, qualified_name, imports, declared_types,
        implicit_java_lang=implicit_java_lang,
    )


def _contains_sql_concat(expression: Any) -> bool:
    """Require a + expression containing SQL text and at least one dynamic operand."""
    literals: list[str] = []
    dynamic = False

    def walk(node: Any) -> None:
        nonlocal dynamic
        if isinstance(node, java_tree.BinaryOperation) and node.operator == "+":
            walk(node.operandl)
            walk(node.operandr)
        elif isinstance(node, java_tree.Literal) and isinstance(node.value, str):
            literals.append(node.value)
        else:
            dynamic = True

    if not isinstance(expression, java_tree.BinaryOperation):
        return False
    walk(expression)
    return dynamic and any(_SQL_WORD.search(value) for value in literals)


def _sql_concat_local_initializers(
    method: Any, tokens: Sequence[Any], call_position: Any,
) -> dict[str, tuple[int, int]]:
    """Return unambiguous, earlier String locals initialized with SQL concatenation.

    This is deliberately limited to a direct local initializer in the same
    method. It does not follow aliases, fields, helper calls, or assignments.
    A later reassignment before the sink makes the local ambiguous and excludes
    it. The returned line range points to the declaration used as evidence.
    """
    candidates: dict[str, list[tuple[tuple[int, int], tuple[int, int]]]] = defaultdict(list)
    for _, declaration in method.filter(java_tree.LocalVariableDeclaration):
        if _type_name(declaration.type) != "String" or declaration.position is None:
            continue
        declaration_start = (declaration.position.line, declaration.position.column)
        if declaration_start >= (call_position.line, call_position.column):
            continue
        token_index = _token_at(tokens, *declaration_start)
        if token_index is None:
            continue
        declaration_end = None
        for token in tokens[token_index:]:
            if token.value == ";":
                declaration_end = token.position.line
                break
        if declaration_end is None:
            continue
        for declarator in declaration.declarators or ():
            if _contains_sql_concat(declarator.initializer):
                candidates[declarator.name].append(
                    (declaration_start, (declaration.position.line, declaration_end))
                )

    # Reassignment between initializer and sink invalidates the simple local
    # evidence. Keep only a single unambiguous preceding initializer.
    assignments: dict[str, list[tuple[int, int]]] = defaultdict(list)
    for _, assignment in method.filter(java_tree.Assignment):
        left = assignment.expressionl
        if isinstance(left, java_tree.MemberReference) and isinstance(left.member, str):
            # javalang does not assign positions to Assignment nodes; the left
            # member reference carries the exact assignment-target location.
            position = getattr(left, "position", None) or getattr(assignment, "position", None)
            if position is not None:
                assignments[left.member].append((position.line, position.column))

    resolved: dict[str, tuple[int, int]] = {}
    for name, declarations in candidates.items():
        if len(declarations) != 1:
            continue
        start, line_range = declarations[0]
        if any(start < position < (call_position.line, call_position.column)
               for position in assignments.get(name, ())):
            continue
        resolved[name] = line_range
    return resolved


def _sql_concat_argument_evidence(
    expression: Any, local_initializers: Mapping[str, tuple[int, int]],
) -> dict[str, Any] | None:
    if _contains_sql_concat(expression):
        return {"sql_argument": "string-concatenation"}
    if isinstance(expression, java_tree.MemberReference) and expression.member in local_initializers:
        start, end = local_initializers[expression.member]
        return {
            "sql_argument": "local-string-initializer-concatenation",
            "source_variable": expression.member,
            "source_variable_location": {"start_line": start, "end_line": end},
        }
    return None


def _tokens(source: str) -> list[Any]:
    if javalang is None:
        raise JavaDetectorError("Java parser dependency javalang is unavailable.")
    return list(javalang.tokenizer.tokenize(source))


def _token_at(tokens: Sequence[Any], line: int, column: int) -> int | None:
    for index, token in enumerate(tokens):
        position = getattr(token, "position", None)
        if position is not None and (position.line, position.column) == (line, column):
            return index
    return None


def _call_end(tokens: Sequence[Any], index: int) -> tuple[int, int] | None:
    """Return inclusive end line/column of an AST-identified call's parentheses."""
    open_index = None
    for cursor in range(index + 1, min(len(tokens), index + 8)):
        if tokens[cursor].value == "(":
            open_index = cursor
            break
    if open_index is None:
        return None
    depth = 0
    for token in tokens[open_index:]:
        if token.value == "(":
            depth += 1
        elif token.value == ")":
            depth -= 1
            if depth == 0:
                position = token.position
                return position.line, position.column
    return None


def _span(source: str, start_line: int, start_column: int, end_line: int, end_column: int) -> tuple[str, int, int]:
    lines = source.splitlines()
    if not (1 <= start_line <= end_line <= len(lines)):
        raise JavaDetectorError("Java parser produced a source location outside the input.")
    excerpt = "\n".join(lines[start_line - 1:end_line])
    if not excerpt:
        raise JavaDetectorError("Java parser produced empty source evidence.")
    return excerpt, start_line, end_line


class JavaContextDetector(Detector):
    """Detect four bounded Java code constructs; findings remain unvalidated candidates.

    This parser is pinned to javalang's Java 8 grammar. It does not resolve
    arbitrary data flow, framework semantics, reflection, or runtime behavior.
    """

    detector_id = "java_context"

    def detect(self, source_unit: SourceUnit) -> Sequence[Finding]:
        if source_unit.language.casefold() != "java":
            return ()
        if javalang is None:
            raise JavaDetectorError("Java analysis requires the pinned javalang parser dependency.")
        if len(source_unit.source.encode("utf-8")) > MAX_JAVA_SOURCE_BYTES:
            raise JavaDetectorError("Java source exceeds the 1 MiB parser input limit.")
        try:
            unit = javalang.parse.parse(source_unit.source)
            tokens = _tokens(source_unit.source)
        except (javalang.parser.JavaSyntaxError, javalang.tokenizer.LexerError,
                TypeError, ValueError, RecursionError) as exc:
            position = getattr(exc, "position", None)
            line = getattr(position, "line", None) or getattr(exc, "at", None)
            suffix = f" near line {line}" if line else ""
            raise JavaDetectorError(f"Could not parse supported Java 8 syntax{suffix}: {type(exc).__name__}") from exc

        imports = {item.path + (".*" if item.wildcard else "") for item in (unit.imports or ())}
        declared_types = {node.name for _, node in unit.filter(java_tree.TypeDeclaration)}

        findings: list[Finding] = []
        methods = [(path, node) for path, node in unit.filter(java_tree.MethodDeclaration)]
        methods += [(path, node) for path, node in unit.filter(java_tree.ConstructorDeclaration)]
        for path, method in methods:
            variable_types = _variable_types(method)
            for node_path, node in method.filter(java_tree.MethodInvocation):
                if node.position is None:
                    continue
                token_index = _token_at(tokens, node.position.line, node.position.column)
                if token_index is None:
                    continue
                call_end = _call_end(tokens, token_index)
                if call_end is None:
                    continue
                end_line, end_column = call_end
                start_line = node.position.line
                excerpt, start_line, end_line = _span(
                    source_unit.source, start_line, node.position.column, end_line, end_column,
                )
                ancestors = list(path) + list(node_path)
                function_name, class_name = _method_context(ancestors)
                api = None
                rule = None
                category = None
                title = None
                additional: dict[str, Any] = {}
                local_sql_initializers = _sql_concat_local_initializers(method, tokens, node.position)

                if node.member in {"execute", "executeQuery", "executeUpdate", "executeLargeUpdate"}:
                    receiver = node.qualifier
                    if (isinstance(receiver, str)
                            and _is_java_type(variable_types.get(receiver), "Statement", "java.sql.Statement",
                                              imports, declared_types)
                            and node.arguments):
                        sql_evidence = _sql_concat_argument_evidence(node.arguments[0], local_sql_initializers)
                    else:
                        sql_evidence = None
                    if sql_evidence is not None:
                        rule = _SQL_RULE
                        api = f"java.sql.Statement.{node.member}"
                        category = "SQL injection"
                        title = "Dynamically concatenated SQL passed to Statement"
                        additional.update(sql_evidence)
                elif node.member in {"prepareStatement", "prepareCall"}:
                    receiver = node.qualifier
                    if (isinstance(receiver, str)
                            and _is_java_type(variable_types.get(receiver), "Connection", "java.sql.Connection",
                                              imports, declared_types)
                            and node.arguments):
                        sql_evidence = _sql_concat_argument_evidence(node.arguments[0], local_sql_initializers)
                    else:
                        sql_evidence = None
                    if sql_evidence is not None:
                        rule = _SQL_RULE
                        api = f"java.sql.Connection.{node.member}"
                        category = "SQL injection"
                        title = "Dynamically concatenated SQL passed to Connection"
                        additional.update(sql_evidence)
                elif node.member == "exec":
                    runtime_chain = any(
                        isinstance(parent, java_tree.MethodInvocation)
                        and parent.member == "getRuntime"
                        and parent.qualifier in {"Runtime", "java.lang.Runtime"}
                        and _resolves_java_type(parent.qualifier, "Runtime", "java.lang.Runtime",
                                                imports, declared_types, implicit_java_lang=True)
                        for parent in ancestors
                    )
                    if isinstance(node.qualifier, str):
                        runtime_chain = runtime_chain or _is_java_type(
                            variable_types.get(node.qualifier), "Runtime", "java.lang.Runtime",
                            imports, declared_types, implicit_java_lang=True,
                        )
                    if runtime_chain and node.arguments:
                        rule = _RUNTIME_RULE
                        api = (
                            "java.lang.Runtime.getRuntime().exec"
                            if any(isinstance(parent, java_tree.MethodInvocation) and parent.member == "getRuntime"
                                   for parent in ancestors)
                            else "java.lang.Runtime.exec"
                        )
                        category = "Command execution"
                        title = "Runtime.exec command execution"
                elif node.member in {"readObject", "readUnshared"}:
                    receiver = node.qualifier
                    if (isinstance(receiver, str)
                            and _is_java_type(variable_types.get(receiver), "ObjectInputStream", "java.io.ObjectInputStream",
                                              imports, declared_types)):
                        rule = _OBJECT_STREAM_RULE
                        api = f"java.io.ObjectInputStream.{node.member}"
                        category = "Unsafe deserialization"
                        title = "ObjectInputStream deserialization"

                if rule is None:
                    continue
                ast_evidence = self._ast_evidence(
                    node, api, rule, start_line, end_line, node.position.column, end_column,
                    function_name, class_name, additional,
                )
                findings.append(self._finding(
                    source_unit, start_line, end_line, excerpt, category, title, rule, ast_evidence,
                ))

        # ClassCreator does not expose source positions in javalang. The grammar
        # identifies its node; tokens then provide the exact constructor span.
        creators = [(path, node) for path, node in unit.filter(java_tree.ClassCreator)
                    if (_resolves_java_type(_type_name(node.type), "ProcessBuilder", "java.lang.ProcessBuilder",
                                            imports, declared_types, implicit_java_lang=True)
                        and any(isinstance(selector, java_tree.MethodInvocation) and selector.member == "start"
                                for selector in (node.selectors or ())))]
        builder_tokens: list[int] = []
        for index, token in enumerate(tokens):
            if token.value != "ProcessBuilder":
                continue
            is_type_after_new = False
            for cursor in range(index - 1, max(-1, index - 12), -1):
                value = tokens[cursor].value
                if value == "new":
                    is_type_after_new = True
                    break
                if value in {";", "(", ")", "{", "}", ",", "="}:
                    break
            if is_type_after_new:
                builder_tokens.append(index)
        for (creator_path, creator), token_index in zip(creators, builder_tokens):
            if not creator.arguments:
                continue
            start_token = tokens[token_index]
            start_selector = next(
                selector for selector in creator.selectors
                if isinstance(selector, java_tree.MethodInvocation) and selector.member == "start"
            )
            selector_index = _token_at(tokens, start_selector.position.line, start_selector.position.column)
            end = _call_end(tokens, selector_index) if selector_index is not None else None
            if end is None:
                continue
            end_line, end_column = end
            start_line = start_token.position.line
            excerpt, start_line, end_line = _span(
                source_unit.source, start_line, start_token.position.column, end_line, end_column,
            )
            function_name, class_name = _method_context(creator_path)
            ast_evidence = {
                "language": "Java",
                "node_type": "ClassCreator",
                "qualified_api": "java.lang.ProcessBuilder.start",
                "rule_id": _PROCESS_BUILDER_RULE,
                "enclosing_function": function_name,
                "enclosing_class": class_name,
                "call_location": {
                    "start_line": start_line, "end_line": end_line,
                    "start_column": start_token.position.column,
                    "end_column": end_column,
                },
                "constructor_arguments": {
                    "count": len(creator.arguments or ()),
                    "node_types": [type(argument).__name__ for argument in (creator.arguments or ())],
                },
            }
            findings.append(self._finding(
                source_unit, start_line, end_line, excerpt, "Command execution",
                "ProcessBuilder command execution", _PROCESS_BUILDER_RULE, ast_evidence,
            ))

        # Identical constructs reported by nested selector paths are normalized
        # deterministically by their stable finding identifier.
        unique = {finding.finding_id: finding for finding in findings}
        return tuple(sorted(unique.values(), key=lambda item: (
            item.start_line, item.end_line, item.detector_id, item.finding_id,
        )))

    @staticmethod
    def _ast_evidence(
        node: Any, api: str, rule: str, start: int, end: int,
        start_column: int, end_column: int, function: str | None,
        class_name: str | None, extra: dict[str, Any],
    ) -> dict[str, Any]:
        return {
            "language": "Java",
            "node_type": type(node).__name__,
            "qualified_api": api,
            "rule_id": rule,
            "call_location": {
                "start_line": start, "end_line": end,
                "start_column": start_column, "end_column": end_column,
            },
            "enclosing_function": function,
            "enclosing_class": class_name,
            "relevant_arguments": extra,
        }

    @staticmethod
    def _finding(
        source: SourceUnit, start: int, end: int, excerpt: str,
        category: str, title: str, rule: str, ast_evidence: dict[str, Any],
    ) -> Finding:
        return Finding(
            file=source.file,
            commit_sha=source.commit_sha,
            source_hash=source.source_hash,
            start_line=start,
            end_line=end,
            category=category,
            title=title,
            severity="Medium",
            detector_id=f"java_context:{rule}",
            evidence=Evidence(
                start_line=start,
                end_line=end,
                excerpt=excerpt,
                detector_id="java_context",
                ast_evidence=ast_evidence,
            ),
            decision=Decision.ABSTAIN,
            decision_reason="Java syntax candidate awaits independent evidence validation; API presence does not establish exploitability.",
            evidence_grade=EvidenceGrade.UNASSESSED,
            detector_metadata={
                "engine": "javalang_java8_parser",
                "rule_id": rule,
                "explanation": _EXPLANATIONS[rule],
            },
        )
