"""Bounded, syntax-aware Python security candidate detection.

This detector parses source only. It does not import or execute submitted code,
follow values between statements, model framework semantics, or determine
exploitability.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
import math
import re
from typing import Any, Sequence

from ..interfaces import Detector
from ..models import Decision, Evidence, EvidenceGrade, Finding, SourceUnit


class ASTDetectorError(RuntimeError):
    """Raised when source cannot be parsed or represented within this detector."""


_SUBPROCESS_APIS = {"run", "Popen", "call", "check_call", "check_output"}
_PICKLE_APIS = {"load", "loads"}
_LOG_METHODS = {"debug", "info", "warning", "error", "exception", "critical", "log"}
_SENSITIVE_NAME = re.compile(
    r"(?:password|passwd|secret|token|api[_]?key|access[_]?key|credential|private[_]?key)",
    re.IGNORECASE,
)
_LOGGING_METHODS = _LOG_METHODS


def _binding_name(alias: ast.alias) -> str:
    if alias.asname:
        return alias.asname
    return alias.name.split(".", 1)[0]


@dataclass(frozen=True, slots=True)
class _ScopeInfo:
    kind: str
    bound_names: frozenset[str]
    aliases: dict[str, str]
    ambiguous_names: frozenset[str]


def _canonical_import(module: str, imported_name: str) -> str | None:
    if module == "builtins" and imported_name in {"eval", "exec", "print"}:
        return f"builtins.{imported_name}"
    if module == "subprocess" and imported_name in _SUBPROCESS_APIS:
        return f"subprocess.{imported_name}"
    if module in {"pickle", "cPickle"} and imported_name in _PICKLE_APIS:
        return f"pickle.{imported_name}"
    if module == "os" and imported_name == "system":
        return "os.system"
    if module == "PIL" and imported_name == "ImageMath":
        return "PIL.ImageMath"
    if module == "PIL.ImageMath" and imported_name == "eval":
        return "PIL.ImageMath.eval"
    if module == "logging" and imported_name in _LOGGING_METHODS | {"getLogger"}:
        return f"logging.{imported_name}"
    return None


class _ScopeBuilder(ast.NodeVisitor):
    """Collect imports and all local bindings in one lexical scope."""

    def __init__(self) -> None:
        self.bound_names: set[str] = set()
        self.aliases: dict[str, str] = {}
        self.ambiguous_names: set[str] = set()
        self.non_import_bindings: set[str] = set()

    def _bind_other(self, name: str) -> None:
        self.bound_names.add(name)
        self.non_import_bindings.add(name)
        if name in self.aliases:
            self.ambiguous_names.add(name)

    def _bind_alias(self, name: str, target: str) -> None:
        self.bound_names.add(name)
        if name in self.non_import_bindings:
            self.ambiguous_names.add(name)
        previous = self.aliases.get(name)
        if previous is not None and previous != target:
            self.ambiguous_names.add(name)
        self.aliases[name] = target

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self._bind_other(node.id)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            bound = _binding_name(alias)
            target = alias.name if alias.asname else alias.name.split(".", 1)[0]
            self._bind_alias(bound, target)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            bound = alias.asname or alias.name
            target = _canonical_import(module, alias.name)
            if target is None:
                self._bind_other(bound)
            else:
                self._bind_alias(bound, target)

    def visit_arg(self, node: ast.arg) -> None:
        self._bind_other(node.arg)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self._bind_other(node.name)
        if node.type:
            self.visit(node.type)
        for statement in node.body:
            self.visit(statement)

    def visit_MatchAs(self, node: ast.MatchAs) -> None:
        if node.name:
            self._bind_other(node.name)
        if node.pattern:
            self.visit(node.pattern)

    def visit_MatchStar(self, node: ast.MatchStar) -> None:
        if node.name:
            self._bind_other(node.name)

    def visit_MatchMapping(self, node: ast.MatchMapping) -> None:
        if node.rest:
            self._bind_other(node.rest)
        self.generic_visit(node)

    def visit_Global(self, node: ast.Global) -> None:
        self.bound_names.difference_update(node.names)
        self.non_import_bindings.difference_update(node.names)
        for name in node.names:
            self.aliases.pop(name, None)

    def visit_Nonlocal(self, node: ast.Nonlocal) -> None:
        self.bound_names.difference_update(node.names)
        self.non_import_bindings.difference_update(node.names)
        for name in node.names:
            self.aliases.pop(name, None)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._bind_other(node.name)
        self._visit_definition_expressions(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._bind_other(node.name)
        for expression in (*node.decorator_list, *node.bases, *(item.value for item in node.keywords)):
            self.visit(expression)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for default in (*node.args.defaults, *(item for item in node.args.kw_defaults if item is not None)):
            self.visit(default)

    def _visit_definition_expressions(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        expressions = list(node.decorator_list)
        expressions.extend(node.args.defaults)
        expressions.extend(item for item in node.args.kw_defaults if item is not None)
        expressions.extend(arg.annotation for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs) if arg.annotation)
        if node.args.vararg and node.args.vararg.annotation:
            expressions.append(node.args.vararg.annotation)
        if node.args.kwarg and node.args.kwarg.annotation:
            expressions.append(node.args.kwarg.annotation)
        if node.returns:
            expressions.append(node.returns)
        for expression in expressions:
            self.visit(expression)

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension_expressions(node.generators, (node.elt,))

    visit_SetComp = visit_ListComp
    visit_GeneratorExp = visit_ListComp

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension_expressions(node.generators, (node.key, node.value))

    def _visit_comprehension_expressions(self, generators: list[ast.comprehension], values: tuple[ast.AST, ...]) -> None:
        if generators:
            self.visit(generators[0].iter)


def _scope_info(node: ast.AST, kind: str) -> _ScopeInfo:
    builder = _ScopeBuilder()
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        args = node.args
        for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
            builder.visit_arg(arg)
        if args.vararg:
            builder.visit_arg(args.vararg)
        if args.kwarg:
            builder.visit_arg(args.kwarg)
        body = [node.body] if isinstance(node, ast.Lambda) else node.body
    else:
        body = getattr(node, "body", ())
    for statement in body:
        builder.visit(statement)
    return _ScopeInfo(kind, frozenset(builder.bound_names), dict(builder.aliases), frozenset(builder.ambiguous_names))


def _comprehension_scope_for_generators(generators: list[ast.comprehension]) -> _ScopeInfo:
    names: set[str] = set()
    for generator in generators:
        for child in ast.walk(generator.target):
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                names.add(child.id)
    return _ScopeInfo("comprehension", frozenset(names), {}, frozenset())


def _literal_or_source(node: ast.AST, source: str) -> Any:
    if isinstance(node, ast.Constant) and isinstance(node.value, float) and not math.isfinite(node.value):
        return ast.get_source_segment(source, node) or repr(node.value)
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, int, float, bool, type(None))):
        return node.value
    return ast.get_source_segment(source, node) or type(node).__name__


class _ContextVisitor(ast.NodeVisitor):
    def __init__(self, source_unit: SourceUnit, module: ast.Module) -> None:
        self.source_unit = source_unit
        self.source = source_unit.source
        self.lines = self.source.splitlines()
        self.module = module
        self.scope_stack: list[_ScopeInfo] = [_scope_info(self.module, "module")]
        self.context_stack: list[tuple[str, str]] = [("", "")]
        self.findings: list[Finding] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_definition_expressions(node)
        _, parent_class = self.context_stack[-1]
        self._visit_body(node, _scope_info(node, "function"), node.name, parent_class)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for expression in (*node.decorator_list, *node.bases, *(item.value for item in node.keywords)):
            self.visit(expression)
        _, parent_class = self.context_stack[-1]
        class_name = node.name if not parent_class else f"{parent_class}.{node.name}"
        self._visit_body(node, _scope_info(node, "class"), self.context_stack[-1][0], class_name)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for default in (*node.args.defaults, *(item for item in node.args.kw_defaults if item is not None)):
            self.visit(default)
        self.scope_stack.append(_scope_info(node, "function"))
        self.visit(node.body)
        self.scope_stack.pop()

    def _visit_definition_expressions(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        expressions = list(node.decorator_list)
        expressions.extend(node.args.defaults)
        expressions.extend(item for item in node.args.kw_defaults if item is not None)
        expressions.extend(arg.annotation for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs) if arg.annotation)
        if node.args.vararg and node.args.vararg.annotation:
            expressions.append(node.args.vararg.annotation)
        if node.args.kwarg and node.args.kwarg.annotation:
            expressions.append(node.args.kwarg.annotation)
        if node.returns:
            expressions.append(node.returns)
        for expression in expressions:
            self.visit(expression)

    def _visit_body(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef,
                    scope: _ScopeInfo, function_name: str, class_name: str) -> None:
        self.scope_stack.append(scope)
        self.context_stack.append((function_name, class_name))
        for statement in node.body:
            self.visit(statement)
        self.context_stack.pop()
        self.scope_stack.pop()

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension(node.generators, (node.elt,))

    visit_SetComp = visit_ListComp
    visit_GeneratorExp = visit_ListComp

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension(node.generators, (node.key, node.value))

    def _visit_comprehension(self, generators: list[ast.comprehension], values: tuple[ast.AST, ...]) -> None:
        if not generators:
            return
        self.visit(generators[0].iter)
        self.scope_stack.append(_comprehension_scope_for_generators(generators))
        for index, generator in enumerate(generators):
            if index:
                self.visit(generator.iter)
            for condition in generator.ifs:
                self.visit(condition)
        for value in values:
            self.visit(value)
        self.scope_stack.pop()

    def visit_Call(self, node: ast.Call) -> None:
        qualified = self._qualified_name(node.func)
        if qualified:
            self._record_call_rule(node, qualified)
            self._record_sensitive_output(node, qualified)
        self.generic_visit(node)

    def _qualified_name(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            name = node.id
            bound, target = self._lookup_binding(name)
            if bound:
                return target
            if name in {"eval", "exec", "print"}:
                return f"builtins.{name}"
            return None
        if isinstance(node, ast.Attribute) and node.attr in _LOG_METHODS and isinstance(node.value, ast.Call):
            get_logger = self._qualified_name(node.value.func)
            if get_logger == "logging.getLogger":
                return f"logging.{node.attr}"
        parts: list[str] = []
        current = node
        while isinstance(current, ast.Attribute):
            parts.append(current.attr)
            current = current.value
        if not isinstance(current, ast.Name):
            return None
        parts.append(current.id)
        parts.reverse()
        root = parts[0]
        bound, target = self._lookup_binding(root)
        if bound:
            if target is None:
                return None
            parts = target.split(".") + parts[1:]
        result = ".".join(parts)
        if result in {"builtins.eval", "builtins.exec", "builtins.print"}:
            return result
        if result == "PIL.ImageMath.eval":
            return "PIL.ImageMath.eval"
        if result in {f"subprocess.{name}" for name in _SUBPROCESS_APIS}:
            return result
        if result == "os.system":
            return result
        if result == "logging.getLogger":
            return result
        if result in {f"pickle.{name}" for name in _PICKLE_APIS} or result in {f"cPickle.{name}" for name in _PICKLE_APIS}:
            return result
        if result.startswith("logging.") and result.rsplit(".", 1)[-1] in _LOG_METHODS:
            return result
        # Common logger objects (logger.info/error/etc.) are treated as logging
        # sinks heuristically; arbitrary attributes named eval are never builtins.
        if len(parts) == 2 and parts[-1] in _LOG_METHODS:
            return f"logger.{parts[-1]}"
        return None

    def _lookup_binding(self, name: str) -> tuple[bool, str | None]:
        last = len(self.scope_stack) - 1
        for index in range(last, -1, -1):
            scope = self.scope_stack[index]
            # Python methods and comprehensions nested in class bodies do not
            # close over the class namespace.
            if scope.kind == "class" and index != last:
                continue
            if name in scope.bound_names:
                if name in scope.ambiguous_names:
                    return True, None
                return True, scope.aliases.get(name)
        return False, None

    def _record_call_rule(self, node: ast.Call, qualified: str) -> None:
        if qualified in {"builtins.eval", "builtins.exec"}:
            api = qualified.rsplit(".", 1)[-1]
            self._emit(node, rule_id=f"builtin_{api}", title=f"Built-in {api} call", category="Dynamic execution", api=qualified)
            return
        if qualified == "PIL.ImageMath.eval":
            self._emit(node, rule_id="pillow_imagemath_eval", title="PIL ImageMath.eval call", category="Dynamic execution", api=qualified)
            return
        if qualified.startswith("subprocess.") and qualified.rsplit(".", 1)[-1] in _SUBPROCESS_APIS:
            shell_true = any(
                keyword.arg == "shell" and isinstance(keyword.value, ast.Constant) and keyword.value.value is True
                for keyword in node.keywords
            )
            if shell_true:
                self._emit(node, rule_id="subprocess_shell_true", title="Subprocess call with shell=True", category="Command execution", api=qualified)
            return
        if qualified == "os.system":
            self._emit(node, rule_id="os_system", title="os.system call", category="Command execution", api=qualified)
            return
        if qualified in {f"pickle.{name}" for name in _PICKLE_APIS} | {f"cPickle.{name}" for name in _PICKLE_APIS}:
            self._emit(node, rule_id="pickle_deserialization", title="Pickle deserialization call", category="Unsafe deserialization", api=qualified)

    def _record_sensitive_output(self, node: ast.Call, qualified: str) -> None:
        is_print = qualified == "builtins.print"
        is_logging = qualified.startswith("logging.") or qualified.startswith("logger.")
        if not (is_print or is_logging):
            return
        names = sorted({child.id for arg in (*node.args, *(kw.value for kw in node.keywords))
                        for child in ast.walk(arg) if isinstance(child, ast.Name) and _SENSITIVE_NAME.search(child.id)})
        if names:
            self._emit(
                node,
                rule_id="sensitive_value_output",
                title="Possible sensitive value passed to output",
                category="Sensitive data handling",
                api=qualified,
                extra={"sensitive_identifiers": names,
                       "heuristic_limitation": "Identifier-name heuristic only; does not prove value sensitivity, log exposure, or reachability."},
            )

    def _emit(self, node: ast.Call, *, rule_id: str, title: str, category: str, api: str,
              extra: dict[str, Any] | None = None) -> None:
        start = getattr(node, "lineno", None)
        end = getattr(node, "end_lineno", start)
        if not isinstance(start, int) or not isinstance(end, int) or start < 1 or end < start or end > len(self.lines):
            raise ASTDetectorError(f"AST returned unsupported source range {start!r}-{end!r}")
        excerpt = "\n".join(self.lines[start - 1:end]).strip()
        kwargs = {
            keyword.arg: _literal_or_source(keyword.value, self.source)
            for keyword in node.keywords
        }
        function_name, class_name = self.context_stack[-1]
        ast_evidence: dict[str, Any] = {
            "node_type": type(node).__name__,
            "qualified_api": api,
            "call_location": {"start_line": start, "end_line": end,
                              "start_column": getattr(node, "col_offset", 0),
                              "end_column": getattr(node, "end_col_offset", 0)},
            "enclosing_function": function_name or None,
            "enclosing_class": class_name or None,
            "keyword_arguments": kwargs,
            "rule_id": rule_id,
        }
        if extra:
            ast_evidence.update(extra)
        if api.startswith("logger."):
            ast_evidence["sink_resolution_heuristic"] = (
                "A two-part receiver.<logging-method> shape is treated as a logger; "
                "the receiver object is not semantically resolved."
            )
        evidence = Evidence(start, end, excerpt, "ast_context", ast_evidence=ast_evidence)
        self.findings.append(Finding(
            file=self.source_unit.file,
            commit_sha=self.source_unit.commit_sha,
            source_hash=self.source_unit.source_hash,
            start_line=start,
            end_line=end,
            category=category,
            title=title,
            evidence=evidence,
            severity="unknown",
            detector_id=f"ast_context:{rule_id}",
            decision=Decision.ABSTAIN,
            decision_reason="AST contextual validation is pending; API presence alone does not establish exploitability.",
            evidence_grade=EvidenceGrade.UNASSESSED,
            detector_metadata={"engine": "python_ast", "rule_id": rule_id},
        ))


class ASTContextDetector(Detector):
    detector_id = "ast_context"

    def detect(self, source_unit: SourceUnit) -> Sequence[Finding]:
        if source_unit.language != "Python":
            return ()
        try:
            module = ast.parse(source_unit.source, filename=source_unit.file, mode="exec")
        except (SyntaxError, ValueError, TypeError) as exc:
            line = getattr(exc, "lineno", None)
            suffix = f" at line {line}" if line is not None else ""
            raise ASTDetectorError(f"Could not parse supported Python syntax{suffix}: {exc}") from exc
        visitor = _ContextVisitor(source_unit, module)
        try:
            visitor.visit(visitor.module)
        except ASTDetectorError:
            raise
        except (ValueError, TypeError) as exc:
            raise ASTDetectorError(f"Could not serialize AST evidence: {exc}") from exc
        return tuple(sorted(visitor.findings, key=lambda finding: (finding.start_line, finding.end_line, finding.finding_id)))
