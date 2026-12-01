import json
import os
import re
from dataclasses import asdict
import streamlit as st
from analyzer import analyze, SEVERITY_ORDER
from bandit_runner import scan_with_bandit, BanditScannerError
from phase2.models import SourceUnit
from phase2.orchestrator import AnalysisOptions, AnalysisOrchestrator
from phase2.app_input import MAX_SOURCE_BYTES, SourceInputError, prepare_source
from phase2.llm.openai_compatible import OpenAICompatibleLLMReviewer
from phase2.github import GitHubAPIError, GitHubClient, GitHubPRAnalyzer, parse_pull_request_url
from phase2.github.investigation import (ApprovalLedger, candidate_digest,
    generate_approved_candidate, validate_approved_candidate)
import hashlib

PROJECT_TITLE = "Context-Aware Intelligent Code Review, Security Analysis and Automated Fix System"
DEFAULT_CODE = '''import os
import sqlite3

def run_query(user_input):
    query = f"SELECT * FROM users WHERE name = '{user_input}'"
    conn = sqlite3.connect("app.db")
    return conn.execute(query).fetchall()

def run_command(user_input):
    os.system("echo " + user_input)
'''


def _configured_llm_reviewer():
    """Resolve optional provider credentials without exposing them to the UI."""
    try:
        streamlit_secrets = st.secrets
    except Exception:
        streamlit_secrets = None
    return OpenAICompatibleLLMReviewer.from_configuration(secrets=streamlit_secrets)


def _safe_java_stage_error(failure):
    """Show known parser diagnostics without reflecting arbitrary exception text."""
    if not isinstance(failure, dict):
        return "Java analysis failed. Source details are withheld."
    error_type = failure.get("error_type")
    message = failure.get("message")
    safe_exact = {
        "Java parser dependency javalang is unavailable.",
        "Java analysis requires the pinned javalang parser dependency.",
        "Java source exceeds the 1 MiB parser input limit.",
        "Java parser produced a source location outside the input.",
        "Java parser produced empty source evidence.",
    }
    if error_type == "JavaDetectorError" and isinstance(message, str):
        if message in safe_exact or re.fullmatch(
            r"Could not parse supported Java 8 syntax(?: near line [1-9][0-9]*)?: "
            r"(?:JavaSyntaxError|LexerError|TypeError|ValueError|RecursionError)", message,
        ):
            return message
    safe_type = error_type if isinstance(error_type, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,79}", error_type) else "DetectorError"
    return f"Java analysis failed ({safe_type}). Internal details and source text are withheld."

st.set_page_config(page_title="Context-Aware Code Review", page_icon="🔎", layout="wide")
st.title(PROJECT_TITLE)
st.caption("Python and Java source review with bounded static analysis. Findings are candidates that require human verification.")

with st.sidebar:
    st.header("Review settings")
    input_mode = st.radio("Input mode", ["Code snippet/file", "GitHub pull request"], index=0)
    language = st.selectbox("Language", ["Python", "Java"]) if input_mode == "Code snippet/file" else "Python"
    context = st.text_area("Change / module context", "Database query helper used by a web API", height=110,
                           help="Tailor this description to the code you are reviewing. Reminders are keyword-based.")
    use_bandit = st.checkbox("Run Bandit static analysis", value=True,
                             help="Bandit analyses submitted Python source through stdin; the app does not execute that source.")
    enable_phase2 = st.checkbox("Enable Phase 2 pipeline", value=False,
                                help="Runs separate Phase 2 candidates and optional validation, reconciliation, policy and remediation stages.")
    if enable_phase2:
        run_phase2_custom = st.checkbox("Include custom pattern detector in Phase 2", value=True)
        if input_mode == "GitHub pull request":
            run_ast_context = st.checkbox("Python AST contextual detection", value=True)
            run_java_context = st.checkbox("Java parser-based security rules", value=True)
        elif language == "Python":
            run_ast_context = st.checkbox("Python AST contextual detection", value=True)
            run_java_context = False
        else:
            run_ast_context = False
            run_java_context = st.checkbox("Java parser-based security rules", value=True)
        run_evidence_validation = st.checkbox("Validate evidence", value=True)
        run_finding_reconciliation = st.checkbox("Reconcile related findings", value=True)
        run_decision_policy = st.checkbox("Run review decision policy", value=True)
        run_remediation = st.checkbox("Generate remediation guidance / patch proposals", value=True)
        run_isolated_patch_validation = st.checkbox(
            "Run isolated candidate-patch checks", value=False,
            help="Rechecks syntax and static security findings. Dynamic tests run only in a local Docker engine with a preloaded digest-pinned image; otherwise they are marked SKIPPED.",
        )
        run_llm_review = st.checkbox(
            "LLM-assisted security review (external provider)", value=False,
            help="Sends the selected Python or Java source and review context to the configured HTTPS model endpoint. Select LLM_PROVIDER=openai or gemini and configure the corresponding API key.",
        )
        if run_llm_review:
            st.warning("Submitted source and context will be sent to the configured model provider. Review your data-handling requirements before enabling this option.")
    else:
        run_phase2_custom = True
        run_ast_context = run_evidence_validation = False
        run_java_context = False
        run_finding_reconciliation = run_decision_policy = run_remediation = False
        run_isolated_patch_validation = False
        run_llm_review = False
    st.info("Baseline regex rules and optional Bandit remain available. Phase 2 patches are proposals only and are never applied.")
    st.caption("GitHub PR mode is read-only, analyzes only pinned head-commit Python/Java files, and never executes source or posts comments.")

st.subheader("1. Input: source code or GitHub pull request")
with st.form("review_form", clear_on_submit=False):
    if input_mode == "Code snippet/file":
        uploaded_file = st.file_uploader(
            f"Or upload a {language} file", type=["py"] if language == "Python" else ["java"], accept_multiple_files=False,
            max_upload_size=MAX_SOURCE_BYTES // (1024 * 1024),
        )
        code = st.text_area("Paste code to review", value=DEFAULT_CODE, height=270, key="submitted_code")
        submitted = st.form_submit_button("Analyze code", type="primary", use_container_width=True)
        pr_url = ""
    else:
        uploaded_file = None
        code = ""
        pr_url = st.text_input("GitHub pull request URL", placeholder="https://github.com/owner/repository/pull/123")
        st.caption("Public PRs need no token. Private repos may use GITHUB_TOKEN from the environment or Streamlit secrets; use read-only permissions.")
        submitted = st.form_submit_button("Analyze pull request", type="primary", use_container_width=True)

github_token = os.getenv("GITHUB_TOKEN")
if not github_token:
    try:
        github_token = st.secrets.get("GITHUB_TOKEN")
    except Exception:
        github_token = None

if submitted and input_mode == "GitHub pull request":
    st.session_state.pop("review_result", None)
    st.session_state.pop("phase2_result", None)
    st.session_state.pop("pr_review_result", None)
    st.session_state.pop("review_error", None)
    st.session_state.pop("phase2_error", None)
    try:
        github_token = os.getenv("GITHUB_TOKEN")
        if not github_token:
            try:
                github_token = st.secrets.get("GITHUB_TOKEN")
            except Exception:
                github_token = None
        llm_reviewer = _configured_llm_reviewer() if run_llm_review else None
        options = AnalysisOptions(
            run_custom_analyzer=run_phase2_custom,
            run_bandit=bool(use_bandit),
            run_ast_context=run_ast_context,
            run_java_context=run_java_context,
            run_evidence_validation=run_evidence_validation,
            run_finding_reconciliation=run_finding_reconciliation,
            run_decision_policy=run_decision_policy,
            # PR remediation is gated by the report's action-specific approval UI.
            run_remediation=False if input_mode == "GitHub pull request" else run_remediation,
            # PR analysis is always read-only and never enters the dynamic runner.
            run_isolated_patch_validation=False,
            run_llm_review=run_llm_review,
            llm_context=context,
            run_id="streamlit-github-pr-review",
        )
        client = GitHubClient.from_environment(token=github_token)
        report = GitHubPRAnalyzer(client, AnalysisOrchestrator(llm_reviewer=llm_reviewer)).analyze(pr_url, options)
        st.session_state["pr_review_result"] = json.dumps(report, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False)
    except GitHubAPIError as exc:
        st.session_state["review_error"] = exc.user_message
    except ValueError as exc:
        st.session_state["review_error"] = str(exc)
    except Exception:
        st.session_state["review_error"] = "The pull request could not be analyzed safely. Verify the URL and try again."

if submitted and input_mode == "Code snippet/file":
    st.session_state.pop("pr_review_result", None)
    try:
        code, input_name = prepare_source(
            code,
            uploaded_name=uploaded_file.name if uploaded_file is not None else None,
            uploaded_bytes=uploaded_file.getvalue() if uploaded_file is not None else None,
            language=language,
        )
    except SourceInputError as exc:
        st.session_state["review_error"] = str(exc)
        st.session_state.pop("review_result", None)
        st.session_state.pop("phase2_result", None)
    except Exception:
        st.session_state["review_error"] = "The input could not be prepared for analysis. Please check the file and try again."
        st.session_state.pop("review_result", None)
        st.session_state.pop("phase2_result", None)
    else:
        try:
            if language == "Python":
                findings, notes = analyze(code, language, context)
            else:
                # Keep the legacy Python analyzer completely out of Java input.
                findings = []
                notes = ["Python pattern rules and Bandit are unsupported for Java; use Phase 2 Java analysis."]
            scanner_warning = False
            if use_bandit and language == "Python":
                try:
                    findings.extend(scan_with_bandit(code))
                except BanditScannerError:
                    scanner_warning = True
            # Retain duplicate evidence from different engines, but sort consistently.
            findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 3), f.line, f.title, f.source))
            st.session_state["review_result"] = {
                "findings": [asdict(f) for f in findings],
                "notes": notes,
                "language": language,
                "context": context,
                "line_count": len(code.splitlines()),
                "character_count": len(code),
                "bandit_enabled": bool(use_bandit and language == "Python"),
                "bandit_warning": scanner_warning,
            }
            st.session_state.pop("phase2_result", None)
            st.session_state.pop("phase2_error", None)
            if enable_phase2:
                try:
                    llm_reviewer = _configured_llm_reviewer() if run_llm_review else None
                    source_unit = SourceUnit(code, input_name, "local-streamlit-review", language=language)
                    options = AnalysisOptions(
                        run_custom_analyzer=run_phase2_custom,
                        run_bandit=bool(use_bandit),
                        run_ast_context=run_ast_context,
                        run_java_context=run_java_context,
                        run_evidence_validation=run_evidence_validation,
                        run_finding_reconciliation=run_finding_reconciliation,
                        run_decision_policy=run_decision_policy,
                        run_remediation=run_remediation,
                        run_isolated_patch_validation=run_isolated_patch_validation,
                        run_llm_review=run_llm_review,
                        llm_context=context,
                        run_id="streamlit-phase2-review",
                    )
                    phase2_report = AnalysisOrchestrator(llm_reviewer=llm_reviewer).analyze(source_unit, options)
                    st.session_state["phase2_result"] = phase2_report.to_json()
                except Exception:
                    st.session_state["phase2_error"] = "Phase 2 analysis could not be completed for this input. The baseline result is still available."
            st.session_state["review_error"] = None
        except Exception:
            st.session_state["review_error"] = "Analysis could not be completed for this input. Please try again."
            st.session_state.pop("review_result", None)
            st.session_state.pop("phase2_result", None)

if submitted and st.session_state.get("review_error"):
    st.error(st.session_state["review_error"])

if input_mode == "GitHub pull request" and st.session_state.get("pr_review_result"):
    try:
        pr_report = json.loads(st.session_state["pr_review_result"])
        pr_data = pr_report["pull_request"]
        st.subheader("2. GitHub pull request review")
        st.write(f"**Repository:** {pr_report['repository']} · **PR:** #{pr_data['number']} · **Status:** {pr_report['status']}")
        st.write(f"**Title:** {pr_data['title']}")
        st.write(f"**Base SHA:** `{pr_data['base_sha']}`")
        st.write(f"**Head SHA:** `{pr_data['head_sha']}`")
        st.caption("Read-only analysis. No comments, commits, branch changes, source execution or patch application are performed.")
        if pr_report["status"] != "COMPLETE":
            st.warning("This PR review is partial. Inspect each file status; unsupported files or incomplete diffs were not counted as reviewed.")
        ci = pr_report.get("ci_investigation", {})
        st.subheader("CI investigation")
        st.write(f"Log retrieval status: **{ci.get('status', 'UNAVAILABLE')}** · investigation: **{ci.get('status', 'UNKNOWN')}**")
        if ci.get("status") != "COMPLETE":
            st.warning("Some checks or logs were unavailable. This is not a complete CI log investigation.")
        for check in ci.get("checks", []):
            st.write(f"{check.get('name','Check')}: {check.get('status')} / {check.get('conclusion')}")
        for run in ci.get("workflow_runs", []):
            st.write(f"Workflow {run.get('name', 'Actions run')} · run {run.get('id', 'unknown')} · "
                     f"{run.get('status', 'unknown')} / {run.get('conclusion', 'unknown')}")
        for log_source in ci.get("log_sources", []):
            source_name = str(log_source.get("source", "unknown"))[:200]
            log_status = str(log_source.get("status", "UNAVAILABLE"))[:40]
            reason = log_source.get("reason")
            suffix = f" — {str(reason)[:120]}" if reason else ""
            st.caption(f"CI job log {source_name}: {log_status}{suffix}")
        for observation in ci.get("observations", []):
            st.error(f"{observation.get('error_type')} · {observation.get('failure_domain', 'unclassified')} · "
                     f"{observation.get('affected_file') or 'file unconfirmed'}:{observation.get('affected_line') or '?'}")
            st.code(observation.get('excerpt',''), language='text')
            st.caption(observation.get('explanation',''))
        observed_sources = {item.get("source") for item in ci.get("observations", [])}
        for log_source in ci.get("log_sources", []):
            if log_source.get("status") == "AVAILABLE" and log_source.get("source") not in observed_sources:
                st.info(f"Retrieved {log_source.get('source', 'CI job log')}; no supported failure line was extracted.")
        st.caption("No scanner finding is automatically dismissed as a false positive. Candidate-fix generation, validation and any future GitHub write are separate approvals.")
        if "pr_approval_ledger" not in st.session_state:
            st.session_state["pr_approval_ledger"] = []
        report_id = f"{pr_data['head_sha']}:{pr_data['number']}"
        if st.button("Approve candidate-fix generation for this PR", key="approve_pr_fix"):
            st.session_state["pr_approval_ledger"].append({"report_id":report_id,"action":"GENERATE_CANDIDATE_FIX","decision":"APPROVED"})
        if st.button("Reject candidate-fix generation", key="reject_pr_fix"):
            st.session_state["pr_approval_ledger"].append({"report_id":report_id,"action":"GENERATE_CANDIDATE_FIX","decision":"REJECTED"})
        st.write("Approval audit", st.session_state["pr_approval_ledger"])
        if pr_report.get("file_list_limited"):
            st.warning("The changed-file limit was reached. Additional PR files may not be included.")
        st.write(f"**Changed files listed:** {pr_report['changed_file_count']}")
        for file_record in pr_report["files"]:
            filename = file_record["filename"]
            with st.expander(f"{filename} — {file_record.get('analysis_status', 'UNKNOWN')} / diff {file_record.get('patch_status', 'UNKNOWN')}"):
                if file_record.get("previous_filename"):
                    st.write(f"Renamed from `{file_record['previous_filename']}`")
                st.write(f"**Language:** {file_record.get('language', 'unknown')} · **File status:** {file_record.get('status', 'unknown')}")
                if file_record.get("changed_line_ranges"):
                    st.write("**Added/modified head line ranges:**")
                    st.json(file_record["changed_line_ranges"])
                if file_record.get("patch_reason"):
                    st.warning(file_record["patch_reason"])
                if file_record.get("source_error"):
                    st.warning(file_record["source_error"].get("message", "Source retrieval failed."))
                findings = file_record.get("findings", [])
                if findings:
                    st.write("**Findings overlapping changed lines**")
                    for candidate in findings:
                        finding = candidate["finding"]
                        line_range = finding["line_range"]
                        st.markdown(
                            f"**[{finding['severity']}] {finding['title']}** — lines "
                            f"{line_range['start']}–{line_range['end']} · {finding['category']}"
                        )
                        st.caption(
                            f"Detector: {finding['detector_provenance']['detector_id']} · "
                            f"Evidence source: {finding['detector_provenance']['evidence_detector_id']} · "
                            f"Changed-line overlap: {candidate['changed_line_matches']}"
                        )
                        st.code(finding["evidence"]["excerpt"], language=(file_record.get("language") or "text").casefold())
                        if candidate.get("validation"):
                            validation_record = candidate["validation"]
                            st.write(
                                f"Evidence validation: {validation_record['status']} / "
                                f"{validation_record['evidence_grade']} / {validation_record['recommended_decision']}"
                            )
                        if candidate.get("policy"):
                            st.write(f"Policy recommendation: {candidate['policy']['outcome']} — human review only")
                        # Persistent, action-specific remediation workflow. A decision is
                        # recorded before invoking the backend, preventing rerun replay.
                        fid=finding.get("finding_id","")
                        source_hash=finding.get("source_hash","")
                        report_id=f"{pr_data['head_sha']}:{pr_data['number']}"
                        generation_id=hashlib.sha256(f"{report_id}:GENERATE_CANDIDATE_FIX:{fid}:{source_hash}".encode()).hexdigest()[:24]
                        ledger=ApprovalLedger()
                        gen_event=ledger.latest_for_action(generation_id)
                        st.caption(f"Remediation workflow: {gen_event.get('execution_outcome','PENDING') if gen_event else 'PENDING'}")
                        if gen_event is None:
                            col_approve,col_reject=st.columns(2)
                            if col_approve.button("Approve candidate generation",key=f"approve_gen_{fid}"):
                                ledger.decide(report_id,"GENERATE_CANDIDATE_FIX",True,action_id=generation_id,
                                              finding_id=fid,source_hash=source_hash,proposed_action="Generate supported in-memory remediation candidate")
                                try:
                                    ref=parse_pull_request_url(pr_url)
                                    client=GitHubClient.from_environment(token=github_token)
                                    analyzer=GitHubPRAnalyzer(client,AnalysisOrchestrator())
                                    text=analyzer._fetch_source(ref.owner,ref.repository,filename,pr_data['head_sha'])
                                    unit=SourceUnit(text,filename,pr_data['head_sha'],language=file_record.get('language','Python'))
                                    if unit.source_hash!=source_hash: raise ValueError("STALE_SOURCE_HASH")
                                    opts=AnalysisOptions(run_custom_analyzer=True,run_bandit=True,
                                        run_ast_context=unit.language=='Python',run_java_context=unit.language=='Java',
                                        run_evidence_validation=True,run_finding_reconciliation=True,run_decision_policy=True,
                                        run_remediation=True,run_isolated_patch_validation=False)
                                    generated=generate_approved_candidate(analyzer.orchestrator,unit,opts,expected_source_hash=source_hash)
                                    proposals=[p for p in generated.get('proposals',[]) if fid in p.get('finding_ids',[])]
                                    for proposal in proposals:
                                        digest=candidate_digest(proposal)
                                        ledger.record_candidate(generation_id,digest=digest,source_hash=source_hash,payload=proposal)
                                    ledger.record_outcome(generation_id,'GENERATED',payload={'candidate_count':len(proposals)})
                                except Exception as exc:
                                    ledger.record_outcome(generation_id,'STALE_SOURCE' if 'STALE' in str(exc) else 'ERROR',payload={'error_type':type(exc).__name__})
                                st.rerun()
                            if col_reject.button("Reject candidate generation",key=f"reject_gen_{fid}"):
                                ledger.decide(report_id,"GENERATE_CANDIDATE_FIX",False,action_id=generation_id,
                                              finding_id=fid,source_hash=source_hash,proposed_action="Generate supported in-memory remediation candidate")
                                st.rerun()
                        for saved in [e for e in ledger.events if e.get('event')=='CANDIDATE' and e.get('action_id')==generation_id]:
                            proposal=saved.get('payload',{})
                            st.write("Persisted candidate patch for human review")
                            patch_data=proposal.get('patch')
                            if patch_data:
                                st.code(patch_data.get('unified_diff',''),language='diff')
                                st.caption(f"Candidate digest: {saved.get('candidate_digest')} · Original source hash: {saved.get('source_hash')}")
                                validation_id=hashlib.sha256(f"{generation_id}:RUN_VALIDATION:{saved.get('candidate_digest')}".encode()).hexdigest()[:24]
                                validation_event=ledger.latest_for_action(validation_id)
                                st.caption(f"Validation: {validation_event.get('execution_outcome','PENDING') if validation_event else 'PENDING'}")
                                if validation_event is None:
                                    if st.button("Approve isolated validation",key=f"approve_val_{fid}_{saved.get('candidate_digest','')[:8]}"):
                                        ledger.decide(report_id,"RUN_VALIDATION",True,action_id=validation_id,finding_id=fid,
                                            source_hash=source_hash,proposed_action=f"Validate persisted candidate {saved.get('candidate_digest')}")
                                        try:
                                            ref=parse_pull_request_url(pr_url); client=GitHubClient.from_environment(token=github_token)
                                            analyzer=GitHubPRAnalyzer(client,AnalysisOrchestrator())
                                            text=analyzer._fetch_source(ref.owner,ref.repository,filename,pr_data['head_sha'])
                                            unit=SourceUnit(text,filename,pr_data['head_sha'],language=file_record.get('language','Python'))
                                            if unit.source_hash!=source_hash: raise ValueError('STALE_SOURCE_HASH')
                                            opts=AnalysisOptions(run_custom_analyzer=True,run_bandit=True,
                                                run_ast_context=unit.language=='Python',run_java_context=unit.language=='Java',
                                                run_evidence_validation=True,run_finding_reconciliation=True,run_decision_policy=True,
                                                run_remediation=True,run_isolated_patch_validation=True)
                                            result=validate_approved_candidate(analyzer.orchestrator,unit,opts,
                                                expected_source_hash=source_hash,proposal_id=str(proposal.get('proposal_id')),
                                                expected_candidate_digest=str(saved.get('candidate_digest')))
                                            ledger.record_outcome(validation_id,result.get('status','ERROR'),payload=result)
                                        except Exception as exc:
                                            ledger.record_outcome(validation_id,'STALE_SOURCE' if 'STALE' in str(exc) else 'ERROR',payload={'error_type':type(exc).__name__})
                                        st.rerun()
                elif file_record.get("analysis_status") == "ANALYZED" and file_record.get("context_finding_count", 0):
                    st.info(f"{file_record['context_finding_count']} file finding(s) were outside the added/modified lines, so they are not shown as PR findings.")
                elif file_record.get("analysis_status") == "ANALYZED":
                    st.info("No enabled finding overlapped the validated added/modified lines. This does not prove the change is secure.")
                if file_record.get("detector_failures"):
                    st.warning("One or more analysis stages failed for this file; see the machine-readable report for stage details.")
                if file_record.get("language_stage_support"):
                    st.write("**Language stage support**")
                    st.json(file_record["language_stage_support"])
        st.download_button("Download PR analysis JSON", st.session_state["pr_review_result"],
                           "github_pr_review.json", "application/json")
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        st.warning("The pull request result could not be displayed safely. The JSON report is unavailable.")

if input_mode == "Code snippet/file" and st.session_state.get("review_result") is not None:
    result = st.session_state["review_result"]
    fs, notes = result["findings"], result["notes"]
    st.success(f"Analysis completed for {result['language']} source: {result['line_count']} lines ({result['character_count']} characters).")
    if result.get("bandit_warning"):
        st.warning("The local rule checks ran, but Bandit could not complete. Review the source manually or try again later.")
    elif result.get("bandit_enabled"):
        st.caption("Bandit static analysis was enabled for this review.")
    st.subheader("2. Findings with evidence and proposed next steps")
    c1, c2, c3 = st.columns(3)
    c1.metric("Total findings", len(fs))
    c2.metric("High severity", sum(f["severity"] == "High" for f in fs))
    c3.metric("Needs human verification", len(fs))
    st.markdown("**Context reminders**")
    for note in notes:
        st.write("• " + note)
    if not fs:
        st.warning("Analysis ran successfully, but none of the enabled analysers reported a finding. This does not prove the code is secure.")
    for i, f in enumerate(fs, 1):
        with st.expander(f"{i}. [{f['severity']}] {f['title']} — line {f['line']}", expanded=True):
            st.write(f"**Source:** {f.get('source', 'Local pattern rules')} · **Category:** {f['category']} · **Confidence label:** {f['confidence']}")
            st.write("**Evidence snippet**")
            st.code(f"Line {f['line']}: {f['evidence']}", language=language.casefold())
            st.write("**Why it may matter:** " + f["explanation"])
            st.write("**Recommendation:** " + f["recommendation"])
            st.write("**Next step / illustrative fix idea:**")
            st.code(f["illustrative_fix"], language=language.casefold())
            st.caption("Review surrounding code and run appropriate tests before applying changes.")
    if st.session_state.get("phase2_error"):
        st.warning(st.session_state["phase2_error"])
    if st.session_state.get("phase2_result"):
        try:
            phase2 = json.loads(st.session_state["phase2_result"])
            meta = phase2["metadata"]
            st.subheader("3. Phase 2 contextual analysis")
            st.caption("Phase 2 results are separate from the baseline findings. Candidates are not confirmed vulnerabilities.")
            support = meta.get("language_stage_support")
            if support:
                st.write(f"**Selected language:** {support.get('language', language)}")
                st.write("**Language-specific stage support**")
                st.json(support.get("stages", {}))
            validation = meta.get("validation_results", {})
            decisions = meta.get("decision_policy", {}).get("decisions", {})
            reconciliation = meta.get("finding_reconciliation", {})
            remediation = meta.get("remediation", {}).get("proposals", [])
            isolated_patch_checks = meta.get("patch_execution_validation", {})
            llm_failures = [item for item in meta.get("detector_failures", [])
                            if item.get("detector_id") == "llm_review"]
            java_failures = [item for item in meta.get("detector_failures", [])
                             if item.get("detector_id") == "java_context"]
            for failure in java_failures:
                st.error(_safe_java_stage_error(failure))
            if llm_failures:
                st.warning("LLM review could not complete. Findings from other enabled detectors remain available.")
            for i, finding in enumerate(phase2.get("findings", []), 1):
                fid = finding["finding_id"]
                line_range = finding["line_range"]
                with st.expander(f"{i}. [{finding['severity']}] {finding['title']} — lines {line_range['start']}-{line_range['end']}"):
                    st.write(f"**Category:** {finding['category']} · **Detector:** {finding['detector_provenance']['detector_id']} · **Evidence source:** {finding['detector_provenance']['evidence_detector_id']}")
                    st.code(finding["evidence"]["excerpt"], language=language.casefold())
                    if finding["detector_provenance"]["detector_id"].startswith("llm_review"):
                        metadata = finding.get("detector_metadata", {})
                        st.write(f"**LLM rule:** {metadata.get('rule_id', 'unspecified')}")
                        st.write("**Model explanation:** " + metadata.get("explanation", "No explanation supplied."))
                    st.write(f"**Candidate state:** {finding['decision']} / {finding['evidence_grade']} — {finding['decision_reason']}")
                    if fid in validation:
                        st.write(f"**Evidence validation:** {validation[fid]['status']} · grade {validation[fid]['evidence_grade']} · recommendation {validation[fid]['recommended_decision']}")
                        if validation[fid].get("validation_reasons"):
                            st.caption("; ".join(validation[fid]["validation_reasons"]))
                    if fid in decisions:
                        st.write(f"**Policy recommendation:** {decisions[fid]['outcome']} ({decisions[fid]['recommended_decision']})")
                        st.caption(decisions[fid]["explanation"])
            if reconciliation:
                st.write("**Finding reconciliation**")
                st.json({key: reconciliation[key] for key in reconciliation if key != "correlator_id"})
            if remediation:
                st.write("**Remediation proposals — human review only**")
                for proposal in remediation:
                    with st.expander(f"{proposal['status']}: {proposal['rule_id']} ({proposal['proposal_id']})"):
                        st.write(proposal["explanation"])
                        st.write("**Safer approach:** " + proposal["safer_approach"])
                        if proposal.get("assumptions"):
                            st.write("**Assumptions:** " + "; ".join(proposal["assumptions"]))
                        if proposal.get("patch"):
                            st.warning("Proposed patch only. It has not been applied to your input or files.")
                            st.code(proposal["patch"]["unified_diff"], language="diff")
                        if proposal.get("patch_validation"):
                            st.caption("Patch check: " + proposal["patch_validation"]["status"] + ". Syntax validation is not proof that a vulnerability is fixed.")
                        execution_result = isolated_patch_checks.get("results", {}).get(proposal["proposal_id"])
                        if execution_result:
                            st.write("**Isolated candidate validation:** " + execution_result.get("status", "ERROR"))
                            st.caption("Validation checks are not a guarantee that the patch is secure or behavior-preserving.")
                            st.json(execution_result)
            if isolated_patch_checks:
                st.caption(f"Isolated patch validation stage: {isolated_patch_checks.get('status', 'ERROR')}")
            st.download_button("Download Phase 2 JSON report", st.session_state["phase2_result"],
                               "phase2_review_report.json", "application/json")
        except (KeyError, TypeError, ValueError, json.JSONDecodeError):
            st.warning("The Phase 2 report could not be displayed safely. The baseline review remains available.")
    report = {
        "project": PROJECT_TITLE,
        "prototype_stage": (
            "Python pattern rules + optional Bandit"
            if result["language"] == "Python"
            else "Java 8 grammar parser + bounded SQL/process/deserialization rules"
        ),
        "language": result["language"],
        "context": result["context"],
        "source_line_count": result["line_count"],
        "bandit_enabled": result["bandit_enabled"],
        "bandit_warning": result["bandit_warning"],
        "findings": fs,
        "context_notes": notes,
        "limitations": [
            "Local rules and Bandit can both produce false positives and false negatives.",
            "Context reminders are keyword-based rather than semantic reasoning.",
            "Suggested fixes are illustrative; this application does not apply or test patches.",
            "Java analysis is bounded to the documented parser rules and Java 8 grammar; it is not whole-program semantic analysis.",
            "Java remediation guidance does not generate or apply patches.",
            "GitHub Enterprise hosts and write-enabled PR actions are not supported.",
        ],
    }
    st.download_button("Download JSON review report", json.dumps(report, indent=2, ensure_ascii=False),
                       "code_review_report.json", "application/json")

st.divider()
st.subheader("Research roadmap")
st.markdown("""
- **Implemented prototype:** Python baseline/Bandit/AST pipeline and bounded Java parser rules with evidence validation, reconciliation, policy, and guidance-only remediation.
- **Language limits:** Java analysis uses a Java 8 grammar and bounded local patterns; it is not whole-program semantic or taint analysis.
- **Java remediation:** guidance only; no Java patches are generated or applied.
- **Future work:** broader Java semantic analysis and write-enabled collaboration features (outside this read-only PR workflow).

Do not report components or results as implemented until they have been verified.
""")
