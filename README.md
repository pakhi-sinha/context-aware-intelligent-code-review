# Context-Aware Intelligent Code Review, Security Analysis and Automated Fix System

An academic research prototype for evidence-aware security review of Python and Java source. The project combines deterministic pattern rules, static-analysis tools, bounded syntax-aware checks, evidence validation and conservative review policy. Its Streamlit interface also supports read-only GitHub pull-request investigation and human-approved remediation proposals.

Findings are candidates for developer review. The system does not prove exploitability, and proposed patches are never applied automatically.

## Problem and research question

Security scanners can produce findings that are difficult to verify or prioritize. This project investigates whether source context and explicit evidence checks can reduce unsupported findings while retaining useful detection coverage. The central hypothesis is experimental; the repository does not establish that the approach improves outcomes.

The Phase 1 benchmark focuses on Python security findings and source locations. The later Phase 2 application adds bounded Java rules, optional external LLM review and guarded remediation, but those capabilities do not make the Phase 1 benchmark a whole-repository or multi-language evaluation.

## Features

- **Python analysis:** existing custom pattern rules, optional Bandit results, and an opt-in Python AST detector for selected APIs and suspicious output of credential-like names.
- **Java analysis:** opt-in Java 8 parsing through `javalang`, with bounded rules for SQL string concatenation at selected JDBC calls, command execution APIs, and `ObjectInputStream` deserialization. Python-only analyzers are not run on Java input.
- **Evidence-aware review:** optional deterministic evidence validation, conservative finding correlation, and a policy engine that can recommend human review, abstain, or reject unsupported evidence. These stages do not confirm exploitability.
- **Remediation proposals:** rule-specific guidance and a narrow set of Python patch proposals. Proposals are integrity-checked and remain separate from the original source. Java remediation is guidance-only.
- **Optional isolated patch checks:** static checks are available; dynamic tests require a local Docker engine and a preloaded digest-pinned sandbox image. When the sandbox is unavailable, dynamic validation is `SKIPPED`; source is not run on the host.
- **Optional LLM review:** OpenAI-compatible OpenAI/Gemini review and a Google-native Gemma reviewer. It is off by default, requires credentials, sends source/context to an external provider when enabled, and returns untrusted candidate findings for strict source-line checking.
- **Read-only GitHub PR review:** retrieves PR metadata, changed Python/Java files pinned to the head commit, diffs, check summaries and accessible failed GitHub Actions logs. Findings are matched to validated changed lines. GitHub writes are not performed.
- **Human approval workflow:** PR remediation candidates and validation actions require separate approvals recorded in a local append-only audit ledger. Candidate patches are not applied and the workflow does not post comments, commit, push or merge.
- **Research harnesses:** Phase 1 frozen artifacts, Phase 2 subset-scoped evaluation, and a Phase 3 B3/B4 harness with source ledgers and strict checkpoint reuse.

## Architecture and workflow

```text
Streamlit input (Python / Java / GitHub PR)
  ├─ Existing Python baseline rules ── optional Bandit
  └─ Phase 2 orchestrator
       ├─ baseline and Bandit adapters
       ├─ optional Python AST / Java contextual detector / LLM reviewer
       ├─ optional evidence validator
       ├─ optional finding reconciliation
       ├─ optional deterministic decision policy
       └─ optional remediation proposal and patch validation
```

The orchestrator normalizes detector output into immutable `SourceUnit`, `Finding`, and `Evidence` contracts. Optional stages are disabled by default in the engine and are selected explicitly in the UI. Stage failures are recorded without discarding valid findings from other stages. The application parses or scans source; it does not import or execute submitted applications.

For PRs, the client uses read-only HTTPS requests, fetches source at the PR head SHA and limits displayed findings to validated added/modified diff lines. Inaccessible or incomplete source, patches or logs are reported as partial/error states rather than a complete review.

## Technology

- Python (Python 3.11 is a suitable local environment; the deployed dependency pins are in `requirements.txt`).
- Streamlit (`streamlit==1.58.0`).
- Bandit (`bandit==1.9.4`).
- `javalang==0.13.0` for bounded Java 8 grammar parsing.
- Python standard library for orchestration, models, JSON handling, HTTP transport, hashing and unit tests.
- Optional external OpenAI-compatible or Gemini API for LLM-assisted review.
- Optional local Docker engine for isolated dynamic patch checks.

## Repository layout

```text
app.py                         Streamlit application
analyzer.py                    Existing Python pattern analyzer
bandit_runner.py               Bandit subprocess adapter
phase2/                        Models, detectors, orchestrator and optional stages
  detectors/                   Baseline, Bandit, Python AST, Java and LLM adapters
  validators/                  Deterministic evidence validation
  reconciliation/              Finding relationship analysis
  policy/                      Deterministic review decision policy
  remediation/                 Guidance, in-memory patches and isolated validation
  github/                      Read-only PR analysis and approval/audit workflow
phase1_starter/                Phase 1 protocol, scripts and frozen data
phase2_evaluation/             Subset-scoped Phase 2 evaluation harness and results
phase3_evaluation/             B3/B4 harness, protocol and current run summaries
tests/                         Application and Phase 2/Phase 3 tests
.streamlit/config.toml         Streamlit runtime configuration
DEPLOYMENT.md                  Deployment and operational details
DEMO_GUIDE.md                  Manual application demonstration
```

The Phase 1 source corpus consists of annotated source-file subsets at pinned commits, not complete repository checkouts. The Phase 2 evaluation also reports file-level/subset-scoped results and does not establish repository-wide coverage.

## Installation

Use Python 3.11 and a virtual environment. From the project root:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

On macOS or Linux:

```bash
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

The requirements file pins the three direct application dependencies. For test discovery, install pytest in the environment if it is not already available:

```bash
python -m pip install pytest
```

## Run the application

```bash
python -m streamlit run app.py
```

Select **Python** or **Java** for pasted source or a `.py` / `.java` upload. GitHub pull-request mode is a separate input option. Analysis controls are in the sidebar. Phase 2, LLM review and the later assessment/remediation stages are opt-in. The app has a 5 MiB source input limit; Java parser input has a smaller 1 MiB bound and uses Java 8 grammar.

Run the test suite from the project root:

```bash
python -m pytest -q
```

The project tests use synthetic examples and mocked external scanner/provider/GitHub interactions. Tests do not require live Gemini requests or GitHub writes.

## Configuration and secrets

No API key is required for the baseline Python workflow or ordinary Java parsing. Never commit credentials. Environment variables are preferred for local runs; Streamlit deployments can use the secret store. A local `.streamlit/secrets.toml` is ignored by Git.

### Optional LLM review

LLM review is disabled by default. Existing OpenAI-compatible configuration remains supported:

```powershell
$env:LLM_PROVIDER = "openai"
$env:OPENAI_API_KEY = "<set securely in your shell or hosting secret store>"
# Optional: PHASE2_LLM_MODEL and PHASE2_LLM_API_URL
```

Gemini configuration:

```powershell
$env:LLM_PROVIDER = "gemini"
$env:GEMINI_API_KEY = "<set securely in your shell or hosting secret store>"
# Optional; default configured by the adapter: gemini-3.8-flash
$env:GEMINI_MODEL = "gemini-3.8-flash"
```

The equivalent Streamlit secrets keys are `LLM_PROVIDER`, `OPENAI_API_KEY`, `PHASE2_LLM_MODEL`, `PHASE2_LLM_API_URL`, `GEMINI_API_KEY`, and `GEMINI_MODEL`. Configure only the selected provider's key. Enabling LLM review transmits submitted source and context to the configured provider; check data-handling and billing requirements first. Credentials are not shown in reports.

For Google's **native** Gemma API (separate from Gemini's OpenAI-compatible endpoint), select:

```powershell
$env:LLM_PROVIDER = "google"
$env:GOOGLE_API_KEY = "<set securely in your shell or hosting secret store>"
$env:GOOGLE_MODEL = "gemma-4-26b-a4b-it"
```

`gemma-4-31b-it` is also supported. `GOOGLE_MODEL` defaults to `gemma-4-26b-a4b-it`. If `GOOGLE_API_KEY` is absent, the native provider accepts `GEMINI_API_KEY` as a backward-compatible credential fallback. The native request uses Google's `systemInstruction`, `contents`, and `generationConfig` fields and the `x-goog-api-key` header; the key is not part of the URL or body. Add `GOOGLE_API_KEY` and `GOOGLE_MODEL` to Streamlit secrets when using this provider.

### Optional GitHub PR mode

Public pull requests can be read without a token. For private repositories, set `GITHUB_TOKEN` in the process environment or Streamlit secrets, using a token with read-only repository contents and pull-request/check access. The integration uses read-only API calls. Its local audit ledger defaults to `pr_investigation_audit.jsonl`; set `PHASE2_PR_AUDIT_PATH` to choose another local path. Treat this ledger as local operational data rather than a source artifact.

### Optional isolated patch validation

Dynamic tests require Docker and an already available digest-pinned image specified by `PHASE2_SANDBOX_IMAGE`. The application does not download an image or fall back to host execution. When these requirements are not met, dynamic validation is reported as skipped. See [DEPLOYMENT.md](DEPLOYMENT.md) for sandbox constraints and supported checks.

## Research methodology

### Phase 1 and Phase 2 evaluations

The frozen Phase 1 protocol uses repository-level development/validation/test splits and a source-file subset corpus. The evaluation scripts reuse the recorded matching protocol, preserve split identity and keep labels in the evaluation layer. The Phase 2 evaluation reports location-based metrics and explicitly records failures and skipped files. These measurements do not imply vulnerability-type correctness or exploitability. Strict CWE metrics are omitted where defensible cross-detector mappings are unavailable. Review the original protocol and reports in `phase1_starter/` and `phase2_evaluation/results/` before interpreting any numbers.

To reproduce the non-LLM Phase 2 evaluation (it reads the frozen labels only in its evaluation/scoring code):

```bash
python phase2_evaluation/run_evaluation.py --split all
```

### B3 versus B4

The project plan defines **B3** as ordinary hybrid review (static-analysis plus LLM candidates with basic deduplication) and **B4** as B3 plus source-grounding/location checks and uncertainty handling. The current harness runs detectors once and shares those outputs between conditions. B3 scores basic-deduplicated candidates; B4 applies the existing deterministic evidence validator, reconciliation and decision policy. This implementation's B4 gate is stricter than location correspondence alone: it emits only `HUMAN_REVIEW` locations under the existing policy; conflict, rejection and abstention outcomes are tracked separately. No B4-specific threshold tuning is applied. See [phase3_evaluation/README.md](phase3_evaluation/README.md) for accounting and reproduction details.

### Current B3/B4 evaluation status and limitations

**The full B3/B4 evaluation is incomplete.** The current local Development result at `phase3_evaluation/results/development_b3_b4.json` is marked `INCOMPLETE`: 2 of 296 indexed Python source units were analyzed, 294 remain pending, and the run stopped after 2 LLM-stage failures opened the provider circuit breaker. Its recorded partial metrics are B3: 18 candidate locations (17 TP, 1 FP; F1 ≈ 0.0283) and B4: 0 reported locations, 18 abstentions (F1 0). These are interim measurements from two analyzed units, not full-split or final research results and must not be used to claim comparative effectiveness. The publishable comparison summary is likewise based on that incomplete Development run. Detailed per-source Phase 3 JSON and run-state files are excluded from the ordinary Git publication by `.gitignore`; keep them locally or archive them separately after review. No complete Phase 3 Validation or Test result is present in the current results directory.

The Phase 2 evaluation report contains results for the indexed source subsets, with scan failures/skips recorded. It is not a complete checkout analysis. The benchmark's annotations may be incomplete, matching is location-oriented, and source snapshots may have separate redistribution terms. No metric establishes security or exploitability. Syntax validation of a proposed patch does not show that a vulnerability was fixed.

The B3/B4 harness can make paid external LLM requests when configured. Do not run it casually: use the documented preflight, provider quota, pinned model/configuration and strict checkpoint rules. Do not tune on validation or held-out test outcomes.

## Safety and research integrity

- Submitted Python/Java source is never imported or executed by the analysis pipeline.
- Python AST rules do not run on Java; Java uses its bounded parser path.
- Findings and policy outputs are conservative review guidance, not a security certification.
- Patches are proposed in memory or isolated temporary copies and are not automatically applied.
- GitHub PR analysis is read-only; no comments, dismissals, commits, pushes or merges are performed.
- Frozen Phase 1 files and manifests are research records. The Phase 1 protocol notes that redistribution of source snapshots requires checking each original repository's license; verify those terms before making the complete data corpus public.

## Publication contents

The `.gitignore` keeps local environments, credentials, the PR audit ledger, historical milestone ZIP bundles, stale legacy result logs, and the resumable Phase 3 checkpoint/ledger files out of an ordinary Git add. It does not exclude application code, tests, documentation, the Phase 1 freeze, or the Phase 2 evaluation report/results. The current Phase 3 summary outputs remain available to document the incomplete run. Review excluded local artifacts before publishing, and review source snapshot licensing before making the Phase 1 corpus public.

## Future work

- Complete and independently audit the B3/B4 Development run, then follow the frozen protocol for Validation and held-out Test without tuning on them.
- Improve measurement and traceability while preserving label isolation and checkpoint integrity.
- Expand language and framework coverage only with clearly bounded rules and dedicated evaluation data.
- Review data redistribution terms and provide reproducible environment/experiment manifests for public release.
- Evaluate usability with human reviewers before making claims about review quality or remediation effectiveness.
