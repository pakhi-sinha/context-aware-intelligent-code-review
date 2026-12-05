# Deployment

## Environment

Use Python 3.11–3.14 and install the exact direct application dependencies:

```bash
python -m venv .venv
# Linux/macOS
. .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

`requirements.txt` pins Streamlit, Bandit and `javalang`. The Java detector uses javalang's Java 8 grammar. LLM review is optional and disabled by default; no API key is needed unless it is enabled.

## Start locally

```bash
python -m streamlit run app.py
```

For a container or generic process host, bind to its assigned port:

```bash
python -m streamlit run app.py --server.address 0.0.0.0 --server.port 8501
```

Configure the host to substitute its provided port for `8501`. For Streamlit Community Cloud, select this repository and `app.py` as the entry point; dependencies are installed from `requirements.txt` and `.streamlit/config.toml` sets headless mode and the upload limit.

## Upload and safety limits

The app accepts UTF-8 `.py` and `.java` files up to 5 MiB, matching the selected language. It also applies the 5 MiB bound to pasted source. Unsupported file types, empty input and invalid UTF-8 are rejected with a user-facing message. Source is sent only to static analysis; it is never imported or executed. Java syntax parsing is bounded to 1 MiB and the javalang Java 8 grammar; newer constructs such as records or newer language syntax may be reported as unsupported. Any remediation patch is an in-memory proposal shown for review and is never applied to the uploaded file or workspace. Java remediation is guidance-only and never emits a Java patch.

## Verification

Run the application and project tests with:

```bash
python -m unittest discover
```

The scanner uses Bandit through its Python module interface. If Bandit cannot start, local findings remain available and the UI displays a generic warning without exposing scanner diagnostics.

## Java analysis support

Select Java and paste source or upload a `.java` file. The Python pattern analyzer, Python AST detector and Bandit are explicitly recorded as `UNSUPPORTED_LANGUAGE` for Java and are not run. The opt-in Java parser stage supports bounded syntax candidates for SQL-looking string concatenation passed directly or through a same-method `String` local initialized with that concatenation to a declared `Statement` or `Connection` execution/preparation call, `Runtime.getRuntime().exec` or a declared `Runtime` receiver's `exec`, a directly started `new ProcessBuilder(...).start()` expression, and `ObjectInputStream.readObject` / `readUnshared` on a declared object-stream receiver. SQL tracking is limited to that direct initializer; it does not follow reassignment, further aliases, fields, helper methods or interprocedural flows. A `ProcessBuilder` stored in a variable and started later is also outside this rule. Candidates are syntax-pattern evidence, not exploitability claims. Findings remain `ABSTAIN` / `UNASSESSED` until validation. Reconciliation and policy can process those findings; the policy recommendation is for human review, not exploitability confirmation. The existing LLM reviewer accepts Java when enabled, but its candidates still require independent validation. Java evidence validation regenerates candidates with the same parser. Java remediation provides guidance only. Isolated patch execution validation is explicitly skipped for Java.

## GitHub pull-request analysis

The additional **GitHub pull request** input mode accepts canonical `https://github.com/owner/repository/pull/number` URLs. Public PRs are read without credentials. Private repositories can use `GITHUB_TOKEN` in the process environment or Streamlit secrets; use a fine-grained token with read-only repository contents and pull-request permissions. The client performs HTTPS GET requests only and does not log or include the token in reports. GitHub Enterprise hosts are not currently supported.

For each supported `.py` or `.java` changed file, source is fetched from the exact PR head commit SHA. Unified diff hunks are validated before added/modified line ranges are used to select PR findings. Findings outside those ranges are counted as file context only. Missing, truncated or malformed patches, unavailable source, binary files, deleted files, unsupported extensions, file limits, rate limits and API failures are surfaced as per-file or overall partial/error status; they are never treated as a complete review. The review has bounded file, source, patch, response and timeout limits. PR analysis never executes source, writes patches, posts comments or modifies a repository. Dynamic candidate-patch validation is disabled for PRs.

## Optional isolated candidate-patch checks

Isolated patch checks are disabled by default and never write to or apply changes to the project. Static syntax and security checks compare the original and proposed source in memory. Dynamic `unittest` discovery is available only when a source unit itself is a `test*.py` module and a local Docker engine plus an already-present digest-pinned image are configured with `PHASE2_SANDBOX_IMAGE` (for example, `python@sha256:<verified-image-digest>`). The application will not pull images or use remote Docker contexts.

The sandbox runs with no network, a read-only container filesystem, a non-root UID, dropped capabilities, no-new-privileges, bounded memory/CPU/processes/output, and an ephemeral writable `/tmp`. Only the temporary source copy is mounted read-only; project directories, host secrets and credentials are not mounted or passed through. If the Docker CLI, local engine, pinned image or relevant test module is unavailable, dynamic validation is recorded as `SKIPPED`; there is no host execution fallback. `PASSED` means the configured checks completed without a detected regression; it is not a guarantee that a patch is secure or behavior-preserving.

## Optional LLM review

LLM review is opt-in. Existing deployments remain compatible: the default provider is OpenAI-compatible, using `OPENAI_API_KEY` plus optional `PHASE2_LLM_MODEL` and `PHASE2_LLM_API_URL`. To use Gemini through its OpenAI-compatible endpoint, set `LLM_PROVIDER=gemini`, provide `GEMINI_API_KEY`, and optionally set `GEMINI_MODEL` (default `gemini-3.8-flash`).

For Google's native Gemma API, set `LLM_PROVIDER=google`, provide `GOOGLE_API_KEY`, and optionally set `GOOGLE_MODEL`. The default is `gemma-4-26b-a4b-it`; `gemma-4-31b-it` is also supported. If `GOOGLE_API_KEY` is unset, `GEMINI_API_KEY` is accepted as a backward-compatible key fallback for this provider. The adapter posts to `https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent` and authenticates only with the `x-goog-api-key` request header. It uses the native `systemInstruction`, `contents`, and `generationConfig` request format, asks for JSON in the prompt, and does not rely on structured-output settings that may not be supported by Gemma.

Credentials and provider settings can be supplied through process environment variables or Streamlit secrets; environment variables take precedence. Do not put credentials in source control. Enabling the control sends the submitted source and review context to the selected external provider; source is treated as untrusted data and is never executed. Requests retain bounded source/context/response sizes and a 20-second default timeout. LLM findings remain candidates and are checked against exact source lines before normalization; they remain unvalidated until the separate evidence-validation stage runs.
