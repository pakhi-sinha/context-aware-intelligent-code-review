# GitHub Upload Staging Manifest

- Target repository: `https://github.com/pakhi-sinha/context-aware-intelligent-code-review`
- Files staged (including this manifest): **98**
- Folders in staged tree: **18**
- Excluded original files/folders counted as files: **580**
- Copy method: separate file copy; the original project was not moved or edited.

## Staged folder structure

- `./` (10 files directly inside)
- `.streamlit/` (1 files directly inside)
- `phase1_starter/` (17 files directly inside)
- `phase1_starter/phase1_data/` (8 files directly inside)
- `phase1_starter/phase1_data/source_code/` (2 files directly inside)
- `phase2/` (6 files directly inside)
- `phase2/detectors/` (6 files directly inside)
- `phase2/github/` (5 files directly inside)
- `phase2/llm/` (3 files directly inside)
- `phase2/policy/` (2 files directly inside)
- `phase2/reconciliation/` (2 files directly inside)
- `phase2/remediation/` (6 files directly inside)
- `phase2/validators/` (2 files directly inside)
- `phase2_evaluation/` (1 files directly inside)
- `phase2_evaluation/results/` (3 files directly inside)
- `phase3_evaluation/` (3 files directly inside)
- `phase3_evaluation/results/` (2 files directly inside)
- `tests/` (19 files directly inside)

## Excluded materials

- Raw Phase 1 repository snapshots under `phase1_starter/phase1_data/source_code/{development,validation,test}/` and `phase1_starter/phase1_data/source_test.zip`.
- Phase 1 per-source labels, prediction files, scanner outputs, audit tables and detailed records. Aggregate summaries, protocol documents, split/freeze manifests, source index and retrieval summary are retained.
- Phase 2 per-source findings/result JSON/CSV. The aggregate report and aggregate metrics files are retained.
- Phase 3 per-source JSON, checkpoint JSONL and ledger JSONL. Only the incomplete-run Markdown/CSV comparison summary is retained.
- Virtual environments, caches, credentials/secrets, ZIP archives, local PR audit trail, stale checklist/transcript files, logs, and editor state.

## Licensing and reproducibility caveats

- The Phase 1 protocol identifies the dataset release license but requires checking each source repository license before redistributing source snapshots. Raw snapshots are therefore omitted from this upload folder and remain in the original project.
- The Phase 1 freeze manifest references excluded source and per-source artifacts. A freeze verification run from this upload folder alone will report missing entries; obtain authorized source material separately and verify hashes locally before reproducing the full benchmark.
- Phase 3 B3/B4 is incomplete. The published summary is not a complete-split result. Detailed development result, checkpoint, and ledger remain local.
- Review the terms for all retained dataset annotations/results and add the project’s own license before public release. No root `LICENSE` was present in the source project.
- No Git repository was initialized; no commit, upload, or remote operation was performed.
