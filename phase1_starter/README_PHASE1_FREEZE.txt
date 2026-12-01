PHASE 1 FREEZE PACK

Files
-----
PHASE1_FINAL_REPORT.md
    Consolidated Phase 1 methods, baseline results, interpretation and limitations.

phase1_experiment_manifest.json
    Machine-readable summary of dataset, splits, scores and evidence-validation findings.

freeze_phase1.py
    Local integrity/freeze check. Run from the phase1_starter directory after copying the
    files there. It verifies required artifacts, rechecks all ground-truth source mappings
    and line ranges, hashes the source files and experiment artifacts, and writes
    phase1_data/phase1_freeze_manifest.json.

Instructions
------------
1. Copy all three files into the existing phase1_starter folder.
2. In PowerShell, make sure the prompt is in phase1_starter and (.venv-phase1) is active.
3. Run: python .\freeze_phase1.py
4. Review the PASS/FAIL output. Share the complete output if a check fails.
5. Keep phase1_data/phase1_freeze_manifest.json with the research artifacts.

Important
---------
The freeze script does not modify original source files, labels, split files or evaluation
reports. It creates a new checksum manifest only. The test split remains held out.
