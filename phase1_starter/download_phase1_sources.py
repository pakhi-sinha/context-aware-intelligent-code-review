#!/usr/bin/env python3
"""Download exact source files for the Phase 1 RealVuln dataset.

The script reads the three JSONL metadata splits, downloads one ZIP archive per
unique GitHub repository revision, and extracts only the files referenced by
those records. It does NOT copy labels, CWEs, severity, or descriptions into the
source-code directory or source_index.csv.

Safe to rerun: already retrieved source files are kept and skipped.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections import defaultdict
from pathlib import Path, PurePosixPath
from typing import Any

SPLITS = ("development", "validation", "test")
SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024  # safety limit: 512 MiB per repository archive
USER_AGENT = "Phase1-Research-Source-Retriever/1.0"


def log(message: str) -> None:
    print(message, flush=True)


def load_rows(data_dir: Path, selected_splits: set[str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for split in SPLITS:
        if split not in selected_splits:
            continue
        path = data_dir / f"{split}.jsonl"
        if not path.is_file():
            raise FileNotFoundError(f"Required split file not found: {path}")
        with path.open("r", encoding="utf-8") as handle:
            for line_no, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Invalid JSON at {path}:{line_no}: {exc}") from exc
                row_split = str(row.get("split", split)).strip()
                if row_split != split:
                    raise ValueError(
                        f"Split mismatch at {path}:{line_no}: record says {row_split!r}"
                    )
                rows.append(row)
    return rows


def safe_repo_parts(repo_url: str, repo_id: str, sha: str) -> tuple[str, str, str]:
    parsed = urllib.parse.urlparse(repo_url)
    if parsed.scheme != "https" or parsed.netloc.lower() != "github.com":
        raise ValueError(f"Expected an https://github.com/ repository URL, got: {repo_url}")
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) != 2:
        raise ValueError(f"Expected GitHub URL in owner/repository form, got: {repo_url}")
    owner, repo = parts
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not owner or not repo or owner in {".", ".."} or repo in {".", ".."}:
        raise ValueError(f"Invalid GitHub owner/repository in: {repo_url}")
    if not SHA_RE.fullmatch(sha):
        raise ValueError(f"Expected a full 40-character commit SHA, got: {sha!r}")
    if not repo_id or repo_id in {".", ".."} or "/" in repo_id or "\\" in repo_id:
        raise ValueError(f"Unsafe repo_id: {repo_id!r}")
    return owner, repo, sha.lower()


def safe_relative_file(raw_path: str) -> str:
    # Dataset Git paths use POSIX separators. Reject ambiguous/unsafe paths.
    if not raw_path or "\\" in raw_path or "\x00" in raw_path:
        raise ValueError(f"Invalid source path: {raw_path!r}")
    raw_parts = raw_path.split("/")
    posix = PurePosixPath(raw_path)
    if raw_path.startswith("/") or any(part in {"", ".", ".."} for part in raw_parts):
        raise ValueError(f"Unsafe source path: {raw_path!r}")
    return posix.as_posix()


def download_archive(url: str, destination: Path, retries: int = 4) -> None:
    last_error: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            request = urllib.request.Request(
                url,
                headers={"User-Agent": USER_AGENT, "Accept": "application/zip"},
            )
            with urllib.request.urlopen(request, timeout=120) as response:
                status = getattr(response, "status", 200)
                if status != 200:
                    raise urllib.error.HTTPError(url, status, "Unexpected HTTP status", response.headers, None)
                length_header = response.headers.get("Content-Length")
                if length_header and int(length_header) > MAX_ARCHIVE_BYTES:
                    raise ValueError(
                        f"Archive exceeds safety limit ({int(length_header)} bytes)"
                    )
                total = 0
                with destination.open("wb") as out:
                    while True:
                        chunk = response.read(1024 * 1024)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > MAX_ARCHIVE_BYTES:
                            raise ValueError("Archive exceeded 512 MiB safety limit while downloading")
                        out.write(chunk)
            if not zipfile.is_zipfile(destination):
                raise ValueError("GitHub response was not a valid ZIP archive")
            return
        except Exception as exc:  # network failures can be transient
            last_error = exc
            try:
                destination.unlink(missing_ok=True)
            except OSError:
                pass
            if attempt < retries:
                wait = min(2 ** (attempt - 1), 8)
                log(f"    Download attempt {attempt}/{retries} failed: {exc}; retrying in {wait}s")
                time.sleep(wait)
    assert last_error is not None
    raise last_error


def extract_requested_files(
    archive_path: Path,
    requested_paths: set[str],
    destination_root: Path,
    split: str,
    repo_id: str,
    sha: str,
) -> tuple[dict[str, str], str | None]:
    statuses: dict[str, str] = {}
    try:
        with zipfile.ZipFile(archive_path, "r") as archive:
            # GitHub source ZIPs have a single top-level directory. Match each
            # member by its path beneath that directory, not by basename.
            members: dict[str, zipfile.ZipInfo] = {}
            for info in archive.infolist():
                name = info.filename.replace("\\", "/")
                if info.is_dir() or "/" not in name:
                    continue
                relative = name.split("/", 1)[1]
                if relative and relative not in members:
                    members[relative] = info

            for relative in sorted(requested_paths):
                info = members.get(relative)
                if info is None:
                    statuses[relative] = "missing_in_archive"
                    continue
                # Guard against implausibly large individual source files.
                if info.file_size > 25 * 1024 * 1024:
                    statuses[relative] = "skipped_file_over_25MiB"
                    continue
                output = destination_root / split / repo_id / sha / Path(*PurePosixPath(relative).parts)
                output.parent.mkdir(parents=True, exist_ok=True)
                resolved_root = (destination_root / split / repo_id / sha).resolve()
                resolved_output = output.resolve()
                if resolved_root not in resolved_output.parents and resolved_output != resolved_root:
                    statuses[relative] = "rejected_unsafe_output_path"
                    continue
                with archive.open(info, "r") as source, output.open("wb") as target:
                    while True:
                        chunk = source.read(1024 * 1024)
                        if not chunk:
                            break
                        target.write(chunk)
                statuses[relative] = "downloaded"
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        return {p: "archive_read_error" for p in requested_paths}, str(exc)
    return statuses, None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=Path("phase1_data"))
    parser.add_argument("--output-dir", type=Path, default=Path("phase1_data/source_code"))
    parser.add_argument(
        "--splits", nargs="+", choices=SPLITS, default=list(SPLITS),
        help="Splits to retrieve (default: all three)",
    )
    args = parser.parse_args()
    data_dir = args.data_dir.resolve()
    output_dir = args.output_dir.resolve()
    selected_splits = set(args.splits)
    output_dir.mkdir(parents=True, exist_ok=True)

    rows = load_rows(data_dir, selected_splits)
    # Group records by exact repository revision, retaining only source paths.
    groups: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    source_to_splits: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    repository_to_splits: dict[str, set[str]] = defaultdict(set)
    repository_to_revisions: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        try:
            repo_id = str(row["repo_id"]).strip()
            repo_url = str(row["repo_url"]).strip()
            sha = str(row["commit_sha"]).strip().lower()
            relative = safe_relative_file(str(row["file"]).strip())
            split = str(row["split"]).strip()
            owner, repo, sha = safe_repo_parts(repo_url, repo_id, sha)
        except (KeyError, ValueError) as exc:
            raise ValueError(f"Invalid dataset record (finding_id={row.get('finding_id')}): {exc}") from exc

        key = (repo_id, repo_url, sha, split)
        group = groups.setdefault(
            key,
            {"owner": owner, "repo": repo, "sha": sha, "files": set(), "counts": defaultdict(int)},
        )
        group["files"].add(relative)
        source_to_splits[(repo_id, sha, relative)].add(split)
        repository_to_splits[repo_id].add(split)
        repository_to_revisions[repo_id].add(sha)

    cross_split = [repo for repo, values in repository_to_splits.items() if len(values) > 1]
    if cross_split:
        raise ValueError(
            f"Found {len(cross_split)} repositories appearing in multiple splits: {cross_split[:10]}. "
            "Stop and inspect the split construction before proceeding."
        )
    multi_revision = [repo for repo, values in repository_to_revisions.items() if len(values) > 1]
    if multi_revision:
        raise ValueError(
            f"Found {len(multi_revision)} repo_id values mapped to multiple commit SHAs: "
            f"{multi_revision[:10]}. Inspect the dataset before proceeding."
        )

    log(f"Loaded {len(rows)} finding records")
    log(f"Found {len(groups)} unique repository revisions and "
        f"{sum(len(g['files']) for g in groups.values())} unique source-file references")
    log(f"Output directory: {output_dir}")
    log("Ground-truth labels/descriptions will NOT be copied into source_code or source_index.csv.\n")

    index_rows: list[dict[str, Any]] = []
    repo_errors: list[dict[str, str]] = []
    total_files = 0
    downloaded_files = 0
    cached_files = 0
    missing_files = 0

    with tempfile.TemporaryDirectory(prefix="phase1-source-download-") as temp_dir:
        temp_root = Path(temp_dir)
        for repo_number, (key, group) in enumerate(sorted(groups.items()), 1):
            repo_id, repo_url, sha, split = key
            wanted: set[str] = group["files"]
            log(f"[{repo_number}/{len(groups)}] {repo_id} ({len(wanted)} files, {split})")

            existing: set[str] = set()
            for relative in wanted:
                destination = output_dir / split / repo_id / sha / Path(*PurePosixPath(relative).parts)
                if destination.is_file() and destination.stat().st_size > 0:
                    existing.add(relative)
            pending = wanted - existing
            statuses: dict[str, str] = {p: "cached" for p in existing}
            archive_error: str | None = None

            if pending:
                archive_name = f"{repo_number:03d}_{repo_id}_{sha[:12]}.zip"
                archive_path = temp_root / archive_name
                archive_url = (
                    f"https://codeload.github.com/{group['owner']}/{group['repo']}/zip/{sha}"
                )
                try:
                    download_archive(archive_url, archive_path)
                    extracted, archive_error = extract_requested_files(
                        archive_path, pending, output_dir, split, repo_id, sha
                    )
                    statuses.update(extracted)
                except Exception as exc:
                    archive_error = f"{type(exc).__name__}: {exc}"
                    statuses.update({p: "download_error" for p in pending})
                    repo_errors.append({"repo_id": repo_id, "commit_sha": sha, "error": archive_error})
                finally:
                    archive_path.unlink(missing_ok=True)
            else:
                log("    All requested files already exist; skipping archive download.")

            for relative in sorted(wanted):
                status = statuses.get(relative, "unknown_status")
                if status == "downloaded":
                    downloaded_files += 1
                elif status == "cached":
                    cached_files += 1
                elif status != "downloaded" and status != "cached":
                    missing_files += 1
                total_files += 1
                output = output_dir / split / repo_id / sha / Path(*PurePosixPath(relative).parts)
                index_rows.append({
                    "split": split,
                    "repo_id": repo_id,
                    "repo_url": repo_url,
                    "commit_sha": sha,
                    "file": relative,
                    "status": status,
                    "source_path": str(output.relative_to(output_dir)) if status in {"downloaded", "cached"} and output.is_file() else "",
                    "error": archive_error or "",
                })

    index_path = output_dir / "source_index.csv"
    fieldnames = [
        "split", "repo_id", "repo_url", "commit_sha", "file",
        "status", "source_path", "error",
    ]
    with index_path.open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(index_rows)

    summary = {
        "selected_splits": sorted(selected_splits),
        "finding_records_read": len(rows),
        "unique_repository_revisions": len(groups),
        "unique_source_file_references": total_files,
        "downloaded_files_this_run": downloaded_files,
        "already_cached_files": cached_files,
        "missing_or_failed_files": missing_files,
        "repository_download_errors": repo_errors,
        "source_index": str(index_path),
        "note": "Index intentionally excludes vulnerability labels, CWEs, severities, and descriptions.",
    }
    summary_path = output_dir / "retrieval_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    log("\n=== Retrieval summary ===")
    log(f"Finding records read:          {len(rows)}")
    log(f"Unique repository revisions:  {len(groups)}")
    log(f"Unique source-file references: {total_files}")
    log(f"Downloaded this run:            {downloaded_files}")
    log(f"Already cached:                 {cached_files}")
    log(f"Missing/failed:                 {missing_files}")
    log(f"Source index: {index_path}")
    log(f"Summary:      {summary_path}")
    if missing_files:
        log("\nSome files were not retrieved. Inspect source_index.csv and retrieval_summary.json.")
        log("You can rerun this script; successfully retrieved files will be skipped.")
        return 2
    log("\nAll requested source files are present. No repository code was executed.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        log("\nInterrupted. Rerun later; completed files will be reused.")
        raise SystemExit(130)
