#!/usr/bin/env python3
"""Offline repository hygiene and release-clone guard for bitemporal-audit-db.

Stdlib-only Python >= 3.11 script supporting git checkouts, .git-less archive
exports, Stage 4 security-script invocation, publish-clone validation, and an
isolated negative self-test suite.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

if sys.version_info < (3, 11):
    sys.stderr.write("FAIL: hygiene.py: Python >= 3.11 is required\n")
    sys.exit(1)

import tomllib

EXPECTED_IDENTITY = (
    "pb-commits-it <288492227+pb-commits-it@users.noreply.github.com>"
)
FORBIDDEN_INTERNAL_PARTS = tuple(
    bytes(b - 1 for b in p).decode("ascii") for p in (b"epdt", b"gbdupsz")
)
FORBIDDEN_INTERNAL_DIR = "/".join(FORBIDDEN_INTERNAL_PARTS)
FORBIDDEN_CI_NAMES = frozenset(
    {
        ".travis.yml",
        ".circleci",
        ".gitlab-ci.yml",
        "Jenkinsfile",
    }
)

# All banned-label patterns are assembled via split literals so this script
# scans every tracked file (including itself) with zero exclusions and zero
# self-matches.
TIP_BANNED_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "internal-doc-ref",
        re.compile(
            "".join(("acceptance", r"\-", "matrix", r"\.", "md")),
            re.IGNORECASE,
        ),
    ),
    (
        "binding-label",
        re.compile("".join(("Binding", r"\s+", "F[1-5]", r"\b"))),
    ),
    (
        "matrix-label",
        re.compile("".join(("Matrix", r"\s+", "requires"))),
    ),
    (
        "precedence-label",
        re.compile("".join(("Precedence", r"\s+", r"[0-9]"))),
    ),
    (
        "precedence-orders-label",
        re.compile(
            "".join(("precedence", r"\s+", "orders", r"\s+", r"[0-9]")),
            re.IGNORECASE,
        ),
    ),
    (
        "paren-section-label",
        re.compile("".join((r"\(", "F[1-5]", r"\)"))),
    ),
    (
        "bullet-section-label",
        re.compile("".join((r"-\s+", "F[1-5]", r"\s+\("))),
    ),
    (
        "explicit-section-label",
        re.compile("".join(("Explicit", r"\s+", "F[1-5]", r"\b"))),
    ),
    (
        "red-rev-label",
        re.compile("".join(("red", r"\s+", "revision")), re.IGNORECASE),
    ),
    (
        "control-defect-label",
        re.compile("".join(("control", r"\s+", "defect")), re.IGNORECASE),
    ),
]

HIST_BANNED_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "internal-doc-ref",
        re.compile(
            "".join(("acceptance", r"\-", "matrix", r"\.", "md")),
            re.IGNORECASE,
        ),
    ),
    (
        "red-rev-label",
        re.compile("".join(("red", r"\s+", "revision")), re.IGNORECASE),
    ),
    (
        "control-defect-label",
        re.compile("".join(("control", r"\s+", "defect")), re.IGNORECASE),
    ),
]

ATTRIBUTION_TRAILER_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"^\s*" + "".join(("Co", "-", "Authored", "-", "By:")) + r"\s*", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*" + "".join(("Signed", "-", "Off", "-", "By:")) + r"\s*", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*" + "".join(("Generated", "-", "By:")) + r"\s*", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*" + "".join(("Assisted", "-", "By:")) + r"\s*", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*" + "".join(("Reviewed", "-", "By:")) + r"\s*", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*" + "".join(("Acked", "-", "By:")) + r"\s*", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*" + "".join(("Helped", "-", "By:")) + r"\s*", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*" + "".join(("Committed", "-", "By:")) + r"\s*", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*" + "".join(("Suggested", "-", "By:")) + r"\s*", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*" + "".join(("Reported", "-", "By:")) + r"\s*", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*" + "".join(("Tested", "-", "By:")) + r"\s*", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*" + "".join(("Authored", "-", "By:")) + r"\s*", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*" + "".join(("Made", "-", "With:")) + r"\s*", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*" + "".join(("Created", "-", "By:")) + r"\s*", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*" + "".join(("Tool", ":")) + r"\s+\S", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*" + "".join(("Model", ":")) + r"\s+\S", re.IGNORECASE | re.MULTILINE),
    re.compile(r"^\s*" + "".join(("Agent", ":")) + r"\s+\S", re.IGNORECASE | re.MULTILINE),
]

AUTHOR_LINE_RE = re.compile(r"^author (.+) (\d+) ([+-]\d{4})$")
COMMITTER_LINE_RE = re.compile(r"^committer (.+) (\d+) ([+-]\d{4})$")
TAGGER_LINE_RE = re.compile(r"^tagger (.+) (\d+) ([+-]\d{4})$")
RELEASE_TAG_RE = re.compile(
    r"^refs/tags/v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$"
)
COPYRIGHT_RE = re.compile(r"^Copyright \(c\) 2026 \S+.*$", re.MULTILINE)
STRICT_TOP_LEVEL_ALLOWED = frozenset(
    {
        "Cargo.toml",
        "Cargo.lock",
        "LICENSE",
        "README.md",
        "src",
        "tests",
        "scripts",
        "docs",
    }
)


def require_bytes(val: object, ctx: str) -> bytes:
    if not isinstance(val, bytes):
        raise RuntimeError(f"expected bytes output from {ctx}")
    return val


def require_str(val: object, ctx: str) -> str:
    if not isinstance(val, str):
        raise RuntimeError(f"expected text output from {ctx}")
    return val


def clean_git_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    for var in (
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    ):
        env.pop(var, None)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["TZ"] = "UTC"
    env["GIT_ALLOW_PROTOCOL"] = ""
    if extra:
        env.update(extra)
    return env


def run_git(
    repo: str,
    args: list[str],
    *,
    text: bool = True,
    input_data: str | bytes | None = None,
    check: bool = True,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str] | subprocess.CompletedProcess[bytes]:
    cmd = ["git", "--no-optional-locks", "--no-replace-objects", "-C", repo] + args
    return subprocess.run(
        cmd,
        check=check,
        capture_output=True,
        text=text,
        input=input_data,
        env=clean_git_env(extra_env),
    )


def is_inside_dir(child: str, parent: str) -> bool:
    return child == parent or child.startswith(parent + os.sep)


def check_forbidden_relpath(rel_posix: str) -> str | None:
    parts = pathlib.PurePosixPath(rel_posix).parts
    if not parts:
        return None
    if ".github" in parts:
        return f"forbidden .github path: {rel_posix}"
    for idx in range(len(parts) - 1):
        if parts[idx : idx + 2] == FORBIDDEN_INTERNAL_PARTS:
            return f"forbidden {FORBIDDEN_INTERNAL_DIR} path: {rel_posix}"
    for part in parts:
        if part in FORBIDDEN_CI_NAMES:
            return f"forbidden CI configuration path: {rel_posix}"
    return None


def scan_text_bytes(
    label: str,
    raw: bytes,
    patterns: list[tuple[str, re.Pattern[str]]],
    *,
    check_ascii_lf: bool = True,
) -> list[str]:
    errors: list[str] = []
    if check_ascii_lf:
        if b"\r" in raw:
            errors.append(f"{label}: contains CR (\\r) line ending")
        if len(raw) > 0 and not raw.endswith(b"\n"):
            errors.append(f"{label}: missing trailing LF newline")
        non_ascii_lines: list[tuple[int, int]] = []
        for lineno, line_bytes in enumerate(raw.splitlines(), 1):
            for b in line_bytes:
                if b > 0x7F:
                    non_ascii_lines.append((lineno, b))
                    break
        for lineno, byte_val in non_ascii_lines:
            errors.append(
                f"{label}:{lineno}: non-ASCII byte 0x{byte_val:02X} (pure ASCII required)"
            )
    text = raw.decode("utf-8", errors="replace")
    for lineno, line in enumerate(text.splitlines(), 1):
        for pat_name, rx in patterns:
            if rx.search(line):
                errors.append(
                    f"{label}:{lineno}: banned internal label ({pat_name}): {line.strip()}"
                )
    return errors


def check_license_and_cargo(
    repo: str, *, require_cargo_license: bool = True
) -> list[str]:
    errors: list[str] = []
    lic_path = os.path.join(repo, "LICENSE")
    if os.path.islink(lic_path):
        errors.append("LICENSE: symlink is forbidden")
    elif not os.path.isfile(lic_path):
        errors.append("LICENSE: missing top-level MIT LICENSE file")
    else:
        raw = open(lic_path, "rb").read()
        if b"\r" in raw:
            errors.append("LICENSE: must use LF line endings only")
        if not raw.endswith(b"\n"):
            errors.append("LICENSE: must end with trailing LF newline")
        try:
            lic_text = raw.decode("ascii")
        except UnicodeDecodeError:
            errors.append("LICENSE: must be pure ASCII")
            lic_text = raw.decode("utf-8", errors="replace")
        lines = lic_text.splitlines()
        if not lines or lines[0] != "MIT License":
            errors.append("LICENSE: line 1 must be exactly 'MIT License'")
        if not COPYRIGHT_RE.search(lic_text):
            errors.append("LICENSE: missing non-empty 'Copyright (c) 2026 ...' line")
        if "Permission is hereby granted, free of charge, to any person obtaining a copy" not in lic_text:
            errors.append("LICENSE: missing canonical MIT permission clause")
        if 'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND' not in lic_text:
            errors.append("LICENSE: missing canonical MIT warranty disclaimer")

    if require_cargo_license:
        toml_path = os.path.join(repo, "Cargo.toml")
        if os.path.islink(toml_path):
            errors.append("Cargo.toml: symlink is forbidden")
        elif not os.path.isfile(toml_path):
            errors.append("Cargo.toml: missing top-level Cargo.toml")
        else:
            raw_toml = open(toml_path, "rb").read()
            try:
                toml_data = tomllib.loads(raw_toml.decode("utf-8", errors="strict"))
            except Exception as exc:
                errors.append(f"Cargo.toml: failed to parse TOML: {exc}")
            else:
                pkg = toml_data.get("package")
                if not isinstance(pkg, dict) or pkg.get("license") != "MIT":
                    got = pkg.get("license") if isinstance(pkg, dict) else None
                    errors.append(
                        f"Cargo.toml: expected [package].license == 'MIT', got {got!r}"
                    )
    return errors


def check_working_tree(
    repo: str, *, strict_tree: bool = False
) -> tuple[list[str], dict[str, str], int]:
    errors: list[str] = []
    wt_hashes: dict[str, str] = {}
    file_count = 0

    for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
        dirnames.sort()
        filenames.sort()
        if dirpath == repo and ".git" in dirnames:
            dirnames.remove(".git")
        if dirpath == repo and ".git" in filenames:
            filenames.remove(".git")

        if strict_tree and dirpath == repo:
            for top_name in list(dirnames) + list(filenames):
                if top_name not in STRICT_TOP_LEVEL_ALLOWED:
                    errors.append(
                        f"working-tree unexpected top-level entry (--strict-tree): {top_name}"
                    )

        for dname in list(dirnames):
            full_d = os.path.join(dirpath, dname)
            rel_d = os.path.relpath(full_d, repo).replace(os.sep, "/")
            if os.path.islink(full_d):
                errors.append(f"working-tree symlink directory forbidden: {rel_d}")
                dirnames.remove(dname)
                continue
            if dirpath == repo and dname == "target":
                errors.append("working-tree forbidden build directory: target/")
                dirnames.remove(dname)
                continue
            if dname == "__pycache__":
                errors.append(f"working-tree forbidden bytecode directory: {rel_d}")
                dirnames.remove(dname)
                continue
            forb = check_forbidden_relpath(rel_d)
            if forb:
                errors.append(f"working-tree {forb}")

        for fname in filenames:
            full_f = os.path.join(dirpath, fname)
            rel_f = os.path.relpath(full_f, repo).replace(os.sep, "/")
            if os.path.islink(full_f):
                errors.append(f"working-tree symlink file forbidden: {rel_f}")
                continue
            if dirpath == repo and fname == "target":
                errors.append("working-tree forbidden path: target")
                continue
            if fname.endswith(".pyc"):
                errors.append(f"working-tree forbidden bytecode file: {rel_f}")
                continue
            forb = check_forbidden_relpath(rel_f)
            if forb:
                errors.append(f"working-tree {forb}")
            raw = open(full_f, "rb").read()
            wt_hashes[rel_f] = hashlib.sha256(raw).hexdigest()
            file_count += 1
            errors.extend(scan_text_bytes(rel_f, raw, TIP_BANNED_PATTERNS))

    return errors, wt_hashes, file_count


def parse_ls_tree_z(raw_out: bytes) -> list[tuple[str, str, str, str]]:
    entries: list[tuple[str, str, str, str]] = []
    for chunk in raw_out.split(b"\x00"):
        if not chunk:
            continue
        meta, _, path_b = chunk.partition(b"\t")
        parts = meta.decode("ascii", errors="strict").split(" ")
        if len(parts) != 3:
            continue
        mode, obj_type, oid = parts
        rel = path_b.decode("utf-8", errors="surrogateescape")
        entries.append((mode, obj_type, oid, rel))
    return entries


def check_commit_tree_paths(
    repo: str, commits: list[str], scope_label: str
) -> list[str]:
    errors: list[str] = []
    reported: set[tuple[str, str]] = set()
    for commit in commits:
        out = require_bytes(
            run_git(
                repo,
                ["ls-tree", "-r", "--full-tree", "--name-only", "-z", commit],
                text=False,
            ).stdout,
            "ls-tree",
        )
        for raw_path in out.split(b"\x00"):
            if not raw_path:
                continue
            rel = raw_path.decode("utf-8", errors="surrogateescape")
            forb = check_forbidden_relpath(rel)
            if forb:
                key = (commit[:12], rel)
                if key not in reported:
                    reported.add(key)
                    errors.append(f"{scope_label} ({commit[:12]}): {forb}")
    return errors


def check_head_tree(
    repo: str, wt_hashes: dict[str, str], *, strict_tree: bool = False
) -> list[str]:
    errors: list[str] = []
    raw_tree = require_bytes(
        run_git(
            repo, ["ls-tree", "-r", "--full-tree", "-z", "HEAD"], text=False
        ).stdout,
        "ls-tree HEAD",
    )
    reported_top: set[str] = set()
    for mode, obj_type, oid, rel in parse_ls_tree_z(raw_tree):
        if strict_tree:
            parts = pathlib.PurePosixPath(rel).parts
            if parts and parts[0] not in STRICT_TOP_LEVEL_ALLOWED and parts[0] not in reported_top:
                reported_top.add(parts[0])
                errors.append(
                    f"HEAD tree unexpected top-level entry (--strict-tree): {parts[0]}"
                )
        forb = check_forbidden_relpath(rel)
        if forb:
            errors.append(f"HEAD tree {forb}")
        if mode == "120000":
            errors.append(f"HEAD tree symlink forbidden: {rel}")
            continue
        if obj_type != "blob":
            continue
        blob = require_bytes(
            run_git(repo, ["cat-file", "blob", oid], text=False).stdout,
            "cat-file blob",
        )
        blob_sha = hashlib.sha256(blob).hexdigest()
        if wt_hashes.get(rel) != blob_sha:
            errors.extend(scan_text_bytes(f"HEAD:{rel}", blob, TIP_BANNED_PATTERNS))
    return errors


def check_commit_message_trailers(
    repo: str, commit: str, message: str
) -> list[str]:
    errors: list[str] = []
    for rx in ATTRIBUTION_TRAILER_PATTERNS:
        m = rx.search(message)
        if m:
            line = m.group(0).strip()
            errors.append(
                f"commit {commit[:12]} message: forbidden attribution trailer ({line})"
            )
    proc = run_git(
        repo,
        ["interpret-trailers", "--parse"],
        text=True,
        input_data=message,
    )
    parsed = [
        ln.strip()
        for ln in require_str(proc.stdout, "interpret-trailers").splitlines()
        if ln.strip()
    ]
    for trailer in parsed:
        errors.append(
            f"commit {commit[:12]} message: unexpected commit trailer ({trailer})"
        )
    return errors


def check_history_commits(
    repo: str, commits: list[str], *, check_blobs: bool = True
) -> list[str]:
    errors: list[str] = []
    blob_cache: dict[str, list[tuple[int, str, str]]] = {}

    for commit in commits:
        msg_out = require_str(
            run_git(repo, ["log", "-1", "--format=%B", commit], text=True).stdout,
            "git log %B",
        )
        errors.extend(check_commit_message_trailers(repo, commit, msg_out))
        for lineno, line in enumerate(msg_out.splitlines(), 1):
            for pat_name, rx in HIST_BANNED_PATTERNS:
                if rx.search(line):
                    errors.append(
                        f"commit {commit[:12]} message:{lineno}: banned historical label ({pat_name}): {line.strip()}"
                    )

        if not check_blobs:
            continue

        raw_tree = require_bytes(
            run_git(
                repo, ["ls-tree", "-r", "--full-tree", "-z", commit], text=False
            ).stdout,
            "ls-tree commit",
        )
        for _mode, obj_type, oid, rel in parse_ls_tree_z(raw_tree):
            if obj_type != "blob":
                continue
            if oid not in blob_cache:
                blob_bytes = require_bytes(
                    run_git(repo, ["cat-file", "blob", oid], text=False).stdout,
                    "cat-file history blob",
                )
                text = blob_bytes.decode("utf-8", errors="replace")
                hits: list[tuple[int, str, str]] = []
                for lineno, line in enumerate(text.splitlines(), 1):
                    for pat_name, rx in HIST_BANNED_PATTERNS:
                        if rx.search(line):
                            hits.append((lineno, pat_name, line.strip()))
                blob_cache[oid] = hits
            for lineno, pat_name, snippet in blob_cache[oid]:
                errors.append(
                    f"history {commit[:12]}:{rel}:{lineno}: banned historical label ({pat_name}): {snippet}"
                )

    return errors


def check_release_tag(repo: str, ref: str) -> list[str]:
    errors: list[str] = []
    obj_type = require_str(
        run_git(repo, ["cat-file", "-t", ref], text=True).stdout, "cat-file -t tag"
    ).strip()
    if obj_type != "tag":
        errors.append(
            f"publish-clone: release tag {ref} must be an annotated SSH-signed tag (got {obj_type})"
        )
        return errors

    target_proc = run_git(
        repo, ["rev-parse", "--verify", f"{ref}^{{commit}}"], text=True, check=False
    )
    if target_proc.returncode != 0:
        errors.append(f"publish-clone: release tag {ref} does not point to a commit")
        return errors
    target_sha = require_str(target_proc.stdout, "rev-parse tag target").strip()
    anc = run_git(
        repo,
        ["merge-base", "--is-ancestor", target_sha, "refs/heads/main"],
        text=True,
        check=False,
    )
    if anc.returncode != 0:
        errors.append(
            f"publish-clone: release tag {ref} target {target_sha[:12]} is not an ancestor of main"
        )

    raw_tag = require_str(
        run_git(repo, ["cat-file", "-p", ref], text=True).stdout, "cat-file -p tag"
    )
    header, _, body = raw_tag.partition("\n\n")
    tagger_lines = [ln for ln in header.splitlines() if ln.startswith("tagger ")]
    if len(tagger_lines) != 1:
        errors.append(f"publish-clone: release tag {ref} missing tagger header")
    else:
        m = TAGGER_LINE_RE.match(tagger_lines[0])
        if not m:
            errors.append(f"publish-clone: release tag {ref} malformed tagger header")
        else:
            ident, _ts, tz = m.group(1), m.group(2), m.group(3)
            if ident != EXPECTED_IDENTITY:
                errors.append(
                    f"publish-clone: release tag {ref} unexpected tagger {ident!r}"
                )
            if tz != "+0000":
                errors.append(
                    f"publish-clone: release tag {ref} tagger timezone must be +0000, got {tz}"
                )

    has_ssh_begin = "-----BEGIN SSH SIGNATURE-----" in body
    has_ssh_end = "-----END SSH SIGNATURE-----" in body
    if not (has_ssh_begin and has_ssh_end):
        errors.append(f"publish-clone: release tag {ref} missing SSH signature")
    return errors


def check_publish_clone_metadata(
    repo: str,
    *,
    allow_origin_main: bool = False,
    allow_release_tags: bool = False,
    require_single_root: bool = False,
    skip_history_metadata: bool = False,
) -> list[str]:
    errors: list[str] = []

    sym = run_git(repo, ["symbolic-ref", "-q", "HEAD"], text=True, check=False)
    head_ref = sym.stdout.strip() if isinstance(sym.stdout, str) else ""
    if sym.returncode != 0 or head_ref != "refs/heads/main":
        errors.append(f"publish-clone: HEAD must point to refs/heads/main, got {head_ref!r}")

    refs_out = require_str(
        run_git(repo, ["for-each-ref", "--format=%(refname)"], text=True).stdout,
        "for-each-ref",
    )
    refs = [r.strip() for r in refs_out.splitlines() if r.strip()]
    allowed = {"refs/heads/main"}
    if allow_origin_main:
        allowed.update({"refs/remotes/origin/main", "refs/remotes/origin/HEAD"})
    if "refs/heads/main" not in refs:
        errors.append("publish-clone: missing required ref refs/heads/main")
    for ref in refs:
        if ref in allowed:
            continue
        if allow_release_tags and RELEASE_TAG_RE.match(ref):
            errors.extend(check_release_tag(repo, ref))
        else:
            errors.append(f"publish-clone: unexpected non-main ref: {ref}")

    all_commits_out = require_str(
        run_git(repo, ["rev-list", "--all"], text=True).stdout, "rev-list --all"
    )
    all_commits = [c.strip() for c in all_commits_out.splitlines() if c.strip()]
    if not all_commits:
        errors.append("publish-clone: repository has zero commits")
        return errors

    errors.extend(check_commit_tree_paths(repo, all_commits, "git --all history"))

    if not skip_history_metadata and require_single_root and len(all_commits) != 1:
        errors.append(
            f"publish-clone: expected single root commit (count=1), got {len(all_commits)}"
        )

    root_count = 0
    for commit in all_commits:
        raw_obj = require_str(
            run_git(repo, ["cat-file", "-p", commit], text=True).stdout,
            "cat-file -p commit",
        )
        header, _, _body = raw_obj.partition("\n\n")
        header_lines = header.splitlines()

        parents = [ln for ln in header_lines if ln.startswith("parent ")]
        if len(parents) == 0:
            root_count += 1
        elif not skip_history_metadata:
            if require_single_root:
                errors.append(
                    f"publish-clone: commit {commit[:12]} is not a root commit (parents={len(parents)})"
                )
            elif len(parents) > 1:
                errors.append(
                    f"publish-clone: merge commit {commit[:12]} forbidden on linear main (parents={len(parents)})"
                )

        author_lines = [ln for ln in header_lines if ln.startswith("author ")]
        committer_lines = [ln for ln in header_lines if ln.startswith("committer ")]
        if len(author_lines) != 1:
            errors.append(f"publish-clone: commit {commit[:12]} missing author header")
        else:
            m = AUTHOR_LINE_RE.match(author_lines[0])
            if not m:
                errors.append(f"publish-clone: commit {commit[:12]} malformed author header")
            else:
                ident, _ts, tz = m.group(1), m.group(2), m.group(3)
                if ident != EXPECTED_IDENTITY:
                    errors.append(
                        f"publish-clone: commit {commit[:12]} unexpected author {ident!r}"
                    )
                if not skip_history_metadata and tz != "+0000":
                    errors.append(
                        f"publish-clone: commit {commit[:12]} author timezone must be +0000, got {tz}"
                    )

        if len(committer_lines) != 1:
            errors.append(f"publish-clone: commit {commit[:12]} missing committer header")
        else:
            m = COMMITTER_LINE_RE.match(committer_lines[0])
            if not m:
                errors.append(
                    f"publish-clone: commit {commit[:12]} malformed committer header"
                )
            else:
                ident, _ts, tz = m.group(1), m.group(2), m.group(3)
                if ident != EXPECTED_IDENTITY:
                    errors.append(
                        f"publish-clone: commit {commit[:12]} unexpected committer {ident!r}"
                    )
                if not skip_history_metadata and tz != "+0000":
                    errors.append(
                        f"publish-clone: commit {commit[:12]} committer timezone must be +0000, got {tz}"
                    )

        has_ssh_begin = any(
            ln == "gpgsig -----BEGIN SSH SIGNATURE-----" for ln in header_lines
        )
        has_ssh_end = any(
            ln == " -----END SSH SIGNATURE-----" for ln in header_lines
        )
        if not (has_ssh_begin and has_ssh_end):
            errors.append(
                f"publish-clone: commit {commit[:12]} missing SSH signature (gpgsig)"
            )

    if not skip_history_metadata and root_count != 1:
        errors.append(
            f"publish-clone: expected exactly 1 root commit on linear history, got {root_count}"
        )

    errors.extend(
        check_history_commits(
            repo, all_commits, check_blobs=not skip_history_metadata
        )
    )
    return errors


def check_repo(
    repo_arg: str,
    *,
    mode: str = "default",
    tip_only: bool = False,
    check_history: bool = False,
    publish_clone: bool = False,
    allow_origin_main: bool = False,
    allow_release_tags: bool = False,
    require_single_root: bool = False,
    strict_tree: bool = False,
    skip_history_metadata: bool = False,
    no_cargo_license: bool = False,
) -> tuple[int, list[str], str]:
    repo = os.path.realpath(repo_arg)
    if not os.path.isdir(repo):
        return 1, [f"repo path is not an existing directory: {repo_arg}"], "error"

    git_entry = os.path.join(repo, ".git")
    if os.path.islink(git_entry) and not os.path.exists(git_entry):
        return 1, ["broken .git symlink in repository root"], "error"
    is_git = os.path.exists(git_entry)

    if not is_git:
        if mode == "security-sh" or check_history or publish_clone:
            return (
                1,
                [
                    "git repository (.git) is required for --mode security-sh, --check-history, or --publish-clone"
                ],
                "archive",
            )
        errors: list[str] = []
        wt_errs, _wt_hashes, file_count = check_working_tree(
            repo, strict_tree=strict_tree
        )
        errors.extend(wt_errs)
        errors.extend(
            check_license_and_cargo(repo, require_cargo_license=not no_cargo_license)
        )
        summary = f"mode=archive files={file_count}"
        return (0 if not errors else 1), errors, summary

    top_proc = run_git(repo, ["rev-parse", "--show-toplevel"], text=True, check=False)
    if top_proc.returncode != 0:
        return 1, ["repository root is not a valid git worktree"], "git"
    if os.path.realpath(require_str(top_proc.stdout, "rev-parse --show-toplevel").strip()) != repo:
        return 1, ["target path is not the git repository root"], "git"

    shallow_out = require_str(
        run_git(repo, ["rev-parse", "--is-shallow-repository"], text=True).stdout,
        "rev-parse --is-shallow-repository",
    )
    if (mode == "security-sh" or publish_clone or check_history) and shallow_out.strip() != "false":
        return 1, ["shallow git repositories are rejected"], "git"

    head_proc = run_git(repo, ["rev-parse", "--verify", "HEAD^{commit}"], text=True, check=False)
    if head_proc.returncode != 0:
        return 1, ["repository has no valid HEAD commit"], "git"
    head_sha = require_str(head_proc.stdout, "rev-parse HEAD").strip()

    errors = []
    wt_errs, wt_hashes, file_count = check_working_tree(repo, strict_tree=strict_tree)
    errors.extend(wt_errs)
    errors.extend(
        check_license_and_cargo(repo, require_cargo_license=not no_cargo_license)
    )
    errors.extend(check_head_tree(repo, wt_hashes, strict_tree=strict_tree))

    head_commits_out = require_str(
        run_git(repo, ["rev-list", "HEAD"], text=True).stdout, "rev-list HEAD"
    )
    head_commits = [c.strip() for c in head_commits_out.splitlines() if c.strip()]

    if publish_clone:
        errors.extend(
            check_publish_clone_metadata(
                repo,
                allow_origin_main=allow_origin_main,
                allow_release_tags=allow_release_tags,
                require_single_root=require_single_root,
                skip_history_metadata=skip_history_metadata,
            )
        )
        summary = f"mode=publish-clone head={head_sha[:12]} files={file_count}"
        return (0 if not errors else 1), errors, summary

    if mode == "security-sh":
        all_commits_out = require_str(
            run_git(repo, ["rev-list", "--all"], text=True).stdout, "rev-list --all"
        )
        all_commits = [c.strip() for c in all_commits_out.splitlines() if c.strip()]
        errors.extend(check_commit_tree_paths(repo, all_commits, "git --all history"))
        summary = (
            f"mode=security-sh head={head_sha[:12]} files={file_count} "
            f"commits_checked={len(all_commits)}"
        )
        return (0 if not errors else 1), errors, summary

    errors.extend(check_commit_tree_paths(repo, head_commits, "HEAD history"))

    if check_history and not tip_only:
        errors.extend(
            check_history_commits(
                repo, head_commits, check_blobs=not skip_history_metadata
            )
        )
        summary = (
            f"mode=history head={head_sha[:12]} files={file_count} "
            f"commits_checked={len(head_commits)}"
        )
        return (0 if not errors else 1), errors, summary

    summary = f"mode=tip head={head_sha[:12]} files={file_count}"
    return (0 if not errors else 1), errors, summary


MIT_SAMPLE = (
    "MIT License\n"
    "\n"
    "Copyright (c) 2026 pb-commits-it\n"
    "\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    'of this software and associated documentation files (the "Software"), to deal\n'
    "in the Software without restriction, including without limitation the rights\n"
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
    "copies of the Software, and to permit persons to whom the Software is\n"
    "furnished to do so, subject to the following conditions:\n"
    "\n"
    "The above copyright notice and this permission notice shall be included in all\n"
    "copies or substantial portions of the Software.\n"
    "\n"
    'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n'
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
    "SOFTWARE.\n"
)

CARGO_SAMPLE = (
    "[package]\n"
    'name = "sample"\n'
    'version = "0.1.0"\n'
    'edition = "2021"\n'
    'license = "MIT"\n'
)


def _init_sample_repo(
    dest: str,
    signing_pub: str,
    *,
    signed: bool = True,
    tz: str = "+0000",
    commit_msg: str = "Initial release",
    extra_files: dict[str, bytes] | None = None,
    include_license: bool = True,
    cargo_text: str = CARGO_SAMPLE,
) -> None:
    os.makedirs(dest, mode=0o700, exist_ok=True)
    run_git(dest, ["init", "-q", "-b", "main"])
    run_git(dest, ["config", "user.name", "pb-commits-it"])
    run_git(
        dest,
        ["config", "user.email", "288492227+pb-commits-it@users.noreply.github.com"],
    )
    if signed:
        run_git(dest, ["config", "gpg.format", "ssh"])
        run_git(dest, ["config", "user.signingkey", signing_pub])
        run_git(dest, ["config", "commit.gpgsign", "true"])
    else:
        run_git(dest, ["config", "commit.gpgsign", "false"])

    if include_license:
        with open(os.path.join(dest, "LICENSE"), "wb") as fh:
            fh.write(MIT_SAMPLE.encode("ascii"))
    with open(os.path.join(dest, "Cargo.toml"), "wb") as fh:
        fh.write(cargo_text.encode("ascii"))
    os.makedirs(os.path.join(dest, "src"), exist_ok=True)
    with open(os.path.join(dest, "src", "lib.rs"), "wb") as fh:
        fh.write(b"// Clean sample module.\npub fn ok() -> bool { true }\n")

    if extra_files:
        for rel, content in extra_files.items():
            full = os.path.join(dest, rel)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "wb") as fh:
                fh.write(content)

    run_git(dest, ["add", "-A"])
    date_val = f"1798500000 {tz}"
    extra_env = {
        "GIT_AUTHOR_NAME": "pb-commits-it",
        "GIT_AUTHOR_EMAIL": "288492227+pb-commits-it@users.noreply.github.com",
        "GIT_COMMITTER_NAME": "pb-commits-it",
        "GIT_COMMITTER_EMAIL": "288492227+pb-commits-it@users.noreply.github.com",
        "GIT_AUTHOR_DATE": date_val,
        "GIT_COMMITTER_DATE": date_val,
    }
    commit_args = ["commit", "-q", "-m", commit_msg]
    if signed:
        commit_args.insert(2, "-S")
    else:
        commit_args.insert(2, "--no-gpg-sign")
    run_git(dest, commit_args, extra_env=extra_env)


def run_self_test() -> int:
    script_repo_root = os.path.realpath(
        str(pathlib.Path(__file__).resolve().parent.parent)
    )
    base_tmp = os.environ.get("TMPDIR", "/tmp")
    if not os.path.isabs(base_tmp) or not os.path.isdir(base_tmp):
        sys.stderr.write(f"FAIL: hygiene.py --self-test: invalid TMPDIR: {base_tmp!r}\n")
        return 1
    canon_tmp = os.path.realpath(base_tmp)
    if is_inside_dir(canon_tmp, script_repo_root):
        sys.stderr.write(
            "FAIL: hygiene.py --self-test: TMPDIR must reside outside repository root\n"
        )
        return 1

    with tempfile.TemporaryDirectory(
        prefix="bt-audit-hygiene-selftest-", dir=canon_tmp
    ) as td:
        os.chmod(td, 0o700)
        key_priv = os.path.join(td, "ephemeral_key")
        key_pub = key_priv + ".pub"
        subprocess.run(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key_priv],
            check=True,
            capture_output=True,
        )

        # Positive 1: Clean signed UTC publish-clone repo passes all modes.
        clean_repo = os.path.join(td, "clean")
        _init_sample_repo(clean_repo, key_pub, signed=True, tz="+0000")
        for label, kwargs in (
            ("positive-tip", {"tip_only": True}),
            ("positive-security-sh", {"mode": "security-sh"}),
            ("positive-history", {"check_history": True}),
            ("positive-publish-clone", {"publish_clone": True}),
        ):
            rc, errs, _ = check_repo(clean_repo, **kwargs)
            if rc != 0 or errs:
                sys.stderr.write(
                    f"FAIL: hygiene.py --self-test: {label} unexpectedly failed: {errs}\n"
                )
                return 1

        # Positive 2: Clean .git-less archive directory passes tip check.
        clean_archive = os.path.join(td, "clean-archive")
        shutil.copytree(
            clean_repo,
            clean_archive,
            ignore=shutil.ignore_patterns(".git"),
        )
        rc, errs, _ = check_repo(clean_archive, tip_only=True)
        if rc != 0 or errs:
            sys.stderr.write(
                f"FAIL: hygiene.py --self-test: positive-archive unexpectedly failed: {errs}\n"
            )
            return 1

        def expect_fails(
            name: str,
            repo_dir: str,
            expected_substr: str,
            **kwargs: object,
        ) -> None:
            rc_val, err_list, _ = check_repo(repo_dir, **kwargs)  # type: ignore[arg-type]
            joined = "\n".join(err_list)
            if rc_val == 0:
                raise RuntimeError(f"{name}: expected failure (rc=1), got rc=0")
            if expected_substr not in joined:
                raise RuntimeError(
                    f"{name}: expected {expected_substr!r} in errors, got:\n{joined}"
                )

        # Positive 3: Linear 2-commit signed UTC repo passes publish-clone & strict-tree.
        linear_repo = os.path.join(td, "linear")
        _init_sample_repo(linear_repo, key_pub, signed=True, tz="+0000")
        with open(os.path.join(linear_repo, "src", "extra.rs"), "wb") as fh:
            fh.write(b"// Follow-up linear commit.\npub fn v2() -> bool { true }\n")
        run_git(linear_repo, ["add", "-A"])
        lin_env = {
            "GIT_AUTHOR_NAME": "pb-commits-it",
            "GIT_AUTHOR_EMAIL": "288492227+pb-commits-it@users.noreply.github.com",
            "GIT_COMMITTER_NAME": "pb-commits-it",
            "GIT_COMMITTER_EMAIL": "288492227+pb-commits-it@users.noreply.github.com",
            "GIT_AUTHOR_DATE": "1798500100 +0000",
            "GIT_COMMITTER_DATE": "1798500100 +0000",
        }
        run_git(linear_repo, ["commit", "-q", "-S", "-m", "Add second linear commit"], extra_env=lin_env)
        rc, errs, _ = check_repo(linear_repo, publish_clone=True, strict_tree=True)
        if rc != 0 or errs:
            sys.stderr.write(
                f"FAIL: hygiene.py --self-test: positive-linear unexpectedly failed: {errs}\n"
            )
            return 1
        expect_fails(
            "fault-12-require-single-root",
            linear_repo,
            "expected single root commit",
            publish_clone=True,
            require_single_root=True,
        )

        # Positive 4: SSH-signed annotated UTC release tag passes --allow-release-tags (and fails without it).
        tag_repo = os.path.join(td, "signed-tag")
        shutil.copytree(linear_repo, tag_repo)
        run_git(
            tag_repo,
            ["tag", "-s", "v0.2.0", "-m", "Release v0.2.0", "HEAD"],
            extra_env=lin_env,
        )
        rc, errs, _ = check_repo(
            tag_repo, publish_clone=True, allow_release_tags=True, strict_tree=True
        )
        if rc != 0 or errs:
            sys.stderr.write(
                f"FAIL: hygiene.py --self-test: positive-signed-tag unexpectedly failed: {errs}\n"
            )
            return 1
        expect_fails(
            "fault-13-tag-without-opt-in",
            tag_repo,
            "refs/tags/v0.2.0",
            publish_clone=True,
        )

        # Fault 1: .github/workflows/ci.yml
        f1 = os.path.join(td, "fault-github")
        _init_sample_repo(
            f1,
            key_pub,
            extra_files={".github/workflows/ci.yml": b"name: ci\n"},
        )
        expect_fails("fault-1-github", f1, ".github", mode="security-sh")

        # Fault 2: internal docs path constructed without literal string
        f2 = os.path.join(td, "fault-internal-docs")
        internal_report = "/".join((FORBIDDEN_INTERNAL_DIR, "x", "report.md"))
        _init_sample_repo(
            f2,
            key_pub,
            extra_files={internal_report: b"# report\n"},
        )
        expect_fails(
            "fault-2-internal-docs", f2, FORBIDDEN_INTERNAL_DIR, mode="security-sh"
        )

        # Fault 3: extra branch refs/heads/job/test + lightweight tag v0.1.0
        f3 = os.path.join(td, "fault-refs")
        _init_sample_repo(f3, key_pub)
        run_git(f3, ["branch", "job/test"])
        run_git(f3, ["tag", "v0.1.0"])
        expect_fails("fault-3-job-ref", f3, "refs/heads/job/test", publish_clone=True)
        expect_fails("fault-3-tag-ref", f3, "refs/tags/v0.1.0", publish_clone=True)
        expect_fails(
            "fault-14-lightweight-tag",
            f3,
            "annotated SSH-signed tag",
            publish_clone=True,
            allow_release_tags=True,
        )

        # Fault 4: missing LICENSE
        f4 = os.path.join(td, "fault-no-license")
        _init_sample_repo(f4, key_pub, include_license=False)
        expect_fails("fault-4-license", f4, "missing top-level MIT LICENSE", tip_only=True)

        # Fault 5: Cargo.toml missing license = "MIT"
        f5 = os.path.join(td, "fault-cargo-license")
        no_lic_cargo = (
            "[package]\n"
            'name = "sample"\n'
            'version = "0.1.0"\n'
            'edition = "2021"\n'
        )
        _init_sample_repo(f5, key_pub, cargo_text=no_lic_cargo)
        expect_fails(
            "fault-5-cargo-license",
            f5,
            "expected [package].license == 'MIT'",
            tip_only=True,
        )

        # Fault 6: internal planning comment labels (assembled via split literals)
        f6 = os.path.join(td, "fault-labels")
        bad_comment = (
            "// "
            + "".join(("Binding ", chr(70), "1"))
            + " per "
            + "".join(("acceptance-", "matrix.md"))
            + "\n"
        ).encode("ascii")
        _init_sample_repo(
            f6,
            key_pub,
            extra_files={"src/note.rs": bad_comment},
        )
        expect_fails("fault-6-tip-label", f6, "binding-label", tip_only=True)
        expect_fails("fault-6-hist-label", f6, "internal-doc-ref", check_history=True)

        # Fault 7: unexpected commit attribution trailer
        f7 = os.path.join(td, "fault-trailer")
        bad_msg = (
            "Initial release\n\n"
            + "".join(("Co", "-", "Authored", "-", "By: "))
            + "Example <example@example.com>"
        )
        _init_sample_repo(f7, key_pub, commit_msg=bad_msg)
        expect_fails("fault-7-trailer", f7, "trailer", check_history=True)

        # Fault 8: non-ASCII em dash byte (U+2014)
        f8 = os.path.join(td, "fault-non-ascii")
        _init_sample_repo(
            f8,
            key_pub,
            extra_files={"src/dash.rs": "// case \u2014 test\n".encode("utf-8")},
        )
        expect_fails("fault-8-non-ascii", f8, "non-ASCII byte 0xE2", tip_only=True)

        # Fault 9: unsigned commit fails publish-clone
        f9 = os.path.join(td, "fault-unsigned")
        _init_sample_repo(f9, key_pub, signed=False, tz="+0000")
        expect_fails("fault-9-unsigned", f9, "missing SSH signature", publish_clone=True)

        # Fault 10: non-UTC timezone fails publish-clone
        f10 = os.path.join(td, "fault-tz")
        _init_sample_repo(f10, key_pub, signed=True, tz="-0600")
        expect_fails("fault-10-tz", f10, "timezone must be +0000", publish_clone=True)

        # Fault 11: .git-less archive with non-ASCII fails tip; archive rejects publish-clone
        f11 = os.path.join(td, "fault-archive")
        shutil.copytree(clean_archive, f11)
        expect_fails(
            "fault-11-archive-publish",
            f11,
            "git repository (.git) is required",
            publish_clone=True,
        )
        with open(os.path.join(f11, "src", "lib.rs"), "wb") as fh:
            fh.write("// bad \u2014 byte\n".encode("utf-8"))
        expect_fails("fault-11-archive-ascii", f11, "non-ASCII byte 0xE2", tip_only=True)

        # Fault 15: merge commit fails linear publish-clone
        f_merge = os.path.join(td, "fault-merge")
        _init_sample_repo(f_merge, key_pub, signed=True, tz="+0000")
        run_git(f_merge, ["checkout", "-q", "-b", "side"])
        with open(os.path.join(f_merge, "src", "side.rs"), "wb") as fh:
            fh.write(b"pub fn side() -> bool { true }\n")
        run_git(f_merge, ["add", "-A"])
        run_git(f_merge, ["commit", "-q", "-S", "-m", "Side commit"], extra_env=lin_env)
        run_git(f_merge, ["checkout", "-q", "main"])
        with open(os.path.join(f_merge, "src", "main2.rs"), "wb") as fh:
            fh.write(b"pub fn main2() -> bool { true }\n")
        run_git(f_merge, ["add", "-A"])
        run_git(f_merge, ["commit", "-q", "-S", "-m", "Main commit"], extra_env=lin_env)
        run_git(
            f_merge,
            ["merge", "-q", "--no-ff", "-S", "-m", "Merge side", "side"],
            extra_env=lin_env,
        )
        run_git(f_merge, ["branch", "-D", "side"])
        expect_fails("fault-15-merge-commit", f_merge, "merge commit", publish_clone=True)

        # Fault 16: unexpected top-level file fails --strict-tree
        f_strict = os.path.join(td, "fault-strict-tree")
        _init_sample_repo(
            f_strict,
            key_pub,
            extra_files={"notes.txt": b"stray top-level file\n"},
        )
        expect_fails(
            "fault-16-strict-tree",
            f_strict,
            "unexpected top-level entry",
            tip_only=True,
            strict_tree=True,
        )

    print("PASS: hygiene.py --self-test positive=4 negative=16 spotless=true")
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Offline repository hygiene and release-clone guard."
    )
    parser.add_argument(
        "--repo",
        default=".",
        help="Path to repository checkout or .git-less archive export (default: .)",
    )
    parser.add_argument(
        "--mode",
        choices=("default", "security-sh"),
        default="default",
        help="Execution mode (use 'security-sh' for Stage 4 security gate).",
    )
    parser.add_argument(
        "--tip-only",
        action="store_true",
        help="Check working tree and HEAD tip without scanning historical blobs.",
    )
    parser.add_argument(
        "--check-history",
        action="store_true",
        help="Scan all commits, blobs, and commit messages reachable from HEAD.",
    )
    parser.add_argument(
        "--publish-clone",
        action="store_true",
        help="Enforce forward-only merge-free linear main publish-clone rules and commit metadata.",
    )
    parser.add_argument(
        "--allow-origin-main",
        action="store_true",
        help="With --publish-clone, allow refs/remotes/origin/main and origin/HEAD.",
    )
    parser.add_argument(
        "--allow-release-tags",
        action="store_true",
        help="With --publish-clone, allow SSH-signed annotated refs/tags/vX.Y.Z on main ancestors.",
    )
    parser.add_argument(
        "--require-single-root",
        action="store_true",
        help="With --publish-clone, require exactly one root commit total.",
    )
    parser.add_argument(
        "--strict-tree",
        action="store_true",
        help="Enforce strict top-level file/directory allowlist (or set BT_AUDIT_STRICT_TREE=1).",
    )
    parser.add_argument(
        "--skip-history-metadata",
        action="store_true",
        help="Skip linear-parent, UTC offset, and historical blob checks.",
    )
    parser.add_argument(
        "--no-cargo-license",
        action="store_true",
        help="Skip Cargo.toml [package].license == 'MIT' requirement.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run isolated positive and negative fault-injection self-tests.",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.self_test:
        try:
            return run_self_test()
        except Exception as exc:
            sys.stderr.write(f"FAIL: hygiene.py --self-test: {exc}\n")
            return 1

    strict_tree = args.strict_tree or (os.environ.get("BT_AUDIT_STRICT_TREE") == "1")
    rc, errors, summary = check_repo(
        args.repo,
        mode=args.mode,
        tip_only=args.tip_only,
        check_history=args.check_history,
        publish_clone=args.publish_clone,
        allow_origin_main=args.allow_origin_main,
        allow_release_tags=args.allow_release_tags,
        require_single_root=args.require_single_root,
        strict_tree=strict_tree,
        skip_history_metadata=args.skip_history_metadata,
        no_cargo_license=args.no_cargo_license,
    )
    if rc != 0:
        sys.stderr.write(
            f"FAIL: hygiene.py ({summary}) findings={len(errors)}\n"
        )
        for idx, msg in enumerate(errors, 1):
            sys.stderr.write(f"  [{idx}] {msg}\n")
        return 1

    print(f"PASS: hygiene.py {summary} findings=0")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
