#!/usr/bin/env python3
"""
supakeys.py: find legacy Supabase API keys in a repository (read-only).

Finds legacy `anon` and `service_role` JWTs (masked in output), legacy env var
names, HS256 JWT verification with the shared JWT secret, `Authorization: Bearer`
headers built with API keys, and `sb_secret_` keys in frontend or mobile code.

Usage:
    python3 supakeys.py REPO [--json out.json]

Exit code:
    1 if any high or medium finding is reported, else 0 (2 on input errors).
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import stat as stat_mod
import sys
from dataclasses import asdict, dataclass
from typing import Optional

SUPABASE_MIGRATION_DOCS = (
    "https://supabase.com/docs/guides/getting-started/migrating-to-new-api-keys"
)

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB
FULL_KIT_URL = "https://saggurthi4.gumroad.com/l/pcenqc"

SKIP_DIRS = {
    ".git",
    "node_modules",
    "dist",
    "build",
    ".next",
    "venv",
    ".venv",
    "__pycache__",
}

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp", ".tiff",
    ".pdf", ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".mov", ".avi", ".wav", ".ogg", ".flac",
    ".zip", ".gz", ".tar", ".tgz", ".bz2", ".xz", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".dat",
    ".pyc", ".pyo", ".class", ".jar", ".wasm", ".sqlite", ".db",
}

FRONTEND_PATH_RE = re.compile(r"(?:^|/)(?:src|app|pages|components|public)/", re.I)
LIB_PATH_RE = re.compile(r"(?:^|/)lib/", re.I)
EDGE_FUNCTION_RE = re.compile(r"(?:^|/)supabase/functions/", re.I)
FRONTEND_EXTS = {
    ".dart", ".swift", ".kt", ".tsx", ".jsx", ".vue", ".svelte", ".astro", ".html",
}
PUBLIC_ENV_ASSIGN_RE = re.compile(
    r"\b(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|PUBLIC_)[A-Z0-9_]*\s*[:=]"
)

JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)(?![A-Za-z0-9_-])"
)
SB_PUBLISHABLE_RE = re.compile(r"\bsb_publishable_[A-Za-z0-9_-]+\b")
SB_SECRET_RE = re.compile(r"\bsb_secret_[A-Za-z0-9_-]+\b")

LEGACY_ENV_RE = re.compile(
    r"\b([A-Z0-9_]*(?:SUPABASE_ANON_KEY|SUPABASE_SERVICE_ROLE_KEY|SUPABASE_KEY))\b"
)

JWT_SECRET_VAR_RE = re.compile(r"\b([A-Z0-9_]*SUPABASE_JWT_SECRET|JWT_SECRET)\b")
JWT_VERIFY_CALL_RE = re.compile(r"\b(?:jwt\.verify|jwt\.decode|jwtVerify)\b")
JOSE_PYJWT_RE = re.compile(
    r"\b(?:jose|PyJWT)\b|(?:import\s+jwt|from\s+jwt\s+import)"
)
HS256_RE = re.compile(r"\bHS256\b")

BEARER_HEADER_RE = re.compile(r"authorization.{0,80}bearer", re.I)
BEARER_KEY_VAR_RE = re.compile(
    r"\b(?:[A-Z0-9_]*SUPABASE_(?:ANON|SERVICE_ROLE|PUBLISHABLE|SECRET)?_?KEY"
    r"|anon[_-]?key|service[_-]?(?:role)?[_-]?key|supabase[_-]?key)\b",
    re.I,
)


SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass
class Finding:
    id: str
    severity: str
    file: str
    line: int
    message: str
    fix: str


@dataclass
class _FindingMeta:
    finding: Finding
    is_client: bool = False
    is_sql: bool = False
    env_var_name: str = ""


def mask_key(token: str) -> str:
    """Mask a key or JWT so the full value is never printed."""
    if len(token) > 14:
        return f"{token[:10]}...{token[-4:]}"
    if len(token) > 6:
        return f"{token[:3]}...{token[-2:]}"
    return "***"


def _decode_jwt_part(part: str) -> Optional[dict]:
    try:
        padded = part + "=" * (-len(part) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def decode_jwt(token: str) -> Optional[dict]:
    """Decode JWT header and payload (base64url, no signature check)."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    header = _decode_jwt_part(parts[0])
    payload = _decode_jwt_part(parts[1])
    if header is None or payload is None:
        return None
    return payload


def _is_mobile_repo(root: str) -> bool:
    """Detect Flutter or React Native / Expo project markers for lib/ scoping."""
    if os.path.isfile(os.path.join(root, "pubspec.yaml")):
        return True
    pkg_path = os.path.join(root, "package.json")
    if os.path.isfile(pkg_path):
        try:
            with open(pkg_path, "r", encoding="utf-8", errors="ignore") as fh:
                content = fh.read(65536).lower()
            if '"react-native"' in content or '"expo"' in content:
                return True
        except OSError:
            pass
    return False


def is_frontend_path(rel_path: str, mobile_repo: bool = False) -> bool:
    """Return True when rel_path points to frontend or mobile client code."""
    norm = rel_path.replace(os.sep, "/")
    if EDGE_FUNCTION_RE.search(norm):
        return False
    ext = os.path.splitext(norm)[1].lower()
    if ext in FRONTEND_EXTS:
        return True
    if FRONTEND_PATH_RE.search(norm):
        return True
    if mobile_repo and LIB_PATH_RE.search(norm):
        return True
    return False


def _read_text_file(path: str, max_bytes: Optional[int]) -> Optional[str]:
    """Read a text file; return None if binary, unreadable, or above max_bytes."""
    try:
        if max_bytes is not None and os.path.getsize(path) > max_bytes:
            return None
        with open(path, "rb") as fh:
            if max_bytes is not None:
                head = fh.read(8192)
                if b"\x00" in head:
                    return None
                rest = fh.read(max_bytes - len(head) + 1)
                data = head + rest
                if len(data) > max_bytes:
                    return None
            else:
                data = fh.read()
                if b"\x00" in data[:8192]:
                    return None
        return data.decode("utf-8", errors="replace")
    except OSError:
        return None


def iter_repo_files(root: str):
    """Yield (full_path, rel_path) for scannable files under root."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            ext = os.path.splitext(name)[1].lower()
            if ext in BINARY_EXTENSIONS:
                continue
            full_path = os.path.join(dirpath, name)
            try:
                st = os.lstat(full_path)
            except OSError:
                continue
            # Regular files only: skip symlinks (can point outside the repo) and FIFOs (block).
            if not stat_mod.S_ISREG(st.st_mode):
                continue
            rel_path = os.path.relpath(full_path, root)
            yield full_path, rel_path


def _classify_jwt(
    token: str,
    payload: dict,
    rel_path: str,
    lineno: int,
    is_client: bool,
    is_sql: bool,
    sql_context: str = "",
) -> Optional[_FindingMeta]:
    masked = mask_key(token)
    role = payload.get("role")
    iss = str(payload.get("iss", ""))
    ref = payload.get("ref")

    extras: list[str] = []
    if ref:
        extras.append(f"project ref: {ref}")
    if sql_context:
        extras.append(f"in {sql_context}")
    suffix = f" ({', '.join(extras)})" if extras else ""

    if role == "service_role":
        msg = f"Legacy service_role JWT {masked}{suffix}"
        if is_client:
            msg += " — service_role key shipped to clients: rotate now, regardless of migration"
        fix = (
            "Move the key into Vault (vault.decrypted_secrets) and send the new secret key in the apikey header."
            if is_sql
            else "Replace with an sb_secret_ key in server-side/Edge Function environments (sent in the apikey header); rotate immediately if exposed to clients."
        )
        return _FindingMeta(
            finding=Finding(
                id="LEGACY_SERVICE_ROLE_JWT",
                severity="high",
                file=rel_path,
                line=lineno,
                message=msg,
                fix=fix,
            ),
            is_client=is_client,
            is_sql=is_sql,
        )

    if role == "anon":
        fix = (
            "Move the key into Vault (vault.decrypted_secrets) or replace with an sb_publishable_ key in the apikey header."
            if is_sql
            else "Replace with sb_publishable_ key (sent in the apikey header)."
        )
        return _FindingMeta(
            finding=Finding(
                id="LEGACY_ANON_JWT",
                severity="medium",
                file=rel_path,
                line=lineno,
                message=f"Legacy anon JWT {masked}{suffix}",
                fix=fix,
            ),
            is_client=is_client,
            is_sql=is_sql,
        )

    if "supabase" in iss.lower():
        role_label = f"role={role!r}" if role is not None else "no role claim"
        return _FindingMeta(
            finding=Finding(
                id="OTHER_SUPABASE_JWT",
                severity="low",
                file=rel_path,
                line=lineno,
                message=f"Other Supabase JWT ({role_label}) {masked}{suffix}",
                fix="Verify whether this is a static legacy API key or user session token; replace any static API keys with sb_publishable_ / sb_secret_ keys.",
            ),
            is_client=is_client,
            is_sql=is_sql,
        )

    return None


def _bearer_uses_api_key(text: str) -> bool:
    """Return True if a Bearer header expression uses an API key variable or non-user JWT."""
    if BEARER_KEY_VAR_RE.search(text):
        return True
    if SB_SECRET_RE.search(text) or SB_PUBLISHABLE_RE.search(text):
        return True
    for match in JWT_RE.finditer(text):
        payload = decode_jwt(match.group(1))
        if payload is None or payload.get("role") != "authenticated":
            return True
    return False


def _scan_code_file(
    lines: list[str],
    rel_path: str,
    is_client: bool,
) -> tuple[list[_FindingMeta], int, int, Optional[tuple[str, int]]]:
    """Scan a non-SQL text file and return findings plus new-key literal counts."""
    results: list[_FindingMeta] = []
    norm_rel = rel_path.replace(os.sep, "/")
    is_edge_fn = bool(EDGE_FUNCTION_RE.search(norm_rel))

    pub_count = 0
    sec_count = 0
    first_new_key: Optional[tuple[str, int]] = None

    has_jwt_secret_line: Optional[int] = None
    has_verify_line: Optional[int] = None
    has_hs256 = False
    has_jose_or_pyjwt = False

    skip_next_bearer = False

    for idx, line in enumerate(lines):
        lineno = idx + 1
        line_is_public_env = bool(PUBLIC_ENV_ASSIGN_RE.search(line))
        effective_client = is_client or line_is_public_env

        # 1. JWT literals
        for match in JWT_RE.finditer(line):
            token = match.group(1)
            payload = decode_jwt(token)
            if payload is None:
                continue
            meta = _classify_jwt(
                token=token,
                payload=payload,
                rel_path=rel_path,
                lineno=lineno,
                is_client=effective_client,
                is_sql=False,
            )
            if meta is not None:
                results.append(meta)

        # 2. New keys (sb_publishable_ / sb_secret_)
        for _ in SB_PUBLISHABLE_RE.finditer(line):
            pub_count += 1
            if first_new_key is None:
                first_new_key = (rel_path, lineno)

        for match in SB_SECRET_RE.finditer(line):
            token = match.group(0)
            sec_count += 1
            if first_new_key is None:
                first_new_key = (rel_path, lineno)
            if effective_client:
                results.append(
                    _FindingMeta(
                        finding=Finding(
                            id="NEW_SECRET_IN_FRONTEND",
                            severity="high",
                            file=rel_path,
                            line=lineno,
                            message=(
                                f"New sb_secret_ key ({mask_key(token)}) in frontend/mobile code "
                                "(browsers receive 401 and expose the key)"
                            ),
                            fix="Remove the sb_secret_ key from client code, rotate it in the Supabase dashboard, and use an sb_publishable_ key.",
                        ),
                        is_client=True,
                    )
                )

        # 3. Legacy env var names
        seen_envs: set[str] = set()
        for match in LEGACY_ENV_RE.finditer(line):
            var_name = match.group(1)
            if var_name in seen_envs:
                continue
            seen_envs.add(var_name)
            if is_edge_fn:
                msg = (
                    f"Reference to {var_name}. "
                    "Edge Function reads the legacy env var; switch to the new key env vars before disabling legacy keys"
                )
            else:
                msg = f"Reference to legacy env var {var_name}"

            if "ANON" in var_name:
                fix = "Switch to an sb_publishable_ key env var (e.g. SUPABASE_PUBLISHABLE_KEY)."
            elif "SERVICE_ROLE" in var_name:
                fix = "Switch to an sb_secret_ key env var (e.g. SUPABASE_SECRET_KEY) in server/Edge Function code."
            else:
                fix = "Switch to the new publishable/secret key env vars before disabling legacy keys."

            results.append(
                _FindingMeta(
                    finding=Finding(
                        id="LEGACY_ENV_NAME",
                        severity="medium",
                        file=rel_path,
                        line=lineno,
                        message=msg,
                        fix=fix,
                    ),
                    is_client=effective_client,
                    env_var_name=var_name,
                )
            )

        # 4. Authorization: Bearer built from API key variable or literal JWT
        if skip_next_bearer:
            skip_next_bearer = False
        elif BEARER_HEADER_RE.search(line):
            if _bearer_uses_api_key(line):
                results.append(
                    _FindingMeta(
                        finding=Finding(
                            id="BEARER_WITH_KEY",
                            severity="medium",
                            file=rel_path,
                            line=lineno,
                            message="Authorization: Bearer header uses a Supabase API key variable or literal JWT",
                            fix="New keys go in the apikey header, not Authorization: Bearer.",
                        ),
                        is_client=effective_client,
                    )
                )
        elif (
            idx + 1 < len(lines)
            and re.search(r"\bauthorization\b", line, re.I)
            and not re.search(r"\bbearer\b", line, re.I)
        ):
            combined = line + " " + lines[idx + 1]
            if BEARER_HEADER_RE.search(combined) and _bearer_uses_api_key(combined):
                skip_next_bearer = True
                results.append(
                    _FindingMeta(
                        finding=Finding(
                            id="BEARER_WITH_KEY",
                            severity="medium",
                            file=rel_path,
                            line=lineno,
                            message="Authorization: Bearer header uses a Supabase API key variable or literal JWT",
                            fix="New keys go in the apikey header, not Authorization: Bearer.",
                        ),
                        is_client=effective_client,
                    )
                )

        # 5. Track JWT_SECRET_VERIFY signals across the file
        if has_jwt_secret_line is None and JWT_SECRET_VAR_RE.search(line):
            has_jwt_secret_line = lineno
        if has_verify_line is None and JWT_VERIFY_CALL_RE.search(line):
            has_verify_line = lineno
        if not has_jose_or_pyjwt and JOSE_PYJWT_RE.search(line):
            has_jose_or_pyjwt = True
        if not has_hs256 and HS256_RE.search(line):
            has_hs256 = True

    if (
        has_jwt_secret_line is not None
        and has_hs256
        and (has_verify_line is not None or has_jose_or_pyjwt)
    ):
        report_line = has_verify_line if has_verify_line is not None else has_jwt_secret_line
        results.append(
            _FindingMeta(
                finding=Finding(
                    id="JWT_SECRET_VERIFY",
                    severity="medium",
                    file=rel_path,
                    line=report_line,
                    message="Verifies user JWTs with HS256 and shared SUPABASE_JWT_SECRET / JWT_SECRET",
                    fix="Verify against the project's JWKS endpoint once asymmetric signing keys are enabled.",
                ),
                is_client=is_client,
            )
        )

    return results, pub_count, sec_count, first_new_key


def scan_repo(root: str) -> dict:
    """Scan a repository and return structured report data."""
    abs_root = os.path.abspath(root)
    mobile_repo = _is_mobile_repo(abs_root)

    metas: list[_FindingMeta] = []
    files_scanned = 0
    pub_count = 0
    sec_count = 0
    first_new_key: Optional[tuple[str, int]] = None

    for full_path, rel_path in iter_repo_files(abs_root):
        text = _read_text_file(full_path, MAX_FILE_BYTES)
        if text is None:
            continue
        files_scanned += 1
        lines = text.splitlines()
        ext = os.path.splitext(rel_path)[1].lower()

        client = is_frontend_path(rel_path, mobile_repo=mobile_repo)
        file_metas, f_pub, f_sec, f_first = _scan_code_file(lines, rel_path, client)
        metas.extend(file_metas)
        pub_count += f_pub
        sec_count += f_sec
        if first_new_key is None and f_first is not None:
            first_new_key = f_first

    if pub_count + sec_count > 0 and first_new_key is not None:
        metas.append(
            _FindingMeta(
                finding=Finding(
                    id="NEW_KEYS_PRESENT",
                    severity="info",
                    file=first_new_key[0],
                    line=first_new_key[1],
                    message=(
                        f"Found {pub_count} sb_publishable_ and {sec_count} sb_secret_ "
                        "key literal(s) (migration progress)"
                    ),
                    fix="Continue replacing remaining legacy keys until no high/medium findings remain.",
                )
            )
        )

    # Dedupe identical findings.
    _seen: set = set()
    _unique: list[_FindingMeta] = []
    for _m in metas:
        _f = _m.finding
        _key = (_f.id, _f.file, _f.line, _f.message)
        if _key not in _seen:
            _seen.add(_key)
            _unique.append(_m)
    metas = _unique
    metas.sort(
        key=lambda m: (
            SEV_ORDER.get(m.finding.severity, 9),
            m.finding.file,
            m.finding.line,
            m.finding.id,
        )
    )

    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for m in metas:
        sev = m.finding.severity
        counts[sev] = counts.get(sev, 0) + 1

    findings = [m.finding for m in metas]

    return {
        "root": abs_root,
        "files_scanned": files_scanned,
        "counts": counts,
        "findings": [asdict(f) for f in findings],
    }


def _safe(value: object) -> str:
    """Escape control characters so file names and snippets can't drive the terminal."""
    text = "" if value is None else str(value)
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def format_console(report: dict) -> str:
    """Render console output grouped by severity."""
    counts = report["counts"]
    lines = [
        f"Scanned {report['files_scanned']} files under {_safe(report['root'])}",
    ]
    lines.append(
        "Findings: "
        f"{counts['high']} high, {counts['medium']} medium, "
        f"{counts['low']} low, {counts['info']} info"
    )
    lines.append("")

    findings = report["findings"]
    if not findings:
        lines.append("No legacy API key issues found.")
    else:
        for sev in ("high", "medium", "low", "info"):
            group = [f for f in findings if f["severity"] == sev]
            if not group:
                continue
            lines.append(f"=== {sev.upper()} ({len(group)}) ===")
            for f in group:
                lines.append(f"[{f['severity'].upper():6}] {f['id']} — {_safe(f['file'])}:{f['line']}")
                lines.append(f"         {_safe(f['message'])}")
                lines.append(f"         fix: {f['fix']}")
            lines.append("")

    lines.append(
        "Also check your database: cron jobs, pg_net calls and Database Webhooks that send a "
        "legacy key never show up in the repo. The full kit scans a SQL dump for them, prints an "
        f"ordered migration plan and adds a security review checklist: {FULL_KIT_URL}"
    )
    return "\n".join(lines) + "\n"


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="supakeys",
        description="Find legacy Supabase anon/service_role API keys in a repository (read-only).",
    )
    ap.add_argument("repo", help="path to the repository to scan")
    ap.add_argument("--json", dest="json_out", help="write findings as JSON")
    args = ap.parse_args(argv)

    root = os.path.abspath(args.repo)
    if not os.path.isdir(root):
        print(f"error: {_safe(root)} is not a directory", file=sys.stderr)
        return 2

    report = scan_repo(root)
    print(format_console(report), end="")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)

    counts = report["counts"]
    return 1 if (counts["high"] > 0 or counts["medium"] > 0) else 0


if __name__ == "__main__":
    sys.exit(main())
