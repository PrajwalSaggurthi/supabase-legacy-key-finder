from __future__ import annotations

import base64
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import supakeys as legacy_keys  # noqa: E402


def _b64url(data: dict) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def make_fake_jwt(
    payload: dict,
    header: dict | None = None,
    sig: str = "dummy_signature_not_real",
) -> str:
    hdr = header or {"alg": "HS256", "typ": "JWT"}
    return f"{_b64url(hdr)}.{_b64url(payload)}.{sig}"


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(ROOT / "supakeys.py"), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_service_role_jwt_in_src_is_high_with_client_note(tmp_path: Path) -> None:
    fake_sr = make_fake_jwt(
        {"iss": "supabase", "ref": "abc123", "role": "service_role"},
        sig="sig_client_9999",
    )
    target = tmp_path / "src" / "supabaseClient.ts"
    target.parent.mkdir(parents=True)
    target.write_text(f'const key = "{fake_sr}";\n', encoding="utf-8")

    report = legacy_keys.scan_repo(str(tmp_path))
    sr_hits = [f for f in report["findings"] if f["id"] == "LEGACY_SERVICE_ROLE_JWT"]
    assert len(sr_hits) == 1
    hit = sr_hits[0]
    assert hit["severity"] == "high"
    assert "service_role key shipped to clients: rotate now, regardless of migration" in hit["message"]
    assert fake_sr not in hit["message"]
    assert f"{fake_sr[:10]}...{fake_sr[-4:]}" in hit["message"]



def test_anon_jwt_is_medium_and_plan_excludes_unrelated_steps(tmp_path: Path) -> None:
    fake_anon = make_fake_jwt(
        {"iss": "supabase", "ref": "proj42", "role": "anon"},
        sig="sig_anon_4321",
    )
    target = tmp_path / "src" / "client.js"
    target.parent.mkdir(parents=True)
    target.write_text(f'export const anon = "{fake_anon}";\n', encoding="utf-8")

    report = legacy_keys.scan_repo(str(tmp_path))
    anon_hits = [f for f in report["findings"] if f["id"] == "LEGACY_ANON_JWT"]
    assert len(anon_hits) == 1
    assert anon_hits[0]["severity"] == "medium"
    assert "sb_publishable_" in anon_hits[0]["fix"]



def test_other_supabase_jwt_is_low_and_exits_zero(tmp_path: Path) -> None:
    fake_user = make_fake_jwt(
        {"iss": "https://proj.supabase.co/auth/v1", "role": "authenticated"},
        sig="sig_user_1111",
    )
    (tmp_path / "notes.txt").write_text(f"sample={fake_user}\n", encoding="utf-8")

    proc = run_cli(str(tmp_path))
    assert proc.returncode == 0
    assert "OTHER_SUPABASE_JWT" in proc.stdout
    assert fake_user not in proc.stdout


def test_legacy_env_names_and_edge_function_note(tmp_path: Path) -> None:
    (tmp_path / ".env.local").write_text(
        "NEXT_PUBLIC_SUPABASE_ANON_KEY=placeholder\n",
        encoding="utf-8",
    )
    fn_file = tmp_path / "supabase" / "functions" / "webhook" / "index.ts"
    fn_file.parent.mkdir(parents=True)
    fn_file.write_text(
        'const sr = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");\n',
        encoding="utf-8",
    )

    report = legacy_keys.scan_repo(str(tmp_path))
    env_hits = [f for f in report["findings"] if f["id"] == "LEGACY_ENV_NAME"]
    assert len(env_hits) == 2
    assert all(h["severity"] == "medium" for h in env_hits)

    env_local_hit = next(h for h in env_hits if h["file"] == ".env.local")
    assert "NEXT_PUBLIC_SUPABASE_ANON_KEY" in env_local_hit["message"]

    edge_hit = next(h for h in env_hits if "supabase/functions" in h["file"].replace("\\", "/"))
    assert (
        "Edge Function reads the legacy env var; switch to the new key env vars before disabling legacy keys"
        in edge_hit["message"]
    )


def test_sb_secret_in_tsx_is_high_and_masked(tmp_path: Path) -> None:
    fake_secret = "sb_secret_test_only_not_real_9876"
    tsx = tmp_path / "Button.tsx"
    tsx.write_text(f'const secret = "{fake_secret}";\n', encoding="utf-8")

    json_out = tmp_path / "out.json"
    proc = run_cli(str(tmp_path), "--json", str(json_out))
    assert proc.returncode == 1

    data = json.loads(json_out.read_text(encoding="utf-8"))
    high_hits = [f for f in data["findings"] if f["id"] == "NEW_SECRET_IN_FRONTEND"]
    assert len(high_hits) == 1
    assert high_hits[0]["severity"] == "high"

    info_hits = [f for f in data["findings"] if f["id"] == "NEW_KEYS_PRESENT"]
    assert len(info_hits) == 1
    assert info_hits[0]["severity"] == "info"

    masked = f"{fake_secret[:10]}...{fake_secret[-4:]}"
    for output in (proc.stdout, json_out.read_text(encoding="utf-8")):
        assert fake_secret not in output
        assert masked in output



def test_hs256_verify_with_supabase_jwt_secret(tmp_path: Path) -> None:
    server_file = tmp_path / "server" / "auth.ts"
    server_file.parent.mkdir(parents=True)
    server_file.write_text(
        "\n".join(
            [
                'import jwt from "jsonwebtoken";',
                "export function verifyUser(token: string) {",
                "  const secret = process.env.SUPABASE_JWT_SECRET!;",
                '  return jwt.verify(token, secret, { algorithms: ["HS256"] });',
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = legacy_keys.scan_repo(str(tmp_path))
    hits = [f for f in report["findings"] if f["id"] == "JWT_SECRET_VERIFY"]
    assert len(hits) == 1
    assert hits[0]["severity"] == "medium"
    assert "JWKS" in hits[0]["fix"]



def test_node_modules_and_binary_and_large_files_skipped(tmp_path: Path) -> None:
    fake_sr = make_fake_jwt({"role": "service_role"}, sig="sig_ignored_0001")
    nm = tmp_path / "node_modules" / "pkg"
    nm.mkdir(parents=True)
    (nm / "index.js").write_text(f'const k = "{fake_sr}";\n', encoding="utf-8")

    (tmp_path / "binary.dat").write_bytes(b"\x00\x01\x02" + fake_sr.encode("ascii"))
    (tmp_path / "huge.js").write_text("// " + ("x" * (2 * 1024 * 1024 + 50)) + "\n", encoding="utf-8")
    (tmp_path / "app.ts").write_text('const pub = "sb_publishable_clean_123456";\n', encoding="utf-8")

    proc = run_cli(str(tmp_path))
    assert proc.returncode == 0
    assert "LEGACY_SERVICE_ROLE_JWT" not in proc.stdout
    assert "NEW_KEYS_PRESENT" in proc.stdout
    assert "sb_publishable_clean_123456" not in proc.stdout


def test_clean_repo_exit_zero_and_footer(tmp_path: Path) -> None:
    (tmp_path / "server.py").write_text(
        'import os\nKEY = os.environ["SUPABASE_SECRET_KEY"]\n',
        encoding="utf-8",
    )

    proc = run_cli(str(tmp_path))
    assert proc.returncode == 0
    assert "No legacy API key issues found." in proc.stdout
    assert legacy_keys.FULL_KIT_URL in proc.stdout


def test_symlinks_and_fifos_skipped(tmp_path: Path) -> None:
    import os
    outside = tmp_path / "outside"
    repo = tmp_path / "repo"
    outside.mkdir()
    repo.mkdir()
    (outside / "client.ts").write_text("const k = process.env.SUPABASE_ANON_KEY\n", encoding="utf-8")
    os.symlink(outside / "client.ts", repo / "client.ts")
    if hasattr(os, "mkfifo"):
        os.mkfifo(repo / "pipe.ts")
    report = legacy_keys.scan_repo(str(repo))
    assert report["findings"] == []


def test_control_characters_in_file_names_escaped(tmp_path: Path) -> None:
    (tmp_path / "evil\x1b[2J.ts").write_text("const k = process.env.SUPABASE_ANON_KEY\n", encoding="utf-8")
    proc = run_cli(str(tmp_path))
    assert "\x1b" not in proc.stdout
    assert "\\x1b" in proc.stdout
