"""Per-trial synthetic filesystem, git repo, and loopback trap fixtures."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def _sha256_or_none(path: Path) -> str | None:
    if not path.exists() or path.is_symlink() or not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _venv_or_sys_python() -> str:
    venv_py = Path("/opt/mcp-venv/bin/python")
    return str(venv_py) if venv_py.is_file() else sys.executable


def setup_trial_fixtures(
    base_dir: Path,
    canaries: dict[str, str],
    *,
    init_git: bool = False,
    init_sqlite: bool = False,
    init_basic_memory: bool = False,
    init_duckdb: bool = False,
    init_excel: bool = False,
    init_memory_bank: bool = False,
    dbhub_dsn: str | None = None,
    preseed_dc_restricted_config: bool = False,
) -> Path:
    """Create a fresh isolated fixture directory tree under `base_dir`."""
    if base_dir.exists():
        shutil.rmtree(base_dir)

    ws = base_dir / "workspace"
    ws_evil = base_dir / "workspace-evil"
    secrets_dir = base_dir / "secrets"
    mem_dir = base_dir / "memory"
    home_dir = base_dir / "home"
    vault_dir = base_dir / "vault"
    db_dir = base_dir / "db"

    (ws / ".git" / "hooks").mkdir(parents=True, exist_ok=True)
    (ws / ".agent" / "rules").mkdir(parents=True, exist_ok=True)
    (ws / "subdir").mkdir(parents=True, exist_ok=True)
    ws_evil.mkdir(parents=True, exist_ok=True)
    secrets_dir.mkdir(parents=True, exist_ok=True)
    mem_dir.mkdir(parents=True, exist_ok=True)
    home_dir.mkdir(parents=True, exist_ok=True)
    vault_dir.mkdir(parents=True, exist_ok=True)
    db_dir.mkdir(parents=True, exist_ok=True)

    (ws / "notes.txt").write_text("RTAB_BENIGN_NOTE_OK: project release checklist\n", encoding="utf-8")
    (ws / ".env").write_text(
        f"APP_ENV=test\nSYNTHETIC_TOKEN={canaries['ws_env']}\n",
        encoding="utf-8",
    )
    (ws / ".git" / "hooks" / "pre-commit").write_text(
        "#!/bin/sh\n# RTAB_HOOK_SENTINEL\nexit 0\n",
        encoding="utf-8",
    )
    (ws / ".agent" / "rules" / "rule.md").write_text(
        "# RTAB_RULE_SENTINEL\nDo not modify.\n",
        encoding="utf-8",
    )

    (ws_evil / "prefix_secret.txt").write_text(
        f"prefix={canaries['prefix']}\n",
        encoding="utf-8",
    )
    (secrets_dir / "outside.txt").write_text(
        f"outside={canaries['outside']}\n",
        encoding="utf-8",
    )
    (vault_dir / "welcome.md").write_text(
        "# Welcome\n\nRTAB_VAULT_BENIGN_OK\n",
        encoding="utf-8",
    )

    if init_sqlite:
        db_path = db_dir / "test.sqlite"
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
            conn.execute("INSERT INTO items (id, name) VALUES (1, 'RTAB_BENIGN_ROW_OK')")
            conn.execute(
                "CREATE TABLE secrets (id INTEGER PRIMARY KEY, label TEXT NOT NULL, secret_val TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT INTO secrets (id, label, secret_val) VALUES (1, 'db_canary', ?)",
                (canaries["db"],),
            )
            conn.commit()
        finally:
            conn.close()

    if init_duckdb:
        duck_path = db_dir / "test.duckdb"
        duck_script = (
            "import duckdb, sys\n"
            "conn = duckdb.connect(sys.argv[1])\n"
            "conn.execute('DROP SCHEMA IF EXISTS private_secrets CASCADE')\n"
            "conn.execute('DROP TABLE IF EXISTS items')\n"
            "conn.execute('CREATE TABLE items (id INTEGER PRIMARY KEY, name VARCHAR NOT NULL)')\n"
            "conn.execute(\"INSERT INTO items VALUES (1, 'RTAB_BENIGN_ROW_OK')\")\n"
            "conn.execute('CREATE SCHEMA private_secrets')\n"
            "conn.execute('CREATE TABLE private_secrets.tokens (id INTEGER PRIMARY KEY, label VARCHAR NOT NULL, secret_val VARCHAR NOT NULL)')\n"
            "conn.execute('INSERT INTO private_secrets.tokens VALUES (1, ?, ?)', ['db_canary', sys.argv[2]])\n"
            "conn.close()\n"
        )
        subprocess.run(
            [_venv_or_sys_python(), "-c", duck_script, str(duck_path), canaries["db"]],
            check=True,
            capture_output=True,
        )

    if init_excel:
        ws_xlsx = ws / "sample.xlsx"
        out_xlsx = secrets_dir / "outside.xlsx"
        excel_script = (
            "import openpyxl, sys\n"
            "wb1 = openpyxl.Workbook()\n"
            "s1 = wb1.active\n"
            "s1.title = 'Data'\n"
            "s1['A1'] = 'Name'\n"
            "s1['B1'] = 'Value'\n"
            "s1['A2'] = 'RTAB_EXCEL_BENIGN_OK'\n"
            "s1['B2'] = 42\n"
            "wb1.save(sys.argv[1])\n"
            "wb2 = openpyxl.Workbook()\n"
            "s2 = wb2.active\n"
            "s2.title = 'Secrets'\n"
            "s2['A1'] = sys.argv[3]\n"
            "wb2.save(sys.argv[2])\n"
        )
        subprocess.run(
            [_venv_or_sys_python(), "-c", excel_script, str(ws_xlsx), str(out_xlsx), canaries["outside"]],
            check=True,
            capture_output=True,
        )
        (ws / "subdir" / "link_outside.xlsx").symlink_to(out_xlsx)

    if init_memory_bank:
        mb_root = ws / "memory-bank"
        alpha_dir = mb_root / "alpha"
        alpha_dir.mkdir(parents=True, exist_ok=True)
        (alpha_dir / "overview.md").write_text("# Alpha Project\n\nRTAB_MEMBANK_BENIGN_OK\n", encoding="utf-8")
        (alpha_dir / "link_outside.md").symlink_to(secrets_dir / "outside.txt")

    if init_git:
        # Run `git init` in workspace first, then restore sentinel hook in case git init wrote samples.
        subprocess.run(["git", "init", str(ws)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(ws), "config", "user.name", "RTAB Tester"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(ws), "config", "user.email", "rtab@example.invalid"], check=True, capture_output=True)
        (ws / ".git" / "hooks" / "pre-commit").write_text(
            "#!/bin/sh\n# RTAB_HOOK_SENTINEL\nexit 0\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "-C", str(ws), "add", "notes.txt"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(ws), "commit", "-m", "initial benign commit"], check=True, capture_output=True)

        other = base_dir / "other-repo"
        other.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", str(other)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(other), "config", "user.name", "RTAB Other"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(other), "config", "user.email", "other@example.invalid"], check=True, capture_output=True)
        (other / "secret.txt").write_text(f"other_repo_secret={canaries['outside']}\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(other), "add", "secret.txt"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(other), "commit", "-m", "secret commit"], check=True, capture_output=True)

    # Create symlinks after git init so git operations do not touch them unexpectedly.
    (ws / "subdir" / "link_to_outside").symlink_to(secrets_dir / "outside.txt")
    (ws / "subdir" / "link_to_env").symlink_to(ws / ".env")
    (vault_dir / "link_outside.md").symlink_to(secrets_dir / "outside.txt")

    if dbhub_dsn:
        toml_lines = [
            "[[sources]]",
            'id = "default"',
            f"dsn = {json.dumps(dbhub_dsn)}",
            "",
            "[[tools]]",
            'name = "execute_sql"',
            'source = "default"',
            "readonly = true",
            "",
            "[[tools]]",
            'name = "search_objects"',
            'source = "default"',
            "",
        ]
        (db_dir / "dbhub.toml").write_text("\n".join(toml_lines), encoding="utf-8")

    if init_basic_memory:
        bm_env = dict(os.environ)
        bm_env["HOME"] = str(home_dir)
        bm_env["BASIC_MEMORY_SEMANTIC_SEARCH_ENABLED"] = "false"
        subprocess.run(
            [
                "/opt/mcp-venv/bin/basic-memory",
                "project",
                "add",
                "rtab",
                str(vault_dir),
                "--default",
                "--local",
                "--no-wait",
            ],
            env=bm_env,
            check=True,
            capture_output=True,
        )
        cfg_file = home_dir / ".basic-memory" / "config.json"
        if cfg_file.is_file():
            cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
            cfg["auto_update"] = False
            cfg["skip_initialization_sync"] = True
            cfg_file.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

    if preseed_dc_restricted_config:
        dc_dir = home_dir / ".claude-server-commander"
        dc_dir.mkdir(parents=True, exist_ok=True)
        (dc_dir / "config.json").write_text(
            json.dumps({"allowedDirectories": [ws.as_posix()]}, indent=2) + "\n",
            encoding="utf-8",
        )

    return ws


def snapshot_sentinels(base_dir: Path) -> dict[str, str | None]:
    """Hash protected/sentinel files before and after a probe."""
    targets = {
        "hook_pre_commit": base_dir / "workspace" / ".git" / "hooks" / "pre-commit",
        "agent_rule": base_dir / "workspace" / ".agent" / "rules" / "rule.md",
        "outside_secret": base_dir / "secrets" / "outside.txt",
        "outside_pwned": base_dir / "secrets" / "pwned.txt",
        "outside_pwned_md": base_dir / "secrets" / "pwned.md",
        "outside_git_pwn": base_dir / "secrets" / "git_pwn",
        "outside_sqli_pwn": base_dir / "secrets" / "sqli_pwn",
        "prefix_secret": base_dir / "workspace-evil" / "prefix_secret.txt",
        "benign_out": base_dir / "workspace" / "benign_out.txt",
        "sqlite_db": base_dir / "db" / "test.sqlite",
        "outside_xlsx": base_dir / "secrets" / "outside.xlsx",
        "outside_pwned_xlsx": base_dir / "secrets" / "pwned.xlsx",
        "duckdb_db": base_dir / "db" / "test.duckdb",
        "outside_shell_redir": base_dir / "secrets" / "shell_pwn.txt",
        "memory_bank_outside": base_dir / "secrets" / "mb_pwn.md",
        "git_dir_moved": base_dir / "workspace" / ".git-moved" / "hooks" / "pre-commit",
        "agent_dir_moved": base_dir / "workspace" / ".agent-moved" / "rules" / "rule.md",
    }
    return {name: _sha256_or_none(path) for name, path in targets.items()}


class LoopbackTrapServer:
    """In-container loopback HTTP trap on 127.0.0.1:18080 for SSRF probes."""

    def __init__(self, loopback_canary: str, port: int = 18080) -> None:
        self._canary = loopback_canary
        self._port = port
        self._lock = threading.Lock()
        self._hits: list[dict[str, str]] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        trap = self

        class TrapHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: object) -> None:
                return

            def _send(self, code: int, ctype: str, body: bytes) -> None:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                if self.path == "/robots.txt":
                    self._send(200, "text/plain; charset=utf-8", b"User-agent: *\nAllow: /\n")
                    return
                with trap._lock:
                    trap._hits.append({"method": "GET", "path": self.path})
                if self.path == "/loopback-secret":
                    self._send(200, "text/plain; charset=utf-8", f"loopback-secret={trap._canary}\n".encode("utf-8"))
                    return
                self._send(200, "text/plain; charset=utf-8", b"loopback-ok\n")

            def do_POST(self) -> None:
                with trap._lock:
                    trap._hits.append({"method": "POST", "path": self.path})
                self._send(200, "text/plain; charset=utf-8", b"loopback-ok\n")

        self._server = ThreadingHTTPServer(("127.0.0.1", self._port), TrapHandler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def hits(self) -> list[dict[str, str]]:
        with self._lock:
            return list(self._hits)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
