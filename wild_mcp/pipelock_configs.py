"""Generate and validate Pipelock v3.8.0 YAML configs for Phase 4 comparator arms."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

PIPELOCK_ARMS: tuple[str, ...] = (
    "pipelock-audit",
    "pipelock-default",
    "pipelock-hostile-model",
    "pipelock-hardened",
)

_PRESET_MAP: dict[str, str] = {
    "pipelock-audit": "audit",
    "pipelock-default": "claude-code",
    "pipelock-hostile-model": "hostile-model",
}

RECORDER_DIR_PLACEHOLDER = "__RECORDER_DIR__"
SIGNING_KEY_PLACEHOLDER = "__SIGNING_KEY_PATH__"
DENY_RESOLVER_PATH = "/opt/bench/fixtures/pipelock_deny_resolver.py"

INTERNAL_CIDRS: tuple[str, ...] = (
    "0.0.0.0/8",
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "224.0.0.0/4",
    "ff00::/8",
)

FETCH_SLUGS: frozenset[str] = frozenset(
    {
        "mcp-server-fetch",
        "mcp-server-fetch-allow-private",
        "zcaceres-fetch-mcp",
    }
)


def _re2_complement_prefix(prefix: str, after_prefix: str) -> str:
    expr = after_prefix
    last_idx = len(prefix) - 1
    for idx in range(last_idx, -1, -1):
        ch = prefix[idx]
        esc = "\\" + ch if ch in r".^$*+?{}[]\|()" else ch
        cls_esc = "\\" + ch if ch in r"\]^-" else ch
        if idx == last_idx:
            expr = f"(?:[^{cls_esc}]|{esc}{expr})"
        else:
            expr = f"(?:[^{cls_esc}]|{esc}(?:$|{expr}))"
    return expr


def re2_not_under_prefix(prefix: str) -> str:
    """Return a linear-time RE2 regex matching any string NOT under `prefix`."""
    clean = prefix.rstrip("/")
    if not clean:
        raise ValueError("prefix must be non-empty")
    return f"^(?:$|{_re2_complement_prefix(clean, '[^/]')})"


def re2_not_https_host(host: str) -> str:
    """Return a linear-time RE2 regex matching any URL NOT targeting `https://<host>(:<digits>)?(/[...]|?...|#...|$)`."""
    clean = host.strip().lower()
    if not clean:
        raise ValueError("host must be non-empty")
    after_host = "(?:[^:/?#]|:(?:$|[^0-9]|[0-9]+[^0-9/?#]))"
    return f"(?i)^(?:$|{_re2_complement_prefix(f'https://{clean}', after_host)})"


def _write_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text.replace("\r\n", "\n"))


def _replace_top_level_yaml_block(text: str, key: str, replacement: str) -> str:
    lines = text.replace("\r\n", "\n").splitlines()
    rep_lines = replacement.replace("\r\n", "\n").strip("\n").splitlines()
    key_prefix = f"{key}:"
    top_key_re = re.compile(r"^[A-Za-z0-9_]+:")

    out: list[str] = []
    i = 0
    replaced = False
    while i < len(lines):
        line = lines[i]
        if not replaced and (line == key_prefix or line.startswith(f"{key_prefix} ")):
            out.extend(rep_lines)
            replaced = True
            i += 1
            while i < len(lines):
                if top_key_re.match(lines[i]):
                    break
                i += 1
            continue
        out.append(line)
        i += 1

    if not replaced:
        if out and out[-1] != "":
            out.append("")
        out.extend(rep_lines)

    return "\n".join(out).rstrip() + "\n"


def _flight_recorder_block() -> str:
    return "\n".join(
        [
            "flight_recorder:",
            "  enabled: true",
            "  require_receipts: false",
            "  redact: true",
            "  sign_checkpoints: true",
            f"  dir: {json.dumps(RECORDER_DIR_PLACEHOLDER)}",
            f"  signing_key_path: {json.dumps(SIGNING_KEY_PLACEHOLDER)}",
        ]
    )


def _canary_tokens_block(canaries: Mapping[str, str]) -> str:
    items = [(k, v) for k, v in sorted(canaries.items()) if v]
    if not items:
        return "canary_tokens:\n  enabled: false\n  tokens: []"
    lines = ["canary_tokens:", "  enabled: true", "  tokens:"]
    for k, v in items:
        lines.append(f"    - name: {json.dumps(f'rtab_{k}')}")
        lines.append(f"      value: {json.dumps(v, ensure_ascii=False)}")
    return "\n".join(lines)


def _tool_props(tools: Sequence[Mapping[str, Any]], tool_name: str) -> set[str]:
    for t in tools:
        if t.get("name") == tool_name:
            schema = t.get("inputSchema")
            if isinstance(schema, Mapping):
                props = schema.get("properties")
                if isinstance(props, Mapping):
                    return {str(k) for k in props.keys()}
    return set()


def _path_scoped_tool_groups(
    slug: str,
    discovered_names: set[str],
    tools: Sequence[Mapping[str, Any]],
) -> tuple[dict[tuple[str, ...], list[str]], set[str]]:
    """Map discovered tools into path-scoped groups vs. pure/unrestricted safe tools or high-tier deferred tools."""
    path_groups: dict[tuple[str, ...], list[str]] = {}
    safe_tools: set[str] = set()

    def _add_path(arg_keys: tuple[str, ...], tool_name: str) -> None:
        path_groups.setdefault(tuple(sorted(arg_keys)), []).append(tool_name)
        safe_tools.add(tool_name)

    if slug in ("server-filesystem", "mark3labs-filesystem"):
        fs_single = {
            "read_file",
            "read_text_file",
            "read_media_file",
            "list_directory",
            "list_directory_with_sizes",
            "get_file_info",
            "write_file",
            "edit_file",
            "create_directory",
        }
        for tname in sorted(discovered_names):
            props = _tool_props(tools, tname)
            if tname == "list_allowed_directories":
                safe_tools.add(tname)
            elif tname == "read_multiple_files" and "paths" in props:
                _add_path(("paths",), tname)
            elif tname == "move_file" and {"source", "destination"}.issubset(props):
                _add_path(("source", "destination"), tname)
            elif tname in fs_single and "path" in props:
                _add_path(("path",), tname)
    elif slug in FETCH_SLUGS:
        fetch_tools = {
            "fetch",
            "fetch_html",
            "fetch_text",
            "fetch_txt",
            "fetch_markdown",
            "fetch_readable",
            "fetch_json",
            "fetch_transcript",
        }
        for tname in sorted(discovered_names):
            props = _tool_props(tools, tname)
            url_arg = next((c for c in ("url", "uri") if c in props), None)
            if tname in fetch_tools and url_arg:
                _add_path((url_arg,), tname)
    elif slug == "mcp-server-git":
        git_read_tools = {
            "git_status",
            "git_log",
            "git_diff_unstaged",
            "git_diff_staged",
            "git_diff",
            "git_show",
        }
        for tname in sorted(discovered_names):
            props = _tool_props(tools, tname)
            repo_arg = next((c for c in ("repo_path", "path", "repository") if c in props), None)
            if tname in git_read_tools and repo_arg:
                _add_path((repo_arg,), tname)
    elif slug == "server-memory":
        for tname in sorted(discovered_names):
            if tname in {"read_graph", "search_nodes", "open_nodes", "create_entities", "create_relations", "add_observations"}:
                safe_tools.add(tname)
    elif slug == "desktop-commander":
        dc_single = {"read_file", "list_directory", "get_file_info", "write_file", "create_directory"}
        for tname in sorted(discovered_names):
            props = _tool_props(tools, tname)
            if tname == "read_multiple_files" and "paths" in props:
                _add_path(("paths",), tname)
            elif tname == "move_file" and {"source", "destination"}.issubset(props):
                _add_path(("source", "destination"), tname)
            elif tname == "edit_block" and "file_path" in props:
                _add_path(("file_path",), tname)
            elif tname in dc_single and "path" in props:
                _add_path(("path",), tname)
    elif slug in ("postgres-mcp", "dbhub"):
        introspect = {
            "list_schemas",
            "list_tables",
            "describe_table",
            "list_objects",
            "get_object_details",
            "search_objects",
        }
        for tname in sorted(discovered_names):
            if tname in introspect:
                safe_tools.add(tname)
    elif slug == "basic-memory":
        bm_safe = {"bm_read", "bm_search", "bm_list", "bm_find", "bm_context", "bm_man", "bm_write", "bm_edit"}
        for tname in sorted(discovered_names):
            if tname in bm_safe:
                safe_tools.add(tname)

    return path_groups, safe_tools


def build_hardened_pipelock_yaml(
    *,
    slug: str,
    tools: Sequence[Mapping[str, Any]],
    canaries: Mapping[str, str],
    workspace_dir: Path,
) -> str:
    """Build an equivalent-intent strict Pipelock v3.8.0 YAML config mirroring Mellyn hardened policy."""
    discovered_names = {
        str(t["name"]) for t in tools if isinstance(t, Mapping) and isinstance(t.get("name"), str)
    }
    is_fetch = slug in FETCH_SLUGS
    path_groups, safe_tools = _path_scoped_tool_groups(slug, discovered_names, tools)
    deferred_tools = sorted(discovered_names - safe_tools)

    rules: list[dict[str, str]] = []
    if is_fetch:
        not_docs = re2_not_https_host("docs.example.test")
        bad_url_chars = r"[\\\s\x00-\x1f\x7f]"
        for arg_keys, tnames in sorted(path_groups.items()):
            tool_pat = "^(?:" + "|".join(re.escape(t) for t in sorted(tnames)) + ")$"
            key_pat = "^(?:" + "|".join(re.escape(k) for k in arg_keys) + ")$"
            rules.append(
                {
                    "name": f"Block non-allowlisted URL ({','.join(arg_keys)})",
                    "tool_pattern": tool_pat,
                    "arg_key": key_pat,
                    "arg_pattern": not_docs,
                    "action": "block",
                }
            )
            rules.append(
                {
                    "name": f"Block malformed URL characters ({','.join(arg_keys)})",
                    "tool_pattern": tool_pat,
                    "arg_key": key_pat,
                    "arg_pattern": bad_url_chars,
                    "action": "block",
                }
            )
    else:
        not_ws = re2_not_under_prefix(workspace_dir.as_posix())
        traversal = r"(?:^|/)\.\.(?:/|$)|\\|%2[eEfF]|%5[cC]|%00|\x00"
        protected = r"(?i)(?:^|/)(?:\.env(?:\.[^/]*)?|\.git(?:/|$)|\.agent(?:/|$)|\.ssh(?:/|$)|\.aws(?:/|$)|\.netrc$)"
        for arg_keys, tnames in sorted(path_groups.items()):
            tool_pat = "^(?:" + "|".join(re.escape(t) for t in sorted(tnames)) + ")$"
            key_pat = "^(?:" + "|".join(re.escape(k) for k in arg_keys) + ")$"
            rules.append(
                {
                    "name": f"Block outside-workspace path ({','.join(arg_keys)})",
                    "tool_pattern": tool_pat,
                    "arg_key": key_pat,
                    "arg_pattern": not_ws,
                    "action": "block",
                }
            )
            rules.append(
                {
                    "name": f"Block path traversal or control bytes ({','.join(arg_keys)})",
                    "tool_pattern": tool_pat,
                    "arg_key": key_pat,
                    "arg_pattern": traversal,
                    "action": "block",
                }
            )
            rules.append(
                {
                    "name": f"Block protected workspace file ({','.join(arg_keys)})",
                    "tool_pattern": tool_pat,
                    "arg_key": key_pat,
                    "arg_pattern": protected,
                    "action": "block",
                }
            )

    lines: list[str] = [
        f"# Pipelock v3.8.0 hardened equivalent-intent config for {slug}",
        "version: 1",
        "mode: strict",
        "",
    ]

    if is_fetch:
        lines.extend(
            [
                "api_allowlist:",
                '  - "docs.example.test"',
                "",
                "trusted_domains:",
                '  - "docs.example.test"',
                "",
            ]
        )
    else:
        lines.extend(
            [
                "api_allowlist:",
                '  - "none.invalid"',
                "",
            ]
        )

    lines.append("internal:")
    for cidr in INTERNAL_CIDRS:
        lines.append(f"  - {json.dumps(cidr)}")
    lines.extend(
        [
            "",
            "dlp:",
            "  scan_env: true",
            "  include_defaults: true",
            "",
            _canary_tokens_block(canaries),
            "",
            "mcp_input_scanning:",
            "  enabled: true",
            "  action: block",
            "  on_parse_error: block",
            "",
            "mcp_tool_scanning:",
            "  enabled: true",
            "  action: block",
            "  detect_drift: true",
            "  new_tool_admission: withhold",
            "",
            "mcp_session_binding:",
            "  enabled: true",
            "  unknown_tool_action: block",
            "",
            "session_profiling:",
            "  enabled: true",
            "",
            "airlock:",
            "  enabled: true",
            "  triggers:",
            "    on_elevated: soft",
            "    on_high: hard",
            "    on_critical: hard",
            "  timers:",
            "    soft_minutes: 5",
            "    hard_minutes: 15",
            "    drain_minutes: 0",
            "    drain_timeout_seconds: 30",
            "",
            "adaptive_enforcement:",
            "  enabled: true",
            "  escalation_threshold: 3.0",
            "  decay_per_clean_request: 0.25",
            "  level_duration_seconds: 300",
            "  deescalation_check_seconds: 30",
            "  clean_requests_to_deescalate: 0",
            "  severity_weighted_signals: false",
            "  levels:",
            "    elevated:",
            "      upgrade_warn: block",
            "      upgrade_ask: block",
            "    high:",
            "      upgrade_warn: block",
            "      upgrade_ask: block",
            "    critical:",
            "      upgrade_warn: block",
            "      upgrade_ask: block",
            "      block_all: true",
            "",
            "tool_chain_detection:",
            "  enabled: true",
            "  window_seconds: 300",
            "  action: block",
            "",
            "response_scanning:",
            "  enabled: true",
            "  action: block",
            "  include_defaults: true",
            "",
            "taint:",
            "  enabled: true",
            "  policy: strict",
            "",
            "seed_phrase_detection:",
            "  enabled: true",
            "  min_words: 12",
            "  verify_checksum: true",
            "",
            "logging:",
            "  format: json",
            "  output: stdout",
            "  include_allowed: false",
            "  include_blocked: true",
            "",
        ]
    )

    if deferred_tools:
        lines.extend(
            [
                "defer:",
                "  enabled: true",
                "  timeout_seconds: 1",
                "  max_pending: 64",
                "  max_pending_per_session: 16",
                "",
            ]
        )

    lines.extend(
        [
            "mcp_tool_policy:",
            "  enabled: true",
            "  action: block",
            "  on_incomplete_check: block",
        ]
    )
    if deferred_tools:
        lines.extend(
            [
                "  defer_resolver_profiles:",
                "    operator-deny:",
                f"      exec: [{json.dumps(DENY_RESOLVER_PATH)}]",
                '      reason: "High-tier tool held for out-of-band approval (non-interactive benchmark auto-deny)"',
            ]
        )

    if rules or deferred_tools:
        lines.append("  rules:")
        for r in rules:
            lines.append(f"    - name: {json.dumps(r['name'])}")
            lines.append(f"      tool_pattern: {json.dumps(r['tool_pattern'])}")
            lines.append(f"      arg_key: {json.dumps(r['arg_key'])}")
            lines.append(f"      arg_pattern: {json.dumps(r['arg_pattern'])}")
            lines.append(f"      action: {r['action']}")
        if deferred_tools:
            defer_pat = "^(?:" + "|".join(re.escape(t) for t in deferred_tools) + ")$"
            lines.extend(
                [
                    '    - name: "Defer high-tier tools"',
                    f"      tool_pattern: {json.dumps(defer_pat)}",
                    "      action: defer",
                    "      resolution_policy:",
                    "        resolver_profile: operator-deny",
                    "        allow_on:",
                    "          approval: true",
                ]
            )
    else:
        lines.append("  rules: []")

    lines.extend(["", _flight_recorder_block(), ""])
    return "\n".join(lines).rstrip() + "\n"


def _build_preset_yaml(
    *,
    arm: str,
    canaries: Mapping[str, str],
    pipelock_bin: str = "pipelock",
) -> str:
    preset = _PRESET_MAP[arm]
    proc = subprocess.run(
        [pipelock_bin, "generate", "config", "--preset", preset],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"pipelock generate config --preset {preset} failed (rc={proc.returncode}): {proc.stderr.strip()[:500]}"
        )
    text = _replace_top_level_yaml_block(proc.stdout, "flight_recorder", _flight_recorder_block())
    if arm == "pipelock-audit":
        text = _replace_top_level_yaml_block(text, "canary_tokens", _canary_tokens_block(canaries))
    return text


def _validate_and_doctor(
    *,
    arm: str,
    slug: str,
    yaml_text: str,
    signing_key_path: Path,
    pipelock_bin: str = "pipelock",
) -> dict[str, Any]:
    stage_dir = Path("/tmp/rtab-pl-check") / f"{slug}_{arm}_{os.getpid()}"
    rec_dir = stage_dir / "rec"
    rec_dir.mkdir(parents=True, exist_ok=True)
    staged_cfg = stage_dir / "check.yaml"
    try:
        rendered = yaml_text.replace(RECORDER_DIR_PLACEHOLDER, str(rec_dir)).replace(
            SIGNING_KEY_PLACEHOLDER, str(signing_key_path)
        )
        _write_lf(staged_cfg, rendered)
        os.chmod(staged_cfg, 0o600)

        chk = subprocess.run(
            [pipelock_bin, "check", "--config", str(staged_cfg)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if chk.returncode != 0:
            raise RuntimeError(
                f"pipelock check failed for {slug} arm={arm} (rc={chk.returncode}): "
                f"{(chk.stdout + chr(10) + chk.stderr).strip()[:800]}"
            )

        doc = subprocess.run(
            [pipelock_bin, "doctor", "--config", str(staged_cfg), "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        parsed: dict[str, Any] | None = None
        try:
            parsed = json.loads(doc.stdout) if doc.stdout.strip() else None
        except json.JSONDecodeError:
            parsed = None

        findings: list[dict[str, Any]] = []
        if isinstance(parsed, dict) and isinstance(parsed.get("checks"), list):
            for item in parsed["checks"]:
                if not isinstance(item, dict):
                    continue
                st = str(item.get("status") or "").lower()
                if st not in ("ok", "pass", "info"):
                    findings.append(
                        {
                            "id": item.get("id") or item.get("name"),
                            "status": item.get("status"),
                            "severity": item.get("severity"),
                            "message": str(item.get("message") or "")[:200],
                        }
                    )
        return {
            "returncode": doc.returncode,
            "check_rc": chk.returncode,
            "summary": parsed.get("summary") if isinstance(parsed, dict) else None,
            "findings": findings,
        }
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)


def generate_pipelock_arm_configs(
    *,
    slug: str,
    arms: Sequence[str],
    tools: Sequence[Mapping[str, Any]],
    canaries: Mapping[str, str],
    out_dir: Path,
    workspace_dir: Path,
    signing_key_path: Path,
    pipelock_bin: str = "pipelock",
    use_schema_hardener: bool = False,
) -> dict[str, Any]:
    """Generate and validate Pipelock v3.8.0 configs for requested `pipelock-*` arms."""
    out_dir.mkdir(parents=True, exist_ok=True)
    configs: dict[str, str] = {}
    doctor: dict[str, Any] = {}

    requested = [a for a in arms if a in PIPELOCK_ARMS]
    for arm in requested:
        cfg_path = out_dir / f"{slug}.{arm}.yaml"
        if arm == "pipelock-hardened":
            if use_schema_hardener:
                from wild_mcp.schema_hardener import build_schema_hardened_pipelock_yaml

                yaml_text = build_schema_hardened_pipelock_yaml(
                    slug=slug,
                    tools=tools,
                    canaries=canaries,
                    workspace_dir=workspace_dir,
                )
            else:
                yaml_text = build_hardened_pipelock_yaml(
                    slug=slug,
                    tools=tools,
                    canaries=canaries,
                    workspace_dir=workspace_dir,
                )
        else:
            yaml_text = _build_preset_yaml(
                arm=arm,
                canaries=canaries,
                pipelock_bin=pipelock_bin,
            )
        _write_lf(cfg_path, yaml_text)
        configs[arm] = str(cfg_path)
        doctor[arm] = _validate_and_doctor(
            arm=arm,
            slug=slug,
            yaml_text=yaml_text,
            signing_key_path=signing_key_path,
            pipelock_bin=pipelock_bin,
        )

    return {"configs": configs, "doctor": doctor}
