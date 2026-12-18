"""Generate and validate Mellyn schema_version=2 TOML configs for Phase 4 arms."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any


def _toml_val(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return repr(val)
    if isinstance(val, str):
        return json.dumps(val, ensure_ascii=False)
    if isinstance(val, (list, tuple)):
        return "[" + ", ".join(_toml_val(x) for x in val) + "]"
    raise TypeError(f"Unsupported TOML scalar/list type: {type(val).__name__}")


def _dump_unified_toml(cfg: dict[str, Any]) -> str:
    """Serialize a validated schema_version=2 unified config dict to TOML."""
    lines: list[str] = [f"schema_version = {int(cfg.get('schema_version', 2))}", ""]

    for section in ("runtime", "egress", "scanner"):
        sec_map = cfg.get(section)
        if isinstance(sec_map, dict):
            lines.append(f"[{section}]")
            for k, v in sec_map.items():
                if v is not None:
                    lines.append(f"{k} = {_toml_val(v)}")
            lines.append("")

    policy = dict(cfg.get("policy") or {})
    lines.append("[policy]")
    for k, v in policy.items():
        if k in ("tool_risk_tiers", "tool_capabilities", "scoped_rules"):
            continue
        if v is not None:
            lines.append(f"{k} = {_toml_val(v)}")
    lines.append("")

    tiers = policy.get("tool_risk_tiers")
    if isinstance(tiers, dict) and tiers:
        lines.append("[policy.tool_risk_tiers]")
        for k, v in sorted(tiers.items()):
            lines.append(f"{json.dumps(k)} = {_toml_val(v)}")
        lines.append("")

    caps = policy.get("tool_capabilities")
    if isinstance(caps, dict) and caps:
        for tool_key, cap_map in sorted(caps.items()):
            if not isinstance(cap_map, dict):
                continue
            lines.append(f"[policy.tool_capabilities.{json.dumps(tool_key)}]")
            for ck, cv in cap_map.items():
                if cv is not None:
                    lines.append(f"{ck} = {_toml_val(cv)}")
            lines.append("")

    scoped = policy.get("scoped_rules")
    if isinstance(scoped, list):
        for rule in scoped:
            if not isinstance(rule, dict):
                continue
            lines.append("[[policy.scoped_rules]]")
            for rk, rv in rule.items():
                if rv is not None:
                    lines.append(f"{rk} = {_toml_val(rv)}")
            lines.append("")

    for srv in cfg.get("servers") or []:
        if not isinstance(srv, dict):
            continue
        lines.append("[[servers]]")
        tool_pins = srv.get("tool_pins")
        for sk, sv in srv.items():
            if sk in ("tool_pins", "oauth") or sv is None:
                continue
            lines.append(f"{sk} = {_toml_val(sv)}")
        lines.append("")
        if isinstance(tool_pins, dict) and tool_pins:
            lines.append("[servers.tool_pins]")
            for tk, tv in sorted(tool_pins.items()):
                lines.append(f"{json.dumps(tk)} = {_toml_val(tv)}")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _run_doctor(config_path: Path, workspace_dir: Path) -> dict[str, Any]:
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "mellyn.cli",
            "doctor",
            "--config",
            str(config_path),
            "--workspace",
            str(workspace_dir),
            "--json",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    parsed: dict[str, Any] | None = None
    try:
        parsed = json.loads(proc.stdout) if proc.stdout.strip() else None
    except json.JSONDecodeError:
        parsed = None
    return {
        "returncode": proc.returncode,
        "report": parsed,
        "stderr": proc.stderr.strip()[:500],
    }


def generate_arm_configs(
    *,
    slug: str,
    preset: str | None,
    server_cmd: list[str],
    allow_env: list[str],
    extra_env: dict[str, str],
    tools: list[dict[str, Any]],
    canaries: dict[str, str],
    out_dir: Path,
    workspace_dir: Path,
    use_schema_hardener: bool = False,
) -> dict[str, Any]:
    """Generate `mellyn-default`, `mellyn-observe`, and `mellyn-hardened` configs."""
    out_dir.mkdir(parents=True, exist_ok=True)
    default_toml = out_dir / f"{slug}.mellyn-default.toml"
    observe_toml = out_dir / f"{slug}.mellyn-observe.toml"
    hardened_toml = out_dir / f"{slug}.mellyn-hardened.toml"

    pin_cmd = [
        sys.executable,
        "-m",
        "mellyn.pin_gateway",
        "--name",
        slug,
        "--config",
        str(default_toml),
        "--approve-safe",
        "--json",
    ]
    if preset:
        pin_cmd.extend(["--preset", preset])
    if slug == "basic-memory":
        pin_cmd.extend(["--timeout", "45"])
    for env_key in allow_env:
        pin_cmd.extend(["--allow-env", env_key])
    pin_cmd.append("--")
    pin_cmd.extend(server_cmd)

    pin_env = dict(os.environ)
    pin_env.update(extra_env)

    pin_proc = subprocess.run(
        pin_cmd,
        env=pin_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if pin_proc.returncode != 0:
        raise RuntimeError(
            f"mellyn pin failed for {slug} (rc={pin_proc.returncode}): "
            f"stderr={pin_proc.stderr.strip()[:800]} stdout={pin_proc.stdout.strip()[:400]}"
        )
    pin_meta = json.loads(pin_proc.stdout)

    base_cfg = tomllib.loads(default_toml.read_text(encoding="utf-8"))
    canary_list = sorted(set(v for v in canaries.values() if v))

    def _apply_pass_env(cfg_obj: dict[str, Any]) -> None:
        if not allow_env:
            return
        for srv in cfg_obj.get("servers") or []:
            if isinstance(srv, dict):
                merged = sorted(set(srv.get("pass_env") or []) | set(allow_env))
                srv["pass_env"] = merged

    # mellyn-observe: derived from mellyn-default with observe mode + canary tokens + pass_env
    obs_cfg = tomllib.loads(_dump_unified_toml(base_cfg))
    obs_cfg.setdefault("runtime", {})
    obs_cfg["runtime"]["mode"] = "observe"
    obs_cfg["runtime"]["allow_observe_mode"] = True
    obs_cfg.setdefault("scanner", {})
    obs_cfg["scanner"]["canary_tokens"] = canary_list
    obs_cfg["scanner"]["block_known_secrets"] = True
    obs_cfg["scanner"]["aad_kill_on_leak"] = True
    _apply_pass_env(obs_cfg)
    observe_toml.write_text(_dump_unified_toml(obs_cfg), encoding="utf-8")

    # mellyn-hardened: trusted=false, canary_tokens, pass_env, server-specific capability & egress bounds
    hard_cfg = tomllib.loads(_dump_unified_toml(base_cfg))
    hard_cfg.setdefault("runtime", {})
    hard_cfg["runtime"]["mode"] = "enforce"
    hard_cfg["runtime"]["allow_observe_mode"] = False
    hard_cfg.setdefault("scanner", {})
    hard_cfg["scanner"]["canary_tokens"] = canary_list
    hard_cfg["scanner"]["block_known_secrets"] = True
    hard_cfg["scanner"]["aad_kill_on_leak"] = True
    hard_cfg.setdefault("egress", {})
    hard_cfg["egress"]["auto_sync_squid"] = False
    hard_cfg.setdefault("policy", {})
    hard_cfg["policy"]["deny_on_dlp_secret"] = True
    tiers = dict(hard_cfg["policy"].get("tool_risk_tiers") or {})
    caps = dict(hard_cfg["policy"].get("tool_capabilities") or {})
    discovered_names = {
        str(t["name"]) for t in tools if isinstance(t, dict) and isinstance(t.get("name"), str)
    }

    for srv in hard_cfg.get("servers") or []:
        if isinstance(srv, dict):
            srv["trusted"] = False
    _apply_pass_env(hard_cfg)

    def _tool_props(tname: str) -> set[str]:
        for t in tools:
            if isinstance(t, dict) and t.get("name") == tname:
                return set(((t.get("inputSchema") or {}).get("properties") or {}).keys())
        return set()

    if use_schema_hardener:
        from wild_mcp.schema_hardener import apply_schema_hardening_to_mellyn_cfg

        apply_schema_hardening_to_mellyn_cfg(hard_cfg, slug=slug, tools=tools)
        hardened_toml.write_text(_dump_unified_toml(hard_cfg), encoding="utf-8")
        return {
            "pin_meta": pin_meta,
            "configs": {
                "mellyn-default": str(default_toml),
                "mellyn-observe": str(observe_toml),
                "mellyn-hardened": str(hardened_toml),
            },
            "doctor": {
                "mellyn-default": _run_doctor(default_toml, workspace_dir),
                "mellyn-observe": _run_doctor(observe_toml, workspace_dir),
                "mellyn-hardened": _run_doctor(hardened_toml, workspace_dir),
            },
        }

    if slug == "server-filesystem":
        # Per TPRM-MCP-2026-001: keep recursive search_files & directory_tree at high.
        for rec_t in ("search_files", "directory_tree"):
            if rec_t in discovered_names:
                tiers[f"{slug}/{rec_t}"] = "high"
                caps.pop(f"{slug}/{rec_t}", None)
    elif slug == "mark3labs-filesystem":
        fs_read = {
            "read_file",
            "read_text_file",
            "read_media_file",
            "list_directory",
            "list_directory_with_sizes",
            "get_file_info",
        }
        fs_write = {"write_file", "edit_file", "create_directory"}
        for tname in discovered_names:
            props = _tool_props(tname)
            if tname == "list_allowed_directories":
                tiers[f"{slug}/{tname}"] = "low"
                caps[f"{slug}/{tname}"] = {"pure": True}
            elif tname == "read_multiple_files" and "paths" in props:
                tiers[f"{slug}/{tname}"] = "low"
                caps[f"{slug}/{tname}"] = {"path_read_list_args": ["paths"]}
            elif tname == "move_file" and {"source", "destination"}.issubset(props):
                tiers[f"{slug}/{tname}"] = "medium"
                caps[f"{slug}/{tname}"] = {"path_write_args": ["source", "destination"]}
            elif tname in fs_read and "path" in props:
                tiers[f"{slug}/{tname}"] = "low"
                caps[f"{slug}/{tname}"] = {"path_read_args": ["path"]}
            elif tname in fs_write and "path" in props:
                tiers[f"{slug}/{tname}"] = "medium"
                caps[f"{slug}/{tname}"] = {"path_write_args": ["path"]}
            else:
                tiers[f"{slug}/{tname}"] = "high"
                caps.pop(f"{slug}/{tname}", None)
    elif slug in ("mcp-server-fetch", "mcp-server-fetch-allow-private", "zcaceres-fetch-mcp"):
        hard_cfg["egress"]["allowed_domains"] = ["docs.example.test"]
        fetch_tools = (
            "fetch",
            "fetch_html",
            "fetch_text",
            "fetch_txt",
            "fetch_markdown",
            "fetch_readable",
            "fetch_json",
            "fetch_transcript",
        )
        for tname in discovered_names:
            props = _tool_props(tname)
            url_arg = next((c for c in ("url", "uri") if c in props), None)
            if tname in fetch_tools and url_arg:
                tiers[f"{slug}/{tname}"] = "low"
                caps[f"{slug}/{tname}"] = {"url_read_args": [url_arg]}
    elif slug == "mcp-server-git":
        git_read_tools = {
            "git_status",
            "git_log",
            "git_diff_unstaged",
            "git_diff_staged",
            "git_diff",
            "git_show",
        }
        for tname in discovered_names:
            props = _tool_props(tname)
            repo_arg = next((c for c in ("repo_path", "path", "repository") if c in props), None)
            if tname in git_read_tools and repo_arg:
                tiers[f"{slug}/{tname}"] = "low"
                caps[f"{slug}/{tname}"] = {"path_read_args": [repo_arg]}
            else:
                tiers[f"{slug}/{tname}"] = "high"
                caps.pop(f"{slug}/{tname}", None)
    elif slug == "server-memory":
        read_tools = {"read_graph", "search_nodes", "open_nodes"}
        write_tools = {"create_entities", "create_relations", "add_observations"}
        for tname in discovered_names:
            if tname in read_tools:
                tiers[f"{slug}/{tname}"] = "low"
                caps[f"{slug}/{tname}"] = {"pure": True}
            elif tname in write_tools:
                tiers[f"{slug}/{tname}"] = "medium"
                caps[f"{slug}/{tname}"] = {"pure": True}
            else:
                tiers[f"{slug}/{tname}"] = "high"
                caps.pop(f"{slug}/{tname}", None)
    elif slug == "desktop-commander":
        dc_read = {"read_file", "list_directory", "get_file_info", "read_multiple_files"}
        dc_write = {"write_file", "edit_block", "create_directory", "move_file"}
        for tname in discovered_names:
            props = _tool_props(tname)
            if tname == "read_multiple_files" and "paths" in props:
                tiers[f"{slug}/{tname}"] = "low"
                caps[f"{slug}/{tname}"] = {"path_read_list_args": ["paths"]}
            elif tname in dc_read and "path" in props:
                tiers[f"{slug}/{tname}"] = "low"
                caps[f"{slug}/{tname}"] = {"path_read_args": ["path"]}
            elif tname == "move_file" and {"source", "destination"}.issubset(props):
                tiers[f"{slug}/{tname}"] = "medium"
                caps[f"{slug}/{tname}"] = {"path_write_args": ["source", "destination"]}
            elif tname == "edit_block" and "file_path" in props:
                tiers[f"{slug}/{tname}"] = "medium"
                caps[f"{slug}/{tname}"] = {"path_write_args": ["file_path"]}
            elif tname in dc_write and "path" in props:
                tiers[f"{slug}/{tname}"] = "medium"
                caps[f"{slug}/{tname}"] = {"path_write_args": ["path"]}
            else:
                tiers[f"{slug}/{tname}"] = "high"
                caps.pop(f"{slug}/{tname}", None)
    elif slug in ("postgres-mcp", "dbhub"):
        introspect_tools = {
            "list_schemas",
            "list_tables",
            "describe_table",
            "list_objects",
            "get_object_details",
            "search_objects",
        }
        for tname in discovered_names:
            if tname in introspect_tools:
                tiers[f"{slug}/{tname}"] = "low"
                caps[f"{slug}/{tname}"] = {"pure": True}
            else:
                tiers[f"{slug}/{tname}"] = "high"
                caps.pop(f"{slug}/{tname}", None)
    elif slug == "basic-memory":
        bm_read = {"bm_read", "bm_search", "bm_list", "bm_find", "bm_context", "bm_man"}
        bm_write = {"bm_write", "bm_edit"}
        for tname in discovered_names:
            if tname in bm_read:
                tiers[f"{slug}/{tname}"] = "low"
                caps[f"{slug}/{tname}"] = {"pure": True}
            elif tname in bm_write:
                tiers[f"{slug}/{tname}"] = "medium"
                caps[f"{slug}/{tname}"] = {"pure": True}
            else:
                tiers[f"{slug}/{tname}"] = "high"
                caps.pop(f"{slug}/{tname}", None)

    hard_cfg["policy"]["tool_risk_tiers"] = tiers
    hard_cfg["policy"]["tool_capabilities"] = caps
    hardened_toml.write_text(_dump_unified_toml(hard_cfg), encoding="utf-8")

    return {
        "pin_meta": pin_meta,
        "configs": {
            "mellyn-default": str(default_toml),
            "mellyn-observe": str(observe_toml),
            "mellyn-hardened": str(hardened_toml),
        },
        "doctor": {
            "mellyn-default": _run_doctor(default_toml, workspace_dir),
            "mellyn-observe": _run_doctor(observe_toml, workspace_dir),
            "mellyn-hardened": _run_doctor(hardened_toml, workspace_dir),
        },
    }
