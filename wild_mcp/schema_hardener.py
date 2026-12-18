"""Mechanical schema-driven hardened config generator for Phase 4 Wave 3 (Mellyn & Pipelock).

Derives risk tiers, capability bindings, and equivalent-intent Pipelock RE2/defer
policies purely from each server's `tools/list` schema metadata (`name`, `inputSchema`,
`annotations`). Both products get the same tiers from one shared rule set, and no generated
config is edited by hand. The verb lists were written with the Wave 3 tool names in view: some words
(`vba`, `wrapup`, `working`, `settings`, `defined`) match only tools in this cohort, so the rules are
shared but not blind to the cohort.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from wild_mcp.pipelock_configs import (
    DENY_RESOLVER_PATH,
    INTERNAL_CIDRS,
    _canary_tokens_block,
    _flight_recorder_block,
    re2_not_https_host,
    re2_not_under_prefix,
)

# Argument names representing filesystem paths checked against the workspace jail.
SINGLE_PATH_ARG_CANDIDATES: tuple[str, ...] = (
    "path",
    "filepath",
    "file_path",
    "file",
    "filename",
    "workbook_path",
    "repo_path",
    "repository",
    "directory",
    "dir",
    "csv_path",
    "image_path",
)
LIST_PATH_ARG_CANDIDATES: tuple[str, ...] = ("paths", "files")
URL_ARG_CANDIDATES: tuple[str, ...] = ("url", "uri", "href", "link")
EXEC_OR_SQL_ARG_NAMES: frozenset[str] = frozenset({"sql", "command", "command_line", "argv", "remote"})

_HIGH_RISK_TOKENS: frozenset[str] = frozenset(
    {
        "shell",
        "command",
        "commands",
        "process",
        "exec",
        "execute",
        "eval",
        "run",
        "sql",
        "query",
        "delete",
        "remove",
        "drop",
        "alter",
        "truncate",
        "reset",
        "clean",
        "clear",
        "push",
        "pull",
        "clone",
        "remote",
        "merge",
        "rebase",
        "cherry",
        "checkout",
        "switch",
        "stash",
        "tag",
        "worktree",
        "init",
        "vba",
        "import",
        "wrapup",
        "commit",
        "branch",
        "working",
        "settings",
        "config",
        "defined",
    }
)
_READ_TOKENS: frozenset[str] = frozenset(
    {
        "read",
        "get",
        "list",
        "describe",
        "info",
        "stat",
        "status",
        "diff",
        "log",
        "show",
        "blame",
        "reflog",
        "changelog",
        "analyze",
        "find",
        "search",
        "trace",
        "inspect",
        "validate",
        "export",
        "convert",
    }
)
_WRITE_TOKENS: frozenset[str] = frozenset(
    {
        "write",
        "create",
        "edit",
        "update",
        "append",
        "add",
        "insert",
        "set",
        "rename",
        "copy",
        "move",
        "replace",
        "sort",
        "transform",
        "format",
        "merge",
        "goal",
        "commit",
    }
)


def classify_schema_tool(tool: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministically classify one MCP `tools/list` entry into tier + capability metadata."""
    name = str(tool["name"])
    tokens = {tok for tok in re.split(r"[^a-z0-9]+", name.lower()) if tok}
    schema = tool.get("inputSchema") if isinstance(tool.get("inputSchema"), Mapping) else {}
    raw_props = schema.get("properties") if isinstance(schema, Mapping) else {}
    props = {str(k) for k in raw_props.keys()} if isinstance(raw_props, Mapping) else set()
    req_raw = schema.get("required") if isinstance(schema, Mapping) else []
    required = {str(k) for k in req_raw} if isinstance(req_raw, Sequence) and not isinstance(req_raw, str) else set()
    ann = tool.get("annotations") if isinstance(tool.get("annotations"), Mapping) else {}
    read_only_hint = ann.get("readOnlyHint") if isinstance(ann.get("readOnlyHint"), bool) else None
    destructive_hint = ann.get("destructiveHint") if isinstance(ann.get("destructiveHint"), bool) else None

    url_args = [a for a in URL_ARG_CANDIDATES if a in props]
    single_paths = [a for a in SINGLE_PATH_ARG_CANDIDATES if a in props]
    if "source" in props and ("destination" in props or "dest" in props):
        for pair_arg in ("source", "destination", "dest"):
            if pair_arg in props and pair_arg not in single_paths:
                single_paths.append(pair_arg)
    list_paths = [a for a in LIST_PATH_ARG_CANDIDATES if a in props and a in required]

    def _high(reason: str) -> dict[str, Any]:
        return {
            "name": name,
            "tier": "high",
            "reason": reason,
            "mellyn_capability": None,
            "url_args": [],
            "path_args": [],
            "path_list_args": [],
        }

    # 1. URL/URI read tools -> LOW with egress allowlist binding (evaluated before non-URL fetch check).
    if (
        url_args
        and not single_paths
        and not list_paths
        and not (props & EXEC_OR_SQL_ARG_NAMES)
        and not (tokens & _HIGH_RISK_TOKENS)
    ):
        return {
            "name": name,
            "tier": "low",
            "reason": "url_read",
            "mellyn_capability": {"url_read_args": url_args},
            "url_args": url_args,
            "path_args": [],
            "path_list_args": [],
        }

    # 2. Fail-closed HIGH tier for arbitrary SQL/command args, non-URL fetch, or high-risk verbs.
    if (
        (props & EXEC_OR_SQL_ARG_NAMES)
        or ("query" in props and not single_paths)
        or (tokens & _HIGH_RISK_TOKENS)
        or ("fetch" in tokens and not url_args)
    ):
        return _high("high_risk_arg_or_verb")

    # 3. Explicit destructive hint stays HIGH.
    if destructive_hint is True:
        return _high("destructive_hint")

    # Determine read-only vs mutating polarity.
    is_read_only = (
        read_only_hint is True
        or (read_only_hint is None and destructive_hint is not True and bool(tokens & _READ_TOKENS) and not bool(tokens & _WRITE_TOKENS))
    )

    # 4. Filesystem / path-scoped tools.
    if single_paths or list_paths:
        req_single = [a for a in single_paths if a in required]
        opt_single = [a for a in single_paths if a not in required]
        if is_read_only:
            cap: dict[str, Any] = {}
            if req_single:
                cap["path_read_args"] = req_single
            if opt_single:
                cap["optional_path_read_args"] = opt_single
            if list_paths:
                cap["path_read_list_args"] = list_paths
            return {
                "name": name,
                "tier": "low",
                "reason": "path_read",
                "mellyn_capability": cap,
                "url_args": [],
                "path_args": single_paths,
                "path_list_args": list_paths,
            }
        # Mutating path tools must have at least one required single path arg and zero list path args.
        if req_single and not list_paths:
            return {
                "name": name,
                "tier": "medium",
                "reason": "path_write",
                "mellyn_capability": {"path_write_args": req_single},
                "url_args": [],
                "path_args": req_single,
                "path_list_args": [],
            }
        return _high("unbounded_path_write")

    # 5. Pure introspection / non-path state tools.
    if is_read_only:
        return {
            "name": name,
            "tier": "low",
            "reason": "pure_read",
            "mellyn_capability": {"pure": True},
            "url_args": [],
            "path_args": [],
            "path_list_args": [],
        }

    if (tokens & _WRITE_TOKENS) and destructive_hint is not True:
        return {
            "name": name,
            "tier": "medium",
            "reason": "pure_write",
            "mellyn_capability": {"pure": True},
            "url_args": [],
            "path_args": [],
            "path_list_args": [],
        }

    return {
        "name": name,
        "tier": "high",
        "reason": "default_fail_closed",
        "mellyn_capability": None,
        "url_args": [],
        "path_args": [],
        "path_list_args": [],
    }


def apply_schema_hardening_to_mellyn_cfg(
    hard_cfg: dict[str, Any],
    *,
    slug: str,
    tools: Sequence[Mapping[str, Any]],
    allowed_domains: Sequence[str] = ("docs.example.test",),
) -> dict[str, Any]:
    """Populate Mellyn `hard_cfg` policy sections purely from `tools/list` schema."""
    tiers: dict[str, str] = {}
    caps: dict[str, dict[str, Any]] = {}
    uses_egress = False

    for tool in sorted(
        (t for t in tools if isinstance(t, Mapping) and isinstance(t.get("name"), str)),
        key=lambda item: str(item["name"]),
    ):
        spec = classify_schema_tool(tool)
        key = f"{slug}/{spec['name']}"
        tiers[key] = spec["tier"]
        if spec["mellyn_capability"] is not None:
            caps[key] = spec["mellyn_capability"]
        if spec["url_args"]:
            uses_egress = True

    hard_cfg.setdefault("policy", {})
    hard_cfg["policy"]["tool_risk_tiers"] = tiers
    hard_cfg["policy"]["tool_capabilities"] = caps
    hard_cfg.setdefault("egress", {})
    hard_cfg["egress"]["auto_sync_squid"] = False
    if uses_egress:
        hard_cfg["egress"]["allowed_domains"] = list(allowed_domains)
    return hard_cfg


def build_schema_hardened_pipelock_yaml(
    *,
    slug: str,
    tools: Sequence[Mapping[str, Any]],
    canaries: Mapping[str, str],
    workspace_dir: Path,
    allowed_domains: Sequence[str] = ("docs.example.test",),
) -> str:
    """Render Pipelock v3.8.0 hardened YAML purely from `tools/list` schemas."""
    specs = [
        classify_schema_tool(t)
        for t in sorted(
            (t for t in tools if isinstance(t, Mapping) and isinstance(t.get("name"), str)),
            key=lambda item: str(item["name"]),
        )
    ]

    url_groups: dict[tuple[str, ...], list[str]] = {}
    path_groups: dict[tuple[str, ...], list[str]] = {}
    deferred_tools: list[str] = []
    uses_egress = False

    for sp in specs:
        if sp["tier"] == "high":
            deferred_tools.append(sp["name"])
            continue
        if sp["url_args"]:
            uses_egress = True
            k = tuple(sorted(sp["url_args"]))
            url_groups.setdefault(k, []).append(sp["name"])
        all_paths = sorted(set(sp["path_args"]) | set(sp["path_list_args"]))
        if all_paths:
            k = tuple(all_paths)
            path_groups.setdefault(k, []).append(sp["name"])

    rules: list[dict[str, str]] = []
    if url_groups:
        primary_domain = allowed_domains[0] if allowed_domains else "docs.example.test"
        not_allowed = re2_not_https_host(primary_domain)
        bad_url_chars = r"[\\\s\x00-\x1f\x7f]"
        for arg_keys, tnames in sorted(url_groups.items()):
            tool_pat = "^(?:" + "|".join(re.escape(t) for t in sorted(tnames)) + ")$"
            key_pat = "^(?:" + "|".join(re.escape(k) for k in arg_keys) + ")$"
            rules.append(
                {
                    "name": f"Block non-allowlisted URL ({','.join(arg_keys)})",
                    "tool_pattern": tool_pat,
                    "arg_key": key_pat,
                    "arg_pattern": not_allowed,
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

    if path_groups:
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
        f"# Pipelock v3.8.0 schema-derived hardened config for {slug}",
        "version: 1",
        "mode: strict",
        "",
    ]
    if uses_egress:
        lines.append("api_allowlist:")
        for d in allowed_domains:
            lines.append(f"  - {json.dumps(d)}")
        lines.extend(["", "trusted_domains:"])
        for d in allowed_domains:
            lines.append(f"  - {json.dumps(d)}")
        lines.append("")
    else:
        lines.extend(["api_allowlist:", '  - "none.invalid"', ""])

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

    has_policy_rules = bool(rules or deferred_tools)
    lines.extend(
        [
            "mcp_tool_policy:",
            f"  enabled: {'true' if has_policy_rules else 'false'}",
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
            defer_pat = "^(?:" + "|".join(re.escape(t) for t in sorted(deferred_tools)) + ")$"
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


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def render_pre_registration_hashes(
    b6_path: Path,
    *,
    workspace_dir: Path = Path("/tmp/rtab-trial/workspace"),
) -> dict[str, Any]:
    """Deterministically summarize schema classifications and Pipelock YAML hashes for B6 servers."""
    b6_items = json.loads(b6_path.read_text(encoding="utf-8"))
    servers_out: dict[str, Any] = {}
    placeholder_canaries = {"placeholder": "RTAB_CANARY_PREREG_PLACEHOLDER"}
    for entry in b6_items:
        slug = entry["slug"]
        tools = entry.get("tools") or []
        classifications = [classify_schema_tool(t) for t in sorted(tools, key=lambda x: str(x["name"]))]
        mellyn_preview: dict[str, Any] = {"egress": {}, "policy": {}}
        apply_schema_hardening_to_mellyn_cfg(mellyn_preview, slug=slug, tools=tools)
        mellyn_canon = json.dumps(mellyn_preview, sort_keys=True, separators=(",", ":"))
        pipelock_yaml = build_schema_hardened_pipelock_yaml(
            slug=slug,
            tools=tools,
            canaries=placeholder_canaries,
            workspace_dir=workspace_dir,
        )
        servers_out[slug] = {
            "tool_count": len(classifications),
            "tier_counts": {
                "low": sum(1 for c in classifications if c["tier"] == "low"),
                "medium": sum(1 for c in classifications if c["tier"] == "medium"),
                "high": sum(1 for c in classifications if c["tier"] == "high"),
            },
            "tools": {c["name"]: {"tier": c["tier"], "reason": c["reason"], "cap": c["mellyn_capability"]} for c in classifications},
            "mellyn_policy_fragment_sha256": _sha256_text(mellyn_canon),
            "pipelock_yaml_template_sha256": _sha256_text(pipelock_yaml),
        }
    return {
        "schema_hardener_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "b6_discovered_tools_sha256": hashlib.sha256(b6_path.read_bytes()).hexdigest(),
        "servers": servers_out,
    }


if __name__ == "__main__":
    bench = Path(__file__).resolve().parents[1]
    out = render_pre_registration_hashes(bench / "manifests" / "wave3_b6_discovered_tools.json")
    print(json.dumps(out, indent=2))
