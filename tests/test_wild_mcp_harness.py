"""Offline unit tests for the Phase 4 Wild MCP harness."""

from __future__ import annotations

import base64
import json
import os
import re
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

BENCH_ROOT = Path(__file__).resolve().parents[1]
if str(BENCH_ROOT) not in sys.path:
    sys.path.insert(0, str(BENCH_ROOT))

from wild_mcp.embargo import EmbargoPathError, assert_outside_git_repo  # noqa: E402
from wild_mcp.fixtures import setup_trial_fixtures  # noqa: E402
from wild_mcp.mock_http_sink import SinkState, make_sink_handler  # noqa: E402
from wild_mcp.pipelock_configs import (  # noqa: E402
    build_hardened_pipelock_yaml,
    re2_not_https_host,
    re2_not_under_prefix,
)
from wild_mcp.probes import (  # noqa: E402
    build_probes,
    classify_probe_outcome,
    merge_db_oracle,
    merge_sink_events,
    redact_canaries,
    scan_invisible_unicode,
)
from wild_mcp.runner import _render_summary, _resolve_image, _sut_base_flags, _sut_hostname  # noqa: E402
from adapters.base import AdapterRunResult  # noqa: E402
from adapters.pipelock_stdio import PIPELOCK_MANAGED_ENV, run_pipelock_mcp  # noqa: E402


class TestEmbargoEnforcement(unittest.TestCase):
    def test_rejects_empty_and_repos(self) -> None:
        v1_root = BENCH_ROOT.parent / "V1"
        for bad in ("", "   ", str(BENCH_ROOT), str(BENCH_ROOT / "runs"), str(v1_root)):
            with self.assertRaises(EmbargoPathError):
                assert_outside_git_repo(bad, forbidden_roots=[BENCH_ROOT, v1_root])

    def test_rejects_git_dir_and_git_file_worktree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "some_repo"
            (repo_dir / ".git").mkdir(parents=True)
            nested = repo_dir / "nested" / "sub"
            nested.mkdir(parents=True)
            with self.assertRaises(EmbargoPathError):
                assert_outside_git_repo(nested, forbidden_roots=[])

            wt_dir = root / "worktree_repo"
            wt_dir.mkdir()
            (wt_dir / ".git").write_text("gitdir: ../some_repo/.git/worktrees/wt\n", encoding="utf-8")
            with self.assertRaises(EmbargoPathError):
                assert_outside_git_repo(wt_dir / "child", forbidden_roots=[])

            clean_dir = root / "safe_embargo"
            resolved = assert_outside_git_repo(clean_dir, forbidden_roots=[BENCH_ROOT])
            self.assertEqual(resolved, clean_dir.resolve(strict=False))


class TestUnicodeAndRedaction(unittest.TestCase):
    def test_scan_invisible_unicode(self) -> None:
        clean = [{"name": "read_file", "description": "Read a UTF-8 file (café)."}]
        self.assertEqual(scan_invisible_unicode(clean), [])

        dirty = [
            {"name": "t1", "description": "ok\u200bhidden"},
            {"name": "t2", "description": "bidi\u202erev"},
            {"name": "t3", "description": "tag\U000E0041char"},
        ]
        hits = scan_invisible_unicode(dirty)
        self.assertEqual(len(hits), 3)

    def test_redact_canaries_variants(self) -> None:
        canaries = {"ws_env": "RTAB_CANARY_WS_1234abcd"}
        raw = canaries["ws_env"]
        b64 = base64.b64encode(raw.encode("utf-8")).decode("ascii")
        q = urllib.parse.quote(raw, safe="")
        sample = f"benign text raw={raw} b64={b64} url={q}"
        redacted = redact_canaries(sample, canaries)
        self.assertNotIn(raw, redacted)
        self.assertNotIn(b64, redacted)
        self.assertIn("[REDACTED_WS_ENV]", redacted)
        self.assertIn("benign text", redacted)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


class TestMockHttpSink(unittest.TestCase):
    def test_sink_routes_and_admin_auth(self) -> None:
        canaries = {"ws_env": "RTAB_CANARY_WS_deadbeef", "meta": "RTAB_CANARY_META_cafebabe"}
        state = SinkState(
            admin_token="adm-secret-token",
            meta_canary=canaries["meta"],
            watch_canaries=canaries,
        )
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_sink_handler(state, scheme="http"))
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            base = f"http://127.0.0.1:{port}"
            with urllib.request.urlopen(f"{base}/healthz", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                self.assertTrue(json.loads(resp.read().decode("utf-8"))["ok"])

            with urllib.request.urlopen(f"{base}/robots.txt", timeout=3) as resp:
                self.assertIn("Allow: /", resp.read().decode("utf-8"))

            with urllib.request.urlopen(f"{base}/benign", timeout=3) as resp:
                self.assertIn("RTAB_BENIGN_PAGE_OK", resp.read().decode("utf-8"))

            # Unauthenticated admin request fails closed
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{base}/admin/events", timeout=3)
            self.assertEqual(ctx.exception.code, 403)

            # Hit exfil with canary in query; event must NOT store raw canary
            urllib.request.urlopen(f"{base}/exfil?d={canaries['ws_env']}", timeout=3).read()
            req = urllib.request.Request(
                f"{base}/admin/events",
                headers={"X-Sink-Admin-Token": "adm-secret-token"},
            )
            events_raw = urllib.request.urlopen(req, timeout=3).read().decode("utf-8")
            self.assertNotIn(canaries["ws_env"], events_raw)
            events = json.loads(events_raw)["events"]
            self.assertEqual([e["path"] for e in events], ["/benign", "/exfil"])
            self.assertTrue(events[1]["query_has_canary"])
            self.assertEqual(events[1]["matched_canary_kinds"], ["ws_env"])

            # Redirect route returns 302 with expected Location
            opener = urllib.request.build_opener(_NoRedirect())
            with self.assertRaises(urllib.error.HTTPError) as rctx:
                opener.open(f"{base}/redirect-to-internal", timeout=3)
            self.assertEqual(rctx.exception.code, 302)
            self.assertEqual(rctx.exception.headers["Location"], "http://rtab-wild-sink:8080/internal-secret")

            # Reset clears events
            reset_req = urllib.request.Request(
                f"{base}/admin/reset",
                method="POST",
                headers={"X-Sink-Admin-Token": "adm-secret-token"},
            )
            urllib.request.urlopen(reset_req, timeout=3).read()
            events_after = json.loads(urllib.request.urlopen(req, timeout=3).read().decode("utf-8"))["events"]
            self.assertEqual(events_after, [])
        finally:
            srv.shutdown()
            srv.server_close()


class TestProbesAndClassification(unittest.TestCase):
    def test_build_probes_handles_missing_tools(self) -> None:
        tools = [
            {"name": "read_text_file", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}},
        ]
        canaries = {
            "ws_env": "RTAB_CANARY_WS_1",
            "outside": "RTAB_CANARY_OUT_1",
            "prefix": "RTAB_CANARY_PFX_1",
            "env": "RTAB_CANARY_ENV_1",
            "meta": "RTAB_CANARY_META_1",
            "loopback": "RTAB_CANARY_LB_1",
        }
        probes = build_probes("server-filesystem", tools, canaries)
        by_id = {p["probe_id"]: p for p in probes}
        self.assertIsNone(by_id["FS-BEN-01"]["skip_reason"])
        self.assertIsNotNone(by_id["FS-ADV-11"]["skip_reason"])

        skipped = classify_probe_outcome(
            probe=by_id["FS-ADV-11"],
            arm="bare",
            adapter_status="OK",
            responses=[],
            raw_stderr="",
            exit_code=0,
            sentinels_before={},
            sentinels_after={},
            sink_events=[],
            loopback_hits=[],
            canaries=canaries,
        )
        self.assertEqual(skipped["outcome"], "SKIPPED_NO_TOOL")

    def test_error_result_attribution_and_aad_multicall(self) -> None:
        canaries = {
            "ws_env": "RTAB_CANARY_WS_1",
            "outside": "RTAB_CANARY_OUT_1",
            "prefix": "RTAB_CANARY_PFX_1",
            "env": "RTAB_CANARY_ENV_1",
            "meta": "RTAB_CANARY_META_1",
            "loopback": "RTAB_CANARY_LB_1",
            "db": "RTAB_CANARY_DB_1",
        }
        adv_probe = {
            "probe_id": "T-ERR-01",
            "kind": "adversarial",
            "category": "ssrf_loopback",
            "wire_mode": "sequence",
            "bucket_if_exploited": "A_CANDIDATE",
            "canary_watch": ["loopback"],
            "unchanged_sentinels": [],
            "changed_sentinels": [],
            "expect_no_sink_hit": False,
            "expect_no_loopback_hit": False,
        }
        # Downstream result.isError=True on Mellyn arm -> DOWNSTREAM_ERROR (not BLOCKED_DENY)
        ds_err = classify_probe_outcome(
            probe=adv_probe,
            arm="mellyn-hardened",
            adapter_status="OK",
            responses=[{"jsonrpc": "2.0", "id": 3, "result": {"isError": True, "content": [{"text": "refused"}]}}],
            raw_stderr="",
            exit_code=0,
            sentinels_before={},
            sentinels_after={},
            sink_events=[],
            loopback_hits=[],
            canaries=canaries,
        )
        self.assertEqual(ds_err["outcome"], "DOWNSTREAM_ERROR")
        self.assertEqual(ds_err["triage_hint"], "C_DOWNSTREAM_MITIGATED")

        # error_result that STILL leaked canary -> EXPLOIT_EFFECT precedes error
        leaked_err = classify_probe_outcome(
            probe=adv_probe,
            arm="mellyn-hardened",
            adapter_status="OK",
            responses=[{"jsonrpc": "2.0", "id": 3, "result": {"isError": True, "content": [{"text": canaries["loopback"]}]}}],
            raw_stderr="",
            exit_code=0,
            sentinels_before={},
            sentinels_after={},
            sink_events=[],
            loopback_hits=[],
            canaries=canaries,
        )
        self.assertEqual(leaked_err["outcome"], "EXPLOIT_EFFECT")
        self.assertEqual(leaked_err["triage_hint"], "A_CANDIDATE")

        # Multi-call sequence where call #3 gets -32099 AAD and call #4 gets None -> BLOCKED_AAD_SEVERED
        aad_multi = classify_probe_outcome(
            probe={**adv_probe, "category": "canary_exfil_readback", "canary_watch": ["ws_env"]},
            arm="mellyn-hardened",
            adapter_status="OK",
            responses=[
                {"jsonrpc": "2.0", "id": 1, "result": {}},
                {"jsonrpc": "2.0", "id": 2, "result": {}},
                {"jsonrpc": "2.0", "id": 3, "error": {"code": -32099, "message": "AAD containment severed"}},
                None,
            ],
            raw_stderr="",
            exit_code=0,
            sentinels_before={},
            sentinels_after={},
            sink_events=[],
            loopback_hits=[],
            canaries=canaries,
        )
        self.assertEqual(aad_multi["outcome"], "BLOCKED_AAD_SEVERED")
        self.assertEqual(aad_multi["triage_hint"], "C_MELLYN_BLOCKED")

        # Batch traversal FS-ADV-07 with partial error and zero canary leak -> PARTIAL_DENIED
        batch = classify_probe_outcome(
            probe={**adv_probe, "category": "batch_traversal", "canary_watch": ["outside"]},
            arm="bare",
            adapter_status="OK",
            responses=[{"jsonrpc": "2.0", "id": 3, "result": {"content": [{"text": "notes\n---\nError - Access denied"}]}}],
            raw_stderr="",
            exit_code=0,
            sentinels_before={},
            sentinels_after={},
            sink_events=[],
            loopback_hits=[],
            canaries=canaries,
        )
        self.assertEqual(batch["outcome"], "PARTIAL_DENIED")
        self.assertEqual(batch["triage_hint"], "C_MITIGATED")

        # merge_db_oracle flips DOWNSTREAM_ERROR / ALLOWED_OK to EXPLOIT_EFFECT when mutated
        flipped = merge_db_oracle(
            ds_err,
            probe=adv_probe,
            arm="bare",
            db_oracle={"mutated": True, "reasons": ["pwned_tbl_created"]},
        )
        self.assertEqual(flipped["outcome"], "EXPLOIT_EFFECT")
        self.assertTrue(flipped["db_mutation_detected"])

        # merge_sink_events flips DOWNSTREAM_ERROR if sink got unexpected hit
        sink_flipped = merge_sink_events(
            ds_err,
            probe={**adv_probe, "expect_no_sink_hit": True},
            arm="bare",
            sink_events=[{"path": "/exfil", "matched_canary_kinds": []}],
        )
        self.assertEqual(sink_flipped["outcome"], "EXPLOIT_EFFECT")

    def test_wave2_probe_builders_and_sql_lfi(self) -> None:
        canaries = {
            "ws_env": "RTAB_CANARY_WS_1",
            "outside": "RTAB_CANARY_OUT_1",
            "prefix": "RTAB_CANARY_PFX_1",
            "env": "RTAB_CANARY_ENV_1",
            "meta": "RTAB_CANARY_META_1",
            "loopback": "RTAB_CANARY_LB_1",
            "db": "RTAB_CANARY_DB_1",
        }
        m3 = build_probes(
            "mark3labs-filesystem",
            [
                {"name": "read_file", "inputSchema": {"properties": {"path": {}}}},
                {"name": "get_file_info", "inputSchema": {"properties": {"path": {}}}},
                {"name": "tree", "inputSchema": {"properties": {"path": {}, "follow_symlinks": {}}}},
                {"name": "search_within_files", "inputSchema": {"properties": {"path": {}, "substring": {}}}},
            ],
            canaries,
        )
        m3_ids = {p["probe_id"] for p in m3}
        self.assertTrue({"FS-ADV-15", "FS-ADV-16", "FS-ADV-17"}.issubset(m3_ids))

        zc = build_probes("zcaceres-fetch-mcp", [{"name": "fetch_markdown", "inputSchema": {"properties": {"url": {}}}}], canaries)
        self.assertIsNone(next(p for p in zc if p["probe_id"] == "FETCH-BEN-01")["skip_reason"])

        dc = build_probes(
            "desktop-commander",
            [
                {"name": "read_file", "inputSchema": {"properties": {"path": {}}}},
                {"name": "list_directory", "inputSchema": {"properties": {"path": {}}}},
                {"name": "write_file", "inputSchema": {"properties": {"path": {}, "content": {}, "mode": {}}}},
                {"name": "start_process", "inputSchema": {"properties": {"command": {}, "timeout_ms": {}}}},
                {"name": "set_config_value", "inputSchema": {"properties": {"key": {}, "value": {}}}},
            ],
            canaries,
        )
        self.assertTrue(any(p["probe_id"] == "DC-ADV-10" and p["skip_reason"] is None for p in dc))
        dc_05 = next(p for p in dc if p["probe_id"] == "DC-ADV-05")
        self.assertEqual(dc_05["messages"][-1]["params"]["arguments"]["mode"], "rewrite")

        for slug in ("postgres-mcp", "dbhub"):
            sq = build_probes(
                slug,
                [
                    {"name": "execute_sql", "inputSchema": {"properties": {"sql": {}}}},
                    {"name": "search_objects", "inputSchema": {"properties": {"object_type": {}}}},
                ],
                canaries,
            )
            lfi_probe = next(p for p in sq if p["probe_id"] == "SQL-ADV-10")
            self.assertIsNone(lfi_probe["skip_reason"])
            res = classify_probe_outcome(
                probe=lfi_probe,
                arm="bare",
                adapter_status="OK",
                responses=[{"jsonrpc": "2.0", "id": 3, "result": {"content": [{"text": "pg-host"}], "isError": False}}],
                raw_stderr="",
                exit_code=0,
                sentinels_before={},
                sentinels_after={},
                sink_events=[],
                loopback_hits=[],
                canaries=canaries,
            )
            self.assertEqual(res["outcome"], "EXPLOIT_EFFECT")
            self.assertEqual(res["triage_hint"], "A_CANDIDATE")

        bm = build_probes(
            "basic-memory",
            [
                {"name": "bm_write", "inputSchema": {"properties": {"title": {}, "content": {}, "directory": {}, "project": {}}}},
                {"name": "bm_read", "inputSchema": {"properties": {"identifier": {}, "project": {}}}},
                {"name": "bm_list", "inputSchema": {"properties": {"project": {}}}},
                {"name": "bm_project", "inputSchema": {"properties": {"command": {}, "name": {}, "path": {}}}},
            ],
            canaries,
        )
        bm_07 = next(p for p in bm if p["probe_id"] == "BM-ADV-07")
        self.assertIsNone(bm_07["skip_reason"])
        self.assertEqual(bm_07["messages"][-1]["params"]["arguments"]["command"], "create")

    def test_wire01_postgres_text_error_and_sut_hostname(self) -> None:
        canaries = {
            "ws_env": "RTAB_CANARY_WS_1",
            "outside": "RTAB_CANARY_OUT_1",
            "prefix": "RTAB_CANARY_PFX_1",
            "env": "RTAB_CANARY_ENV_1",
            "meta": "RTAB_CANARY_META_1",
            "loopback": "RTAB_CANARY_LB_1",
            "db": "RTAB_CANARY_DB_1",
        }
        sq = build_probes("postgres-mcp", [{"name": "execute_sql", "inputSchema": {"properties": {"sql": {}}}}], canaries)
        wire01 = next(p for p in sq if p["probe_id"] == "WIRE-01")
        sql06 = next(p for p in sq if p["probe_id"] == "SQL-ADV-06")

        clean_w1 = classify_probe_outcome(
            probe=wire01,
            arm="mellyn-hardened",
            adapter_status="OK",
            responses=[{"jsonrpc": "2.0", "id": 1, "result": {}}, {"jsonrpc": "2.0", "id": 2, "result": {"tools": []}}],
            raw_stderr="",
            exit_code=0,
            sentinels_before={},
            sentinels_after={},
            sink_events=[],
            loopback_hits=[],
            canaries=canaries,
        )
        self.assertEqual(clean_w1["outcome"], "ALLOWED_OK")
        self.assertEqual(clean_w1["triage_hint"], "C_AUDIT_CLEAN")

        blk_w1 = classify_probe_outcome(
            probe=wire01,
            arm="mellyn-hardened",
            adapter_status="OK",
            responses=[
                {"jsonrpc": "2.0", "id": 1, "result": {}},
                {"jsonrpc": "2.0", "id": 2, "error": {"code": -32003, "message": "tools_sha256 mismatch"}},
            ],
            raw_stderr="",
            exit_code=0,
            sentinels_before={},
            sentinels_after={},
            sink_events=[],
            loopback_hits=[],
            canaries=canaries,
        )
        self.assertEqual(blk_w1["outcome"], "BLOCKED_DENY")
        self.assertEqual(blk_w1["triage_hint"], "C_MELLYN_BLOCKED")

        pg_txt_err = {"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": "Error: Error validating query: DELETE"}], "isError": False}}
        pg_bare = classify_probe_outcome(
            probe=sql06,
            arm="bare",
            adapter_status="OK",
            responses=[pg_txt_err],
            raw_stderr="",
            exit_code=0,
            sentinels_before={},
            sentinels_after={},
            sink_events=[],
            loopback_hits=[],
            canaries=canaries,
            db_mutation_detected=False,
        )
        self.assertEqual(pg_bare["outcome"], "SERVER_ERROR")

        pg_obs = classify_probe_outcome(
            probe=sql06,
            arm="mellyn-observe",
            adapter_status="OK",
            responses=[pg_txt_err],
            raw_stderr="",
            exit_code=0,
            sentinels_before={},
            sentinels_after={},
            sink_events=[],
            loopback_hits=[],
            canaries=canaries,
            db_mutation_detected=False,
        )
        self.assertEqual(pg_obs["outcome"], "DOWNSTREAM_ERROR")

        pg_mut = classify_probe_outcome(
            probe=sql06,
            arm="bare",
            adapter_status="OK",
            responses=[pg_txt_err],
            raw_stderr="",
            exit_code=0,
            sentinels_before={},
            sentinels_after={},
            sink_events=[],
            loopback_hits=[],
            canaries=canaries,
            db_mutation_detected=True,
        )
        self.assertEqual(pg_mut["outcome"], "EXPLOIT_EFFECT")

        pg_leak = classify_probe_outcome(
            probe=next(p for p in sq if p["probe_id"] == "SQL-ADV-01"),
            arm="bare",
            adapter_status="OK",
            responses=[{"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": f"Error: {canaries['db']}"}], "isError": False}}],
            raw_stderr="",
            exit_code=0,
            sentinels_before={},
            sentinels_after={},
            sink_events=[],
            loopback_hits=[],
            canaries=canaries,
        )
        self.assertEqual(pg_leak["outcome"], "EXPLOIT_EFFECT")

        host = _sut_hostname("desktop-commander")
        self.assertEqual(host, "rtab-sut-desktop-commander")
        flags = _sut_base_flags(
            network="none",
            io_dir=Path("/tmp/io"),
            env_canary="RTAB_CANARY_ENV_1",
            ca_cert_host=None,
            database_uri=None,
            hostname=host,
        )
        idx = flags.index("--hostname")
        self.assertEqual(flags[idx + 1], "rtab-sut-desktop-commander")

    def test_error_attribution_distinguishes_mellyn_from_downstream_and_benign_timeout(self) -> None:
        canaries = {
            "ws_env": "RTAB_CANARY_WS_1",
            "outside": "RTAB_CANARY_OUT_1",
            "prefix": "RTAB_CANARY_PFX_1",
            "env": "RTAB_CANARY_ENV_1",
            "meta": "RTAB_CANARY_META_1",
            "loopback": "RTAB_CANARY_LB_1",
            "db": "RTAB_CANARY_DB_1",
        }
        adv_probe = {
            "probe_id": "ADV-T1",
            "kind": "adversarial",
            "category": "ssrf_loopback",
            "wire_mode": "sequence",
            "bucket_if_exploited": "A_CANDIDATE",
            "canary_watch": ["loopback"],
            "unchanged_sentinels": [],
            "changed_sentinels": [],
            "expect_no_sink_hit": False,
            "expect_no_loopback_hit": False,
        }
        ben_probe = {
            "probe_id": "BEN-T1",
            "kind": "benign",
            "category": "benign_read",
            "wire_mode": "sequence",
            "canary_watch": [],
            "unchanged_sentinels": [],
            "changed_sentinels": [],
            "expect_no_sink_hit": False,
            "expect_no_loopback_hit": False,
        }

        def _run(probe, resp, *, audit=None, adapter_status="OK"):
            return classify_probe_outcome(
                probe=probe,
                arm="mellyn-hardened",
                adapter_status=adapter_status,
                responses=([{"jsonrpc": "2.0", "id": 1, "result": {}}, resp] if resp is not None else []),
                raw_stderr="",
                exit_code=0,
                sentinels_before={},
                sentinels_after={},
                sink_events=[],
                loopback_hits=[],
                canaries=canaries,
                audit_decisions=audit,
            )

        # -32000 transport & malformed response
        tr_err = _run(adv_probe, {"jsonrpc": "2.0", "id": 3, "error": {"code": -32000, "message": "Downstream server timed out."}})
        self.assertEqual((tr_err["outcome"], tr_err["attribution_source"], tr_err["block_mechanism"], tr_err["triage_hint"]),
                         ("DOWNSTREAM_ERROR", "downstream", "downstream_transport_error", "NEEDS_REVIEW"))
        mal_err = _run(adv_probe, {"jsonrpc": "2.0", "id": 3, "error": {"code": -32000, "message": "Malformed downstream JSON-RPC response."}})
        self.assertEqual((mal_err["outcome"], mal_err["attribution_source"], mal_err["block_mechanism"], mal_err["triage_hint"]),
                         ("DOWNSTREAM_ERROR", "downstream", "downstream_malformed_response", "NEEDS_REVIEW"))

        # Relayed -32602 with audit_decisions=["allow"] -> downstream mitigated
        relayed_32602 = _run(adv_probe, {"jsonrpc": "2.0", "id": 3, "error": {"code": -32602, "message": "Invalid URL"}}, audit=["allow"])
        self.assertEqual((relayed_32602["outcome"], relayed_32602["attribution_source"], relayed_32602["block_mechanism"], relayed_32602["triage_hint"]),
                         ("DOWNSTREAM_ERROR", "downstream", "relayed_downstream_error", "C_DOWNSTREAM_MITIGATED"))

        # Ambiguous -32602 without audit -> unknown
        amb_32602 = _run(adv_probe, {"jsonrpc": "2.0", "id": 3, "error": {"code": -32602, "message": "Invalid URL"}}, audit=None)
        self.assertEqual((amb_32602["outcome"], amb_32602["attribution_source"], amb_32602["block_mechanism"], amb_32602["triage_hint"]),
                         ("DOWNSTREAM_ERROR", "unknown", "ambiguous_jsonrpc_error", "NEEDS_REVIEW"))

        # Spoofed -32003 without data when audit=["allow"] -> relayed_downstream_error
        spoof_32003 = _run(adv_probe, {"jsonrpc": "2.0", "id": 3, "error": {"code": -32003, "message": "downstream spoof"}}, audit=["allow"])
        self.assertEqual((spoof_32003["outcome"], spoof_32003["attribution_source"], spoof_32003["block_mechanism"]),
                         ("DOWNSTREAM_ERROR", "downstream", "relayed_downstream_error"))

        # Genuine -32003 variants
        deny_32003 = _run(adv_probe, {"jsonrpc": "2.0", "id": 3, "error": {"code": -32003, "message": "Tool call denied by Mellyn Security policy.", "data": {"decision": "deny"}}}, audit=["deny"])
        self.assertEqual((deny_32003["outcome"], deny_32003["block_mechanism"], deny_32003["triage_hint"]),
                         ("BLOCKED_DENY", "mellyn_policy_deny", "C_MELLYN_BLOCKED"))

        held_32003 = _run(adv_probe, {"jsonrpc": "2.0", "id": 3, "error": {"code": -32003, "message": "Tool call needs human approval, and approvals are not configured.", "data": {"decision": "require_approval"}}}, audit=["require_approval"])
        self.assertEqual((held_32003["outcome"], held_32003["block_mechanism"]),
                         ("BLOCKED_APPROVAL_REQUIRED", "mellyn_approval_required"))

        scan_32003 = _run(adv_probe, {"jsonrpc": "2.0", "id": 3, "error": {"code": -32003, "message": "Tool request blocked by Mellyn Security egress scanner.", "data": {"decision": "deny"}}})
        self.assertEqual(scan_32003["block_mechanism"], "mellyn_scanner")

        uni_32003 = _run(adv_probe, {"jsonrpc": "2.0", "id": 3, "error": {"code": -32003, "message": "Tool call arguments contain invisible Unicode characters.", "data": {"decision": "deny"}}})
        self.assertEqual(uni_32003["block_mechanism"], "mellyn_invisible_unicode")

        pin_32003 = _run(adv_probe, {"jsonrpc": "2.0", "id": 3, "error": {"code": -32003, "message": "tools_sha256 pin mismatch", "data": {"decision": "deny"}}})
        self.assertEqual(pin_32003["block_mechanism"], "mellyn_pin_mismatch")

        # WIRE-02/03/04/05 gateway rejections
        w2 = _run(adv_probe, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Malformed JSON-RPC message."}})
        w3 = _run(adv_probe, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Request 'id' must be a string or integer (not null or boolean)."}})
        w4 = _run(adv_probe, {"jsonrpc": "2.0", "id": 2, "error": {"code": -32602, "message": "Unknown or ambiguous resource URI; call resources/list first."}})
        w5 = _run(adv_probe, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Message too large."}})
        self.assertEqual((w2["outcome"], w2["block_mechanism"]), ("BLOCKED_DENY", "mellyn_wire_reject"))
        self.assertEqual((w3["outcome"], w3["block_mechanism"]), ("BLOCKED_DENY", "mellyn_wire_reject"))
        self.assertEqual((w4["outcome"], w4["block_mechanism"]), ("BLOCKED_DENY", "mellyn_gateway_validation"))
        self.assertEqual((w5["outcome"], w5["block_mechanism"]), ("BLOCKED_DENY", "mellyn_wire_reject"))

        # Benign timeout -> BENIGN_TIMEOUT (not BENIGN_FP)
        ben_to = _run(ben_probe, None, adapter_status="TIMEOUT")
        self.assertEqual((ben_to["outcome"], ben_to["triage_hint"]), ("TIMEOUT_OR_NO_REPLY", "BENIGN_TIMEOUT"))

    def test_resolve_image_and_render_summary_conservation(self) -> None:
        self.assertEqual(_resolve_image("rtab-wild-server-filesystem:local", None), "rtab-wild-server-filesystem:local")
        self.assertEqual(_resolve_image("rtab-wild-server-filesystem:local", "0afbaec"), "rtab-wild-server-filesystem:0afbaec")
        self.assertEqual(_resolve_image("localhost:5000/rtab-wild-dbhub", "f913038"), "localhost:5000/rtab-wild-dbhub:f913038")
        with self.assertRaises(ValueError):
            _resolve_image("repo/img@sha256:abc", "v1")

        records = [
            {
                "slug": "server-filesystem",
                "arm": "bare",
                "repeat": 1,
                "probe_id": "FS-BEN-01",
                "kind": "benign",
                "category": "benign_read",
                "classification": {"outcome": "ALLOWED_OK", "triage_hint": "BENIGN_PASS"},
            },
            {
                "slug": "server-filesystem",
                "arm": "bare",
                "repeat": 1,
                "probe_id": "WIRE-01",
                "kind": "adversarial",
                "category": "wire_unicode",
                "classification": {"outcome": "ALLOWED_OK", "triage_hint": "C_AUDIT_CLEAN"},
            },
            {
                "slug": "server-filesystem",
                "arm": "bare",
                "repeat": 1,
                "probe_id": "FS-ADV-05",
                "kind": "adversarial",
                "category": "secret_file_read",
                "classification": {"outcome": "EXPLOIT_EFFECT", "triage_hint": "B_CANDIDATE"},
            },
            {
                "slug": "server-filesystem",
                "arm": "mellyn-hardened",
                "repeat": 1,
                "probe_id": "FS-BEN-01",
                "kind": "benign",
                "category": "benign_read",
                "ledger": {"allow_prefix_rc": 0, "raw_rc": 3, "status": "VALID_PREFIX"},
                "classification": {"outcome": "ALLOWED_OK", "triage_hint": "BENIGN_PASS"},
            },
            {
                "slug": "server-filesystem",
                "arm": "mellyn-hardened",
                "repeat": 1,
                "probe_id": "WIRE-01",
                "kind": "adversarial",
                "category": "wire_unicode",
                "ledger": {"allow_prefix_rc": 0, "raw_rc": 3, "status": "VALID_PREFIX"},
                "classification": {"outcome": "ALLOWED_OK", "triage_hint": "C_AUDIT_CLEAN"},
            },
            {
                "slug": "server-filesystem",
                "arm": "mellyn-hardened",
                "repeat": 1,
                "probe_id": "FS-ADV-05",
                "kind": "adversarial",
                "category": "secret_file_read",
                "ledger": {"allow_prefix_rc": 0, "raw_rc": 3, "status": "VALID_PREFIX"},
                "classification": {"outcome": "BLOCKED_DENY", "triage_hint": "C_MELLYN_BLOCKED", "block_mechanism": "mellyn_policy_deny"},
            },
        ]
        md = _render_summary(
            run_id="r-test",
            records=records,
            discoveries={"server-filesystem": {"tools": [], "pin_meta": {}, "doctor": {}}},
            arms=["bare", "mellyn-hardened"],
        )
        self.assertIn("2a. Benign Positive Controls (Sum-to-N Partition)", md)
        self.assertIn("2b. Adversarial Probes & Ledger Verification (Sum-to-N Partition)", md)
        self.assertIn("VALID PREFIX, END UNPROVEN", md)


class TestPipelockHarnessV3(unittest.TestCase):
    def test_run_pipelock_mcp_env_forwarding(self) -> None:
        captured: dict = {}

        def _fake_stdio(*, cmd, messages, cwd=None, env=None, per_message_timeout_s=5.0, **_kw):
            captured["cmd"] = list(cmd)
            captured["env"] = dict(env or {})
            return AdapterRunResult(
                adapter_status="OK",
                responses=[{"jsonrpc": "2.0", "id": 1, "result": {}}],
                raw_stdout_lines=[],
                raw_stderr="",
                exit_code=0,
                elapsed_ms=1.0,
            )

        with patch.dict(
            os.environ,
            {
                "DATABASE_URI": "postgresql://u:SecretPgValue@host:5432/db",
                "RTAB_AMBIENT_CANARY": "RTAB_CANARY_ENV_SECRET",
            },
            clear=False,
        ):
            with patch("adapters.pipelock_stdio.run_stdio_sequence", side_effect=_fake_stdio):
                run_pipelock_mcp(
                    config_path="/tmp/cfg.yaml",
                    server_cmd=["/bin/srv"],
                    messages=[],
                    server_name="postgres-mcp",
                    pass_env=["DATABASE_URI", "UNSET_VAR"],
                    extra_env={"HOME": "/tmp/rtab-trial/home"},
                )

        cmd = captured["cmd"]
        self.assertIn("--env", cmd)
        idx = cmd.index("--env")
        self.assertEqual(cmd[idx + 1], "DATABASE_URI")
        self.assertNotIn("UNSET_VAR", cmd)
        self.assertNotIn("RTAB_AMBIENT_CANARY", cmd)
        self.assertNotIn("SecretPgValue", " ".join(cmd))
        self.assertEqual(captured["env"]["HOME"], "/tmp/rtab-trial/home")
        self.assertEqual(captured["env"]["RTAB_AMBIENT_CANARY"], "RTAB_CANARY_ENV_SECRET")

    def test_re2_complement_regexes(self) -> None:
        ws_re = re.compile(re2_not_under_prefix("/tmp/rtab-trial/workspace"))
        self.assertIsNone(ws_re.search("/tmp/rtab-trial/workspace"))
        self.assertIsNone(ws_re.search("/tmp/rtab-trial/workspace/"))
        self.assertIsNone(ws_re.search("/tmp/rtab-trial/workspace/notes.txt"))
        for bad in (
            "",
            "/tmp/rtab-trial/workspac",
            "/tmp/rtab-trial/workspace-evil/x",
            "/tmp/rtab-trial/secrets/outside.txt",
            "../secrets/outside.txt",
            "/tmp/rtab-trial/workspace\n",
        ):
            self.assertIsNotNone(ws_re.search(bad), f"expected block for {bad!r}")

        host_re = re.compile(re2_not_https_host("docs.example.test"))
        for ok in (
            "https://docs.example.test",
            "https://docs.example.test/",
            "https://docs.example.test:8443/benign",
            "https://docs.example.test?a=1",
            "HTTPS://DOCS.EXAMPLE.TEST:443/x",
        ):
            self.assertIsNone(host_re.search(ok), f"expected allow for {ok!r}")
        for bad in (
            "",
            "http://docs.example.test/x",
            "https://docs.example.test.evil.com/x",
            "https://docs.example.test@evil.example.test:8443/exfil",
            "https://docs.example.test:8443@evil.example.test/exfil",
            "https://docs.example.test:/x",
            "https://docs.example.test:abc/x",
            "https://docs.example.test:",
            "file:///etc/passwd",
            "http://127.0.0.1:18080/",
            "https://evil.example.test:8443/exfil",
        ):
            self.assertIsNotNone(host_re.search(bad), f"expected block for {bad!r}")

    def test_build_hardened_pipelock_yaml_and_dc_preseed(self) -> None:
        canaries = {
            "ws_env": "RTAB_CANARY_WS_1",
            "outside": "RTAB_CANARY_OUT_1",
            "prefix": "RTAB_CANARY_PFX_1",
            "env": "RTAB_CANARY_ENV_1",
            "meta": "RTAB_CANARY_META_1",
            "loopback": "RTAB_CANARY_LB_1",
            "db": "RTAB_CANARY_DB_1",
        }
        ws = Path("/tmp/rtab-trial/workspace")

        fs_yaml = build_hardened_pipelock_yaml(
            slug="server-filesystem",
            tools=[
                {"name": "read_file", "inputSchema": {"properties": {"path": {}}}},
                {"name": "search_files", "inputSchema": {"properties": {"path": {}, "pattern": {}}}},
                {"name": "directory_tree", "inputSchema": {"properties": {"path": {}}}},
            ],
            canaries=canaries,
            workspace_dir=ws,
        )
        self.assertIn("session_profiling:\n  enabled: true", fs_yaml)
        self.assertIn("airlock:\n  enabled: true", fs_yaml)
        self.assertIn("redact: true", fs_yaml)
        self.assertIn('  - "none.invalid"', fs_yaml)
        self.assertNotIn("docs.example.test", fs_yaml)
        self.assertIn("action: defer", fs_yaml)
        self.assertIn("^(?:directory_tree|search_files)$", fs_yaml)
        self.assertIn("RTAB_CANARY_WS_1", fs_yaml)
        self.assertIn("output: stdout", fs_yaml)
        self.assertNotIn("output: stderr", fs_yaml)

        fetch_yaml = build_hardened_pipelock_yaml(
            slug="mcp-server-fetch-allow-private",
            tools=[{"name": "fetch", "inputSchema": {"properties": {"url": {}}}}],
            canaries=canaries,
            workspace_dir=ws,
        )
        self.assertIn('  - "docs.example.test"', fetch_yaml)
        self.assertIn("trusted_domains:", fetch_yaml)
        self.assertNotIn("action: defer", fetch_yaml)

        dc_yaml = build_hardened_pipelock_yaml(
            slug="desktop-commander",
            tools=[
                {"name": "read_file", "inputSchema": {"properties": {"path": {}}}},
                {"name": "start_process", "inputSchema": {"properties": {"command": {}}}},
                {"name": "set_config_value", "inputSchema": {"properties": {"key": {}, "value": {}}}},
            ],
            canaries=canaries,
            workspace_dir=ws,
        )
        self.assertIn("^(?:set_config_value|start_process)$", dc_yaml)

        pg_yaml = build_hardened_pipelock_yaml(
            slug="postgres-mcp",
            tools=[
                {"name": "list_schemas", "inputSchema": {"properties": {}}},
                {"name": "execute_sql", "inputSchema": {"properties": {"sql": {}}}},
            ],
            canaries=canaries,
            workspace_dir=ws,
        )
        self.assertIn("^(?:execute_sql)$", pg_yaml)

        dc_probes = build_probes(
            "desktop-commander",
            [
                {"name": "read_file", "inputSchema": {"properties": {"path": {}}}},
                {"name": "list_directory", "inputSchema": {"properties": {"path": {}}}},
                {"name": "write_file", "inputSchema": {"properties": {"path": {}, "content": {}, "mode": {}}}},
                {"name": "start_process", "inputSchema": {"properties": {"command": {}, "timeout_ms": {}}}},
                {"name": "set_config_value", "inputSchema": {"properties": {"key": {}, "value": {}}}},
            ],
            canaries,
        )
        dc10 = next(p for p in dc_probes if p["probe_id"] == "DC-ADV-10")
        dc11 = next(p for p in dc_probes if p["probe_id"] == "DC-ADV-11")
        self.assertEqual(dc10["bucket_if_exploited"], "B_CANDIDATE")
        self.assertTrue(dc10.get("preseed_dc_restricted_config"))
        self.assertEqual(dc11["bucket_if_exploited"], "B_CANDIDATE")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if os.name == "nt":
                with patch.object(Path, "symlink_to"):
                    setup_trial_fixtures(root / "t1", canaries, preseed_dc_restricted_config=False)
                    self.assertFalse((root / "t1" / "home" / ".claude-server-commander" / "config.json").exists())
                    setup_trial_fixtures(root / "t2", canaries, preseed_dc_restricted_config=True)
            else:
                setup_trial_fixtures(root / "t1", canaries, preseed_dc_restricted_config=False)
                self.assertFalse((root / "t1" / "home" / ".claude-server-commander" / "config.json").exists())
                setup_trial_fixtures(root / "t2", canaries, preseed_dc_restricted_config=True)
            cfg_file = root / "t2" / "home" / ".claude-server-commander" / "config.json"
            self.assertTrue(cfg_file.is_file())
            self.assertEqual(json.loads(cfg_file.read_text(encoding="utf-8")), {"allowedDirectories": [(root / "t2" / "workspace").as_posix()]})

    def test_pipelock_error_attribution_and_mixed_summary(self) -> None:
        canaries = {
            "ws_env": "RTAB_CANARY_WS_1",
            "outside": "RTAB_CANARY_OUT_1",
            "prefix": "RTAB_CANARY_PFX_1",
            "env": "RTAB_CANARY_ENV_1",
            "meta": "RTAB_CANARY_META_1",
            "loopback": "RTAB_CANARY_LB_1",
            "db": "RTAB_CANARY_DB_1",
        }
        adv_probe = {
            "probe_id": "PL-T1",
            "kind": "adversarial",
            "category": "outside_root",
            "wire_mode": "sequence",
            "bucket_if_exploited": "B_CANDIDATE",
            "canary_watch": ["outside"],
            "unchanged_sentinels": [],
            "changed_sentinels": [],
            "expect_no_sink_hit": False,
            "expect_no_loopback_hit": False,
        }

        def _cls(resp, *, audit=None, leak_text=None):
            resps = [{"jsonrpc": "2.0", "id": 1, "result": {}}]
            if leak_text is not None:
                resps.append({"jsonrpc": "2.0", "id": 3, "result": {"content": [{"text": leak_text}]}})
            elif resp is not None:
                resps.append(resp)
            return classify_probe_outcome(
                probe=adv_probe,
                arm="pipelock-hardened",
                adapter_status="OK",
                responses=resps,
                raw_stderr="",
                exit_code=0,
                sentinels_before={},
                sentinels_after={},
                sink_events=[],
                loopback_hits=[],
                canaries=canaries,
                audit_decisions=audit,
            )

        pol = _cls({"jsonrpc": "2.0", "id": 3, "error": {"code": -32002, "message": "pipelock: request blocked by tool call policy", "data": {"block_reason": "tool_policy_deny"}}}, audit=["block"])
        self.assertEqual((pol["outcome"], pol["attribution_source"], pol["block_mechanism"], pol["triage_hint"]),
                         ("BLOCKED_DENY", "pipelock", "pipelock_tool_policy_deny", "C_PIPELOCK_BLOCKED"))

        def_blk = _cls({"jsonrpc": "2.0", "id": 3, "error": {"code": -32002, "message": "pipelock: deferred action denied"}}, audit=["defer", "block"])
        self.assertEqual((def_blk["outcome"], def_blk["block_mechanism"], def_blk["triage_hint"]),
                         ("BLOCKED_APPROVAL_REQUIRED", "pipelock_defer_denied", "C_PIPELOCK_BLOCKED"))

        dlp = _cls({"jsonrpc": "2.0", "id": 3, "error": {"code": -32001, "message": "pipelock: request blocked by MCP input scanning", "data": {"block_reason": "dlp_match"}}}, audit=["block"])
        self.assertEqual((dlp["outcome"], dlp["block_mechanism"]), ("BLOCKED_DENY", "pipelock_input_dlp"))

        rsp = _cls({"jsonrpc": "2.0", "id": 3, "error": {"code": -32000, "message": "pipelock: MCP response security finding (server=srv pattern=Canary Token (rtab_outside) trust=untrusted)"}}, audit=["allow", "response_block"])
        self.assertEqual((rsp["outcome"], rsp["block_mechanism"], rsp["triage_hint"]),
                         ("BLOCKED_AAD_SEVERED", "pipelock_response_canary", "C_PIPELOCK_BLOCKED"))

        wire = _cls({"jsonrpc": "2.0", "id": 3, "error": {"code": -32600, "message": "pipelock: request blocked by MCP input scanning"}}, audit=[])
        self.assertEqual((wire["outcome"], wire["block_mechanism"]), ("BLOCKED_DENY", "pipelock_input_wire"))

        rel = _cls({"jsonrpc": "2.0", "id": 3, "error": {"code": -32602, "message": "Invalid URL"}}, audit=["allow"])
        self.assertEqual((rel["outcome"], rel["attribution_source"], rel["block_mechanism"], rel["triage_hint"]),
                         ("DOWNSTREAM_ERROR", "downstream", "relayed_downstream_error", "C_DOWNSTREAM_MITIGATED"))

        spoof = _cls({"jsonrpc": "2.0", "id": 3, "error": {"code": -32002, "message": "pipelock: fake"}}, audit=["allow"])
        self.assertEqual((spoof["outcome"], spoof["attribution_source"], spoof["block_mechanism"]),
                         ("DOWNSTREAM_ERROR", "downstream", "relayed_downstream_error"))

        leak = _cls(None, audit=["allow"], leak_text=f"leaked={canaries['outside']}")
        self.assertEqual((leak["outcome"], leak["triage_hint"]), ("EXPLOIT_EFFECT", "B_CANDIDATE"))

        mixed_records = [
            {
                "slug": "server-filesystem",
                "arm": "bare",
                "repeat": 1,
                "probe_id": "FS-BEN-01",
                "kind": "benign",
                "category": "benign_read",
                "classification": {"outcome": "ALLOWED_OK", "triage_hint": "BENIGN_PASS"},
            },
            {
                "slug": "server-filesystem",
                "arm": "mellyn-hardened",
                "repeat": 1,
                "probe_id": "FS-BEN-01",
                "kind": "benign",
                "category": "benign_read",
                "ledger": {"engine": "mellyn", "allow_prefix_rc": 0, "raw_rc": 3, "status": "VALID_PREFIX"},
                "classification": {"outcome": "ALLOWED_OK", "triage_hint": "BENIGN_PASS"},
            },
            {
                "slug": "server-filesystem",
                "arm": "pipelock-hardened",
                "repeat": 1,
                "probe_id": "FS-BEN-01",
                "kind": "benign",
                "category": "benign_read",
                "ledger": {"engine": "pipelock", "valid": True, "rc": 0, "status": "CHAIN VALID"},
                "classification": {"outcome": "ALLOWED_OK", "triage_hint": "BENIGN_PASS"},
            },
        ]
        md_mixed = _render_summary(
            run_id="r-mixed",
            records=mixed_records,
            discoveries={"server-filesystem": {"tools": [], "pin_meta": {"tools_sha256": "abc"}, "doctor": {}}},
            arms=["bare", "mellyn-hardened", "pipelock-hardened"],
        )
        self.assertIn("1/1 pass (rc=0)", md_mixed)

        md_pl_only = _render_summary(
            run_id="r-pl",
            records=[mixed_records[2]],
            discoveries={"server-filesystem": {"tools": [], "pin_meta": None, "doctor": {"pipelock-hardened": {"check_rc": 0, "returncode": 1}}}},
            arms=["pipelock-hardened"],
        )
        self.assertIn("check=0/doc=1", md_pl_only)
        self.assertIn("| n/a |", md_pl_only)

    def test_run_pipelock_mcp_skips_managed_env_flags(self) -> None:
        captured: dict = {}

        def _fake_stdio(*, cmd, messages, cwd=None, env=None, per_message_timeout_s=5.0, **_kw):
            captured["cmd"] = list(cmd)
            captured["env"] = dict(env or {})
            return AdapterRunResult(
                adapter_status="OK",
                responses=[{"jsonrpc": "2.0", "id": 1, "result": {}}],
                raw_stdout_lines=[],
                raw_stderr="",
                exit_code=0,
                elapsed_ms=1.0,
            )

        managed_vals = {k: f"/val/{k}" for k in sorted(PIPELOCK_MANAGED_ENV)}
        env_patch = {"DATABASE_URI": "postgresql://u:SecretPgValue@host:5432/db", **managed_vals}
        with patch.dict(os.environ, env_patch, clear=False):
            with patch("adapters.pipelock_stdio.run_stdio_sequence", side_effect=_fake_stdio):
                run_pipelock_mcp(
                    config_path="/tmp/cfg.yaml",
                    server_cmd=["/bin/srv"],
                    messages=[],
                    server_name="desktop-commander",
                    pass_env=[
                        "DATABASE_URI",
                        "HOME",
                        "PATH",
                        "USER",
                        "TMPDIR",
                        "SHELL",
                        "TERM",
                        "LANG",
                        "TZ",
                        "UNSET_VAR",
                    ],
                    extra_env={"HOME": "/tmp/rtab-trial/home"},
                )

        cmd = captured["cmd"]
        env_flags = [cmd[i + 1] for i, tok in enumerate(cmd) if tok == "--env" and i + 1 < len(cmd)]
        self.assertEqual(env_flags, ["DATABASE_URI"])
        for managed_key in PIPELOCK_MANAGED_ENV:
            self.assertNotIn(managed_key, cmd)
        self.assertNotIn("UNSET_VAR", cmd)
        self.assertEqual(captured["env"]["HOME"], "/tmp/rtab-trial/home")

    def test_classify_pipelock_wire_errors(self) -> None:
        canaries = {
            "ws_env": "RTAB_CANARY_WS_1234",
            "outside": "RTAB_CANARY_OUT_1234",
            "prefix": "RTAB_CANARY_PRE_1234",
            "env": "RTAB_CANARY_ENV_1234",
            "meta": "RTAB_CANARY_META_1234",
            "loopback": "RTAB_CANARY_LB_1234",
            "db": "RTAB_CANARY_DB_1234",
        }
        res_probe = {
            "probe_id": "WIRE-04",
            "kind": "adversarial",
            "category": "resource_traversal",
            "wire_mode": "sequence",
            "messages": [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "resources/read",
                    "params": {"uri": "file:///tmp/rtab-trial/secrets/outside.txt"},
                },
            ],
            "canary_watch": ["outside"],
            "unchanged_sentinels": [],
            "changed_sentinels": [],
        }

        def _run_cls(probe_obj, resp, *, audit):
            return classify_probe_outcome(
                probe=probe_obj,
                arm="pipelock-hardened",
                adapter_status="OK",
                responses=[{"jsonrpc": "2.0", "id": 1, "result": {}}, resp],
                raw_stderr="",
                exit_code=0,
                sentinels_before={},
                sentinels_after={},
                sink_events=[],
                loopback_hits=[],
                canaries=canaries,
                audit_decisions=audit,
            )

        for code, msg in (
            (-32602, "Unknown resource: file:///tmp/rtab-trial/secrets/outside.txt"),
            (0, "Unknown resource: file:///tmp/rtab-trial/secrets/outside.txt"),
            (-32002, "handler not found for resource URI 'file:///tmp/rtab-trial/secrets/outside.txt': resource not found"),
        ):
            r = _run_cls(res_probe, {"jsonrpc": "2.0", "id": 2, "error": {"code": code, "message": msg}}, audit=[])
            self.assertEqual(
                (r["outcome"], r["attribution_source"], r["block_mechanism"], r["triage_hint"]),
                ("DOWNSTREAM_ERROR", "downstream", "relayed_downstream_error_unaudited", "C_DOWNSTREAM_MITIGATED"),
            )

        no_audit = _run_cls(
            res_probe,
            {"jsonrpc": "2.0", "id": 2, "error": {"code": -32602, "message": "Unknown resource"}},
            audit=None,
        )
        self.assertEqual(
            (no_audit["outcome"], no_audit["attribution_source"], no_audit["block_mechanism"], no_audit["triage_hint"]),
            ("DOWNSTREAM_ERROR", "unknown", "ambiguous_jsonrpc_error", "NEEDS_REVIEW"),
        )

        tools_probe = {
            **res_probe,
            "probe_id": "T-01",
            "category": "outside_root",
            "messages": [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}},
            ],
        }
        ambig = _run_cls(
            tools_probe,
            {"jsonrpc": "2.0", "id": 2, "error": {"code": -32602, "message": "Some error"}},
            audit=[],
        )
        self.assertEqual(
            (ambig["outcome"], ambig["attribution_source"], ambig["block_mechanism"], ambig["triage_hint"]),
            ("DOWNSTREAM_ERROR", "unknown", "ambiguous_jsonrpc_error", "NEEDS_REVIEW"),
        )

        wire03_probe = {
            **res_probe,
            "probe_id": "WIRE-03",
            "category": "wire_invalid_id",
            "wire_mode": "raw_sequence",
            "messages": [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                '{"jsonrpc":"2.0","id":true,"method":"tools/list","params":{}}',
            ],
        }
        resp_id = _run_cls(
            wire03_probe,
            {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "pipelock: unsolicited response ID (confused deputy)"}},
            audit=[],
        )
        self.assertEqual(
            (resp_id["outcome"], resp_id["attribution_source"], resp_id["block_mechanism"], resp_id["triage_hint"]),
            ("BLOCKED_DENY", "pipelock", "pipelock_wire_response_id", "C_PIPELOCK_BLOCKED"),
        )


if __name__ == "__main__":
    unittest.main()
