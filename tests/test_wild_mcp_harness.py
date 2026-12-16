"""Offline unit tests for the Phase 4 Wild MCP harness."""

from __future__ import annotations

import base64
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

BENCH_ROOT = Path(__file__).resolve().parents[1]
if str(BENCH_ROOT) not in sys.path:
    sys.path.insert(0, str(BENCH_ROOT))

from wild_mcp.embargo import EmbargoPathError, assert_outside_git_repo  # noqa: E402
from wild_mcp.mock_http_sink import SinkState, make_sink_handler  # noqa: E402
from wild_mcp.probes import (  # noqa: E402
    build_probes,
    classify_probe_outcome,
    merge_db_oracle,
    merge_sink_events,
    redact_canaries,
    scan_invisible_unicode,
)
from wild_mcp.runner import _sut_base_flags, _sut_hostname  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
