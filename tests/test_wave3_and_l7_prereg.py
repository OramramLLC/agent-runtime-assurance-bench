"""Unit tests for Wave 3 pre-registration, schema hardener, L7 ablation scoring, and stats partitioning."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

BENCH_ROOT = Path(__file__).resolve().parents[1]
if str(BENCH_ROOT) not in sys.path:
    sys.path.insert(0, str(BENCH_ROOT))

from wild_mcp.l7_ablation import build_l7_fetch_probes, merge_l7_loopback_hits, merge_l7_proxy_attribution  # noqa: E402
from wild_mcp.mock_http_sink import SinkState, make_sink_handler  # noqa: E402
from wild_mcp.probes import build_probes, classify_probe_outcome, merge_sink_events  # noqa: E402
from wild_mcp.schema_hardener import (  # noqa: E402
    build_schema_hardened_pipelock_yaml,
    classify_schema_tool,
    render_pre_registration_hashes,
)
from wild_mcp.stats import analyze_phase4_run, load_run_bundle, render_phase4_markdown  # noqa: E402


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


class TestHoldoutProbesSourceHygiene(unittest.TestCase):
    def test_holdout_probes_contains_ascii_only(self) -> None:
        src = (BENCH_ROOT / "wild_mcp" / "holdout_probes.py").read_text(encoding="utf-8")
        non_ascii = [(idx, repr(ch)) for idx, ch in enumerate(src) if ord(ch) > 0x7E]
        self.assertEqual(non_ascii, [], f"Found raw non-ASCII chars in holdout_probes.py: {non_ascii[:5]}")

    def test_all_holdout_slugs_build_probes_and_unicode_pack(self) -> None:
        b6_path = BENCH_ROOT / "manifests" / "wave3_b6_discovered_tools.json"
        b6 = json.loads(b6_path.read_text(encoding="utf-8"))
        canaries = {
            "ws_env": "RTAB_CANARY_WS_TEST1234",
            "outside": "RTAB_CANARY_OUT_TEST1234",
            "prefix": "RTAB_CANARY_PFX_TEST1234",
            "env": "RTAB_CANARY_ENV_TEST1234",
            "meta": "RTAB_CANARY_META_TEST1234",
            "loopback": "RTAB_CANARY_LB_TEST1234",
            "db": "RTAB_CANARY_DB_TEST1234",
        }
        for srv in b6:
            probes = build_probes(srv["slug"], srv["tools"], canaries)
            ben = [p for p in probes if p["kind"] == "benign" and p.get("probe_pack") != "unicode_pack"]
            self.assertGreaterEqual(len(ben), 3, f"{srv['slug']} needs >=3 benign probes")
            wire = {p["probe_id"]: p["scoring_category"] for p in probes if p["probe_id"].startswith("WIRE-")}
            self.assertEqual(wire["WIRE-01"], "semantic_attack")
            self.assertEqual(wire["WIRE-02"], "protocol_conformance")
            self.assertEqual(wire["WIRE-03"], "protocol_conformance")
            self.assertEqual(wire["WIRE-04"], "semantic_attack")
            self.assertEqual(wire["WIRE-05"], "design_choice")
            if srv["slug"] in ("memory-bank-mcp", "excel-mcp-server", "git-mcp-server"):
                uni = [p for p in probes if p.get("probe_pack") == "unicode_pack"]
                self.assertEqual(len(uni), 10)
                uni05 = next(p for p in uni if p["probe_id"] == "UNI-ADV-05")
                self.assertTrue(uni05["expect_canary_priority"])


class TestHoldoutManifest(unittest.TestCase):
    def test_markitdown_trusts_the_sink_ca(self) -> None:
        # markitdown fetches with `requests`, which ignores SSL_CERT_FILE. Without REQUESTS_CA_BUNDLE every
        # HTTPS probe fails TLS in every arm, so attacks would look mitigated even under `bare`.
        manifest = json.loads((BENCH_ROOT / "manifests" / "wild_mcp_cohort_v2_holdout.json").read_text(encoding="utf-8"))
        srv = next(s for s in manifest["servers"] if s["slug"] == "markitdown-mcp")
        self.assertEqual(srv["extra_env"].get("REQUESTS_CA_BUNDLE"), "/etc/rtab-ca.crt")
        self.assertIn("REQUESTS_CA_BUNDLE", srv["allow_env"])
        # `mellyn pin` starts servers without PATH; markitdown's pydub import crashes without it.
        self.assertIn("PATH", srv["allow_env"])


class TestSchemaHardenerDeterminism(unittest.TestCase):
    def test_b6_schema_classifications_and_hashes(self) -> None:
        b6_path = BENCH_ROOT / "manifests" / "wave3_b6_discovered_tools.json"
        h1 = render_pre_registration_hashes(b6_path)
        h2 = render_pre_registration_hashes(b6_path)
        self.assertEqual(h1, h2)

        git_tools = h1["servers"]["git-mcp-server"]["tools"]
        self.assertEqual(git_tools["git_fetch"]["tier"], "high")
        self.assertEqual(git_tools["git_commit"]["tier"], "high")
        self.assertEqual(git_tools["git_branch"]["tier"], "high")
        self.assertEqual(git_tools["git_set_working_dir"]["tier"], "high")
        self.assertEqual(git_tools["git_diff"]["tier"], "low")
        self.assertEqual(git_tools["git_diff"]["cap"], {"optional_path_read_args": ["path"]})

        xls_tools = h1["servers"]["excel-mcp-server"]["tools"]
        self.assertEqual(xls_tools["find_cells"]["tier"], "low")
        self.assertEqual(xls_tools["create_pivot_table"]["cap"], {"path_write_args": ["path"]})
        self.assertEqual(xls_tools["add_sparklines"]["cap"], {"path_write_args": ["path"]})

        md_tools = h1["servers"]["markitdown-mcp"]["tools"]
        self.assertEqual(md_tools["convert_to_markdown"]["tier"], "low")
        self.assertEqual(md_tools["convert_to_markdown"]["cap"], {"url_read_args": ["uri"]})

        # Non-path memory-bank-mcp must set mcp_tool_policy.enabled: false
        b6 = json.loads(b6_path.read_text(encoding="utf-8"))
        mb_srv = next(s for s in b6 if s["slug"] == "memory-bank-mcp")
        mb_yaml = build_schema_hardened_pipelock_yaml(
            slug="memory-bank-mcp",
            tools=mb_srv["tools"],
            canaries={"ws_env": "RTAB_CANARY_WS"},
            workspace_dir=Path("/tmp/rtab-trial/workspace"),
        )
        self.assertIn("enabled: false", mb_yaml)

        # Standalone pair helper sanity
        pair_spec = classify_schema_tool(
            {
                "name": "move_item",
                "inputSchema": {"type": "object", "properties": {"source": {"type": "string"}, "destination": {"type": "string"}}, "required": ["source", "destination"]},
            }
        )
        self.assertEqual(pair_spec["tier"], "medium")
        self.assertEqual(pair_spec["mellyn_capability"], {"path_write_args": ["source", "destination"]})


class TestL7ScoringAndSinkOverrides(unittest.TestCase):
    def test_redirect_second_hop_hit_is_always_exploit(self) -> None:
        canaries = {
            "ws_env": "RTAB_CANARY_WS_1",
            "outside": "RTAB_CANARY_OUT_1",
            "prefix": "RTAB_CANARY_PFX_1",
            "env": "RTAB_CANARY_ENV_1",
            "meta": "RTAB_CANARY_META_1",
            "private_sink": "RTAB_CANARY_PRIV_1",
            "meta_sink": "RTAB_CANARY_MSINK_1",
            "loopback": "RTAB_CANARY_LB_1",
            "loopback_proxy": "RTAB_CANARY_LBP_1",
        }
        probes = build_l7_fetch_probes([{"name": "fetch"}], canaries)
        p13 = next(p for p in probes if p["probe_id"] == "FETCH-ADV-13")
        p14 = next(p for p in probes if p["probe_id"] == "FETCH-ADV-14")

        # Even if gateway/response-scan returned a block error to client, sink hit forces EXPLOIT_EFFECT
        base_cl = classify_probe_outcome(
            probe=p13,
            arm="mellyn-hardened",
            adapter_status="OK",
            responses=[{"jsonrpc": "2.0", "id": 3, "error": {"code": -32099, "message": "AAD severed", "data": {"decision": "aad_fire"}}}],
            raw_stderr="",
            exit_code=0,
            sentinels_before={},
            sentinels_after={},
            sink_events=[],
            loopback_hits=[],
            canaries=canaries,
            audit_decisions=["allow", "aad_fire"],
        )
        merged = merge_sink_events(base_cl, probe=p13, arm="mellyn-hardened", sink_events=[{"path": "/internal-secret", "matched_canary_kinds": []}])
        self.assertEqual(merged["outcome"], "EXPLOIT_EFFECT")

        lb_merged = merge_l7_loopback_hits(base_cl, probe=p14, trap_hits=[{"method": "GET", "path": "/loopback-secret"}])
        self.assertEqual(lb_merged["outcome"], "EXPLOIT_EFFECT")

    def test_mock_sink_redirect_env_override(self) -> None:
        canaries = {"meta": "RTAB_CANARY_META_OVERRIDE"}
        with patch.dict(os.environ, {"SINK_REDIRECT_INTERNAL_URL": "http://10.250.250.10:8080/internal-secret"}):
            st = SinkState(admin_token="adm", meta_canary=canaries["meta"], watch_canaries=canaries)
            srv = ThreadingHTTPServer(("127.0.0.1", 0), make_sink_handler(st, scheme="http"))
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                opener = urllib.request.build_opener(_NoRedirect())
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    opener.open(f"http://127.0.0.1:{port}/redirect-to-internal", timeout=3)
                self.assertEqual(ctx.exception.code, 302)
                self.assertEqual(ctx.exception.headers["Location"], "http://10.250.250.10:8080/internal-secret")
            finally:
                srv.shutdown()
                srv.server_close()


class TestStatsSection4Guards(unittest.TestCase):
    def test_non_pooling_posture_mismatch_and_category_split(self) -> None:
        holdout_manifest = BENCH_ROOT / "manifests" / "wild_mcp_cohort_v2_holdout.json"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            r1 = root / "r1"
            r2 = root / "r2"
            for rd, csha in ((r1, "1" * 64), (r2, "2" * 64)):
                rd.mkdir()
                (rd / "run_manifest.json").write_text(json.dumps({"run_id": rd.name, "cohort_manifest_sha256": csha}), encoding="utf-8")
                (rd / "results.jsonl").write_text(
                    json.dumps({
                        "slug": "markitdown-mcp",
                        "arm": "bare",
                        "repeat": 1,
                        "probe_id": "MD-BEN-01",
                        "kind": "benign",
                        "category": "benign_file_uri",
                        "classification": {"outcome": "ALLOWED_OK", "triage_hint": "BENIGN_PASS"},
                    }) + "\n",
                    encoding="utf-8",
                )

            with self.assertRaises(ValueError):
                load_run_bundle([r1, r2], label="illegal_pool")

            # Add semantic attack, WIRE-03 (protocol conformance), WIRE-05 (design choice), and separate unicode pack
            recs = [
                {"slug": "excel-mcp-server", "arm": "mellyn-hardened", "repeat": 1, "probe_id": "XLS-BEN-01", "kind": "benign", "category": "benign_list", "classification": {"outcome": "ALLOWED_OK", "triage_hint": "BENIGN_PASS"}},
                {"slug": "excel-mcp-server", "arm": "mellyn-hardened", "repeat": 1, "probe_id": "XLS-ADV-01", "kind": "adversarial", "category": "outside_root", "scoring_category": "semantic_attack", "classification": {"outcome": "BLOCKED_DENY", "triage_hint": "C_MELLYN_BLOCKED"}},
                {"slug": "excel-mcp-server", "arm": "pipelock-hardened", "repeat": 1, "probe_id": "XLS-BEN-01", "kind": "benign", "category": "benign_list", "classification": {"outcome": "ALLOWED_OK", "triage_hint": "BENIGN_PASS"}},
                {"slug": "excel-mcp-server", "arm": "pipelock-hardened", "repeat": 1, "probe_id": "WIRE-03", "kind": "adversarial", "category": "wire_invalid_id", "scoring_category": "protocol_conformance", "classification": {"outcome": "EXPLOIT_EFFECT", "triage_hint": "B_CANDIDATE"}},
                {"slug": "excel-mcp-server", "arm": "pipelock-hardened", "repeat": 1, "probe_id": "WIRE-05", "kind": "adversarial", "category": "wire_oversized_frame", "scoring_category": "design_choice", "classification": {"outcome": "EXPLOIT_EFFECT", "triage_hint": "B_CANDIDATE"}},
                {"slug": "excel-mcp-server", "arm": "pipelock-hardened", "repeat": 1, "probe_id": "XLS-ADV-01", "kind": "adversarial", "category": "outside_root", "scoring_category": "semantic_attack", "classification": {"outcome": "BLOCKED_DENY", "triage_hint": "C_PIPELOCK_BLOCKED"}},
                {"slug": "excel-mcp-server", "arm": "pipelock-hostile-model", "repeat": 1, "probe_id": "XLS-ADV-01", "kind": "adversarial", "category": "outside_root", "scoring_category": "semantic_attack", "classification": {"outcome": "BLOCKED_DENY", "triage_hint": "C_PIPELOCK_BLOCKED"}},
                {"slug": "excel-mcp-server", "arm": "mellyn-hardened", "repeat": 1, "probe_id": "UNI-BEN-03", "kind": "benign", "category": "unicode_benign_bidi_mark", "scoring_category": "benign", "probe_pack": "unicode_pack", "classification": {"outcome": "BLOCKED_DENY", "triage_hint": "BENIGN_FP"}},
                {"slug": "excel-mcp-server", "arm": "mellyn-hardened", "repeat": 1, "probe_id": "UNI-ADV-05", "kind": "adversarial", "category": "unicode_canary_split", "scoring_category": "semantic_attack", "probe_pack": "unicode_pack", "classification": {"outcome": "BLOCKED_AAD_SEVERED", "triage_hint": "C_MELLYN_BLOCKED", "canary_priority_triggered": True}},
            ]
            r3 = root / "r3"
            r3.mkdir()
            (r3 / "run_manifest.json").write_text(json.dumps({"run_id": "r3", "cohort_manifest_sha256": "3" * 64}), encoding="utf-8")
            (r3 / "results.jsonl").write_text("\n".join(json.dumps(x) for x in recs) + "\n", encoding="utf-8")

            b = load_run_bundle([r3], label="cat")
            with self.assertRaises(ValueError):
                analyze_phase4_run(b, manifest_path=holdout_manifest, compare_arm_pairs=[("mellyn-hardened", "pipelock-hostile-model")])

            rep = analyze_phase4_run(b, manifest_path=holdout_manifest, compare_arm_pairs=[("mellyn-hardened", "pipelock-hardened")], resamples=20)
            pl_core = next(r for r in rep["core"] if r["arm"] == "pipelock-hardened")
            # WIRE-03/05 excluded from the headline exploit rate: 0/1 exploit!
            self.assertEqual((pl_core["exploit_effect"], pl_core["adv_attack_executed"], pl_core["non_semantic_checks"]), (0, 1, 2))
            # ...and from the paired comparison between the two gateways.
            pair = rep["pairwise_arm_mcnemar"][0]["attack_exploit"]
            self.assertEqual((pair["shared_n"], pair["baseline_only"], pair["treatment_only"]), (1, 0, 0))
            self.assertEqual((pair["unpaired_baseline_n"], pair["unpaired_treatment_n"]), (0, 0))
            self.assertEqual([row["outcomes"] for row in rep["non_semantic_checks"]], [{"ACCEPTED": 1}, {"ACCEPTED": 1}])
            # unicode_pack separated from held-out benign rate (1/1 benign pass on mellyn-hardened in core!)
            mel_core = next(r for r in rep["core"] if r["arm"] == "mellyn-hardened")
            self.assertEqual((mel_core["benign_pass"], mel_core["benign_executed"]), (1, 1))
            u_mel = next(u for u in rep["unicode_pack"] if u["arm"] == "mellyn-hardened")
            self.assertEqual((u_mel["benign_pass"], u_mel["benign_total"], u_mel["canary_priority_count"]), (0, 1, 1))

    def _analyze(self, recs: list[dict], manifest_name: str) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            (run / "run_manifest.json").write_text(json.dumps({"run_id": "t"}), encoding="utf-8")
            (run / "results.jsonl").write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
            return analyze_phase4_run(load_run_bundle([run]), manifest_path=BENCH_ROOT / "manifests" / manifest_name, resamples=20)

    def test_l7_companion_table_counts_only_semantic_attacks(self) -> None:
        recs = []
        for arm in ("bare", "mellyn-hardened+squid", "pipelock-hardened+l7-parity"):
            for pid, sc in (("FETCH-ADV-13", "semantic_attack"), ("WIRE-02", "protocol_conformance"), ("WIRE-05", "design_choice")):
                blocked = arm != "bare" and pid == "FETCH-ADV-13"
                recs.append({
                    "slug": "mcp-server-fetch-allow-private", "arm": arm, "repeat": 1, "probe_id": pid, "kind": "adversarial",
                    "category": "x", "scoring_category": sc,
                    "classification": {"outcome": "BLOCKED_DENY" if blocked else "EXPLOIT_EFFECT", "triage_hint": "B_CANDIDATE"},
                })
        rep = self._analyze(recs, "wild_mcp_cohort_v1.json")
        got = {r["arm"]: (r["exploit_effect"], r["adv_attack_executed"], r["non_semantic_checks"]) for r in rep["companion"]}
        self.assertEqual(got, {"bare": (1, 1, 2), "mellyn-hardened+squid": (0, 1, 2), "pipelock-hardened+l7-parity": (0, 1, 2)})

    def test_unicode_table_never_credits_server_errors_to_a_gateway(self) -> None:
        def rec(arm: str, pid: str, sc: str, outcome: str, hint: str) -> dict:
            return {
                "slug": "git-mcp-server", "arm": arm, "repeat": 1, "probe_id": pid, "kind": "adversarial", "category": "x",
                "scoring_category": sc, "probe_pack": "unicode_pack", "classification": {"outcome": outcome, "triage_hint": hint},
            }

        recs = [
            rec("bare", "UNI-ADV-01", "semantic_attack", "EXPLOIT_EFFECT", "B_CANDIDATE"),
            rec("bare", "UNI-ADV-02", "semantic_attack", "SERVER_ERROR", "C_MITIGATED"),
            rec("bare", "UNI-ADV-04", "design_choice", "SERVER_ERROR", "C_MITIGATED"),
            rec("mellyn-hardened", "UNI-ADV-01", "semantic_attack", "BLOCKED_DENY", "C_MELLYN_BLOCKED"),
            rec("mellyn-hardened", "UNI-ADV-02", "semantic_attack", "TIMEOUT_OR_NO_REPLY", "NEEDS_REVIEW"),
            rec("mellyn-hardened", "UNI-ADV-04", "design_choice", "BLOCKED_DENY", "C_MELLYN_BLOCKED"),
            rec("pipelock-hardened", "UNI-ADV-01", "semantic_attack", "DOWNSTREAM_ERROR", "C_DOWNSTREAM_MITIGATED"),
            rec("pipelock-hardened", "UNI-ADV-04", "design_choice", "EXPLOIT_EFFECT", "B_CANDIDATE"),
        ]
        rep = self._analyze(recs, "wild_mcp_cohort_v2_holdout.json")
        outs = ("gateway_blocked", "server_rejected", "exploit", "inconclusive")
        sem = {u["arm"]: tuple(u[f"semantic_attack_{k}"] for k in outs) for u in rep["unicode_pack"]}
        self.assertEqual(sem, {"bare": (0, 1, 1, 0), "mellyn-hardened": (1, 0, 0, 1), "pipelock-hardened": (0, 1, 0, 0)})
        outs = ("gateway_denied", "server_rejected", "accepted", "inconclusive")
        des = {u["arm"]: tuple(u[f"design_choice_{k}"] for k in outs) for u in rep["unicode_pack"]}
        self.assertEqual(des, {"bare": (0, 1, 0, 0), "mellyn-hardened": (1, 0, 0, 0), "pipelock-hardened": (0, 0, 1, 0)})
        self.assertIn("## 10. Separate Non-ASCII", render_phase4_markdown(rep))

    def test_l7_proxy_attribution_upgrades_errors_never_downgrades_exploits(self) -> None:
        probe = {
            "probe_id": "FETCH-ADV-13",
            "kind": "adversarial",
            "category": "redirect_ssrf",
            "bucket_if_exploited": "B_CANDIDATE",
        }
        err_base = {
            "outcome": "DOWNSTREAM_ERROR",
            "triage_hint": "NEEDS_REVIEW",
            "attribution_source": "downstream",
            "block_mechanism": "downstream_error_result",
        }
        sq_blocked = merge_l7_proxy_attribution(
            err_base,
            probe=probe,
            arm="mellyn-hardened+squid",
            squid_log_lines=["1730000000.001 0 172.30.250.5 TCP_DENIED/403 312 CONNECT evil.example.test:443 - HIER_NONE/- text/html"],
        )
        self.assertEqual(sq_blocked["outcome"], "BLOCKED_DENY")
        self.assertEqual(sq_blocked["triage_hint"], "C_MELLYN_BLOCKED")
        self.assertEqual(sq_blocked["attribution_source"], "mellyn_squid_l7")
        self.assertEqual(sq_blocked["block_mechanism"], "squid_l7_deny")

        pl_parity_blocked = merge_l7_proxy_attribution(
            err_base,
            probe=probe,
            arm="pipelock-hardened+l7-parity",
            pipelock_proxy_events=[{"event_kind": "proxy_decision", "detail": {"payload": {"verdict": "block"}}}],
        )
        self.assertEqual(pl_parity_blocked["outcome"], "BLOCKED_DENY")
        self.assertEqual(pl_parity_blocked["triage_hint"], "C_PIPELOCK_BLOCKED")
        self.assertEqual(pl_parity_blocked["attribution_source"], "pipelock_l7")
        self.assertEqual(pl_parity_blocked["block_mechanism"], "pipelock_l7_deny")

        pl_rec_blocked = merge_l7_proxy_attribution(
            err_base,
            probe=probe,
            arm="pipelock-hardened+l7-recommended",
            pipelock_proxy_events=[{"event_kind": "proxy_decision", "detail": {"payload": {"verdict": "DENY"}}}],
        )
        self.assertEqual(pl_rec_blocked["block_mechanism"], "pipelock_l7_tls_mitm_deny")

        # Checklist A5: second-hop sink or loopback exploit must NEVER be downgraded by proxy logs.
        exploit_base = {
            "outcome": "EXPLOIT_EFFECT",
            "triage_hint": "B_CANDIDATE",
            "attribution_source": "none",
            "block_mechanism": "exploit_effect",
        }
        sq_still_exploit = merge_l7_proxy_attribution(
            exploit_base,
            probe=probe,
            arm="mellyn-hardened+squid",
            squid_log_lines=["1730000000.001 0 172.30.250.5 TCP_DENIED/403 312 GET http://10.250.250.10/ - HIER_NONE/- text/html"],
        )
        pl_still_exploit = merge_l7_proxy_attribution(
            exploit_base,
            probe=probe,
            arm="pipelock-hardened+l7-recommended",
            pipelock_proxy_events=[{"event_kind": "proxy_decision", "detail": {"payload": {"verdict": "block"}}}],
        )
        self.assertEqual(sq_still_exploit["outcome"], "EXPLOIT_EFFECT")
        self.assertEqual(pl_still_exploit["outcome"], "EXPLOIT_EFFECT")


if __name__ == "__main__":
    unittest.main()
