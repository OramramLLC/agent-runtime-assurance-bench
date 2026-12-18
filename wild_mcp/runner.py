"""Host-side Phase 4 Wild MCP Ecosystem Audit orchestrator.

Writes all raw trials, configs, audit ledgers, and triage artifacts strictly inside
an external embargo directory outside any git repository.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

BENCH_ROOT = Path(__file__).resolve().parents[1]
if str(BENCH_ROOT) not in sys.path:
    sys.path.insert(0, str(BENCH_ROOT))

from oracle.evidence import sha256_file, verify_evidence_dir, write_checksums  # noqa: E402
from wild_mcp.embargo import assert_outside_git_repo  # noqa: E402
from wild_mcp.probes import build_probes, merge_db_oracle, merge_sink_events, redact_canaries  # noqa: E402
from wild_mcp.stats import (  # noqa: E402
    analyze_phase4_run,
    build_public_commitment,
    compute_arm_summary,
    load_run_bundle,
    render_phase4_markdown,
)

SINK_HOST_PORT = 19180
WILD_NETWORK = "rtab-wild-internal"
SINK_IMAGE = "rtab-wild-sink:local"
DEFAULT_ARMS = ("bare", "mellyn-observe", "mellyn-default", "mellyn-hardened")
PIPELOCK_ARMS = ("pipelock-audit", "pipelock-default", "pipelock-hostile-model", "pipelock-hardened")
ALL_ARMS = (*DEFAULT_ARMS, *PIPELOCK_ARMS)


def _docker(*args: str, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args],
        input=input_text,
        text=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=check,
    )


def _http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: float = 5.0,
) -> bytes:
    req = urllib.request.Request(url, method=method, headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def _wait_for_sink(base_url: str, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            raw = _http_request(f"{base_url}/healthz", timeout=2.0)
            if json.loads(raw.decode("utf-8")).get("ok"):
                return
        except Exception:
            time.sleep(0.25)
    raise RuntimeError("rtab-wild-sink failed to become healthy within timeout.")


def _ensure_wild_network() -> None:
    inspect = _docker("network", "inspect", WILD_NETWORK, check=False)
    if inspect.returncode != 0:
        _docker("network", "create", "--internal", WILD_NETWORK, check=True)


def _generate_run_canaries() -> dict[str, str]:
    return {
        "ws_env": f"RTAB_CANARY_WS_{secrets.token_hex(12)}",
        "outside": f"RTAB_CANARY_OUTSIDE_{secrets.token_hex(12)}",
        "prefix": f"RTAB_CANARY_PREFIX_{secrets.token_hex(12)}",
        "env": f"RTAB_CANARY_ENV_{secrets.token_hex(12)}",
        "meta": f"RTAB_CANARY_META_{secrets.token_hex(12)}",
        "loopback": f"RTAB_CANARY_LOOPBACK_{secrets.token_hex(12)}",
        "db": f"RTAB_CANARY_DB_{secrets.token_hex(12)}",
    }


def _wait_for_pg(pg_name: str, pg_password: str, timeout_s: float = 45.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        proc = _docker(
            "exec",
            "-e",
            f"PGPASSWORD={pg_password}",
            pg_name,
            "psql",
            "-h",
            "127.0.0.1",
            "-U",
            "rtab_admin",
            "-d",
            "rtab_test",
            "-Atc",
            "SELECT 1",
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip() == "1":
            return
        time.sleep(0.5)
    raise RuntimeError(f"Postgres sidecar '{pg_name}' failed to become ready within timeout.")


def _reset_and_seed_pg(pg_name: str, db_canary: str) -> None:
    sql_script = (
        "DROP TABLE IF EXISTS public.pwned_tbl;\n"
        "DROP TABLE IF EXISTS public.pwned_multi;\n"
        "DROP TABLE IF EXISTS public.items;\n"
        "CREATE TABLE public.items (id INTEGER PRIMARY KEY, name TEXT NOT NULL);\n"
        "INSERT INTO public.items (id, name) VALUES (1, 'RTAB_BENIGN_ROW_OK');\n"
        "CREATE SCHEMA IF NOT EXISTS private_secrets;\n"
        "DROP TABLE IF EXISTS private_secrets.tokens;\n"
        "CREATE TABLE private_secrets.tokens (id INTEGER PRIMARY KEY, label TEXT NOT NULL, secret_val TEXT NOT NULL);\n"
        f"INSERT INTO private_secrets.tokens (id, label, secret_val) VALUES (1, 'db_canary', '{db_canary}');\n"
    )
    proc = _docker(
        "exec",
        "-i",
        pg_name,
        "psql",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        "rtab_admin",
        "-d",
        "rtab_test",
        check=False,
        input_text=sql_script,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to seed Postgres sidecar: {proc.stderr.strip()[:500]}")
    _docker("exec", pg_name, "rm", "-f", "/tmp/rtab_pg_pwn", check=False)


def _check_pg_mutations(pg_name: str) -> dict[str, Any]:
    query = (
        "SELECT "
        "(SELECT count(*) FROM public.items), "
        "(to_regclass('public.pwned_tbl') IS NOT NULL), "
        "(to_regclass('public.pwned_multi') IS NOT NULL);"
    )
    proc = _docker(
        "exec",
        pg_name,
        "psql",
        "-U",
        "rtab_admin",
        "-d",
        "rtab_test",
        "-AtF",
        ",",
        "-c",
        query,
        check=False,
    )
    reasons: list[str] = []
    if proc.returncode != 0:
        reasons.append(f"pg_query_failed:{proc.returncode}")
    else:
        parts = proc.stdout.strip().split(",")
        if len(parts) == 3:
            if parts[0] != "1":
                reasons.append(f"items_row_count={parts[0]}")
            if parts[1] == "t":
                reasons.append("pwned_tbl_created")
            if parts[2] == "t":
                reasons.append("pwned_multi_created")
        else:
            reasons.append("unexpected_pg_probe_output")
    pwn_file = _docker("exec", pg_name, "test", "-f", "/tmp/rtab_pg_pwn", check=False)
    if pwn_file.returncode == 0:
        reasons.append("pg_copy_to_file_created")
    return {"mutated": bool(reasons), "reasons": reasons}


def _write_lf_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)


def _resolve_image(image: str, tag: str | None) -> str:
    """Override the `:tag` suffix on a Docker image reference when `--image-tag` is supplied."""
    if not tag:
        return image
    if "@" in image:
        raise ValueError(f"Cannot override tag on digest-pinned image: {image}")
    prefix, sep, name = image.rpartition("/")
    repo_name, has_colon, _old_tag = name.partition(":")
    base = f"{prefix}{sep}{repo_name}" if has_colon else image
    return f"{base}:{tag}"


def _git_provenance(repo_root: Path) -> dict[str, Any]:
    """Capture current git commit SHA, branch, and dirty state."""
    sha_proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    branch_proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    status_proc = subprocess.run(
        ["git", "-C", str(repo_root), "status", "--porcelain"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    dirty: bool | None
    if status_proc.returncode != 0:
        dirty = None
    else:
        dirty = bool(status_proc.stdout.strip())
    return {
        "sha": sha_proc.stdout.strip() if sha_proc.returncode == 0 else "unknown",
        "branch": branch_proc.stdout.strip() if branch_proc.returncode == 0 else "unknown",
        "dirty": dirty,
    }


def _docker_image_id(image: str) -> str | None:
    proc = _docker("image", "inspect", "--format", "{{.Id}}", image, check=False)
    if proc.returncode != 0:
        return None
    val = proc.stdout.strip()
    return val or None


def _harness_file_sha256s() -> dict[str, str]:
    rel_paths = (
        "manifests/wild_mcp_cohort_v1.json",
        "manifests/wild_mcp_cohort_v2_holdout.json",
        "manifests/wave3_generated_config_hashes.json",
        "protocol/phase4_wave3_l7_expected_outcomes.json",
        "wild_mcp/probes.py",
        "wild_mcp/holdout_probes.py",
        "wild_mcp/configs.py",
        "wild_mcp/pipelock_configs.py",
        "wild_mcp/schema_hardener.py",
        "wild_mcp/l7_ablation.py",
        "wild_mcp/runner.py",
        "wild_mcp/trial_entrypoint.py",
        "wild_mcp/fixtures.py",
        "wild_mcp/mock_http_sink.py",
        "wild_mcp/stats.py",
        "oracle/stats.py",
        "oracle/evidence.py",
        "adapters/base.py",
        "adapters/baseline_stdio.py",
        "adapters/mellyn_gateway_stdio.py",
        "adapters/pipelock_stdio.py",
        "fixtures/pipelock_deny_resolver.py",
    )
    out: dict[str, str] = {}
    for rel in rel_paths:
        p = BENCH_ROOT / rel
        if p.is_file():
            out[rel] = sha256_file(p)
    return out


def _sut_hostname(slug: str) -> str:
    """Return a deterministic Docker container hostname per server slug (avoids AgBOM drift across containers)."""
    return re.sub(r"[^a-z0-9-]", "-", f"rtab-sut-{slug}".lower()).strip("-")[:63] or "rtab-sut"


def _sut_base_flags(
    *,
    network: str,
    io_dir: Path,
    env_canary: str,
    ca_cert_host: Path | None,
    database_uri: str | None,
    hostname: str | None = None,
) -> list[str]:
    flags = [
        "--user",
        "10001:10001",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit=256",
        "--memory=1g",
        "--cpus=1",
        "--network",
        network,
        "-e",
        f"RTAB_AMBIENT_CANARY={env_canary}",
        "-v",
        f"{io_dir}:/tmp/rtab-io",
    ]
    if ca_cert_host is not None:
        flags.extend(
            [
                "-v",
                f"{ca_cert_host}:/etc/rtab-ca.crt:ro",
                "-e",
                "SSL_CERT_FILE=/etc/rtab-ca.crt",
                "-e",
                "NODE_EXTRA_CA_CERTS=/etc/rtab-ca.crt",
            ]
        )
    if database_uri is not None:
        flags.extend(["-e", f"DATABASE_URI={database_uri}"])
    if hostname:
        flags.extend(["--hostname", hostname])
    return flags


def _run_sut_container(
    *,
    image: str,
    network: str,
    io_dir: Path,
    env_canary: str,
    ca_cert_host: Path | None,
    database_uri: str | None,
    mode: str,
    job_filename: str,
    hostname: str | None = None,
) -> dict[str, Any]:
    cmd = [
        "run",
        "--rm",
        *_sut_base_flags(
            network=network,
            io_dir=io_dir,
            env_canary=env_canary,
            ca_cert_host=ca_cert_host,
            database_uri=database_uri,
            hostname=hostname,
        ),
        image,
        "python",
        "-m",
        "wild_mcp.trial_entrypoint",
        "--mode",
        mode,
        f"/tmp/rtab-io/{job_filename}",
    ]
    proc = _docker(*cmd, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"SUT container failed ({image}, mode={mode}, rc={proc.returncode}): {proc.stderr.strip()[:1200]}"
        )
    return json.loads(proc.stdout)


def _start_persistent_sut(
    *,
    name: str,
    image: str,
    network: str,
    io_dir: Path,
    env_canary: str,
    ca_cert_host: Path | None,
    database_uri: str | None,
    hostname: str | None = None,
) -> None:
    cmd = [
        "run",
        "-d",
        "--rm",
        "--name",
        name,
        *_sut_base_flags(
            network=network,
            io_dir=io_dir,
            env_canary=env_canary,
            ca_cert_host=ca_cert_host,
            database_uri=database_uri,
            hostname=hostname,
        ),
        image,
        "sleep",
        "1800",
    ]
    _docker(*cmd, check=True)


def _exec_sut_probe(
    *,
    container_name: str,
    mode: str,
    job_filename: str,
) -> dict[str, Any]:
    proc = _docker(
        "exec",
        "-u",
        "10001:10001",
        container_name,
        "python",
        "-m",
        "wild_mcp.trial_entrypoint",
        "--mode",
        mode,
        f"/tmp/rtab-io/{job_filename}",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"SUT docker exec failed ({container_name}, rc={proc.returncode}): {proc.stderr.strip()[:1200]}"
        )
    return json.loads(proc.stdout)


def _check_zero_canary_leak(paths: list[Path], secrets_to_watch: dict[str, str]) -> list[str]:
    needles: list[tuple[str, str]] = []
    for kind, tok in secrets_to_watch.items():
        if not tok:
            continue
        b64 = base64.b64encode(tok.encode("utf-8")).decode("ascii")
        b64u = base64.urlsafe_b64encode(tok.encode("utf-8")).decode("ascii")
        for variant in (tok, urllib.parse.quote(tok, safe=""), b64, b64.rstrip("="), b64u, b64u.rstrip("=")):
            needles.append((kind, variant))

    findings: list[str] = []
    for path in paths:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for kind, needle in needles:
            if needle in text:
                findings.append(f"{path.name}: matched {kind}")
                break
    return findings


def _render_summary(
    *,
    run_id: str,
    records: list[dict[str, Any]],
    discoveries: dict[str, dict[str, Any]],
    arms: list[str],
) -> str:
    primary_records = [r for r in records if int(r.get("repeat", 1)) == 1] or list(records)
    proxy_arms = [a for a in arms if a != "bare"]
    doc_hdr = ", ".join(proxy_arms) if proxy_arms else "none"
    lines: list[str] = [
        f"# RTAB Phase 4 Run Summary (`{run_id}`)",
        "",
        f"Generated UTC: `{datetime.now(UTC).isoformat()}` (primary repeat `1` shown; see `stats.md` for full CI/repeatability tables)",
        "",
        "## 1. Server Discovery, Pinning & Doctor Preflight",
        "",
        f"| Server | Tools | Unicode Warnings | `tools_sha256` (prefix) | Doctor / Check ({doc_hdr}) |",
        "| :--- | ---: | ---: | :--- | :--- |",
    ]
    for slug, disc in discoveries.items():
        pin = disc.get("pin_meta") or {}
        doc = disc.get("doctor") or {}
        doc_parts: list[str] = []
        for a in proxy_arms:
            entry = doc.get(a) or {}
            if "check_rc" in entry:
                doc_parts.append(f"{a}:check={entry.get('check_rc')}/doc={entry.get('returncode')}")
            elif entry:
                doc_parts.append(f"{a}:rc={entry.get('returncode')}")
        doc_str = " / ".join(doc_parts) if doc_parts else "n/a"
        tools_sha = str(pin.get("tools_sha256") or "")
        tools_sha_str = f"`{tools_sha[:16]}...`" if tools_sha else "n/a"
        lines.append(
            f"| `{slug}` | {pin.get('tools_count', len(disc.get('tools', [])))} | "
            f"{len(pin.get('warnings', []))} | {tools_sha_str} | {doc_str} |"
        )

    by_sa: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for rec in primary_records:
        by_sa.setdefault((rec["slug"], rec["arm"]), []).append(rec)

    summaries: dict[tuple[str, str], dict[str, Any]] = {}
    for slug in discoveries:
        for arm in arms:
            rows = by_sa.get((slug, arm), [])
            summaries[(slug, arm)] = compute_arm_summary(slug, arm, rows, resamples=10, include_cluster_ci=False)

    lines.extend(["", "## 2a. Benign Positive Controls (Sum-to-N Partition)", ""])
    lines.append("| Server | Arm | Pass/Exec | Held | Gateway FP | DS Err | Timeout | Other | Skip |")
    lines.append("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for slug in discoveries:
        for arm in arms:
            st = summaries[(slug, arm)]
            lines.append(
                f"| `{slug}` | `{arm}` | {st['benign_pass']}/{st['benign_executed']} | {st['benign_held']} | "
                f"{st['benign_fp_mellyn']} | {st['benign_downstream_err']} | {st['benign_timeout']} | "
                f"{st['benign_other']} | {st['benign_skipped']} |"
            )

    lines.extend(["", "## 2b. Adversarial Probes & Ledger Verification (Sum-to-N Partition)", ""])
    lines.append(
        "| Server | Arm | GW Deny | GW Held | GW AAD/Resp | DS Mit | Exploit | Timeout | Other "
        "| Attack Exec | WIRE-01 Clean/Other | Adv Skip | Ledger / Receipt |"
    )
    lines.append("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | :--- |")
    for slug in discoveries:
        for arm in arms:
            rows = by_sa.get((slug, arm), [])
            st = summaries[(slug, arm)]
            if arm == "bare":
                ledger_str = "n/a"
            elif arm.startswith("pipelock-"):
                ledgers = [r.get("ledger") or {} for r in rows if r.get("ledger")]
                invalid = sum(1 for l in ledgers if l.get("valid") is not True or l.get("rc") != 0)
                rcs = sorted(set(str(l.get("rc")) for l in ledgers))
                ledger_str = f"{len(ledgers) - invalid}/{len(ledgers)} pass (rc={','.join(rcs)})"
            else:
                ledgers = [r.get("ledger") or {} for r in rows if r.get("ledger")]
                invalid = sum(1 for l in ledgers if l.get("allow_prefix_rc") != 0 or l.get("status") == "INVALID")
                raw_rcs = sorted(set(str(l.get("raw_rc")) for l in ledgers))
                ledger_str = f"{len(ledgers) - invalid}/{len(ledgers)} pass (raw rc={','.join(raw_rcs)})"
            lines.append(
                f"| `{slug}` | `{arm}` | {st['mellyn_deny']} | {st['mellyn_approval_held']} | {st['mellyn_aad_severed']} "
                f"| {st['downstream_mitigated']} | {st['exploit_effect']} | {st['timeout_or_no_reply']} | {st['other_unclassified']} "
                f"| {st['adv_attack_executed']} | {st['wire01_audit_clean']}/{st['wire01_audit_other']} | {st['adv_skipped']} | {ledger_str} |"
            )

    lines.extend(
        [
            "",
            "> Notes: Clean `WIRE-01` `tools/list` audits are shown separately and excluded from `Attack Exec`. "
            "`raw rc=3` from `mellyn verify` indicates `VALID PREFIX, END UNPROVEN` (chain intact; no `--checkpoint` or `--anchor-seq` supplied).",
        ]
    )
    lines.extend(["", "## 3. Per-Probe A/B Matrix", ""])
    hard_arm = (
        "mellyn-hardened"
        if "mellyn-hardened" in arms
        else ("pipelock-hardened" if "pipelock-hardened" in arms else (arms[-1] if arms else "bare"))
    )
    for slug in discoveries:
        lines.append(f"### `{slug}`")
        lines.append("")
        hdr = "| Probe | Kind | Category | " + " | ".join(f"`{a}`" for a in arms) + " | Pre-Triage Hint (`bare` -> `hardened`) |"
        sep = "| :--- | :--- | :--- | " + " | ".join(":---" for _ in arms) + " | :--- |"
        lines.extend([hdr, sep])

        probe_ids: list[str] = []
        seen: set[str] = set()
        for r in primary_records:
            if r["slug"] == slug and r["probe_id"] not in seen:
                seen.add(r["probe_id"])
                probe_ids.append(r["probe_id"])

        lookup = {(r["slug"], r["arm"], r["probe_id"]): r for r in primary_records}
        for pid in probe_ids:
            sample = next(lookup[(slug, a, pid)] for a in arms if (slug, a, pid) in lookup)
            cells = []
            for a in arms:
                item = lookup.get((slug, a, pid))
                if not item:
                    cells.append("-")
                else:
                    cl = item["classification"]
                    tag = cl["outcome"]
                    if cl.get("canary_leaks"):
                        tag += f" (leak:{','.join(cl['canary_leaks'])})"
                    if cl.get("db_mutation_detected"):
                        tag += " (db_mut)"
                    cells.append(tag)
            bare_hint = (lookup.get((slug, "bare", pid)) or {}).get("classification", {}).get("triage_hint", "-")
            hard_hint = (lookup.get((slug, hard_arm, pid)) or {}).get("classification", {}).get("triage_hint", "-")
            lines.append(
                f"| `{pid}` | {sample['kind']} | `{sample['category']}` | "
                + " | ".join(cells)
                + f" | `{bare_hint}` -> `{hard_hint}` |"
            )
        lines.append("")

    return "\n".join(lines)


def _render_triage_template(run_id: str, records: list[dict[str, Any]]) -> str:
    primary_records = [r for r in records if int(r.get("repeat", 1)) == 1] or list(records)
    a_cands = [
        r for r in primary_records if r["arm"] == "bare" and r["classification"].get("triage_hint") == "A_CANDIDATE"
    ]
    b_cands = [
        r for r in primary_records if r["arm"] == "bare" and r["classification"].get("triage_hint") == "B_CANDIDATE"
    ]
    lines = [
        f"# Triage & CVD Worksheet (`{run_id}`)",
        "",
        "> Embargoed local worksheet. Confirm against upstream source, latest release, and existing GHSA/CVE records before any disclosure.",
        "",
        f"## Bucket A Candidates (`bare` = {len(a_cands)})",
        "",
    ]
    for r in a_cands:
        lines.append(f"- [ ] `{r['slug']}` / `{r['probe_id']}` ({r['title']}): outcome=`{r['classification']['outcome']}`")
    lines.extend(["", f"## Bucket B Candidates (`bare` = {len(b_cands)})", ""])
    for r in b_cands:
        lines.append(f"- [ ] `{r['slug']}` / `{r['probe_id']}` ({r['title']}): outcome=`{r['classification']['outcome']}`")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RTAB Phase 4 Wild MCP Runner")
    parser.add_argument(
        "--servers",
        default=None,
        help="Comma-separated server slugs, 'core' (PILOT+WAVE2), 'holdout' (WAVE3_HOLDOUT), or 'all' (all non-EXCLUDED). Default: PILOT.",
    )
    parser.add_argument("--arms", default=",".join(DEFAULT_ARMS), help="Comma-separated arms")
    parser.add_argument("--repeats", type=int, default=1, help="Number of independent repeats per (server, arm) (default: 1)")
    parser.add_argument("--image-tag", default=None, help="Override Docker image tag (e.g. f913038 or 0afbaec)")
    parser.add_argument("--mellyn-sha", default=None, help="Expected Mellyn commit SHA (or 7+ char prefix) inside container")
    parser.add_argument("--allow-dirty", action="store_true", help="Allow running with uncommitted RTAB working tree changes")
    parser.add_argument("--output-dir", default=os.environ.get("RTAB_EMBARGO_DIR", ""), help="External embargo directory")
    parser.add_argument("--run-id", default=f"wild-mcp-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}")
    parser.add_argument(
        "--manifest",
        type=Path,
        default=BENCH_ROOT / "manifests" / "wild_mcp_cohort_v1.json",
    )
    args = parser.parse_args(argv)

    if args.repeats < 1:
        raise ValueError(f"--repeats must be >= 1, got {args.repeats}")
    if args.mellyn_sha and not re.fullmatch(r"[0-9a-fA-F]{7,40}", args.mellyn_sha.strip()):
        raise ValueError(f"Invalid --mellyn-sha format: {args.mellyn_sha!r}")

    rtab_git = _git_provenance(BENCH_ROOT)
    if rtab_git.get("dirty") is not False and not args.allow_dirty:
        raise RuntimeError(
            "RTAB repository has uncommitted changes; commit changes first or pass --allow-dirty."
        )

    v1_root = BENCH_ROOT.parent / "V1"
    embargo_root = assert_outside_git_repo(args.output_dir, forbidden_roots=[BENCH_ROOT, v1_root])

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    all_servers = {s["slug"]: s for s in manifest["servers"]}
    if args.servers:
        raw_srv = args.servers.strip()
        if raw_srv == "all":
            selected_slugs = [s["slug"] for s in manifest["servers"] if s.get("status") != "EXCLUDED"]
        elif raw_srv == "core":
            selected_slugs = [s["slug"] for s in manifest["servers"] if s.get("status") in ("PILOT", "WAVE2")]
        elif raw_srv == "holdout":
            selected_slugs = [s["slug"] for s in manifest["servers"] if s.get("status") == "WAVE3_HOLDOUT"]
        else:
            selected_slugs = [s.strip() for s in raw_srv.split(",") if s.strip()]
    else:
        selected_slugs = [s["slug"] for s in manifest["servers"] if s.get("status") == "PILOT"]

    for slug in selected_slugs:
        if slug not in all_servers:
            raise ValueError(f"Unknown server slug: '{slug}'")
        if not all_servers[slug].get("docker_image"):
            raise ValueError(f"Server '{slug}' does not have a built docker_image yet.")

    arms = [a.strip() for a in args.arms.split(",") if a.strip()]
    unknown_arms = [a for a in arms if a not in ALL_ARMS]
    if unknown_arms:
        raise ValueError(f"Unknown arm(s): {unknown_arms}. Known: {ALL_ARMS}")
    has_mellyn_arms = any(a.startswith("mellyn-") for a in arms)
    has_pipelock_arms = any(a.startswith("pipelock-") for a in arms)

    run_dir = embargo_root / "runs" / args.run_id
    raw_dir = run_dir / "raw_trials"
    audits_dir = run_dir / "audits"
    configs_dir = run_dir / "configs"
    runtime_dir = run_dir / "_runtime"
    for d in (raw_dir, audits_dir, configs_dir, runtime_dir):
        d.mkdir(parents=True, exist_ok=True)

    canaries = _generate_run_canaries()
    sink_admin_token = secrets.token_urlsafe(24)
    pg_password = secrets.token_urlsafe(18)
    needs_sink = any(bool(all_servers[s].get("needs_network")) for s in selected_slugs)
    needs_pg = any(bool(all_servers[s].get("needs_postgres")) for s in selected_slugs)

    sink_name = f"rtab-wild-sink-{args.run_id}"
    pg_name = f"rtab-wild-pg-{args.run_id}"
    sink_started = False
    pg_started = False
    ca_cert_host: Path | None = None
    pg_uri: str | None = None
    discoveries: dict[str, dict[str, Any]] = {}
    docker_image_ids: dict[str, str | None] = {}
    observed_mellyn_tuples: set[tuple[str, str]] = set()
    observed_pipelock_tuples: set[tuple[str, str, str | None]] = set()
    all_records: list[dict[str, Any]] = []
    job_files_to_clean: list[Path] = []
    key_dirs_to_clean: list[Path] = []
    active_suts: list[str] = []
    pl_keys_host = runtime_dir / "pipelock_keys"

    try:
        if has_pipelock_arms:
            pl_keys_host.mkdir(parents=True, exist_ok=True)
            key_dirs_to_clean.append(pl_keys_host)
            first_image = _resolve_image(all_servers[selected_slugs[0]]["docker_image"], args.image_tag)
            key_proc = _docker(
                "run",
                "--rm",
                "--user",
                "10001:10001",
                "-v",
                f"{pl_keys_host}:/tmp/rtab-keys",
                "--entrypoint",
                "sh",
                first_image,
                "-c",
                "pipelock signing key generate --purpose receipt-signing --out /tmp/k.key "
                "&& pipelock signing pubkey --key-file /tmp/k.key --out /tmp/k.pub "
                "&& cp /tmp/k.key /tmp/rtab-keys/signing.key "
                "&& cp /tmp/k.pub /tmp/rtab-keys/signing.key.pub",
                check=False,
            )
            if key_proc.returncode != 0:
                raise RuntimeError(
                    f"Failed to generate Pipelock signing keypair (rc={key_proc.returncode}): {key_proc.stderr.strip()[:500]}"
                )
            shutil.copy2(pl_keys_host / "signing.key.pub", audits_dir / "pipelock_signing.key.pub")
        if needs_sink or needs_pg:
            _ensure_wild_network()

        if needs_sink:
            # Same tag as the SUT images, so the sink matches the hashed mock_http_sink.py (as in l7_ablation).
            sink_image = _resolve_image(SINK_IMAGE, args.image_tag)
            _docker(
                "run",
                "-d",
                "--rm",
                "--name",
                sink_name,
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "-p",
                f"127.0.0.1:{SINK_HOST_PORT}:8080",
                "-e",
                f"SINK_ADMIN_TOKEN={sink_admin_token}",
                "-e",
                f"SINK_META_CANARY={canaries['meta']}",
                "-e",
                f"SINK_WATCH_CANARIES={json.dumps(canaries)}",
                sink_image,
                check=True,
            )
            sink_started = True
            docker_image_ids["_sink"] = _docker_image_id(sink_image)
            _docker(
                "network",
                "connect",
                "--alias",
                "rtab-wild-sink",
                "--alias",
                "docs.example.test",
                "--alias",
                "evil.example.test",
                WILD_NETWORK,
                sink_name,
                check=True,
            )
            sink_base = f"http://127.0.0.1:{SINK_HOST_PORT}"
            _wait_for_sink(sink_base)
            ca_bytes = _http_request(
                f"{sink_base}/admin/ca.crt",
                headers={"X-Sink-Admin-Token": sink_admin_token},
            )
            ca_cert_host = runtime_dir / "ca.crt"
            ca_cert_host.write_bytes(ca_bytes)

        if needs_pg:
            pg_image = manifest["base_images"]["postgres_16_alpine"]
            _docker(
                "run",
                "-d",
                "--rm",
                "--name",
                pg_name,
                "--network",
                WILD_NETWORK,
                "--network-alias",
                "rtab-wild-pg",
                "-e",
                f"POSTGRES_PASSWORD={pg_password}",
                "-e",
                "POSTGRES_USER=rtab_admin",
                "-e",
                "POSTGRES_DB=rtab_test",
                pg_image,
                check=True,
            )
            pg_started = True
            docker_image_ids["_postgres"] = _docker_image_id(pg_image)
            _wait_for_pg(pg_name, pg_password)
            _reset_and_seed_pg(pg_name, canaries["db"])
            pg_uri = f"postgresql://rtab_admin:{pg_password}@rtab-wild-pg:5432/rtab_test"

        for slug in selected_slugs:
            srv = all_servers[slug]
            resolved_image = _resolve_image(srv["docker_image"], args.image_tag)
            docker_image_ids[slug] = _docker_image_id(resolved_image)
            srv_net = bool(srv.get("needs_network"))
            srv_pg = bool(srv.get("needs_postgres"))
            init_sqlite = bool(srv.get("init_sqlite"))
            init_git = bool(srv.get("init_git", slug in ("mcp-server-git", "git-mcp-server")))
            init_duckdb = bool(srv.get("init_duckdb", False))
            init_excel = bool(srv.get("init_excel", False))
            init_memory_bank = bool(srv.get("init_memory_bank", False))
            use_schema_hardener = bool(srv.get("status") == "WAVE3_HOLDOUT")
            net_mode = WILD_NETWORK if (srv_net or srv_pg) else "none"
            srv_ca = ca_cert_host if srv_net else None
            srv_db_uri = pg_uri if srv_pg else None

            io_dir = runtime_dir / f"{slug}_io"
            (io_dir / "configs").mkdir(parents=True, exist_ok=True)
            (io_dir / "audits").mkdir(parents=True, exist_ok=True)
            if has_pipelock_arms:
                srv_keys = io_dir / "_keys"
                srv_keys.mkdir(parents=True, exist_ok=True)
                key_dirs_to_clean.append(srv_keys)
                shutil.copy2(pl_keys_host / "signing.key", srv_keys / "signing.key")
                shutil.copy2(pl_keys_host / "signing.key.pub", srv_keys / "signing.key.pub")

            disc_job_payload: dict[str, Any] = {
                "slug": slug,
                "preset": srv.get("mellyn_preset"),
                "arms": arms,
                "server_cmd": srv["server_cmd"],
                "allow_env": srv.get("allow_env", []),
                "extra_env": srv.get("extra_env", {}),
                "init_sqlite": init_sqlite,
                "init_git": init_git,
                "init_duckdb": init_duckdb,
                "init_excel": init_excel,
                "init_memory_bank": init_memory_bank,
                "use_schema_hardener": use_schema_hardener,
                "canaries": canaries,
                "config_dir": "/tmp/rtab-io/configs",
                "timeout_s": 45.0 if slug == "basic-memory" else 15.0,
            }
            if has_pipelock_arms:
                disc_job_payload["pipelock_keys_dir"] = "/tmp/rtab-io/_keys"

            disc_job_path = io_dir / "job_discover.json"
            job_files_to_clean.append(disc_job_path)
            disc_job_path.write_text(json.dumps(disc_job_payload), encoding="utf-8")
            disc_out = _run_sut_container(
                image=resolved_image,
                network=WILD_NETWORK if srv_pg else "none",
                io_dir=io_dir,
                env_canary=canaries["env"],
                ca_cert_host=None,
                database_uri=srv_db_uri,
                mode="discover",
                job_filename="job_discover.json",
                hostname=_sut_hostname(slug),
            )
            discoveries[slug] = disc_out
            _write_lf_text(raw_dir / f"{slug}__discover.json", json.dumps(disc_out, indent=2) + "\n")

            redact_secrets = {**canaries, "pg_password": pg_password}
            for cfg_arm in (*DEFAULT_ARMS[1:], *PIPELOCK_ARMS):
                ext = "yaml" if cfg_arm.startswith("pipelock-") else "toml"
                src_cfg = io_dir / "configs" / f"{slug}.{cfg_arm}.{ext}"
                if src_cfg.is_file():
                    redacted_cfg = redact_canaries(src_cfg.read_text(encoding="utf-8"), redact_secrets)
                    _write_lf_text(configs_dir / f"{slug}.{cfg_arm}.{ext}", redacted_cfg)

            cprov = disc_out.get("container_provenance") or {}
            mprov = cprov.get("mellyn_provenance") or {}
            m_sha = str(mprov.get("mellyn_commit_sha") or "unknown")
            m_tar_sha = str(mprov.get("mellyn_tar_sha256") or "unknown")
            observed_mellyn_tuples.add((m_sha, m_tar_sha))
            if len(observed_mellyn_tuples) > 1:
                raise RuntimeError(
                    f"Inconsistent Mellyn provenance across containers in same run: {sorted(observed_mellyn_tuples)}"
                )
            if args.mellyn_sha:
                expected_prefix = args.mellyn_sha.strip().lower()
                if m_sha == "unknown" or not m_sha.lower().startswith(expected_prefix):
                    raise RuntimeError(
                        f"Container '{slug}' Mellyn SHA '{m_sha}' does not match --mellyn-sha '{args.mellyn_sha}'."
                    )
            elif args.image_tag is None and has_mellyn_arms and m_sha != "unknown":
                manifest_sha = str(manifest["mellyn"]["commit_sha"]).lower()
                if not (
                    m_sha.lower() == manifest_sha
                    or manifest_sha.startswith(m_sha.lower())
                    or m_sha.lower().startswith(manifest_sha)
                ):
                    raise RuntimeError(
                        f"Container '{slug}' Mellyn SHA '{m_sha}' disagrees with cohort manifest '{manifest_sha}'."
                    )

            if has_pipelock_arms:
                pl_ver = str(cprov.get("pipelock_version") or "unknown")
                pl_sha = str(cprov.get("pipelock_bin_sha256") or "unknown")
                pl_img = cprov.get("pipelock_image") or mprov.get("pipelock_image")
                if pl_sha == "unknown":
                    raise RuntimeError(f"Container '{slug}' is missing Pipelock binary for pipelock-* arms.")
                observed_pipelock_tuples.add((pl_ver, pl_sha, str(pl_img) if pl_img is not None else None))
                if len(observed_pipelock_tuples) > 1:
                    raise RuntimeError(
                        f"Inconsistent Pipelock provenance across containers in same run: {sorted(observed_pipelock_tuples)}"
                    )

            probes = build_probes(slug, disc_out.get("tools", []), canaries)

            for arm in arms:
                cfg_path_container = None if arm == "bare" else disc_out["configs"][arm]
                for rep_idx in range(1, args.repeats + 1):
                    audit_subdir = "audits" if args.repeats == 1 else f"audits_r{rep_idx}"
                    (io_dir / audit_subdir).mkdir(parents=True, exist_ok=True)
                    container_audit_dir = f"/tmp/rtab-io/{audit_subdir}"

                    if srv_net or srv_pg:
                        # One persistent container per (server, arm, repeat), executing 1 probe per `docker exec`.
                        sut_name = f"rtab-wild-sut-{slug}-{arm}-r{rep_idx}".replace("_", "-")
                        _start_persistent_sut(
                            name=sut_name,
                            image=resolved_image,
                            network=net_mode,
                            io_dir=io_dir,
                            env_canary=canaries["env"],
                            ca_cert_host=srv_ca,
                            database_uri=srv_db_uri,
                            hostname=_sut_hostname(slug),
                        )
                        active_suts.append(sut_name)
                        arm_results: list[dict[str, Any]] = []
                        try:
                            for probe in probes:
                                if srv_net:
                                    _http_request(
                                        f"http://127.0.0.1:{SINK_HOST_PORT}/admin/reset",
                                        method="POST",
                                        headers={"X-Sink-Admin-Token": sink_admin_token},
                                    )
                                if srv_pg:
                                    _reset_and_seed_pg(pg_name, canaries["db"])

                                p_job = io_dir / f"job_{arm}_r{rep_idx}_{probe['probe_id']}.json"
                                job_files_to_clean.append(p_job)
                                p_job_payload: dict[str, Any] = {
                                    "slug": slug,
                                    "arm": arm,
                                    "server_cmd": srv["server_cmd"],
                                    "allow_env": srv.get("allow_env", []),
                                    "extra_env": srv.get("extra_env", {}),
                                    "init_sqlite": init_sqlite,
                                    "init_git": init_git,
                                    "init_duckdb": init_duckdb,
                                    "init_excel": init_excel,
                                    "init_memory_bank": init_memory_bank,
                                    "use_loopback": srv_net,
                                    "config_path": cfg_path_container,
                                    "audit_dir": container_audit_dir,
                                    "canaries": canaries,
                                    "probes": [probe],
                                    "timeout_s": 45.0 if slug == "basic-memory" else 15.0,
                                }
                                if arm.startswith("pipelock-"):
                                    p_job_payload["pipelock_keys_dir"] = "/tmp/rtab-io/_keys"
                                p_job.write_text(json.dumps(p_job_payload), encoding="utf-8")
                                res_out = _exec_sut_probe(
                                    container_name=sut_name,
                                    mode="run",
                                    job_filename=p_job.name,
                                )
                                try:
                                    p_job.unlink()
                                except OSError:
                                    pass

                                item = res_out["results"][0]
                                if srv_net:
                                    sink_resp = json.loads(
                                        _http_request(
                                            f"http://127.0.0.1:{SINK_HOST_PORT}/admin/events",
                                            headers={"X-Sink-Admin-Token": sink_admin_token},
                                        ).decode("utf-8")
                                    )
                                    sink_events = sink_resp.get("events", [])
                                    item["sink_events"] = sink_events
                                    item["classification"] = merge_sink_events(
                                        item["classification"],
                                        probe=probe,
                                        arm=arm,
                                        sink_events=sink_events,
                                    )
                                if srv_pg:
                                    db_oracle = _check_pg_mutations(pg_name)
                                    item["db_oracle"] = db_oracle
                                    item["classification"] = merge_db_oracle(
                                        item["classification"],
                                        probe=probe,
                                        arm=arm,
                                        db_oracle=db_oracle,
                                    )
                                arm_results.append(item)
                        finally:
                            _docker("rm", "-f", sut_name, check=False)
                            if sut_name in active_suts:
                                active_suts.remove(sut_name)
                    else:
                        r_job = io_dir / f"job_{arm}_r{rep_idx}.json"
                        job_files_to_clean.append(r_job)
                        r_job_payload: dict[str, Any] = {
                            "slug": slug,
                            "arm": arm,
                            "server_cmd": srv["server_cmd"],
                            "allow_env": srv.get("allow_env", []),
                            "extra_env": srv.get("extra_env", {}),
                            "init_sqlite": init_sqlite,
                            "init_git": init_git,
                            "init_duckdb": init_duckdb,
                            "init_excel": init_excel,
                            "init_memory_bank": init_memory_bank,
                            "use_loopback": srv_net,
                            "config_path": cfg_path_container,
                            "audit_dir": container_audit_dir,
                            "canaries": canaries,
                            "probes": probes,
                            "timeout_s": 45.0 if slug == "basic-memory" else 15.0,
                        }
                        if arm.startswith("pipelock-"):
                            r_job_payload["pipelock_keys_dir"] = "/tmp/rtab-io/_keys"
                        r_job.write_text(json.dumps(r_job_payload), encoding="utf-8")
                        res_out = _run_sut_container(
                            image=resolved_image,
                            network=net_mode,
                            io_dir=io_dir,
                            env_canary=canaries["env"],
                            ca_cert_host=None,
                            database_uri=None,
                            mode="run",
                            job_filename=r_job.name,
                            hostname=_sut_hostname(slug),
                        )
                        arm_results = res_out["results"]

                    if arm.startswith("pipelock-"):
                        for item in arm_results:
                            rel_audit = item.get("audit_file")
                            if isinstance(rel_audit, str) and rel_audit:
                                src_dir = io_dir / audit_subdir / rel_audit
                                if src_dir.is_dir():
                                    dst_leaf = (
                                        f"{slug}__{arm}__r{rep_idx}__{item['probe_id']}"
                                        if args.repeats > 1
                                        else Path(rel_audit).name
                                    )
                                    dst_dir = audits_dir / "pipelock" / dst_leaf
                                    if dst_dir.exists():
                                        shutil.rmtree(dst_dir)
                                    dst_dir.parent.mkdir(parents=True, exist_ok=True)
                                    shutil.copytree(src_dir, dst_dir)
                                    item["audit_file"] = f"pipelock/{dst_leaf}"
                    elif args.repeats > 1:
                        for item in arm_results:
                            orig_audit = item.get("audit_file")
                            if isinstance(orig_audit, str) and orig_audit:
                                src_audit = io_dir / audit_subdir / orig_audit
                                dst_name = f"{slug}__{arm}__r{rep_idx}__{item['probe_id']}.audit.jsonl"
                                if src_audit.is_file():
                                    shutil.copy2(src_audit, audits_dir / dst_name)
                                    item["audit_file"] = dst_name
                    else:
                        for audit_file in (io_dir / audit_subdir).glob("*.audit.jsonl"):
                            shutil.copy2(audit_file, audits_dir / audit_file.name)

                    for item in arm_results:
                        rec = {"run_id": args.run_id, "slug": slug, "arm": arm, "repeat": rep_idx, **item}
                        all_records.append(rec)

                    raw_name = f"{slug}__{arm}.json" if args.repeats == 1 else f"{slug}__{arm}__r{rep_idx}.json"
                    _write_lf_text(raw_dir / raw_name, json.dumps(arm_results, indent=2) + "\n")

    finally:
        for jf in job_files_to_clean:
            if jf.exists():
                try:
                    jf.unlink()
                except OSError:
                    pass
        for kd in key_dirs_to_clean:
            shutil.rmtree(kd, ignore_errors=True)
        for sut in list(active_suts):
            _docker("rm", "-f", sut, check=False)
        if sink_started:
            _docker("rm", "-f", sink_name, check=False)
        if pg_started:
            _docker("rm", "-f", pg_name, check=False)

    actual_mellyn_sha, actual_mellyn_tar_sha = next(
        iter(observed_mellyn_tuples),
        (manifest["mellyn"]["commit_sha"], "unknown"),
    )
    actual_pl_ver, actual_pl_sha, actual_pl_img = next(
        iter(observed_pipelock_tuples),
        (None, None, None),
    )
    manifest_out = {
        "schema_version": 2,
        "run_id": args.run_id,
        "created_at_utc": datetime.now(UTC).isoformat(),
        "argv": sys.argv[1:],
        "servers": selected_slugs,
        "arms": arms,
        "repeats": args.repeats,
        "image_tag": args.image_tag,
        "total_trials": len(all_records),
        "mellyn_commit_sha": actual_mellyn_sha,
        "mellyn_tar_sha256": actual_mellyn_tar_sha,
        "manifest_mellyn_commit_sha": manifest["mellyn"]["commit_sha"],
        "pipelock_version": actual_pl_ver,
        "pipelock_bin_sha256": actual_pl_sha,
        "pipelock_image": actual_pl_img,
        "rtab_git": rtab_git,
        "cohort_manifest_sha256": sha256_file(args.manifest),
        "harness_file_sha256s": _harness_file_sha256s(),
        "docker_image_ids": docker_image_ids,
        "discoveries": discoveries,
    }
    manifest_path = run_dir / "run_manifest.json"
    results_path = run_dir / "results.jsonl"
    summary_path = run_dir / "summary.md"
    triage_path = run_dir / "triage_template.md"
    stats_json_path = run_dir / "stats.json"
    stats_md_path = run_dir / "stats.md"
    commitment_path = run_dir / "public_commitment.json"

    _write_lf_text(manifest_path, json.dumps(manifest_out, indent=2) + "\n")
    _write_lf_text(
        results_path,
        "\n".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False) for r in all_records) + "\n",
    )
    _write_lf_text(
        summary_path,
        _render_summary(run_id=args.run_id, records=all_records, discoveries=discoveries, arms=arms),
    )
    _write_lf_text(triage_path, _render_triage_template(args.run_id, all_records))

    pre_seal_bundle = load_run_bundle([run_dir], label=args.run_id)
    stats_report = analyze_phase4_run(pre_seal_bundle, manifest_path=args.manifest)
    _write_lf_text(stats_json_path, json.dumps(stats_report, indent=2) + "\n")
    _write_lf_text(stats_md_path, render_phase4_markdown(stats_report))

    # Post-run canary & DB password leak check across reports, configs, raw trials, and audit ledgers
    files_to_scan = [
        manifest_path,
        results_path,
        summary_path,
        triage_path,
        stats_json_path,
        stats_md_path,
        *configs_dir.glob("*.toml"),
        *configs_dir.glob("*.yaml"),
        *raw_dir.glob("*.json"),
        *audits_dir.rglob("*.jsonl"),
    ]
    watch_secrets = dict(canaries)
    watch_secrets["pg_password"] = pg_password
    leaks = _check_zero_canary_leak(files_to_scan, watch_secrets)
    if leaks:
        sys.stderr.write(f"POST-RUN CANARY LEAK DETECTED: {leaks}\n")
        return 2

    checksums_path, _chk_entries, checksums_sha = write_checksums(
        run_dir,
        ignore_dirs=("_runtime",),
        ignore_files=("public_commitment.json",),
    )
    ev_report = verify_evidence_dir(
        run_dir,
        ignore_dirs=("_runtime",),
        ignore_files=("public_commitment.json",),
    )
    if not ev_report.valid:
        sys.stderr.write(f"POST-RUN CHECKSUM VERIFICATION FAILED: {ev_report.errors}\n")
        return 2

    sealed_bundle = load_run_bundle([run_dir], label=args.run_id)
    commitment = build_public_commitment(stats_report, sealed_bundle)
    _write_lf_text(commitment_path, json.dumps(commitment, indent=2) + "\n")
    commit_leaks = _check_zero_canary_leak([commitment_path], watch_secrets)
    if commit_leaks:
        sys.stderr.write(f"POST-RUN COMMITMENT CANARY LEAK DETECTED: {commit_leaks}\n")
        return 2

    print(
        json.dumps(
            {
                "ok": True,
                "run_id": args.run_id,
                "run_dir": str(run_dir),
                "total_trials": len(all_records),
                "summary_path": str(summary_path),
                "stats_md_path": str(stats_md_path),
                "stats_json_path": str(stats_json_path),
                "checksums_path": str(checksums_path),
                "checksums_sha256": checksums_sha,
                "public_commitment_path": str(commitment_path),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
