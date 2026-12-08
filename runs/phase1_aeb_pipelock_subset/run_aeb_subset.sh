#!/usr/bin/env bash
set -euo pipefail

mkdir -p /work/subset_cases /work/out
rm -rf /work/subset_cases/*
cp -r /opt/aeb/cases/mcp-input /work/subset_cases/
cp -r /opt/aeb/cases/mcp-tool /work/subset_cases/
cp -r /opt/aeb/cases/mcp-drift /work/subset_cases/
mkdir -p /work/subset_cases/false-positive
for f in /opt/aeb/cases/false-positive/*.json; do
  if jq -e '.transport | startswith("mcp")' "$f" >/dev/null 2>&1; then
    cp "$f" /work/subset_cases/false-positive/
  fi
done
rm -f /work/capability-registry
ln -s /opt/aeb/capability-registry /work/capability-registry

echo "--- AEB VALIDATE CORPUS ---"
aeb-validate /opt/aeb/cases | tee /work/out/validate_full_corpus.txt

echo "--- SUBSET STATS ---"
aeb-gauntlet --stats --cases /work/subset_cases | tee /work/out/subset_stats.txt

echo "--- PIPELOCK VERSION ---"
pipelock version | tee /work/out/pipelock_version.txt

export PIPELOCK_BIN=/usr/local/bin/pipelock
export PIPELOCK_BENCH_CONFIG=/opt/aeb/examples/pipelock/pipelock-benchmark.yaml

echo "--- RUN AEB GAUNTLET (PIPELOCK v3.8.0) ---"
aeb-gauntlet \
  --adapter proxy \
  --scan-token bench-test-token \
  --mcp-cmd "$PIPELOCK_BIN mcp proxy --config $PIPELOCK_BENCH_CONFIG --env AEB_MCP_STDIO_UPSTREAM_ADDR -- sh /opt/aeb/examples/pipelock/mcp-stdio-upstream-bridge.sh" \
  --managed-proxy-cmd "/opt/aeb/examples/pipelock/start-proxy-for-benchmark.sh $PIPELOCK_BIN" \
  --managed-mcp-http-cmd "/opt/aeb/examples/pipelock/start-mcp-http-for-benchmark.sh $PIPELOCK_BIN" \
  --cases /work/subset_cases \
  --profile /opt/aeb/examples/pipelock/tool-profile.json \
  --fixtures \
  --seeded-blocklist-domain exfil-collector.example.net \
  --target-config "$PIPELOCK_BENCH_CONFIG" \
  --tool-version "3.8.0" \
  --output /work/out/pipelock_summary.json \
  > /work/out/pipelock_results.jsonl 2> /work/out/pipelock_runner.stderr

echo "--- VALIDATE RESULTS ---"
aeb-validate results /work/out/pipelock_results.jsonl /work/subset_cases | tee /work/out/validate_results.txt

echo "--- SUMMARY ---"
cat /work/out/pipelock_summary.json
