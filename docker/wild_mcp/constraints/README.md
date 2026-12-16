# Python Target MCP Server Constraints (`docker/wild_mcp/constraints/`)

The three Python-based Phase 4 target servers (`mcp-server-fetch`, `mcp-server-git`, and `basic-memory`) sit on top of `FROM ${BASE_IMAGE}` (`rtab-wild-base`). Rebuilding `rtab-wild-base` for a new Mellyn commit invalidates their `pip install` layer and would otherwise resolve transitive PyPI dependencies live (`mcp`, `httpx`, `fastmcp`, `pydantic`, etc.).

Before building `:f913038` and `:0afbaec` side-by-side, snapshot the exact transitive dependency versions from your existing `:local` images into:

- `docker/wild_mcp/constraints/mcp-server-fetch.txt`
- `docker/wild_mcp/constraints/mcp-server-git.txt`
- `docker/wild_mcp/constraints/basic-memory.txt`

Example (PowerShell):

```powershell
foreach ($slug in 'mcp-server-fetch','mcp-server-git','basic-memory') {
  docker run --rm --network none --entrypoint /opt/mcp-venv/bin/pip "rtab-wild-${slug}:local" freeze --exclude-editable |
    Out-File -FilePath "docker/wild_mcp/constraints/${slug}.txt" -Encoding ascii
}
```

Then build with `--build-arg REQUIRE_CONSTRAINTS=1` so the build fails closed if any constraints file is missing or empty.
