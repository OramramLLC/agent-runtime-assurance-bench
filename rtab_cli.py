"""`rtab` command: a thin front end for the harness entry points.

Each subcommand calls an existing `main()` with the remaining arguments untouched
and returns its exit code, so `rtab wild-mcp run ...` behaves like
`python -m wild_mcp.runner ...`. Python stdlib only.
"""

from __future__ import annotations

import importlib
import sys
from collections.abc import Sequence
from pathlib import Path

BENCH_ROOT = Path(__file__).resolve().parent

# (group, command) -> (module, leading arguments that module's own parser expects)
COMMANDS: dict[tuple[str, str], tuple[str, tuple[str, ...]]] = {
    ("evidence", "verify"): ("oracle.evidence", ("verify",)),
    ("trial", "stats"): ("oracle.stats", ()),
    ("wild-mcp", "run"): ("wild_mcp.runner", ()),
    ("wild-mcp", "stats"): ("wild_mcp.stats", ()),
    ("l7", "run"): ("wild_mcp.l7_ablation", ()),
}


def _usage() -> str:
    lines = ["usage: rtab <command> [arguments ...]", "", "commands:"]
    for (group, command), (module, prefix) in COMMANDS.items():
        lines.append(f"  {f'{group} {command}':<17} python -m {' '.join((module, *prefix))}")
    lines += ["", "Run 'rtab <command> --help' for that command's own options."]
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    target = COMMANDS.get((args[0], args[1])) if len(args) >= 2 else None
    if target is None:
        if {"-h", "--help"} & set(args[:2]):
            print(_usage())
            return 0
        print(_usage(), file=sys.stderr)
        return 2

    if not (BENCH_ROOT / "wild_mcp" / "runner.py").is_file():
        print("rtab: needs an editable install of a repository clone (pip install -e .)", file=sys.stderr)
        return 2
    if str(BENCH_ROOT) not in sys.path:
        sys.path.insert(0, str(BENCH_ROOT))

    module, prefix = target
    forwarded = [*prefix, *args[2:]]
    # wild_mcp.runner records sys.argv[1:] in run_manifest.json, so leave there exactly
    # what `python -m <module>` would. argv[0] only sets the name in argparse usage text.
    sys.argv = [" ".join(("rtab", args[0], *(() if prefix else (args[1],)))), *forwarded]
    return importlib.import_module(module).main(forwarded)


if __name__ == "__main__":
    raise SystemExit(main())
