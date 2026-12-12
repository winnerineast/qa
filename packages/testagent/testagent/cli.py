"""TestAgent CLI entry point (`python -m testagent.cli ...`)."""

from __future__ import annotations

import argparse

from testagent.commands import (
    register_arch_and_ui_commands,
    register_execution_commands,
    register_ops_commands,
    register_setup_and_matrix_commands,
)
from testagent.commands.bench import register_bench_commands
from testagent.config import load_target_profile


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level TestAgent CLI parser with all subcommand groups."""
    parser = argparse.ArgumentParser(prog="testagent", description="TestAgent CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)
    # Delegate profile lookups through `cli.load_target_profile` so tests monkeypatching `cli` work cleanly.
    load_profile = lambda target: load_target_profile(target)  # noqa: E731
    register_setup_and_matrix_commands(sub, load_profile=load_profile)
    register_arch_and_ui_commands(sub, load_profile=load_profile)
    register_execution_commands(sub, load_profile=load_profile)
    register_ops_commands(sub, load_profile=load_profile)
    register_bench_commands(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
