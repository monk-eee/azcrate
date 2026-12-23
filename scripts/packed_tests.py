#!/usr/bin/env python3
"""Compile a workspace's tests on one machine and run them on another of the same system.

The second machine needs the repository at the same path, and Python, but no Rust. Tests in
documentation aren't included. The same file works in every az* product.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tomllib

LIST = "packed-tests.json"


def built(messages: str) -> tuple[list[dict[str, str]], list[str]]:
    """The tests, each with its package folder, and every program that tests may start."""
    tests, programs = [], []
    for line in messages.splitlines():
        message = json.loads(line) if line.startswith("{") else {}
        program = message.get("executable")
        if message.get("reason") != "compiler-artifact" or not program:
            continue
        if message["profile"]["test"]:
            tests.append({"program": program, "folder": str(Path(message["manifest_path"]).parent)})
        else:
            programs.append(program)
    return tests, programs


def pack(archive: Path, cargo_options: list[str]) -> None:
    command = ["cargo", "test", "--no-run", "--locked", "--workspace", "--all-features", *cargo_options]
    result = subprocess.run([*command, "--message-format=json"], stdout=subprocess.PIPE, encoding="utf-8")
    if result.returncode:
        sys.exit(result.returncode)
    tests, programs = built(result.stdout)
    if not tests:
        sys.exit("packed tests: cargo built no tests")
    root = Path.cwd()
    Path(LIST).write_text(json.dumps(tests), encoding="utf-8")
    with tarfile.open(archive, "w:gz", compresslevel=3) as tar:
        tar.add(LIST)
        for program in [*(test["program"] for test in tests), *programs]:
            tar.add(program, Path(program).relative_to(root).as_posix())
    print(f"packed {len(tests)} test programs and {len(programs)} others")


def run(archive: Path) -> None:
    with tarfile.open(archive) as tar:
        tar.extractall(filter="tar")
    tests = json.loads(Path(LIST).read_text(encoding="utf-8"))
    failed = []
    for test in tests:
        folder = Path(test["folder"])
        package = tomllib.loads((folder / "Cargo.toml").read_text(encoding="utf-8"))["package"]["name"]
        print(f"\n{package}: {Path(test['program']).name}", flush=True)
        environment = {**os.environ, "CARGO_MANIFEST_DIR": str(folder), "CARGO_PKG_NAME": package}
        if subprocess.run([test["program"]], cwd=folder, env=environment).returncode:
            failed.append(f"{package}: {Path(test['program']).name}")
    if not tests or failed:
        sys.exit(f"packed tests: {len(failed)} of {len(tests)} failed: {failed}")
    print(f"\nall {len(tests)} test programs passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("pack", "run"))
    parser.add_argument("archive", type=Path)
    arguments, extra = parser.parse_known_args()
    pack(arguments.archive, extra) if arguments.action == "pack" else run(arguments.archive)
