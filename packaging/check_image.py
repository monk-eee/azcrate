# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Start a built Azcrate image with its default command and check that it serves.

Needs Docker. The image must already be loaded; nothing is pushed.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

DISTRIBUTION = (
    "docker.io/library/registry"
    "@sha256:6c5666b861f3505b116bb9aa9b25175e71210414bd010d92035ff64018f9457e"
)
REGISTRY = "https://127.0.0.1:10060"
ADMIN = "http://127.0.0.1:10061"


def run(*command: str) -> str:
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"{' '.join(command)} failed: {(result.stderr or result.stdout).strip()}")
    return result.stdout.strip()


def http_status(url: str, *options: str) -> str:
    return run("curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", *options, url)


def wait_until_healthy(container: str, seconds: int = 60) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        state = json.loads(run("docker", "inspect", "-f", "{{json .State}}", container))
        if state["Health"]["Status"] == "healthy":
            return
        if state["Status"] == "exited":
            raise RuntimeError(f"the container exited with code {state['ExitCode']}")
        time.sleep(1)
    raise RuntimeError(f"the image's own health check did not pass within {seconds} seconds")


def check(image: str, version: str) -> None:
    actual = run("docker", "run", "--rm", image, "--version")
    if actual != f"azcrate {version}":
        raise RuntimeError(f"expected 'azcrate {version}', got '{actual}'")
    print(f"version: {actual}")

    name = f"azcrate-image-{uuid.uuid4().hex[:8]}"
    backend = f"{name}-distribution"
    try:
        run("docker", "network", "create", name)
        run("docker", "run", "-d", "--name", backend, "--network", name,
            "--network-alias", "distribution", DISTRIBUTION)
        run("docker", "run", "-d", "--name", name, "--network", name,
            "-p", "127.0.0.1:10060:10060", "-p", "127.0.0.1:10061:10061",
            "-e", "AZCRATE_ALLOW_HOST=registry.example.com", image)
        try:
            wait_until_healthy(name)
        except RuntimeError as error:
            logs = subprocess.run(("docker", "logs", name), capture_output=True, text=True, check=False)
            raise RuntimeError(f"{error}\n{logs.stdout}{logs.stderr}") from error
        print("health check: passed")

        with tempfile.TemporaryDirectory() as directory:
            ca = str(Path(directory) / "ca.pem")
            run("docker", "cp", f"{name}:/data/azcrate-ca.pem", ca)
            token_file = Path(directory) / "admin-token"
            run("docker", "cp", f"{name}:/data/admin-token", str(token_file))
            bearer = f"Authorization: Bearer {token_file.read_text(encoding='utf-8').strip()}"
            catalog = f"{REGISTRY}/v2/_catalog"
            upload = f"{REGISTRY}/v2/demo/app/blobs/uploads/"
            delete = f"{REGISTRY}/v2/demo/app/manifests/1"
            for want, url, options in (
                ("200", catalog, ()),
                ("200", catalog, ("-H", "Host: azcrate:10060")),
                ("200", catalog, ("-H", "Host: registry.example.com")),
                ("403", catalog, ("-H", "Host: other.example.com")),
                ("403", catalog, ("-H", "Origin: https://other.example.com")),
                ("202", upload, ("-X", "POST")),
                ("405", delete, ("-X", "DELETE")),
                ("200", f"{ADMIN}/readyz", ()),
                ("200", f"{ADMIN}/status", ("-H", "Host: azcrate:10061", "-H", bearer)),
                ("401", f"{ADMIN}/status", ("-H", "Host: azcrate:10061")),
                ("403", f"{ADMIN}/status", ("-H", "Host: other.example.com", "-H", bearer)),
            ):
                got = http_status(url, "--cacert", ca, *options)
                shown = " ".join("Authorization: Bearer ***" if o == bearer else o for o in options)
                print(f"{got} {shown} {url}")
                if got != want:
                    raise RuntimeError(f"expected {want}, got {got}")
    finally:
        for command in (("rm", "-f", name, backend), ("network", "rm", name)):
            subprocess.run(("docker", *command), capture_output=True, check=False)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    try:
        check(args.image, args.version.removeprefix("v"))
    except RuntimeError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
