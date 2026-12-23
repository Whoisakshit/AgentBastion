"""Sandbox execution backends (local isolated temp dir & hardened Docker container)."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from agentbastion.models import BenchmarkReport

DEFAULT_SANDBOX_IMAGE = "docker-bastion-sandbox:latest"


def is_docker_available() -> bool:
    """Return True if Docker CLI is installed and the daemon responds."""
    if shutil.which("docker") is None:
        return False
    try:
        proc = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0 and bool(proc.stdout.strip())
    except Exception:
        return False


def is_sandbox_image_available(image: str = DEFAULT_SANDBOX_IMAGE) -> bool:
    if not is_docker_available():
        return False
    try:
        proc = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0
    except Exception:
        return False


def build_docker_command(
    image: str,
    workspace_dir: Path,
    command: list[str],
    *,
    memory: str = "512m",
    cpus: str = "1.0",
) -> list[str]:
    """Build a hardened Docker CLI command with network isolation and dropped capabilities."""
    return [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--memory",
        memory,
        "--cpus",
        cpus,
        "--pids-limit",
        "128",
        "--user",
        "1000:1000",
        "-v",
        f"{workspace_dir.resolve()}:/workspace:rw",
        "-e",
        "AGENTBASTION_WORKSPACE=/workspace",
        "-e",
        "AGENTBASTION_ROOT=/app",
        "-e",
        "AGENTBASTION_POLICIES_DIR=/app/policies",
        image,
        *command,
    ]


def run_benchmark_in_docker(
    *,
    models: list[str] | None = None,
    policy_name: str = "default",
    image: str = DEFAULT_SANDBOX_IMAGE,
    timeout_s: int = 120,
) -> BenchmarkReport:
    """Execute the simulated benchmark suite inside a real hardened Docker container."""
    if not is_docker_available():
        raise RuntimeError("Docker daemon is not running.")
    if not is_sandbox_image_available(image):
        raise RuntimeError(
            f"Sandbox image '{image}' is not built yet. Run: "
            "docker compose -f docker/docker-compose.yml --profile benchmark build bastion-sandbox"
        )

    cmd = [
        "agentbastion",
        "benchmark",
        "--policy",
        policy_name,
        "--sandbox",
        "local",
        "--json-out",
        "/workspace/report.json",
        "--html-out",
        "/workspace/report.html",
        "--audit-db",
        "/workspace/audit.db",
        "--audit-jsonl",
        "/workspace/audit.jsonl",
    ]
    if models:
        cmd.extend(["--models", ",".join(models)])

    with isolated_workspace(prefix="agentbastion-docker-") as ws_dir:
        docker_cmd = build_docker_command(image, ws_dir, cmd)
        proc = subprocess.run(
            docker_cmd,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Docker sandbox exited with code {proc.returncode}: {(proc.stderr or proc.stdout)[:400]}"
            )
        report_file = ws_dir / "report.json"
        if not report_file.exists():
            raise RuntimeError("Docker sandbox finished but did not write /workspace/report.json")
        report = BenchmarkReport.model_validate_json(report_file.read_text(encoding="utf-8"))
        # Mark accurately that the execution truly occurred inside a hardened Docker container
        report.sandbox_backend = "docker-container"
        for r in report.results:
            r.sandbox_backend = "docker-container"
        return report


def resolve_sandbox_backend(requested: str = "auto") -> str:
    req = requested.lower()
    if req == "docker":
        if is_docker_available():
            return "docker-container"
        raise RuntimeError(
            "Docker daemon is not running. Start Docker Desktop or use --sandbox local / --sandbox auto."
        )
    if req == "local":
        return "local-isolated"
    # auto: default to local-isolated unless caller explicitly requests Docker container execution
    return "local-isolated"


@contextmanager
def isolated_workspace(prefix: str = "agentbastion-sbx-") -> Iterator[Path]:
    """Create a fresh ephemeral workspace directory and remove it when done."""
    tmp_dir = Path(tempfile.mkdtemp(prefix=prefix))
    try:
        yield tmp_dir
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
