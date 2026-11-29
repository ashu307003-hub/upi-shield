#!/usr/bin/env python3
"""Bootstrap the local UPI Shield stack for development.

This script is intentionally small and explicit: it validates the local
prerequisites, creates a .env file when needed, starts Docker services from
compose, and prints a concise status summary for the backend and frontend.
"""

from __future__ import annotations

import argparse
import os
import re
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
ENV_EXAMPLE = ROOT / ".env.example"
ENV_FILE = ROOT / ".env"
SECRET_KEYS = (
    "POSTGRES_PASSWORD",
    "NEO4J_PASSWORD",
    "REDIS_PASSWORD",
    "ADMIN_API_KEY",
    "MFA_ENCRYPTION_KEY",
)

REQUIRED_PORTS = {
    "postgres": 5432,
    "neo4j": 7687,
    "redis": 6379,
    "mailpit_smtp": 2525,
    "mailpit_web": 8025,
}


def say(message: str) -> None:
    print(message)


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export "):].lstrip()
        key, separator, value = stripped.partition("=")
        if not separator:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        else:
            value = value.split("#", 1)[0].rstrip()
        values[key.strip()] = value
    return values


def _is_strong_secret(value: str) -> bool:
    return (
        len(value) >= 32
        and len(set(value)) >= 12
        and value.strip().lower() not in {
            "change-me",
            "changeme",
            "password",
            "secret",
            "placeholder",
        }
    )


def validate_env_file(path: Path) -> tuple[bool, list[str]]:
    try:
        values = parse_env_file(path)
    except (OSError, UnicodeError):
        return False, [".env"]

    invalid = [
        key for key in SECRET_KEYS
        if not _is_strong_secret(values.get(key, ""))
    ]
    for key in ("DATABASE_URL", "REDIS_URL"):
        if not values.get(key, "").strip():
            invalid.append(key)

    try:
        database_password = urlsplit(values.get("DATABASE_URL", "")).password
        if not database_password or unquote(database_password) != values.get("POSTGRES_PASSWORD"):
            invalid.append("DATABASE_URL/POSTGRES_PASSWORD")
    except ValueError:
        invalid.append("DATABASE_URL")

    try:
        redis_password = urlsplit(values.get("REDIS_URL", "")).password
        if not redis_password or unquote(redis_password) != values.get("REDIS_PASSWORD"):
            invalid.append("REDIS_URL/REDIS_PASSWORD")
    except ValueError:
        invalid.append("REDIS_URL")

    return not invalid, list(dict.fromkeys(invalid))


def create_local_env(template: str) -> str:
    postgres_password = secrets.token_urlsafe(32)
    redis_password = secrets.token_urlsafe(32)
    generated = {
        "DATABASE_URL": (
            f"postgresql+asyncpg://upi_shield:{postgres_password}"
            "@localhost:5432/upi_shield"
        ),
        "POSTGRES_PASSWORD": postgres_password,
        "NEO4J_PASSWORD": secrets.token_urlsafe(32),
        "REDIS_PASSWORD": redis_password,
        "REDIS_URL": f"redis://:{redis_password}@localhost:6379/0",
        "ADMIN_API_KEY": secrets.token_urlsafe(32),
        "MFA_ENCRYPTION_KEY": secrets.token_urlsafe(32),
    }

    lines = template.splitlines()
    seen: set[str] = set()
    for index, line in enumerate(lines):
        match = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=", line)
        if match and match.group(1) in generated:
            key = match.group(1)
            lines[index] = f"{key}={generated[key]}"
            seen.add(key)
    lines.extend(
        f"{key}={value}" for key, value in generated.items() if key not in seen
    )
    return "\n".join(lines) + "\n"


def _redact_output(output: str, values: dict[str, str]) -> str:
    sensitive_values = [
        value for key, value in values.items()
        if value and (key in SECRET_KEYS or key in ("DATABASE_URL", "REDIS_URL"))
    ]
    for value in sorted(sensitive_values, key=len, reverse=True):
        output = output.replace(value, "[REDACTED]")
    return output


def ensure_env() -> bool:
    if ENV_FILE.exists():
        valid, invalid = validate_env_file(ENV_FILE)
        if not valid:
            say(
                "Existing .env has missing or weak configuration for: "
                + ", ".join(invalid)
            )
            say("Update those entries locally; their values are not displayed.")
        return valid
    if not ENV_EXAMPLE.exists():
        say(f"Missing environment template at {ENV_EXAMPLE}")
        return False
    try:
        content = create_local_env(ENV_EXAMPLE.read_text(encoding="utf-8"))
        descriptor = os.open(ENV_FILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as env_file:
            env_file.write(content)
    except FileExistsError:
        return ensure_env()
    except (OSError, UnicodeError):
        say(f"Could not create {ENV_FILE.name} from {ENV_EXAMPLE.name}.")
        return False
    say(f"Created {ENV_FILE.name} with strong local credentials.")
    valid, invalid = validate_env_file(ENV_FILE)
    if not valid:
        say("Generated local configuration is incomplete: " + ", ".join(invalid))
    return valid


def command_exists(name: str) -> bool:
    return shutil.which(name) is not None


def run_command(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=str(cwd) if cwd else None, capture_output=True, text=True)


def is_port_open(port: int, host: str = "127.0.0.1", timeout: float = 1.0) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def check_docker() -> tuple[bool, str]:
    if not command_exists("docker"):
        return False, "Docker CLI is not installed or not on PATH"

    result = run_command(["docker", "info"])
    if result.returncode != 0:
        stderr = (result.stderr or result.stdout or "").strip()
        return False, stderr or "Docker is installed but the daemon is unavailable"
    return True, "Docker is available"


def wait_for_ports(expected: dict[str, int], timeout_seconds: int = 60) -> tuple[bool, dict[str, bool]]:
    deadline = time.time() + timeout_seconds
    results: dict[str, bool] = {}
    while time.time() < deadline:
        for name, port in expected.items():
            results[name] = is_port_open(port)
        if all(results.values()):
            return True, results
        time.sleep(2)
    return False, results


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Start the local UPI Shield stack.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate environment readiness without starting services.",
    )
    parser.add_argument(
        "--wait-seconds",
        type=int,
        default=60,
        help="How long to wait for services to become reachable before failing.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    if not ensure_env():
        return 1

    docker_ok, docker_message = check_docker()
    say(f"Docker status: {'OK' if docker_ok else 'UNAVAILABLE'} - {docker_message}")

    if not docker_ok:
        say("")
        say("To run the full stack locally, install Docker Desktop or Docker Engine and restart this script.")
        say("If Docker is already installed, make sure the daemon is running before retrying.")
        return 1

    if args.check:
        say("Environment check passed: Docker is available.")
        return 0

    say("Starting local services with docker compose up -d...")
    compose = run_command(["docker", "compose", "up", "-d"], cwd=ROOT)
    if compose.returncode != 0:
        try:
            env_values = parse_env_file(ENV_FILE)
        except (OSError, UnicodeError):
            env_values = {}
        say(_redact_output(compose.stdout.strip(), env_values))
        say(_redact_output(compose.stderr.strip(), env_values))
        say("docker compose failed to start the local infrastructure.")
        return compose.returncode

    ready, port_results = wait_for_ports(REQUIRED_PORTS, timeout_seconds=args.wait_seconds)
    if not ready:
        say("Local services did not become ready in time. Port status:")
        for name, port in REQUIRED_PORTS.items():
            say(f"  - {name}: {port} -> {'open' if port_results.get(name, False) else 'closed'}")
        return 2

    say("Local infrastructure is ready.")
    say("Next steps:")
    say("  1. Backend: python -m uvicorn backend.main:app --reload")
    say("  2. Frontend: cd frontend && npm install && npm run dev")
    say("  3. Open http://localhost:3000")
    say("  4. Mailpit: http://localhost:8025")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
