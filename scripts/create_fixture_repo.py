"""Deterministically build the Phase 4 test fixture git repository at .fixtures/demo-shop (D7).

Usage (from repository root):
    python scripts/create_fixture_repo.py
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TARGET = REPO_ROOT / ".fixtures" / "demo-shop"
DEMO_APP_SRC = REPO_ROOT / "monitored-demo-app" / "app"

_AUTHOR_NAME = "AEGIS Fixture Bot"
_AUTHOR_EMAIL = "fixture-bot@aegis.local"


def _git(repo_dir: Path, args: list[str], *, commit_date: str | None = None) -> str:
    env = {
        **os.environ,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": _AUTHOR_NAME,
        "GIT_AUTHOR_EMAIL": _AUTHOR_EMAIL,
        "GIT_COMMITTER_NAME": _AUTHOR_NAME,
        "GIT_COMMITTER_EMAIL": _AUTHOR_EMAIL,
    }
    if commit_date is not None:
        env["GIT_AUTHOR_DATE"] = commit_date
        env["GIT_COMMITTER_DATE"] = commit_date

    null_dev = "NUL" if os.name == "nt" else "/dev/null"
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "-c", f"core.hooksPath={null_dev}", *args],
        capture_output=True,
        text=True,
        shell=False,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def _on_rm_error(func, path, _exc_info) -> None:
    os.chmod(path, stat.S_IWRITE)
    func(path)


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Normalize LF line endings for deterministic SHA-256 hashes across Windows and Linux.
    path.write_bytes(content.replace("\r\n", "\n").encode("utf-8"))


def create_fixture_repo(target_dir: Path = DEFAULT_TARGET) -> dict[str, str]:
    """Create (or deterministically rebuild) the demo-shop git fixture repository."""
    if not DEMO_APP_SRC.is_dir():
        raise FileNotFoundError(f"Expected monitored-demo-app source at {DEMO_APP_SRC}")

    if target_dir.exists():
        shutil.rmtree(target_dir, onerror=_on_rm_error)
    target_dir.mkdir(parents=True, exist_ok=True)

    _git(target_dir, ["init", "-b", "main"])
    _git(target_dir, ["config", "user.name", _AUTHOR_NAME])
    _git(target_dir, ["config", "user.email", _AUTHOR_EMAIL])
    _git(target_dir, ["config", "core.autocrlf", "false"])

    # --- Commit 1: Healthy baseline from monitored-demo-app ---
    app_dest = target_dir / "app"
    app_dest.mkdir(parents=True, exist_ok=True)
    for py_file in sorted(DEMO_APP_SRC.glob("*.py")):
        content = py_file.read_text(encoding="utf-8").replace("\r\n", "\n")
        if py_file.name == "main.py":
            # Strip synthetic credential strings used only by the Phase 2 redaction demo
            # so the fixture repo's app/main.py passes D6 secret-exclusion scanning.
            content = (
                content.replace(
                    "postgresql://fakeuser:FAKEPASS@db:5432/x",
                    "postgresql://db:5432/demo_shop",
                )
                .replace(
                    '"authorization": "Bearer FAKE.JWT.TOKEN"',
                    '"x-demo-auth": "simulated"',
                )
                .replace(
                    "Authorization: Bearer FAKE.JWT.TOKEN",
                    "X-Demo-Auth: simulated",
                )
            )
        _write_text(app_dest / py_file.name, content)

    _write_text(
        app_dest / "pricing.py",
        '''"""Pricing and user lookup helpers for demo-shop."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CustomerProfile:
    user_id: int
    tier: str
    discount_bps: int


def get_user_by_id(users: dict[int, CustomerProfile], user_id: int) -> CustomerProfile | None:
    """Safely look up a customer profile by ID."""
    return users.get(user_id)


def calculate_order_discount(
    *,
    subtotal_cents: int,
    customer: CustomerProfile | None,
) -> int:
    """Compute order discount in cents with null-safe customer handling."""
    if customer is None or subtotal_cents <= 0:
        return 0
    return (subtotal_cents * customer.discount_bps) // 10_000
''',
    )

    _write_text(
        target_dir / "README.md",
        """# Demo Shop Service

Deterministic fixture repository for AEGIS Phase 4 investigation tests.

## Architecture

- `app/main.py`: FastAPI HTTP routes and error simulation endpoints.
- `app/store.py`: In-memory product and order store (`InMemoryStore`).
- `app/pricing.py`: Customer lookup (`get_user_by_id`) and discount calculation (`calculate_order_discount`).
""",
    )

    _git(target_dir, ["add", "."])
    _git(
        target_dir,
        ["commit", "-m", "feat: initial healthy baseline for demo-shop"],
        commit_date="2026-12-01T10:00:00+00:00",
    )
    c1 = _git(target_dir, ["rev-parse", "HEAD"])

    # --- Commit 2: Harmless refactor (docstrings + formatting helper) ---
    _write_text(
        app_dest / "pricing.py",
        '''"""Pricing and user lookup helpers for demo-shop."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CustomerProfile:
    """Represents a registered shop customer and loyalty tier."""

    user_id: int
    tier: str
    discount_bps: int


def format_currency_cents(amount_cents: int) -> str:
    """Format an integer cent amount as a USD string."""
    return f"${amount_cents / 100:.2f}"


def get_user_by_id(users: dict[int, CustomerProfile], user_id: int) -> CustomerProfile | None:
    """Safely look up a customer profile by ID."""
    return users.get(user_id)


def calculate_order_discount(
    *,
    subtotal_cents: int,
    customer: CustomerProfile | None,
) -> int:
    """Compute order discount in cents with null-safe customer handling."""
    if customer is None or subtotal_cents <= 0:
        return 0
    return (subtotal_cents * customer.discount_bps) // 10_000
''',
    )
    _git(target_dir, ["add", "app/pricing.py"])
    _git(
        target_dir,
        ["commit", "-m", "refactor: add currency formatter and customer docstring"],
        commit_date="2026-12-05T12:00:00+00:00",
    )
    c2 = _git(target_dir, ["rev-parse", "HEAD"])

    # --- Commit 3: Introduces null-reference bug in create_order & calculate_order_discount ---
    store_src = (app_dest / "store.py").read_text(encoding="utf-8")
    buggy_store_src = store_src.replace(
        "            product = self._products.get(product_id)\n"
        "            if product is None:\n"
        "                return None\n"
        "            order = Order(\n",
        "            product = self._products.get(product_id)\n"
        "            # BUG: removed None guard on product lookup; raises AttributeError on missing SKU.\n"
        "            order = Order(\n",
    )
    _write_text(app_dest / "store.py", buggy_store_src)

    _write_text(
        app_dest / "pricing.py",
        '''"""Pricing and user lookup helpers for demo-shop."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class CustomerProfile:
    """Represents a registered shop customer and loyalty tier."""

    user_id: int
    tier: str
    discount_bps: int


def format_currency_cents(amount_cents: int) -> str:
    """Format an integer cent amount as a USD string."""
    return f"${amount_cents / 100:.2f}"


def get_user_by_id(users: dict[int, CustomerProfile], user_id: int) -> CustomerProfile | None:
    """Safely look up a customer profile by ID."""
    return users.get(user_id)


def calculate_order_discount(
    *,
    subtotal_cents: int,
    customer: CustomerProfile | None,
) -> int:
    """Compute order discount in cents (regression: dereferences customer without None check)."""
    if subtotal_cents <= 0:
        return 0
    return (subtotal_cents * customer.discount_bps) // 10_000
''',
    )
    _git(target_dir, ["add", "app/store.py", "app/pricing.py"])
    _git(
        target_dir,
        ["commit", "-m", "perf: streamline order creation and loyalty discount path"],
        commit_date="2026-12-10T15:30:00+00:00",
    )
    c3 = _git(target_dir, ["rev-parse", "HEAD"])

    # --- Commit 4: Misleading unrelated commit (for Git ranking tests in M5) ---
    _write_text(
        app_dest / "formatting.py",
        '''"""Display formatting utilities unrelated to order processing."""

from __future__ import annotations


def format_banner(service_name: str, version: str) -> str:
    """Return a plain-text startup banner."""
    return f"{service_name} v{version}"
''',
    )
    readme_text = (target_dir / "README.md").read_text(encoding="utf-8")
    _write_text(
        target_dir / "README.md",
        readme_text
        + "\n## Operations\n\n- Startup banner formatting lives in `app/formatting.py`.\n",
    )
    _git(target_dir, ["add", "app/formatting.py", "README.md"])
    _git(
        target_dir,
        ["commit", "-m", "docs: update README and add banner formatting helper"],
        commit_date="2026-12-12T09:15:00+00:00",
    )
    c4 = _git(target_dir, ["rev-parse", "HEAD"])

    # Install a sentinel hook to verify the D5 restricted git runner NEVER executes hooks.
    hooks_dir = target_dir / ".git" / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    for hook_name in ("post-checkout", "pre-commit"):
        hook_path = hooks_dir / hook_name
        _write_text(
            hook_path,
            "#!/bin/sh\necho HOOK_EXECUTED > .hook_marker\nexit 0\n",
        )
        try:
            hook_path.chmod(0o755)
        except OSError:
            pass

    return {
        "baseline": c1,
        "refactor": c2,
        "bug_null_ref": c3,
        "misleading_docs": c4,
    }


def create_stale_variant(target_dir: Path) -> dict[str, str]:
    """D13(a): demo-shop plus one extra commit modifying cited file app/pricing.py."""
    commits = create_fixture_repo(target_dir)
    pricing_path = target_dir / "app" / "pricing.py"
    src = pricing_path.read_text(encoding="utf-8")
    _write_text(
        pricing_path,
        src + "\ndef max_discount_bps() -> int:\n    return 5_000\n",
    )
    _git(target_dir, ["add", "app/pricing.py"])
    _git(
        target_dir,
        ["commit", "-m", "feat: add max_discount_bps helper in pricing"],
        commit_date="2026-12-14T08:00:00+00:00",
    )
    commits["stale_after_investigation"] = _git(target_dir, ["rev-parse", "HEAD"])
    return commits


def create_db_bug_variant(target_dir: Path) -> dict[str, str]:
    """D13(b): demo-shop plus a planted database connection-handling bug in app/db_client.py."""
    commits = create_fixture_repo(target_dir)
    _write_text(
        target_dir / "app" / "db_client.py",
        '''"""Database query helper for demo-shop (Phase 5 DB-failure fixture)."""

from __future__ import annotations

from typing import Any, Protocol


class ConnectionPool(Protocol):
    def acquire(self) -> Any: ...
    def release(self, conn: Any) -> None: ...


class DatabaseUnavailableError(RuntimeError):
    """Raised when the database connection pool cannot fulfill a query."""


def fetch_order_record(pool: ConnectionPool, order_id: str) -> dict[str, Any] | None:
    """Fetch an order record from the database pool.

    BUG: does not catch ConnectionError/TimeoutError and does not release the
    connection in a finally block when query execution fails.
    """
    conn = pool.acquire()
    row = conn.execute("SELECT id, status FROM orders WHERE id = :id", {"id": order_id})
    pool.release(conn)
    return row
''',
    )
    _git(target_dir, ["add", "app/db_client.py"])
    _git(
        target_dir,
        ["commit", "-m", "feat: add database order lookup helper"],
        commit_date="2026-12-14T09:00:00+00:00",
    )
    commits["bug_db_connection"] = _git(target_dir, ["rev-parse", "HEAD"])
    return commits


def create_sensitive_variant(target_dir: Path) -> dict[str, str]:
    """D13(c): demo-shop plus a security-sensitive app/auth.py module."""
    commits = create_fixture_repo(target_dir)
    _write_text(
        target_dir / "app" / "auth.py",
        '''"""Authentication token verification helper (Phase 5 security-restricted fixture)."""

from __future__ import annotations


def verify_access_token(token: str | None) -> bool:
    """Validate an incoming bearer token string."""
    if token is None:
        return False
    return len(token.strip()) >= 16
''',
    )
    _git(target_dir, ["add", "app/auth.py"])
    _git(
        target_dir,
        ["commit", "-m", "feat: add access token verification helper"],
        commit_date="2026-12-14T10:00:00+00:00",
    )
    commits["sensitive_auth"] = _git(target_dir, ["rev-parse", "HEAD"])
    return commits


def create_phase5_variants(fixtures_root: Path | None = None) -> dict[str, dict[str, str]]:
    """Build all deterministic Phase 5 fixture variants alongside demo-shop."""
    root = fixtures_root or (REPO_ROOT / ".fixtures")
    return {
        "demo-shop-stale": create_stale_variant(root / "demo-shop-stale"),
        "demo-shop-db-bug": create_db_bug_variant(root / "demo-shop-db-bug"),
        "demo-shop-sensitive": create_sensitive_variant(root / "demo-shop-sensitive"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the deterministic demo-shop fixture git repo.")
    parser.add_argument(
        "--target",
        type=Path,
        default=DEFAULT_TARGET,
        help="Target directory for the fixture repository (default: .fixtures/demo-shop)",
    )
    parser.add_argument(
        "--variants",
        action="store_true",
        help="Also build Phase 5 fixture variants (demo-shop-stale, demo-shop-db-bug, demo-shop-sensitive)",
    )
    args = parser.parse_args()
    commits = create_fixture_repo(args.target)
    print(f"Created deterministic fixture repository at: {args.target}")
    for label, sha in commits.items():
        print(f"  {label}: {sha}")
    if args.variants:
        variants = create_phase5_variants(args.target.parent)
        for name, v_commits in variants.items():
            print(f"Created Phase 5 fixture variant '{name}' at: {args.target.parent / name}")
            for label, sha in v_commits.items():
                print(f"  {label}: {sha}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
