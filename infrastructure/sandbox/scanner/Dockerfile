# Pinned offline security scanner image (Semgrep, Gitleaks, Trivy, pip-audit)
# All tools, rules, and vulnerability databases are downloaded at BUILD time only.
# At runtime this container executes with network_mode=none and read-only rootfs.
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOME=/tmp \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    TRIVY_CACHE_DIR=/opt/aegis-scanners/trivy-cache

ARG GITLEAKS_VERSION=8.24.2
ARG TRIVY_VERSION=0.77.0
ARG SEMGREP_VERSION=1.116.0
ARG PIP_AUDIT_VERSION=2.9.0

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tar \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /opt/aegis-scanners/rules /opt/aegis-scanners/trivy-cache /workspace

# Install pinned Python scanners (Semgrep + pip-audit; setuptools<81 provides pkg_resources for semgrep's otel dep)
RUN pip install --no-cache-dir \
    "setuptools==78.1.1" \
    "semgrep==${SEMGREP_VERSION}" \
    "pip-audit==${PIP_AUDIT_VERSION}"

# Install pinned Gitleaks binary (linux_x64)
RUN curl -fsSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" -o /tmp/gitleaks.tar.gz \
    && tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks \
    && chmod 0755 /usr/local/bin/gitleaks \
    && rm -f /tmp/gitleaks.tar.gz

# Install pinned Trivy binary (Linux-64bit) and pre-fetch vulnerability DB for offline scans
RUN curl -fsSL "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" -o /tmp/trivy.tar.gz \
    && tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy \
    && chmod 0755 /usr/local/bin/trivy \
    && rm -f /tmp/trivy.tar.gz \
    && trivy fs --download-db-only --cache-dir /opt/aegis-scanners/trivy-cache

# Copy vendored Semgrep offline Python ruleset
COPY rules/semgrep-aegis-python.yaml /opt/aegis-scanners/rules/semgrep-aegis-python.yaml

# Record exact tool versions, build timestamp, and rule/DB SHA-256 hashes into manifest.json
RUN python - <<'PY'
import hashlib, json, subprocess
from datetime import datetime, timezone
from pathlib import Path

def run_ver(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if p.returncode != 0:
        raise RuntimeError(f"{cmd} failed ({p.returncode}): {p.stderr or p.stdout}")
    out = (p.stdout or p.stderr or "").strip().splitlines()
    return out[0] if out else "unknown"

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

rules_file = Path("/opt/aegis-scanners/rules/semgrep-aegis-python.yaml")
trivy_db = Path("/opt/aegis-scanners/trivy-cache/db/trivy.db")
trivy_meta_path = Path("/opt/aegis-scanners/trivy-cache/db/metadata.json")
trivy_meta = json.loads(trivy_meta_path.read_text(encoding="utf-8")) if trivy_meta_path.exists() else {}

manifest = {
    "built_at_utc": datetime.now(timezone.utc).isoformat(),
    "tools": {
        "semgrep": run_ver(["semgrep", "--version"]),
        "gitleaks": run_ver(["gitleaks", "version"]),
        "trivy": run_ver(["trivy", "--version"]),
        "pip_audit": run_ver(["pip-audit", "--version"]),
    },
    "artifacts": {
        "semgrep_rules_path": str(rules_file),
        "semgrep_rules_sha256": sha256_file(rules_file),
        "trivy_db_path": str(trivy_db),
        "trivy_db_sha256": sha256_file(trivy_db) if trivy_db.exists() else None,
        "trivy_db_metadata": trivy_meta,
    },
}
Path("/opt/aegis-scanners/manifest.json").write_text(
    json.dumps(manifest, indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
)
print(json.dumps(manifest, indent=2, sort_keys=True))
PY

# Remove curl after build-time downloads and lock permissions for non-root execution
RUN apt-get purge -y --auto-remove curl \
    && rm -rf /var/lib/apt/lists/* \
    && chmod -R a+rX /opt/aegis-scanners \
    && chown 65534:65534 /workspace

WORKDIR /workspace
USER 65534:65534

CMD ["cat", "/opt/aegis-scanners/manifest.json"]
