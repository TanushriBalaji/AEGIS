# Pinned Python 3.12 runtime profile for demo-shop (offline execution, no network at runtime)
FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HOME=/tmp \
    PYTEST_ADDOPTS="-p no:cacheprovider"

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt \
    && mkdir -p /workspace \
    && chown 65534:65534 /workspace

WORKDIR /workspace
USER 65534:65534

CMD ["pytest", "--version"]
