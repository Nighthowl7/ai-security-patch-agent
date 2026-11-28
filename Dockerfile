# Production Dockerfile for Guardian AI Security Patch Agent
FROM python:3.9-slim

# Security: install curl for healthchecks and patch utility
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    patch \
    && rm -rf /var/lib/apt/lists/*

# Security scanners (Go binaries, not pip-installable). Without these Guardian
# falls back to its limited built-in heuristics. zizmor comes from requirements.txt.
ARG SYFT_VERSION=1.57.2
ARG GRYPE_VERSION=0.122.1
ARG OSV_SCANNER_VERSION=2.7.1
ARG TARGETARCH=amd64
RUN set -eux; \
    curl -fsSL "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_${TARGETARCH}.tar.gz" \
      | tar -xz -C /usr/local/bin syft; \
    curl -fsSL "https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/grype_${GRYPE_VERSION}_linux_${TARGETARCH}.tar.gz" \
      | tar -xz -C /usr/local/bin grype; \
    curl -fsSL -o /usr/local/bin/osv-scanner \
      "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${TARGETARCH}"; \
    chmod +x /usr/local/bin/syft /usr/local/bin/grype /usr/local/bin/osv-scanner; \
    syft version && grype version && osv-scanner --version

# Create non-root system user and directories
RUN groupadd -g 1000 guardian && \
    useradd -u 1000 -g guardian -m -s /bin/bash guardian && \
    mkdir -p /app /data /tmp/guardian_work && \
    chown -R guardian:guardian /app /data /tmp/guardian_work

WORKDIR /app

# Install dependencies as guardian user
COPY --chown=guardian:guardian requirements.txt .
USER guardian
ENV PATH="/home/guardian/.local/bin:${PATH}" \
    GUARDIAN_DB_PATH="/data/guardian.db" \
    GUARDIAN_WORKDIR="/tmp/guardian_work"

RUN pip install --no-cache-dir --user -r requirements.txt

# Copy source code
COPY --chown=guardian:guardian . .

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8000/healthz || exit 1

ENTRYPOINT ["python", "-m", "guardian.cli", "server", "--host", "0.0.0.0", "--port", "8000"]
