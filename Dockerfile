# Reproducible, offline run of every README number:
#   docker build -t supply-chain-pipeline .
#   docker run --rm supply-chain-pipeline
# WHY offline: the reproduction must not need registry credentials or
# Sigstore; the networked path (GHCR, cosign keyless, Kyverno) runs in CI.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
# make is the only extra tool: build.mk drives the reproduction.
RUN apt-get update \
 && apt-get install -y --no-install-recommends make \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
# Pinned (==) dependencies only, installed before the source for layer caching.
COPY requirements.txt requirements-dev.txt ./
RUN python -m pip install --no-cache-dir -r requirements-dev.txt

COPY . .

# Unprivileged user: nothing here needs root, and test keys it generates
# stay inside its own home/output directory.
RUN useradd --create-home lab && chown -R lab /lab
USER lab

# Tests + attack suite + Kyverno comparison (with drift checks) + benchmarks.
CMD ["make", "-f", "build.mk", "repro", "PYTHON=python"]
