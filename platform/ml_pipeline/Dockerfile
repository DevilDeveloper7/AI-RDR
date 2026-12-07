# Shared base image for both the aggregator and the ML worker - same
# dependency set either way (see aggregator/app.py's own docstring for why
# fighting backend.irdp's import graph to give the aggregator a lighter
# image isn't worth the drift risk). docker-compose.yml's `command:`
# chooses which process actually runs.
#
# Build context MUST be the repo root (ai-rdr-backend/), not this
# directory - see docker-compose.yml's `build.context`. COPY below
# references backend/ and ml_pipeline/ relative to that root.
FROM python:3.10-slim

WORKDIR /app

# git is needed at build time, not runtime: faust_app/requirements.txt
# pins faust-streaming to a specific upstream commit (git+https://...)
# as a stopgap for a real, unfixed-in-any-release library bug (see that
# file's own comment) - pip needs a local git binary to resolve a VCS
# requirement URL, and python:3.10-slim doesn't ship one.
RUN apt-get update && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

# Mirrors backend/requirements.txt's own header comment: airdr-detect's
# VM CPU has no AVX2, so `polars` (pulled in transitively via
# backend.irdp.normalize -> pipeline/features/event_categories.py) would
# SIGILL on import there. backend/requirements.txt already pins
# polars-lts-cpu, not polars, so installing straight from that file here
# inherits the same fix automatically - no separate handling needed, but
# don't widen/replace that pin in a way that reintroduces plain `polars`.
COPY backend/requirements.txt backend-requirements.txt
COPY ml_pipeline/requirements.txt ml-pipeline-requirements.txt
COPY ml_pipeline/faust_app/requirements.txt faust-app-requirements.txt
RUN pip install --no-cache-dir -r backend-requirements.txt -r ml-pipeline-requirements.txt -r faust-app-requirements.txt

# pipeline/ and models/ are separate top-level directories (siblings of
# backend/, not subpackages of it) - found live 2026-11-18, deploying to
# airdr-ml: backend.irdp.normalize imports pipeline.features.
# event_categories, and backend.risk_fusion/ml_scoring import pipeline.
# training.model and load models/registry/v5/*.joblib
# (ml_scoring.REGISTRY_DIR resolves relative to backend/'s own location,
# i.e. <repo root>/models/registry/<MODEL_VERSION>/) - both container
# started and crash-looped immediately on ModuleNotFoundError: No module
# named 'pipeline' because this Dockerfile only ever copied backend/ and
# ml_pipeline/, never the two directories backend/ itself depends on.
COPY pipeline/ pipeline/
COPY models/ models/
COPY backend/ backend/
COPY ml_pipeline/ ml_pipeline/

ENV PYTHONPATH=/app
