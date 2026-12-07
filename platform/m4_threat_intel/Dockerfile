# M4 threat-intel enrichment service. Vendored from the team's shared
# AI-RDR repo (see app.py's own module docstring for provenance/scope).
#
# Runs under gunicorn, not `python -m m4_threat_intel.app` - the upstream
# Flask dev server explicitly warns against production use (its own
# startup banner says so). Single worker is deliberate: the enricher's
# SQLite cache (cache.py) uses one shared connection with a thread lock,
# not built for multiple OS processes sharing the same cache file - the
# async job queue (jobs.py's own ThreadPoolExecutor, workers=4 by
# default) is this service's own concurrency model within that one
# worker process, not gunicorn's.
FROM python:3.12-slim

WORKDIR /app

COPY m4_threat_intel/requirements.txt m4_threat_intel/requirements.txt
RUN pip install --no-cache-dir -r m4_threat_intel/requirements.txt gunicorn==23.0.0

COPY m4_threat_intel/ m4_threat_intel/

# M4_CACHE_PATH/M4_ALLOWLIST_PATH must be absolute paths set via the
# environment (docker-compose.yml) - upstream's own relative defaults
# ("m4_cache.sqlite3") depend on the process's CWD, which this image
# does not pin to any particular value Settings.from_env() assumes.
EXPOSE 5004
CMD ["gunicorn", "--bind", "0.0.0.0:5004", "--workers", "1", "--threads", "8", \
     "--timeout", "30", "m4_threat_intel.app:create_app()"]
