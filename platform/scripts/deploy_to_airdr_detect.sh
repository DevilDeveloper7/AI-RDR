#!/usr/bin/env bash
# Deploys ai-rdr-backend to airdr-detect: test (pre-restart) -> restart ->
# health-check. Takes the pre-pull and post-pull git SHAs as arguments -
# does NOT pull itself (see "Why this script never pulls" below).
#
# Safety ordering, deliberately different from this project's own manual
# deploy habit through 2026-10-15 (which restarted airdr-flask.service
# BEFORE running the test suite): the test suite runs against the
# newly-pulled code using the production venv directly, while the OLD
# process is still serving (no restart yet). The service is only
# restarted if those tests pass. If they fail, the pull is reverted (git
# reset --hard back to the pre-pull SHA) and this script exits non-zero -
# the already-running old process keeps serving, and the working tree is
# left matching what's actually running, never a half-deployed state.
#
# **Why this script never pulls itself (real bug found live, task B0.5,
# 2026-10-15, across pipelines 63 AND 64)**: an earlier version of this
# script did its own `git fetch`/`merge --ff-only` on $AIRDR_DIR, which is
# THIS SCRIPT'S OWN CONTAINING REPO - meaning that merge could rewrite
# this very file on disk while bash was still executing it. Bash buffers/
# read-aheads script input, so everything after the merge line silently
# ran against the OLD, pre-merge content already buffered - confirmed
# live: a pip-install step right after the merge was never executed, and
# the following echo printed the OLD version's text, not the new one,
# even though the file on disk was already correct the whole time. A
# first fix attempt (exec-ing into a fresh bash process right after the
# merge) was correct in principle but could never actually run: a test
# failure's own revert-on-failure (git reset --hard) rewrites this same
# script file back to its PRE-fix content too, so the next deploy
# attempt executes that still-buggy on-disk version again, which has no
# idea it should exec anything - the fix could never get a chance to
# apply itself. The only structurally sound fix is this one: the pull
# happens entirely OUTSIDE this script, in whichever caller invokes it
# (see both callers below) - so by the time bash opens THIS file for the
# very first time, it is already guaranteed to be the current version,
# and nothing inside this script's own execution ever touches its own
# source file again.
#
# Single source of truth for the deploy sequence - two callers invoke this
# same script rather than each re-implementing it (each one's own pull
# step must stay in sync with this script's $1/$2 contract):
#   - .gitlab-ci.yml's deploy job (automatic, on every push to master):
#     SSHes in as hermes, pulls, then runs this script with the two SHAs
#   - ansible-devops-staff's deploy_ai_rdr_backend.yml (Semaphore template,
#     manually triggered): same shape, via Ansible tasks
#
# Must run as root (or via sudo) on airdr-detect itself - it internally
# sudo's to ansible-user for the pytest step (/opt/airdr-detect is
# ansible-user-owned) and calls systemctl directly as root.
#
# Usage: sudo bash scripts/deploy_to_airdr_detect.sh <pre_pull_sha> <post_pull_sha>

set -euo pipefail

if [ $# -ne 2 ]; then
  echo "Usage: $0 <pre_pull_sha> <post_pull_sha>" >&2
  exit 2
fi

PRE_PULL_SHA="$1"
POST_PULL_SHA="$2"

AIRDR_DIR=/opt/airdr-detect
VENV_PYTHON="$AIRDR_DIR/venv/bin/python"
TEST_PATHS="backend/tests pipeline/tests pipeline/training/tests"
SERVICE_NAME=airdr-flask
# /health, not a real API route (task B0.5, dashboard auth, 2026-10-15):
# this used to point at /api/actions, which is now auth-gated - a health
# check that itself needs a valid session token isn't a health check,
# it's a second thing that can fail for unrelated reasons. /health has
# no auth requirement by design (see backend/app.py's own route-by-route
# auth-boundary comments) and exists exactly for this.
HEALTH_CHECK_URL="http://127.0.0.1:5000/health"

cd "$AIRDR_DIR"

if [ "$PRE_PULL_SHA" = "$POST_PULL_SHA" ]; then
  echo "Already up to date at $POST_PULL_SHA - nothing to deploy."
  exit 0
fi

echo "Deploying $PRE_PULL_SHA -> $POST_PULL_SHA. Installing any new/changed dependencies..."
# Idempotent, cheap no-op when requirements.txt didn't change - but
# genuinely necessary whenever it did (real gap found live, task B0.5:
# PyJWT is a brand-new dependency that task adds; without this step the
# production venv would import-error on every test AND on the app itself
# the moment this deploys, since nothing else ever installs new
# dependencies on this host).
sudo -u ansible-user "$AIRDR_DIR/venv/bin/pip" install -q -r "$AIRDR_DIR/backend/requirements.txt"

echo "Running test suite before restarting (old process still serving)..."

if ! sudo -u ansible-user "$VENV_PYTHON" -m pytest $TEST_PATHS -q; then
  echo "Test suite FAILED on $POST_PULL_SHA - reverting to $PRE_PULL_SHA and aborting. $SERVICE_NAME was NOT restarted." >&2
  sudo -u ansible-user git -C "$AIRDR_DIR" reset --hard "$PRE_PULL_SHA"
  exit 1
fi

echo "Tests passed. Restarting $SERVICE_NAME..."
systemctl restart "$SERVICE_NAME"
sleep 2

if ! curl -sf -o /dev/null "$HEALTH_CHECK_URL"; then
  echo "Health check FAILED after restart ($HEALTH_CHECK_URL) - service may be down. Investigate immediately." >&2
  exit 1
fi

echo "Deployed $POST_PULL_SHA. $SERVICE_NAME is healthy."
