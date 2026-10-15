#!/usr/bin/env bash
# Deploys the dashboard frontend to airdr-detect: build -> restart ->
# health-check. Unlike scripts/deploy_to_airdr_detect.sh (the backend
# script), this one does NOT pull and does NOT take pre-/post-pull SHA
# arguments - see "Why this script is simpler than the backend one"
# below for the real reason, not an oversight.
#
# Must run as root (or via sudo) on airdr-detect itself - it internally
# sudo's to ansible-user for npm (the dashboard/ checkout is ansible-
# user-owned, same as /opt/airdr-detect itself) and calls systemctl
# directly as root.
#
# **Why this script is simpler than the backend one (real design
# reasoning, not a shortcut)**: the backend script decides whether to
# restart by comparing a pre-/post-pull git SHA its CALLER computed.
# Reusing that exact pattern here would be a real bug: this script
# shares the SAME underlying git checkout (/opt/airdr-detect) as the
# backend's own deploy job. If the backend job's own pull already ran
# first in the same pipeline (it does - both are triggered by the same
# master push), by the time THIS script's caller computed its own
# pre-/post-pull SHA, the repo would already be at the new commit -
# "pre" and "post" would be identical, and this script would wrongly
# conclude "nothing to deploy" even though dashboard/ genuinely changed.
# The fix: GitLab's own `rules: changes: [dashboard/**/*]` on the
# calling CI job already decides whether THIS deploy should happen at
# all, based on the real push diff - not by inspecting the live host's
# current SHA, which another job may have already advanced. If this
# script runs, it always builds and restarts; no skip-logic needed.
#
# **No git-conflict risk with the backend's own deploy job**: this job
# runs in a LATER CI stage than the backend's own deploy job and the
# frontend's own lint/typecheck/build/e2e CI check (see .gitlab-ci.yml's
# own stage ordering) - GitLab guarantees a later stage never starts
# until every job in an earlier stage has finished, so the two deploy
# jobs' own `git fetch`/`merge --ff-only` calls against this shared
# checkout are never concurrent.
#
# Usage: sudo bash scripts/deploy_dashboard_to_airdr_detect.sh

set -euo pipefail

AIRDR_DIR=/opt/airdr-detect
DASHBOARD_DIR="$AIRDR_DIR/dashboard"
SERVICE_NAME=airdr-dashboard
HEALTH_CHECK_URL="http://127.0.0.1:3000"

echo "Installing dependencies and building the dashboard..."

# tsc -b (the first half of `npm run build`) fails fast on a type error
# WITHOUT ever invoking vite build, so a broken build never touches the
# existing dist/ output - the already-running service keeps serving the
# last-known-good build untouched if this fails. No explicit revert
# step needed here the way the backend script needs one for its own
# test-failure case.
if ! sudo -u ansible-user bash -c "cd '$DASHBOARD_DIR' && npm ci --silent && npm run build"; then
  echo "Build FAILED - $SERVICE_NAME was NOT restarted. The previous build is still being served, untouched." >&2
  exit 1
fi

echo "Build succeeded. Restarting $SERVICE_NAME..."
systemctl restart "$SERVICE_NAME"
sleep 2

if ! curl -sf -o /dev/null "$HEALTH_CHECK_URL"; then
  echo "Health check FAILED after restart ($HEALTH_CHECK_URL) - service may be down. Investigate immediately." >&2
  exit 1
fi

echo "Dashboard deployed and healthy."
