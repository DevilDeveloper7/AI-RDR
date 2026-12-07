# React dashboard — packages what `airdr-dashboard.service` already runs
# (`npx serve -s dist -l 3000` over a static Vite build), per
# planning/dockerization-spec.md. Packaging-only, same as Dockerfile.backend.
#
# Multi-stage: node:20-slim build -> node:20-slim serve, matching what
# airdr-dashboard.service already runs (scripts/deploy_dashboard_to_airdr_
# detect.sh: `npm ci && npm run build`, output is Vite's own default
# `dist/`, not `build/` — vite.config.ts has no build.outDir override, so
# "serve -s build" in the spec text was aspirational phrasing, not the real
# directory; this Dockerfile matches the real deploy script instead).

FROM node:20-slim AS build
WORKDIR /app

# package-lock.json copied first so this layer only re-runs on a real
# dependency change, same caching rationale as backend/requirements.txt.
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci

COPY dashboard/ ./

# apiClient.ts reads VITE_API_BASE_URL via import.meta.env, which Vite
# inlines at BUILD time — a `docker run -e VITE_API_BASE_URL=...` would have
# no effect on the already-built static bundle, so it must be a build arg
# instead. Defaults to the same http://localhost:5000 apiClient.ts itself
# falls back to when unset.
ARG VITE_API_BASE_URL=http://localhost:5000
ENV VITE_API_BASE_URL=${VITE_API_BASE_URL}

# tsc -b fails fast on a type error WITHOUT invoking vite build (same
# ordering scripts/deploy_dashboard_to_airdr_detect.sh relies on for its
# own "broken build never touches dist/" guarantee) — here that just means
# the image build itself fails, which is the equivalent safety property.
RUN npm run build

FROM node:20-slim AS dashboard
WORKDIR /app

# `serve` is intentionally not added to package.json's own dependencies —
# it's the deploy-time static-file server, not an app dependency, same
# split as `npx serve` already being external to package.json today.
RUN npm install -g serve@14

COPY --from=build /app/dist ./dist

RUN useradd --create-home --shell /usr/sbin/nologin airdr \
    && chown -R airdr:airdr /app
USER airdr

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:3000').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["serve", "-s", "dist", "-l", "3000"]
