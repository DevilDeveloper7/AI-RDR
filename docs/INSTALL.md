# AI-RDR — Installation and Running Guide

There are four ways to run AI-RDR, and one walkthrough of using it:

- **[Part A](#part-a--local-quick-start-no-lab) — local quick start.** Runs the backend,
  dashboard and tests on one machine in about 10 minutes. No VMs are needed and there is
  no live telemetry.
- **[Part B](#part-b--full-lab-deployment) — the full lab.** Five Ubuntu VMs built with
  Ansible: real Falco telemetry, Kafka, the ML pipeline, automated containment and the
  dashboard. This is the deployment the project was evaluated on.
- **[Part C](#part-c--docker-images) — Docker images.** Build and run each component as a
  container, on one machine or on your own hosts.
- **[Part D](#part-d--full-pipeline-in-docker-compose-one-linux-machine) — the full
  pipeline in Docker Compose.** OpenSearch, Kafka, Falco, the ML pipeline, the fast local
  watcher, the backend, the dashboard and a protected target container on one Linux
  machine, with a safe attack demo that ends in automatic containment. The quickest way to see the whole system working.
- **[Part E](#part-e--using-the-system-end-to-end-analyst-walkthrough) — using the system.**
  The analyst and administrator walkthrough after an attack: investigate, approve, deny,
  undo and administer.

Architecture background is in [system-architecture.md](system-architecture.md).

---

## Part A — Local quick start (no lab)

### Requirements

- Linux or macOS, with Python 3.10 or newer and Node.js 20 or newer
- git

### A1. Get the code

```bash
git clone https://github.com/DevilDeveloper7/AI-RDR.git
cd AI-RDR/platform
```

### A2. Run the test suites

```bash
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt -r ml_pipeline/requirements.txt \
    -r ml_pipeline/faust_app/requirements.txt -r m4_threat_intel/requirements.txt pytest
.venv/bin/python -m pytest -q backend pipeline ml_pipeline m4_threat_intel
# expected: 1148 passed, 3 skipped
```

The module folders have their own suites:

```bash
# M2 (from the repo root)
cd ../m2 && python3 -m venv .venv && .venv/bin/pip install -e '.[dev,ml,api]' && .venv/bin/python -m pytest -q
# M3 (Linux only, uses inotify)
cd ../m3 && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt && .venv/bin/python -m pytest -q
# M4
cd ../m4 && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt && .venv/bin/python -m unittest discover -s tests -t .
```

### A3. Start the backend

```bash
cd platform
JWT_SECRET_KEY=dev-secret .venv/bin/python -m backend.app      # http://localhost:5000
curl http://localhost:5000/health                              # {"status":"ok"}
```

Without the lab, the backend starts in a degraded mode: OpenSearch, Kafka and SSH
targets are unreachable, so the health pages show them as down. It still serves the
API and the dashboard login.

### A4. Start the dashboard

```bash
cd platform/dashboard
npm ci
npm run dev                         # http://localhost:5173
# talks to http://localhost:5000 by default; override with VITE_API_BASE_URL
```

Log in with a local demo account from `platform/backend/users.yml`:

| User | Password | Role |
|---|---|---|
| `demo-analyst` | `demo-analyst-password-change-me` | analyst |
| `demo-admin` | `demo-admin-password-change-me` | administrator |

These accounts are for local use only. The lab deployment replaces them with randomly
generated passwords (see B6).

### A5. Optional: M4 threat-intel service in mock mode

```bash
cd platform
M4_MOCK_PROVIDERS=1 .venv/bin/python -m m4_threat_intel.app    # http://localhost:5004
curl -s localhost:5004/health
```

---

## Part B — Full lab deployment

### B1. What you need

| Item | Notes |
|---|---|
| Hypervisor | Any. The project used Proxmox VE; its per-VM firewall playbooks are optional |
| 5 Ubuntu Server 22.04 VMs | Recommended minimum sizes below; same L2 network |
| Control node | Linux/macOS with Ansible core 2.15 or newer, `curl`, `jq`, SSH access to the VMs as root for the first run |
| Infisical | A secrets manager instance with a universal-auth machine identity. Every credential is generated on the hosts and stored there |
| abuse.ch Auth-Key | Free, from abuse.ch. Optional: without it, or without internet on airdr-ml, M4 runs in mock mode |

| VM | Example IP | vCPU / RAM / disk (recommended) | Role |
|---|---|---|---|
| `airdr-siem` | 10.20.0.62 | 4 / 8 GB / 60 GB | OpenSearch |
| `airdr-detect` | 10.20.0.63 | 2 / 4 GB / 30 GB | Backend (ARM, Risk Fusion, AICM) and dashboard |
| `airdr-target` | 10.20.0.64 | 2 / 4 GB / 40 GB | Protected endpoint: Falco, watchers, Zeek, honeyfiles |
| `airdr-ml` | 10.20.0.66 | 4 / 8 GB / 40 GB | Faust ML pipeline, M4, Redis (Docker) |
| `airdr-kafka` | 10.20.0.67 | 2 / 4 GB / 30 GB | Kafka (KRaft) |

The host names matter because the playbooks refer to them. The IPs are examples.

### B2. Configure the inventory

```bash
cd AI-RDR/ansible
ansible-galaxy collection install -r requirements.yml
cp inventory/hosts.example.yml inventory/hosts.yml        # set ansible_host IPs and ssh_user
```

Point `ansible.cfg` at `inventory/hosts.yml`, then fill every `CHANGE_ME` in
`inventory/group_vars/all.yml`. The table in [`ansible/README.md`](../ansible/README.md#configuration)
explains each variable. The repository URL and branch default to this GitHub repo and
`main`; change them if you deploy from a fork.

### B3. Secrets

```bash
cp secrets.example.yml secrets.yml
# fill in INFISICAL_PROJECT_ID / INFISICAL_CLIENT_ID / INFISICAL_CLIENT_SECRET / ABUSE_CH_AUTH_KEY_RAW
ansible-vault encrypt secrets.yml
```

`secrets.yml` is git-ignored. The OpenSearch admin password stays on airdr-siem:
change the wazuh-docker default before you run B5.

### B4. Bootstrap the VMs (first run, as root)

```bash
ansible-playbook playbooks/00_base/setup_airdr_bootstrap.yml -e ansible_user=root
```

This creates the automation user with sudo, installs per-host SSH keys and verifies
that Ansible can reach every VM as that user. After this, root login is no longer
needed.

### B5. Deploy everything

```bash
ansible-playbook site.yml -e @secrets.yml --ask-vault-pass
```

`site.yml` runs in dependency order:

1. **Base:** hardening, UFW, Docker, fail2ban on all hosts.
2. **SIEM:** OpenSearch, index templates and mappings, retention policies.
3. **Kafka:** the broker (Docker, `apache/kafka`, KRaft) and topics. Port 9092 is open only to airdr-target and airdr-ml.
4. **Detect:** clones this repo to `/opt/airdr-src` and links `/opt/airdr-detect` to
   its `platform/` folder. Then the `airdr-flask` backend, the dashboard on port 3000,
   and one least-privilege OpenSearch identity per component.
5. **Target:** decoy files, Falco with the ransomware and honeyfile rules,
   Falcosidekick to Kafka, the ARM executor (containment) account, the M3 honeyfile
   watcher (deployed from `m3/`), the fast local watcher and Zeek.
6. **ML:** the `platform/ml_pipeline` Docker stack (Faust with model v5, M4, Redis) and
   its firewall.
7. **Optional:** Proxmox per-VM firewalls. These are skipped if the `proxmox`
   inventory group is empty.

Each playbook can also be run on its own and is safe to re-run. The full list, one
line per playbook, is in [`ansible/README.md`](../ansible/README.md#deploy-order-siteyml).

### B6. Verify

| Check | Command or place | Expected |
|---|---|---|
| Backend | `curl http://10.20.0.63:5000/health` | `{"status":"ok"}` |
| Dashboard | `http://10.20.0.63:3000` | Login page |
| Dashboard login | Infisical folder `/airdr/dashboard-auth` | `analyst` and `administrator` passwords |
| Pipeline health | Dashboard → Integrations | Detection pipeline, Kafka, M4 and the local watcher all healthy |
| Hosts | Dashboard → Hosts | All five VMs up |
| ML stack | `cd /opt/airdr-ml/AI-RDR/platform/ml_pipeline && docker compose ps` on airdr-ml | `faust-app`, `m4-threat-intel`, `redis`, `aggregator`, `ml-worker` running |
| Falco | `ssh airdr-target 'systemctl is-active falco-modern-bpf'` (or `falco`) | `active` |

OpenSearch reports **yellow** on a single node. This is expected: replica shards
have nowhere to go.

### B7. End-to-end test (safe)

```bash
ansible-playbook playbooks/90_test/run_mock_honeyfile_test.yml
```

This runs a **harmless** mock ransomware script on airdr-target. It only renames and
rewrites files in a scratch directory and touches the decoys. The playbook then
prints a timing table: when the activity fired, when Falco or M3 detected it, and when
ARM responded. On the dashboard you should see:

1. a honeyfile alert and an ML detection for the same process,
2. the process frozen by the fast local watcher (PB-FAST-FREEZE), within about a second,
3. on **Response Actions** for that alert, the evidence, the actions taken and undo
   available.

Part E walks through the dashboard step by step.

Release or kill a frozen process:

```bash
ansible-playbook playbooks/80_ops/airdr_quarantine_admin.yml -e quarantine_action=list
ansible-playbook playbooks/80_ops/airdr_quarantine_admin.yml -e quarantine_action=release   # or kill
```

### B8. Updating

After new commits on `main`:

```bash
ansible-playbook playbooks/30_detect/deploy_ai_rdr_backend.yml   # pull, test, restart, health check; reverts on failure
ansible-playbook playbooks/30_detect/deploy_dashboard.yml
ansible-playbook playbooks/50_ml/deploy_ml_pipeline.yml
```

---

## Part C — Docker images

Every component has a Dockerfile. Build them all from the `platform/` folder, which is
the build context for each image:

| Image | Dockerfile | Contains | Port |
|---|---|---|---|
| `airdr-backend` | `Dockerfile.backend` | Flask backend (ARM, Risk Fusion, AICM, API) and model v5 | 5000 |
| `airdr-dashboard` | `dashboard/Dockerfile` | Built React dashboard, served statically | 3000 |
| `airdr-m4` | `m4_threat_intel/Dockerfile` | M4 threat-intel service | 5004 |
| `airdr-ml-pipeline` | `ml_pipeline/Dockerfile` | Faust stream processor, aggregator and ML worker | 8100 (aggregator) |
| `airdr-training` | `Dockerfile.training` | Offline training pipeline | — |

### C1. Build

```bash
cd AI-RDR/platform
docker build -f Dockerfile.backend       -t airdr-backend .
docker build -f dashboard/Dockerfile     -t airdr-dashboard .
#   the dashboard bakes in the API address at build time:
#   docker build -f dashboard/Dockerfile --build-arg VITE_API_BASE_URL=http://<backend-host>:5000 -t airdr-dashboard .
docker build -f m4_threat_intel/Dockerfile -t airdr-m4 .
docker build -f ml_pipeline/Dockerfile   -t airdr-ml-pipeline .
docker build -f Dockerfile.training      -t airdr-training .
```

### C2. Run the backend, dashboard and M4 (one machine)

```bash
docker run -d --name airdr-backend   -p 5000:5000 -e JWT_SECRET_KEY=change-me airdr-backend
docker run -d --name airdr-dashboard -p 3000:3000 airdr-dashboard
docker run -d --name airdr-m4        -p 5004:5004 -e M4_MOCK_PROVIDERS=1 -e ABUSECH_AUTH_KEY=unused airdr-m4

curl localhost:5000/health        # {"status":"ok"}
curl localhost:5004/health        # {"mode":"MOCK","status":"ok",...}
# open http://localhost:3000 and log in as demo-analyst (see A4)
```

Try an M4 lookup. In mock mode, the LockBit 5.0 sample hash used in the lab tests is
a hit:

```bash
curl -s -X POST localhost:5004/enrich -H 'Content-Type: application/json' \
  -d '{"alert_id":"t1","type":"hash","value":"4dc06ecee904b9165fa699b026045c1b6408cc7061df3d2a7bc2b7b4f0879f4d"}'
```

To connect the backend to a real lab, pass its environment variables with `-e` or
`--env-file`: the OpenSearch identities, `M4_THREAT_INTEL_URL`, `AIRDR_KAFKA_HOST`,
`PROXMOX_*` and so on. For the SSH containment key, mount it at
`/run/secrets/arm-executor-key`. The Ansible playbooks in `30_detect/` show the full
set for each component.

### C3. Run the ML pipeline stack (Docker Compose)

The ML stack runs as a Compose project: Faust, the aggregator, the ML worker, M4 and
Redis. It needs a Kafka broker carrying Falco events and an OpenSearch writer identity.

```bash
cd AI-RDR/platform/ml_pipeline
cp .env.example .env              # fill in KAFKA_BOOTSTRAP, ARM_TRIGGER_URL, IRDP_OPENSEARCH_*, ABUSE_CH_AUTH_KEY
docker compose up -d --build
docker compose ps
docker compose logs -f faust-app
```

To try only M4 and Redis from the stack, with no Kafka needed:
`docker compose up -d m4-threat-intel redis`. In the lab, Ansible
(`50_ml/deploy_ml_pipeline.yml`) does all of this on airdr-ml and writes `.env` from
the secrets manager.

### C4. Retrain the model (optional)

The trained model v5 is already committed in `platform/models/registry/v5/` and used by
every image. Retraining needs the feature datasets, which are not distributed in this
repository: they come from third-party research datasets (ELFEN, EN2025, Ransomware
Lifecycle, LID-DS, Linux APT 2024) and from the lab's own telemetry. Place the feature
Parquet files in `platform/data/features/`, then run:

```bash
docker run --rm \
  -v "$PWD/data:/app/data" -v "$PWD/models:/app/models" \
  airdr-training
# writes a new version under models/registry/
```

---

## Part D — Full pipeline in Docker Compose (one Linux machine)

[`docker/docker-compose.yml`](../docker/docker-compose.yml) runs the whole detection and
response pipeline on one machine, without VMs, including both containment paths:

```
                      ┌─────────── fast path (seconds) ───────────┐
airdr-target container │                                           ▼
 (decoys, M3 watcher,  │  Falco ──► event file ──► fast local watcher ──freeze + report──► ARM
  fast local watcher,  │    │                       (inside the target)                    │
  sshd, arm-executor)  │    └──► Falcosidekick ──► Kafka ──► Faust + model v5 + M4 ──────────►│ confirms,
        ▲              └───────────── ML path (one 30 s window) ─────────────────────────────┘ kills
        │                                                                                     │
        └────────────────────── SSH as arm-executor: freeze / kill / quarantine ◄─────────────┘
                                                      OpenSearch ◄── actions, audit, cases ──► dashboard
```

| Service | What it is |
|---|---|
| `opensearch` | OpenSearch 2.19 single node, security plugin on (HTTPS, admin password from `.env`) |
| `opensearch-init` | One-shot: creates the AI-RDR index templates from `ansible/playbooks/10_siem/setup_airdr_index_mappings.yml` |
| `kafka` | Apache Kafka 4.x in KRaft mode (no ZooKeeper), size-capped retention |
| `kafka-init` | One-shot: creates the `falco-events` and `detections` topics and Faust's compacted changelog topic |
| `falco` | Falco 0.45 with the modern eBPF probe and only the AI-RDR rules, scoped to the target container. Sends events to Falcosidekick and to a file shared with the target |
| `falcosidekick` | Forwards Falco's JSON events to Kafka |
| `faust-app` | Stream processor: 30 s windows per process, feature extraction, model v5, M4 enrichment, ARM trigger |
| `m4-threat-intel` | M4 service (mock IOC data unless you give it an abuse.ch key) |
| `backend` | Flask API: ARM, Risk Fusion, AICM, IRDP, PathPredict |
| `dashboard` | Analyst dashboard |
| `airdr-target` | The protected endpoint: Ubuntu 22.04 with the decoy files, the M3 honeyfile watcher, the fast local watcher, sshd and the `arm-executor` account with the same least-privilege sudo rule as the lab |
| `keygen` | One-shot: generates the ARM executor's SSH key into a shared volume |

### D1. Requirements

- A **Linux** host (Falco needs the host kernel: Docker Desktop on macOS or Windows will not
  work). Kernel 5.8 or newer with BTF, which covers Ubuntu 22.04+, Debian 12+, Fedora and
  Arch.
- Docker Engine 24+ with the Compose v2 plugin.
- 4 CPU cores and 8 GB RAM free (OpenSearch takes 1 GB heap, the ML pipeline about 1.5 GB).
- About 10 GB of free disk: roughly 6 GB of images plus Kafka data (capped at 256 MB per
  topic) and Falco's event file (rotated above 100 MB, like the lab).
- Free ports on localhost: 3000 (dashboard), 5000 (API), 9200 (OpenSearch).
- OpenSearch needs `vm.max_map_count` of at least 262144:

  ```bash
  sudo sysctl -w vm.max_map_count=262144
  echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-opensearch.conf
  ```

The `falco` container runs privileged with the host PID namespace, because it loads an eBPF
probe. Run this on a test machine, not on a production host.

### D2. Configure and start

```bash
cd docker
cp .env.example .env
# edit .env: set OPENSEARCH_ADMIN_PASSWORD (8+ chars with upper, lower, digit and symbol)
#            and JWT_SECRET_KEY (e.g. the output of: openssl rand -hex 32)
docker compose up -d --build
```

The first build takes several minutes. Wait until every long-running service is up and
the three one-shot jobs have exited with code 0:

```bash
docker compose ps -a
# opensearch, kafka, backend, dashboard: "healthy"
# opensearch-init, kafka-init, keygen:   "Exited (0)"
```

Open <http://localhost:3000> and log in as `demo-analyst` / `demo-analyst-password-change-me`
(or `demo-admin` / `demo-admin-password-change-me`). Within a minute of starting, the
**Integrations** page should show the detection pipeline, Kafka and M4 as active and the
fast local watcher as enabled.


### D3. Run the attack demo (safe)

```bash
docker compose exec airdr-target /opt/airdr-test/attack_demo.sh
```

The script starts one process that behaves like ransomware **inside the target container
only**. It touches the seven decoy files, then "encrypts" 1,200 synthetic files in its own
scratch folder `/srv/.airdr-mock-scratch`, 20 per second: for each it writes a random-data
`.locked` copy and deletes the original. Like real malware it runs from a dropped binary
(`/var/tmp/.cache/encryptor`, a copy of the Python interpreter), because the fast watcher
never freezes programs installed in system directories. Expected output:

```
[demo] starting mock ransomware...
[demo] mock ransomware running as pid 51
[demo] CONTAINED: pid 51 was FROZEN after 3s (49 of 1200 files 'encrypted')
[demo] waiting up to 90 s for the ML pipeline to corroborate...
[demo] CONFIRMED: ARM corroborated the freeze with the ML verdict and killed pid 51 after 24s
```

What happens, step by step:

1. The M3 watcher sees each decoy touch and posts it to ARM. ARM opens a **PB-04 Honey-File
   Trigger** case for each one. That alone does not contain anything (no single signal acts
   alone).
2. Falco reports the process's file syscalls. The **fast local watcher** in the target
   container reads them from the shared event file, sees the write-and-delete burst
   (5 writes and 2 deletes within 2 s), freezes the process with `SIGSTOP`, checks that it
   really stopped and reports to ARM. ARM records a **PB-FAST-FREEZE** action, pending
   corroboration.
3. In parallel, Falcosidekick publishes the same events to Kafka, and Faust groups them
   into a 30-second window for the process. When the window closes, Faust scores it with
   model v5, adds the honeyfile evidence and the M4 lookup, and calls ARM.
4. When the ML verdict corroborates the freeze, ARM marks it **confirmed** and kills the
   process over SSH as `arm-executor`.
5. The dashboard shows the alerts, the PB-04 cases and the PB-FAST-FREEZE action with its
   timeline (frozen, then terminated).

If the ML verdict does not arrive within the script's 90 seconds, the process stays frozen
and the script says so. On **Response Actions** the analyst can undo the freeze
(`SIGCONT`) or kill the process with `docker compose exec airdr-target kill -9 <pid>`.

To see the ML path contain a process on its own, run the demo with `--system-python`.
It then runs from `/usr/bin/python3`, which the fast watcher deliberately ignores, and ARM
freezes it over SSH once Faust flags it: in our runs after about 35 s, with 693 of the
1,200 files already "encrypted", against 1–2 s and about 20 files with the fast watcher.
That gap is why the fast path exists.

If you recreate `airdr-target`, wait about 45 seconds before running the demo: Falco needs
a moment to learn about the new container.

To check the results from the command line:

```bash
set -a; . ./.env; set +a
curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  "https://localhost:9200/ai-rdr-arm-action-state/_search?q=playbook_id:PB-FAST-FREEZE&size=1&pretty"
```

### D4. Differences from the VM lab

| In the VM lab | In Docker Compose |
|---|---|
| Falco watches the whole `airdr-target` VM | Falco watches the Docker host; a rule override (`docker/falco/zz_airdr_docker_scope.yaml`) limits the AI-RDR rules to the target image. The ML pipeline and the fast watcher key processes by their container-local PID (`AIRDR_FALCO_PID_FIELD=proc.vpid`) so that containment acts inside the container |
| The fast watcher can also use cgroup and BPF containment layers | Signal layer only (`SIGSTOP`); the others need host privileges the target container does not have |
| Host isolation uses the VM's firewall | The target container has `NET_ADMIN`, so the iptables rules apply to the container's own network, not to your machine |
| Wazuh and Zeek feed OpenSearch | Not included; the pipeline does not depend on them |
| Each component has its own least-privilege OpenSearch user | All components use the OpenSearch admin account |
| Secrets come from Infisical | Secrets come from `docker/.env` (git-ignored) |
| VM snapshots (PB-01) | No Proxmox, so the snapshot step cannot succeed |

The Falco rules, Kafka topic layout (one partition per topic, compacted Faust changelog),
Faust settings and the event-file rotation policy are the ones the live lab runs. The lab's
ML host also runs an aggregator, Redis and an ML worker from the older Wazuh-based scoring
path; the Falco pipeline does not use them, so they are not included here.

### D5. Stop and reset

```bash
docker compose stop falco faust-app   # pause telemetry, keep everything else
docker compose stop                   # stop everything, keep the data
docker compose down -v                # remove containers and all data (indices, topics, keys, event file)
```

## Part E — Using the system end to end (analyst walkthrough)

This part continues from the attack demo (D3 in Docker Compose, or B7 in the VM lab) and
walks through everything an analyst and an administrator do in the dashboard. Addresses are
for Docker Compose; in the VM lab use `http://10.20.0.63:3000`.

### E1. Sign in

Open <http://localhost:3000>. Two roles exist:

| Account | Role | Sees |
|---|---|---|
| `demo-analyst` | analyst | Dashboard, Alerts, Hosts, Live Event Stream, Honey Files, Threat Intelligence, Integrations; can approve, deny and undo actions |
| `demo-admin` | administrator | Everything above plus the **Control Panel**, and can add or edit decoy files |

Passwords are in D2 (Docker) or in Infisical under `/airdr/dashboard-auth` (lab, see B6).
The session token is valid for 8 hours; **Sign out** is in the top bar.

### E2. Check that the system is healthy (before the attack)

1. **Integrations:** the detection pipeline, Kafka, M4 and the fast local watcher are
   active, and OpenSearch is reachable.
2. **Hosts:** every host is up and none is marked *Isolated*. In Docker Compose these are
   the containers; in the lab, the five VMs.
3. **Dashboard:** the summary cards (*Active Alerts*, *Critical Alerts*, *Honey Files*,
   *Systems Monitored*) and the latest alerts. Each card opens the matching page.

### E3. Run the attack and watch it arrive

Start the demo (`docker compose exec airdr-target /opt/airdr-test/attack_demo.sh`, or the
B7 playbook in the lab) and switch to the dashboard:

1. **Live Event Stream** shows the incident as it happens, tagged by pipeline stage:
   DECEPT (decoy touches), ML (model verdicts), INTEL (threat-intelligence lookups), FUSE
   (risk fusion), PRED (PathPredict), RESP (freeze, kill and other actions) and COLLECT.
   It updates without a reload.
2. The **Dashboard** alert list and the *Active Alerts* card update at the same time.

### E4. Investigate an alert

1. Open **Alerts**. Filter by severity, detection type (*Honey-File Trigger*, *ML
   Behavioural Detection*, *Threat Intelligence Match*), response state or host.
2. Click the row for the demo process (**PB-FAST-FREEZE**). The **Response Actions** page
   shows:
   - **Alert summary:** host, process name and PID, severity, playbook;
   - **What happened to the process:** frozen by the fast local watcher, then confirmed by
     the ML verdict and terminated, with the time of each step;
   - **Evidence:** the signals that fired (ML score, honeyfile, threat intelligence, host
     burst), the threat-intelligence result for the payload's hash, and the **SHAP
     explanation**, the features that pushed the ML score up (file modification rate,
     rename rate, write/read ratio and others).
3. Open one of the **PB-04 Honey-File Trigger** alerts. It names the decoy that was touched
   and the process that touched it, and says whether it links to the frozen process.

### E5. Decide: approve, deny, undo

Automatic actions (the fast freeze and the confirmed kill) are already done. Host-level
actions (isolate host, lock directory, block an IP or hash) **always wait for an analyst**.
On the Response Actions page of an alert in state *pending approval*:

- **Approve** runs the playbook's remaining steps. For PB-04 this isolates the host, and
  **Hosts** then shows it as *Isolated by response action*. In Docker Compose isolation only
  affects the target container's own network.
- **Deny** asks for a reason: *False positive* (the detection was wrong; only this reason
  is kept as an ML training signal), *wrong playbook*, *confirmed authorised activity* (for
  example your own decoy edit) or *other*.
- **Undo response** reverses an executed action using its recorded undo step, for example
  bringing an isolated host back. On a **PB-FAST-FREEZE** that has not been confirmed yet,
  the button is **Release process now** (`SIGCONT`). A process that was confirmed and killed
  has nothing left to undo.

Every decision is recorded with the username of the analyst who made it: on the alert
(*Analyst decision ... by demo-analyst*, *Undone by*) and in the response audit trail
(`executed_by`). Actions ARM takes on its own are recorded as `system`.

### E6. Context pages

- **Threat Intelligence:** every indicator M4 looked up (hash, IP or domain), its
  reputation, malware family, source and cache expiry, and the alert it belongs to.
- **Honey Files:** each decoy's status (present or missing) and its recent triggers. An
  administrator can add a decoy here; decoys declared by Ansible are managed in the
  playbooks instead.
- **Hosts:** reachability, latency and isolation state of each host.

### E7. Administration (log in as `demo-admin`)

**Control Panel** shows:

- **Pending Approvals** across all alerts; **Review** opens each one's Response Actions
  page to approve or deny it;
- the **critical-asset allow-list** (hosts and paths that never get an automatic action);
- the **risk-tier and safety settings**: the ML anomaly threshold, the honeyfile
  correlation window and whether single-signal (honeyfile-only) containment is allowed
  (off by design);
- the dashboard **users** and their roles.

The settings are read-only on the page. They are changed in configuration
(`platform/backend/critical_assets.yml`, the backend's environment) and deployed by
Ansible, so every change is reviewed in Git.

### E8. Check the records directly (optional)

```bash
cd docker; set -a; . ./.env; set +a
# all actions for the demo, newest first
curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  "https://localhost:9200/ai-rdr-arm-action-state/_search?size=5&pretty"
# the audit trail of analyst decisions
curl -sk -u "admin:$OPENSEARCH_ADMIN_PASSWORD" \
  "https://localhost:9200/ai-rdr-response-audit-*/_search?size=5&pretty"
```

### E9. Repeat or reset

Run the demo again at any time; each run creates new alerts. To start from a clean state,
`docker compose down -v` and D2 again (see D5). In the lab, release any held process with
`airdr_quarantine_admin.yml` (B7) and undo any approved isolation from the dashboard.

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Dashboard shows Kafka unreachable | The check runs from airdr-detect over SSH (port 22). Kafka's 9092 is deliberately closed to airdr-detect. Check `docker compose ps` in `/opt/docker-compose/kafka` on airdr-kafka |
| OpenSearch yellow | Single node, so replicas stay unassigned. Harmless in the lab |
| No ML detections | `docker compose logs faust-app` in the ml_pipeline folder on airdr-ml. Check that Falcosidekick publishes to the `falco` topic (`setup_airdr_falco_json_and_falcosidekick.yml`) |
| M4 health shows key `missing` | No `ABUSE_CH_AUTH_KEY_RAW` was set. Set `airdr_m4_mock_providers: true` to run on mock data |
| A legitimate process got frozen | Release it with `airdr_quarantine_admin.yml -e quarantine_action=release`. Add its executable to the known-infrastructure macros in `deploy_falco_ransomware_rules_update.yml` |
| `polars` crashes with SIGILL on airdr-detect | The CPU lacks AVX. The requirements pin `polars-lts-cpu` for this reason; keep that pin |
| Optional M2 second opinion | Train or download an M2 artifact, run `ai-rdr-m2-api` from `m2/` (see `m2/README.md`), and set `M2_BASE_URL` in the backend's environment |
| Docker: `opensearch` exits right after start | `vm.max_map_count` is too low (see D1), or the admin password in `.env` is too weak |
| Docker: demo finishes `NOT contained` | Falco had not yet picked up a freshly (re)created target container. Wait 45 s and run the demo again; check `docker compose logs falco` for `airdr-target` events |
| Docker: demo says `not corroborated yet` | Faust is behind on the event stream (usually right after a restart, while it restores its table). The process stays frozen; the confirmation arrives later on the dashboard. Check the lag with `docker compose exec kafka /opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server localhost:9092 --describe --group airdr-faust` |
| Docker: disk filling up | Check `docker system df`: repeated `--build` runs leave old image layers behind (`docker image prune` removes them). Reset the lab's data with `docker compose down -v` |
| Docker: `falco` fails to start | The host kernel lacks BTF or is older than 5.8, or the host is not Linux |
