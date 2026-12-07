# AI-RDR — Installation and Running Guide

There are two ways to run AI-RDR:

- **[Part A](#part-a--local-quick-start-no-lab) — local quick start.** Runs the backend,
  dashboard and tests on one machine in about 10 minutes. No VMs are needed and there is
  no live telemetry.
- **[Part B](#part-b--full-lab-deployment) — the full lab.** Five Ubuntu VMs built with
  Ansible: real Falco telemetry, Kafka, the ML pipeline, automated containment and the
  dashboard. This is the deployment the project was evaluated on.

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
3. a case in Cases, with the response actions listed and undo available.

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
