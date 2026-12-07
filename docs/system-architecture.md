# AI-RDR — System Architecture

This describes the system as deployed in the final lab (December 2026). Lab
addresses use the example subnet `10.20.0.0/24`; substitute your own.

## 1. Lab topology

| Host | Example IP | Runs |
|---|---|---|
| `airdr-siem` | 10.20.0.62 | OpenSearch (single node): detections, response audit, AICM cases, threat-intel cache, Zeek network logs |
| `airdr-detect` | 10.20.0.63 | `airdr-flask` backend (ARM, Risk Fusion, IRDP, PathPredict, AICM, REST API) and `airdr-dashboard` (React, port 3000) |
| `airdr-target` | 10.20.0.64 | The protected endpoint: Falco (eBPF), M3 honeyfile watcher, fast local watcher, Zeek, ARM executor (quarantine operator) |
| `airdr-ml` | 10.20.0.66 | `ml_pipeline` Docker stack: Faust stream processor, model v5, M4 threat-intel service (port 5004), Redis |
| `airdr-kafka` | 10.20.0.67 | Kafka broker (port 9092, reachable only from `airdr-target` and `airdr-ml`) |

All hosts are Ubuntu Server VMs on Proxmox VE. They are built by the
playbooks in [`ansible/`](../ansible/); see [INSTALL.md](INSTALL.md).

## 2. Detection → decision → response

```
airdr-target                       airdr-kafka        airdr-ml                         airdr-detect
────────────                       ───────────        ────────                         ────────────
Falco syscall events ──JSON──────► falco topic ─────► Faust: group by (host, PID),
  (open/write/rename/unlink,                          30 s windows
   ransomware + honeyfile rules)                        │
                                                        ├─ features → v5 RF+XGBoost ──┐
M3 honeyfile watcher ─────────────────────────────────► ├─ honeyfile evidence         ├─► POST /arm/trigger
                                                        ├─ host-burst corroboration   │     │
                                                        └─ M4 threat-intel (hash/IP)──┘     ▼
                                                                                      Risk Fusion → tier
Fast local watcher (on host):                                                           │
  rename/write-delete/ransom-note burst                                                 ▼
  → freeze process (cgroup) in < 1 s ─── report ─────────────────────────────────────► ARM playbook
                                                                                        │ PB-01..04,
◄───────────── SSH: freeze / kill / quarantine / isolate (with undo) ───────────────────┘ PB-FAST-*
                                                                                        │
                                                                     OpenSearch ◄───────┤ audit + AICM case
                                                                                        ▼
                                                                                  Analyst dashboard
```

### Signals

| Signal | Source | Strength |
|---|---|---|
| ML behaviour score | Model v5: Random Forest + XGBoost ensemble over 10 file-activity features (modification and rename rates, write/read ratio, entropy, new-extension rate, distinct paths, …) per 30 s process window | Primary detector |
| Honeyfile access | M3 decoy files, watched by Falco rules and the M3 inotify watcher | Deterministic, but on its own only opens a case |
| Threat intelligence | M4: abuse.ch MalwareBazaar, ThreatFox and URLhaus (plus OTX), cached locally | Context; raises the tier when it corroborates |
| Host burst | Several processes on one host crossing the threshold together | Corroboration |
| Network | Zeek connection logs in OpenSearch | Context |

### Risk Fusion and response playbooks

Risk Fusion combines the signals into one tier, and the ARM (Automated
Response Module) runs the matching playbook:

| Playbook | Trigger | Actions |
|---|---|---|
| PB-01 Ransomware Containment | Critical: ML plus corroboration | Isolate the host, terminate the process, lock the targeted directory, snapshot the VM, block the IP/hash, open a critical case |
| PB-02 Suspicious Behaviour | Medium: ML anomaly alone | Snapshot the VM, throttle the process, open a prioritised case |
| PB-03 Known-Bad Indicator | High: threat-intel match | Block the IP/hash, quarantine the file, isolate the host, open a high case |
| PB-04 Honey-File Trigger | Any honeyfile access | Open a high-priority case; isolate only when a PID-bearing signal corroborates |
| PB-FAST-FREEZE / PB-FAST-CONTAIN | Fast local watcher trip | The process is already frozen on the host; ARM adopts the case and the analyst releases or kills it |

Design rules:

- **No single signal isolates a host.** A honeyfile hit or a threat-intel
  match alone opens a case; containment needs ML corroboration.
- **Disruptive actions are reversible.** Every action is written to the
  response audit index with its undo step, and the dashboard can roll it back.
- **The fast path never touches system binaries.** The local watcher skips
  processes whose executable lives in system directories, and known
  infrastructure (auditd and Zeek log rotation) is excluded in the Falco rules.
- **Degraded mode.** If the ML service is unavailable (`AIRDR_ML_DISABLED`),
  the backend keeps running on the remaining signals and says so on the
  dashboard.

## 3. Case management and dashboard

- **AICM** correlates alerts into cases per host and campaign, tracks their
  lifecycle and ranks recommended actions.
- The **dashboard** offers: live alert feed (server-sent events), alert detail
  with SHAP explanation, response actions with approve and undo, cases, hosts
  (liveness and isolation state), threat-intel matches, honeyfile management,
  integrations and pipeline health, and storage health. It has two roles,
  analyst and administrator (JWT authentication).

## 4. Credentials

Each component has its own least-privilege OpenSearch identity (writer,
reader, audit, threat intel, PathPredict, …) and the ARM executor has a
dedicated SSH key restricted to the containment commands. Secrets are kept in
a secrets manager and injected at deploy time; none are committed to this
repository. The Ansible playbooks generate them on first run.

## 5. Model training data (v5)

| Dataset | Content |
|---|---|
| ELFEN | Real Linux ransomware (32 samples, 16 families) and a paired benign counterpart |
| EN2025 | 733 Windows samples from CAPE sandbox reports; mostly encryptors, with a small share of RATs and stealers that the dataset files under its ransomware set |
| Ransomware Lifecycle | 578 simulated runs covering recon, exfiltration and encryption stages |
| LID-DS 2019 / 2021, Linux APT 2024 | Benign system-call traces as training negatives; exploit and APT recordings as non-ransomware attacks |
| Fleet telemetry | Benign process and file activity collected from real servers |
| Lab feedback | Analyst-labelled live detections and controlled detonations in the lab |

The model is binary (ransomware vs benign). Its features are file and
process activity only, so in practice it is an encryption-behaviour detector.

## Known limitations

- The model cannot recognise quiet malware (RATs, stealers) that does not
  churn files. That is outside the project's scope.
- On very short windows (a few events) the ML score is weak. This is why the
  fast local watcher exists and why honeyfiles corroborate.
- `airdr-detect` monitors the other hosts; if `airdr-detect` itself goes down,
  the dashboard goes down with it.
- OpenSearch is a single node, so it reports yellow health (replica shards
  cannot be assigned). This is expected in the lab.
