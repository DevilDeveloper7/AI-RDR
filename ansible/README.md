# AI-RDR lab - Ansible

Ansible playbooks that build the AI-RDR ransomware detection and response lab from
scratch on five Ubuntu 22.04 VMs:

| Host           | Example IP   | Role |
|----------------|--------------|------|
| `airdr-siem`   | 10.20.0.62   | OpenSearch (single node, the `wazuh.indexer` image from wazuh-docker), stores every `ai-rdr-*` index |
| `airdr-detect` | 10.20.0.63   | ARM (Automated Response Module) Flask backend `airdr-flask` on :5000, React dashboard on :3000 |
| `airdr-target` | 10.20.0.64   | Monitored endpoint: decoy files, Falco (modern eBPF) + ransomware rules, Falcosidekick, M3 honeyfile watcher, fast local watcher (layered containment), Zeek, `arm-executor` account |
| `airdr-ml`     | 10.20.0.66   | `ml_pipeline` docker-compose stack: Faust consumer (model v5), aggregator, worker, Redis, M4 threat intel on :5004 |
| `airdr-kafka`  | 10.20.0.67   | Kafka broker (KRaft, single node) on :9092 |

Data flow: Falco -> Falcosidekick -> Kafka `falco-events` -> Faust scoring on airdr-ml ->
ARM `/api/arm/trigger` -> response playbooks executed on airdr-target over SSH
(`arm-executor`). On the target, the M3 honeyfile watcher and the fast local watcher
post to ARM directly. Every component writes to OpenSearch with its own narrowly scoped
credential.

The application code (backend, dashboard, ml_pipeline, M4 service) lives in this
repository's `platform/` folder. The playbooks clone the repository from
`airdr_backend_repo_url` onto airdr-detect and airdr-ml, and deploy M3 straight from `m3/`.
Small on-host agents that the playbooks deploy are kept under `files/airdr/`.

## Layout

```
ansible.cfg                  minimal config (inventory, interpreter)
requirements.yml             collections: community.general, ansible.posix
inventory/hosts.example.yml  the 5 lab hosts (+ optional empty `proxmox` group)
inventory/group_vars/all.yml shared variables, CHANGE_ME placeholders
secrets.example.yml          extra-vars secrets template (encrypt with ansible-vault)
site.yml                     imports everything below in deploy order
playbooks/00_base/           bootstrap (automation user, keys) + hardening, Docker, fail2ban
playbooks/10_siem/           OpenSearch, index templates/mappings, retention (ISM)
playbooks/20_kafka/          Kafka broker + topics
playbooks/30_detect/         ARM backend, dashboard, per-component credentials
playbooks/40_target/         decoys, Falco + rules, Falcosidekick, watchers, ARM executor, Zeek, VM firewall
playbooks/50_ml/             ml_pipeline credentials + deploy, M4 wiring, VM firewall
playbooks/80_ops/            operator tools (quarantine admin)
playbooks/90_test/           end-to-end smoke test with a SAFE mock ransomware script
tasks/                       shared task file (Proxmox per-VM firewall)
files/airdr/                 Falco rules, Falco forwarder, fast local watcher, M3 watcher, test scripts
```

The folders are numbered by dependency, not by host. The credential playbooks in
`30_detect` provision a user on airdr-siem and then write an env file on airdr-detect.
The target's watchers post to ARM, and the ML stack needs the IRDP and abuse.ch
credentials. So `30_detect` has to run before `40_target` and `50_ml`.

## Prerequisites

- Control node: Ansible core 2.15 or newer, `ansible-galaxy collection install -r requirements.yml`,
  plus `curl` and `jq` (for `mirror_falcosidekick_image.yml`).
- Five Ubuntu 22.04 VMs that you can reach as root over SSH for the bootstrap.
- An **Infisical** instance with a universal-auth machine identity that can create
  folders and secrets in one project. Every credential is generated on the hosts
  themselves and pushed to Infisical under `/airdr/<component>`. No secret is stored in
  this repository or printed in task output.
- Git (HTTPS) access to this repository from airdr-detect and airdr-ml.

## Configuration

1. `cp inventory/hosts.example.yml inventory/hosts.yml`. Set the `ansible_host` IPs and
   `ssh_user`, and point `ansible.cfg` at the copy. Keep the host names because the
   playbooks reference them directly.
2. Fill in every `CHANGE_ME` in `inventory/group_vars/all.yml`:

   | Variable | Purpose |
   |---|---|
   | `airdr_infisical_address`, `airdr_infisical_env` | Infisical URL and environment slug |
   | `airdr_backend_repo_url`, `airdr_backend_repo_version` | Git URL and branch of this repository (defaults: the team GitHub repo, `main`) |
   | `airdr_git_known_hosts` | pinned host key line(s) of the git server. Needed only for a private SSH remote |
   | `kafka_bootstrap_servers` | derived from the inventory by default |
   | `bootstrap_pubkey_file` | public key authorized for the automation user as a fallback |
   | `f2b_admin_ignoreip` | extra fail2ban ignore list (your admin subnet) |
   | `airdr_target_monitor_interface` | Zeek capture interface (default `eth0`) |
   | `airdr_m4_mock_providers` | `true` (default) if airdr-ml has no internet egress to abuse.ch |
   | `ansible_controller_ip`, `airdr_*_vmid`, `airdr_*_net0`, `airdr_git_server_ip`, `airdr_git_ssh_port`, `airdr_dns_server_ip`, `secrets_manager_ip` | only for the optional Proxmox firewall playbooks |

3. `cp secrets.example.yml secrets.yml`, fill it in, then run `ansible-vault encrypt secrets.yml`:

   | Extra-var | Used by |
   |---|---|
   | `INFISICAL_PROJECT_ID`, `INFISICAL_CLIENT_ID`, `INFISICAL_CLIENT_SECRET` | all credential playbooks (OpenSearch users, arm-executor key, dashboard auth, ml_pipeline .env, Zeek shipper) |
   | `ABUSE_CH_AUTH_KEY_RAW` | `setup_airdr_abuse_ch_credential.yml` (M4 threat intel: MalwareBazaar and ThreatFox) |
   | `GIT_DEPLOY_PRIVATE_KEY_B64` (optional) | `deploy_ml_pipeline.yml`, base64 of a deploy key for a private SSH remote |

   The OpenSearch admin password never leaves airdr-siem. Playbooks read it on-host
   from the wazuh-docker compose file. Change the default password shipped by
   wazuh-docker before running the credential playbooks.

## Running

```bash
ansible-galaxy collection install -r requirements.yml

# 1. Bootstrap fresh VMs as root: automation user, sudo, per-host SSH keys, verification
ansible-playbook playbooks/00_base/setup_airdr_bootstrap.yml -e ansible_user=root

# 2. Everything else, in order
ansible-playbook site.yml -e @secrets.yml --ask-vault-pass

# 3. End-to-end smoke test (safe mock script, scratch directory only)
ansible-playbook playbooks/90_test/run_mock_honeyfile_test.yml
```

Each playbook also runs on its own (see the `Usage:` line in its header). Re-running is
safe. Every playbook is idempotent or checks whether its work is already done.

## Deploy order (site.yml)

| # | Playbook | Host(s) | What it does |
|---|---|---|---|
| 0 | `00_base/setup_airdr_bootstrap.yml` (separate run) | all | apt upgrade, automation user + NOPASSWD sudo, per-host SSH keys, shared bootstrap key fallback, transition checks |
| 1 | `00_base/setup_airdr_production.yml` | all | SSH hardening (no root login, stable cloud-init host keys), UFW, Docker (+ log rotation) and base tools, fail2ban |
| 2 | `10_siem/setup_airdr_opensearch.yml` | siem | wazuh-docker (pinned tag): TLS certs, start **only** the `wazuh.indexer` (OpenSearch) container, base `ai-rdr-*` templates, UFW 9200 from lab hosts |
| 3 | `10_siem/setup_airdr_index_mappings.yml` | siem | explicit field mappings for every `ai-rdr-*` index |
| 4 | `10_siem/set_airdr_indices_retention_policy.yml` | siem | ISM retention (90 days for raw/derived, 365 days for response audit) |
| 5 | `20_kafka/setup_airdr_kafka_broker.yml` | kafka | apache/kafka KRaft container, topics, UFW 9092 from target and ML only |
| 6 | `30_detect/setup_airdr_detect.yml` | detect | clone this repository to /opt/airdr-src, link /opt/airdr-detect to its platform/, venv (CPU torch), `airdr-flask.service` with optional per-component env files, UFW 5000 |
| 7 | `30_detect/setup_airdr_dashboard_service.yml` | detect | Node 22, build the Vite dashboard, `airdr-dashboard.service` on :3000 |
| 8 | `30_detect/setup_airdr_irdp_writer.yml` | siem, detect | `irdp-writer` OpenSearch user (write `ai-rdr-*`), shared by the ML worker |
| 9 | `30_detect/setup_airdr_arm_opensearch.yml` | siem, detect | ARM action-state store credential |
| 10 | `30_detect/setup_airdr_aicm_opensearch.yml` | siem, detect | incident-case store credential |
| 11 | `30_detect/setup_airdr_response_audit_opensearch.yml` | siem, detect | append-only response audit writer credential |
| 12 | `30_detect/setup_airdr_ml_detections_reader.yml` | siem, detect | read-only detection feed credential (dashboard) |
| 13 | `30_detect/setup_airdr_storage_health_credential.yml` | siem, detect | monitor-only credential (storage panel) |
| 14 | `30_detect/setup_airdr_dashboard_auth.yml` | detect | JWT secret + analyst/administrator demo accounts (hashes only on disk) |
| 15 | `30_detect/setup_airdr_abuse_ch_credential.yml` | detect | store the abuse.ch key in Infisical and fetch it |
| 16 | `30_detect/wire_local_fast_freeze_into_airdr_flask.yml` | detect | `LOCAL_FAST_FREEZE_ENABLED=1`, so ARM opens a case for each local containment report |
| 17 | `40_target/setup_airdr_target.yml` | target | seed the decoy (honey) files under /srv |
| 18 | `40_target/setup_airdr_falco_ransomware_watch.yml` | target | Falco (modern eBPF) + `airdr_ransomware_pattern.yaml`, JSON output, logrotate |
| 19 | `40_target/deploy_falco_ransomware_rules_update.yml` | target | push rule updates (dry-run validation, then restart) |
| 20 | `40_target/mirror_falcosidekick_image.yml` | control node, target | pull Falcosidekick 2.35.1 on the control node and `docker load` it on the target (no registry egress needed) |
| 21 | `40_target/setup_airdr_falco_json_and_falcosidekick.yml` | target | Falcosidekick on 127.0.0.1:2801 -> Kafka `falco-events` |
| 22 | `40_target/setup_airdr_falco_honeyfile_watch.yml` | target | Falco honeyfile rule (open, rename, unlink on decoys, with process attribution) |
| 23 | `40_target/deploy_airdr_m2_dense_telemetry_rule.yml` | target | dense syscall telemetry rule for the behavioural model features |
| 24 | `40_target/setup_airdr_arm_executor.yml` | target, detect | `arm-executor` account with a narrow sudoers allow-list; key pushed to Infisical and installed for ARM |
| 25 | `40_target/setup_airdr_m3_honeyfile_watcher.yml` | target | team M3 inotify honeyfile watcher -> ARM, correlated with Falco for the PID |
| 26 | `40_target/setup_airdr_falco_fast_output_path.yml` | target | Falco hot path = `file_output` only + async `airdr-falco-forwarder` -> Sidekick |
| 27 | `40_target/setup_airdr_fast_local_watcher.yml` | target | local burst/ransom-note/mass-rename detector with layered containment (signal, cgroup, BPF, fanotify), observe-only by default |
| 28 | `40_target/setup_airdr_zeek_network_opensearch.yml` | siem, target | Zeek shipper OpenSearch credential |
| 29 | `40_target/setup_airdr_zeek_network_monitoring.yml` | target | Zeek + shipper to `ai-rdr-network-*` |
| 30 | `50_ml/setup_airdr_ml_pipeline_credentials.yml` | ml | write `ml_pipeline/.env` from Infisical (IRDP writer, abuse.ch, optional enrichments, ARM URL) |
| 31 | `50_ml/deploy_ml_pipeline.yml` | ml, kafka | checkout, `docker compose build/up`, aggregator health check, compacted Faust changelog topic |
| 32 | `50_ml/setup_airdr_ml_pipeline_firewall.yml` | ml | UFW: M4 :5004 from airdr-detect only |
| 33 | `50_ml/wire_m4_threat_intel_into_airdr_flask.yml` | detect | `M4_THREAT_INTEL_URL` for ARM (refuses unless M4 /health = 200) |
| 34 | `40_target/configure_airdr_target_firewall.yml` | proxmox (optional) | hypervisor default-deny firewall for the target: in 22 (controller, detect); out 9200, 9092, 5000; no DNS |
| 35 | `50_ml/configure_airdr_ml_firewall.yml` | proxmox (optional) | hypervisor default-deny firewall for airdr-ml (Kafka, ARM, git, Infisical/DNS; in 22, 5004) |

The two hypervisor firewalls run last. They block registry and package egress, so
everything has to be installed and verified before they are applied. Both are skipped
when the `proxmox` inventory group is empty.

Not in `site.yml`, run when needed:

- `30_detect/deploy_ai_rdr_backend.yml` and `deploy_dashboard.yml`: redeploy after new
  commits. Each pulls, then runs the backend repository's own deploy script (tests,
  restart, health check, revert on failure).
- `80_ops/airdr_quarantine_admin.yml`: list, kill or release processes held in the
  `airdr-quarantine` cgroup (`-e quarantine_action=list|kill|release`).
- `90_test/run_mock_honeyfile_test.yml`: end-to-end test with a fired, detected and
  responded timing table.

## Not included

These parts of the original lab are intentionally left out:

- **Wazuh manager, agent and integrations.** Retired as a detection source. Only the
  OpenSearch indexer is kept.
- **VirusTotal threat-intel cache and credential.** Retired in favour of the M4 service
  (abuse.ch).
- **M2 standalone API service, PathPredict and the IRDP poller service.** The M2 API
  (`m2/`) needs a model artifact trained with its own pipeline; the platform scores with
  its own v5 model and runs without it. Run it by hand from `m2/` if you want its
  second opinion (see `docs/INSTALL.md`). The optional env files are already referenced.
- **Malware sample staging, detonation sandbox, OpenSSL 1.1 compatibility libraries.**
  These handle real malware. If a sample needs `libssl.so.1.1` / `libcrypto.so.1.1`,
  fetch them yourself from your distribution's archive. No binaries are shipped here.
- **Personal admin accounts, teammate SSH keys, monitoring (node_exporter/Prometheus),
  VPN, disk/snapshot housekeeping and one-off diagnostics.** These are environment-specific.

## Credits

AI-RDR team: Pavel (M2), Habiba (M3), Kiana (M4), Rost (M5), Alam (M6); infrastructure and integration by Vadim. The M3 honeyfile
watcher (`decoy_registry.py`, `m3_checkpoint3.py`) is deployed from the repository's `m3/`
folder; `files/airdr/m3_honeyfile/run_m3_watcher.py` is the production entrypoint around it. `inotify_simple.py` is a vendored copy of
the third-party BSD-2-Clause `inotify_simple` 2.0.1 package.
