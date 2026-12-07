<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/ai-rdr-logo-dark.svg">
  <img src="docs/images/ai-rdr-logo.svg" alt="AI-RDR" width="320">
</picture>

### AI-Based Ransomware Detection and Response for Linux

Detects ransomware from live kernel telemetry, decides how confident it is by fusing
independent signals, and contains the attacking process automatically, with every step
visible to an analyst.

[![CI](https://github.com/DevilDeveloper7/AI-RDR/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/DevilDeveloper7/AI-RDR/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10-3776AB?logo=python&logoColor=white)
![React](https://img.shields.io/badge/dashboard-React%20%2B%20TypeScript-61DAFB?logo=react&logoColor=black)
![Falco](https://img.shields.io/badge/telemetry-Falco%20eBPF-00AEC7)
![Kafka](https://img.shields.io/badge/streaming-Kafka%20%2B%20Faust-231F20?logo=apachekafka)
![OpenSearch](https://img.shields.io/badge/storage-OpenSearch-005EB8?logo=opensearch)
![Ansible](https://img.shields.io/badge/IaC-Ansible-EE0000?logo=ansible)
![Docker](https://img.shields.io/badge/run-Docker%20Compose-2496ED?logo=docker&logoColor=white)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

CSIT321 Capstone Project · University of Wollongong in Dubai · Team 6

[🎬 Demo Video](https://youtu.be/xWOMCELJG-k) ·
[🌐 Project Website](https://ai-rdr.netlify.app/) ·
[📄 Project Poster](docs/media/Poster.pdf) ·
[🖼️ Roll-up Banner](docs/media/Roll-up%20banner.pdf)

[Quick start](#quick-start) ·
[How it works](#how-it-works) ·
[Installation guide](docs/INSTALL.md) ·
[Architecture](docs/system-architecture.md) ·
[Team](#team)

</div>

---

<p align="center">
  <img src="docs/images/response.png" alt="A ransomware process frozen by the fast local watcher, confirmed by the ML pipeline and terminated" width="900">
  <br>
  <sub>A mass-encrypting process frozen on the host by the fast local watcher, confirmed by the ML model and terminated, all without an analyst.</sub>
</p>

## Demo video

<p align="center">
  <a href="https://youtu.be/xWOMCELJG-k">
    <img src="https://img.youtube.com/vi/xWOMCELJG-k/maxresdefault.jpg" alt="AI-RDR demo video on YouTube" width="720">
  </a>
  <br>
  <sub>AI-RDR in 2.5 minutes: deception, containment in seconds, explainable AI and threat intelligence (YouTube).</sub>
</p>

## Highlights

- **Two detection paths, one decision.** A fast local watcher freezes a bursting process
  on the host within seconds; the ML pipeline (Falco → Kafka → Faust → model v5) scores
  the same process from 30-second behaviour windows. ARM confirms the freeze and kills
  the process only when the model agrees.
- **No single signal acts alone.** A honeyfile touch or a threat-intel match opens a case;
  isolating a host or killing a process needs corroboration.
- **Every action is audited, and reversible where possible:** freeze, quarantine,
  directory lock, IP block and host isolation all record their undo step.
- **Model v5** is a Random Forest + XGBoost ensemble trained on real Linux ransomware
  (ELFEN), real Windows samples (EN2025), simulated attack stages and paired benign
  activity. It scored a real LockBit 5.0 Linux sample as ransomware.
- **Analyst dashboard** with a live alert feed, SHAP explanations, response actions with
  approve/deny/undo, cases, hosts, honeyfiles, threat intelligence and pipeline health.
- **Reproducible.** The five-VM lab is built entirely by Ansible, and the whole pipeline
  also runs on one Linux machine with Docker Compose.
- **Tested.** About 1,150 automated tests, run by CI on every push.

## Quick start

Run the complete pipeline (OpenSearch, Kafka, Falco, the ML pipeline, the backend, the
dashboard and a protected target container) on one Linux machine:

```bash
git clone https://github.com/DevilDeveloper7/AI-RDR.git && cd AI-RDR/docker
cp .env.example .env      # set OPENSEARCH_ADMIN_PASSWORD and JWT_SECRET_KEY
docker compose up -d --build
```

Open <http://localhost:3000> (log in as `demo-analyst` / `demo-analyst-password-change-me`),
then launch the safe attack demo inside the target container:

```console
$ docker compose exec airdr-target /opt/airdr-test/attack_demo.sh
[demo] starting mock ransomware...
[demo] mock ransomware running as pid 51
[demo] CONTAINED: pid 51 was FROZEN after 3s (49 of 1200 files 'encrypted')
[demo] waiting up to 90 s for the ML pipeline to corroborate...
[demo] CONFIRMED: ARM corroborated the freeze with the ML verdict and killed pid 51 after 24s
```

Requirements, the step-by-step walkthrough and troubleshooting are in
[INSTALL.md, Part D](docs/INSTALL.md#part-d--full-pipeline-in-docker-compose-one-linux-machine).
What to do next in the dashboard (investigate the alert, read its SHAP explanation,
approve, deny or undo actions, administer) is in
[INSTALL.md, Part E](docs/INSTALL.md#part-e--using-the-system-end-to-end-analyst-walkthrough).
To build the full five-VM lab with Ansible, see
[Part B](docs/INSTALL.md#part-b--full-lab-deployment).

## How it works

```mermaid
flowchart LR
    subgraph T["Protected host (airdr-target)"]
        F["Falco<br/>eBPF syscalls"]
        W["Fast local watcher"]
        M3["M3 honeyfile watcher"]
    end
    subgraph P["Streaming and ML"]
        K[("Kafka")]
        FA["Faust<br/>30 s process windows"]
        ML["Model v5<br/>RF + XGBoost"]
        M4["M4 threat intel"]
    end
    subgraph D["Decision and response"]
        RF["Risk Fusion"]
        ARM["ARM<br/>response playbooks"]
        OS[("OpenSearch")]
        UI["Analyst dashboard"]
    end
    F -- events --> K --> FA --> ML --> RF
    FA <--> M4
    F -- events --> W
    W -- "freeze, report" --> ARM
    M3 -- "decoy touched" --> ARM
    RF --> ARM
    ARM -- "SSH: freeze / kill / quarantine / isolate" --> T
    ARM --> OS --> UI
```

| Playbook | Trigger | Response |
|---|---|---|
| **PB-01** Ransomware Containment | Critical: ML plus corroboration | Isolate host, kill process, lock directory, snapshot VM, block IP/hash, critical case |
| **PB-02** Suspicious Behaviour | ML anomaly alone | Snapshot, throttle process, prioritised case |
| **PB-03** Known-Bad Indicator | Threat-intel match | Block IP/hash, quarantine file, isolate host |
| **PB-04** Honey-File Trigger | Any decoy access | High-priority case; isolation only with a corroborating signal |
| **PB-FAST-FREEZE** | Fast local watcher trip | Process already frozen on the host; confirmed and killed when ML agrees, otherwise held for the analyst |

The full design, datasets and known limitations are in
[docs/system-architecture.md](docs/system-architecture.md).

## Screenshots

| Dashboard | Pipeline health |
|---|---|
| ![Dashboard](docs/images/dashboard.png) | ![Integrations and pipeline health](docs/images/integrations.png) |

## Repository layout

| Path | Contents |
|---|---|
| [`platform/`](platform/) | The integrated system: Flask backend (ARM response engine, Risk Fusion, IRDP pipeline, PathPredict, AICM case manager), Kafka + Faust ML pipeline, M4 threat-intel service, trained models, React dashboard and the test suites |
| [`ansible/`](ansible/) | Infrastructure as code that builds the five-VM lab from bare Ubuntu hosts |
| [`docker/`](docker/) | Docker Compose lab: the full pipeline on one machine, with a protected target container and an attack demo |
| [`m2/`](m2/) | Behavioural ML research: dataset normalisation, leakage-safe windowing, feature engineering, model comparison, TreeSHAP |
| [`m3/`](m3/) | Adaptive deception: honeyfile placement and inotify monitoring |
| [`m4/`](m4/) | Threat-intelligence enrichment (abuse.ch, OTX) |
| [`m5/`](m5/) | Automated response actions and risk matrix (prototype) |
| [`m6/`](m6/) | Dashboard design and module-integration prototype |
| [`docs/`](docs/) | Installation guide, architecture and images |

The `m2/`–`m6/` folders hold each member's module as developed and evaluated on its own.
`platform/`, `ansible/` and `docker/` are where they run together as one system:

- M2's model contract and feature design underpin the platform's ML scoring.
- M3's honeyfile watcher runs on the protected host and feeds Risk Fusion.
- M4 runs as a service consulted on every detection.
- The dashboard uses M6's visual design.
- M5 prototyped the response actions; the platform's ARM engine implements graded
  playbooks along the same lines.

## Development

Run the test suites locally (no lab or Docker needed):

```bash
cd platform
python3.10 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt -r ml_pipeline/requirements.txt \
    -r ml_pipeline/faust_app/requirements.txt -r m4_threat_intel/requirements.txt pytest
.venv/bin/python -m pytest -q backend pipeline ml_pipeline m4_threat_intel
```

To run the backend and dashboard without the pipeline, see
[INSTALL.md, Part A](docs/INSTALL.md#part-a--local-quick-start-no-lab). CI
([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs the platform tests, the
dashboard build and an Ansible syntax check on every push and pull request.

## Results

- **Fast local containment:** in the VM lab the watcher froze a mass-encrypting process
  about 0.8 s after its first suspicious event. In the Docker lab the demo process is
  frozen 1–4 s after it starts (17–70 of its 1,200 files touched), including the decoy
  phase that runs first.
- **ML corroboration:** in the Docker runs, the model confirmed the frozen process and
  ARM terminated it 24–61 s after the demo started. On its own, the ML path stops the
  same process after about 35 s, when more than half of its files are already gone,
  which is why the fast path exists.
- **Safety:** the watcher never freezes programs installed in system directories, and
  known infrastructure is excluded in the Falco rules. A freeze without ML confirmation
  is held for an analyst, never killed automatically.

## Limitations

- The model detects file-encryption behaviour. Quiet malware that does not churn files
  (RATs, stealers) is out of scope.
- On very short windows the ML score is weak; that is why the fast watcher and honeyfiles
  exist.
- The Docker lab is for demonstration: all components share the OpenSearch admin account,
  and Falco runs privileged on the host.

See [Known limitations](docs/system-architecture.md#known-limitations) for the full list.

## Team

| Member | Module |
|---|---|
| Vadim | Integration and infrastructure: `platform/` (ARM, Risk Fusion, ML pipeline, dashboard), `ansible/`, `docker/` |
| Pavel | M2: behavioural ML research |
| Habiba | M3: adaptive deception (honeyfiles) |
| Kiana | M4: threat-intelligence enrichment |
| Rost | M5: automated response prototype |
| Alam | M6: dashboard design and integration prototype |

## License

Licensed under the [Apache License, Version 2.0](LICENSE); see [NOTICE](NOTICE). The
`m2/` package declares its own MIT license in `m2/pyproject.toml`.

## Responsible use

AI-RDR is a research and teaching project. The attack demo and the lab tests use a safe
mock that only touches its own scratch files; real ransomware samples should only ever be
run in an isolated lab.
