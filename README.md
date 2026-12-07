# AI-RDR — AI-Based Ransomware Detection and Response

CSIT321 Capstone Project · University of Wollongong in Dubai · Team 6

AI-RDR detects ransomware on Linux hosts from live kernel telemetry, decides how
confident it is by fusing several independent signals, and contains the attacking
process automatically — then shows every step to an analyst on a web dashboard.

```
 protected host (airdr-target)                 detection & response
 ┌───────────────────────────────┐            ┌──────────────────────────────────┐
 │ Falco (eBPF syscalls)  ───────┼──► Kafka ──┼─► Faust ML pipeline (airdr-ml)   │
 │ M3 honeyfile watcher  ────────┼────────────┼─► • v5 RF+XGBoost behaviour model│
 │ Zeek (network)        ────────┼──► SIEM    │   • M4 threat-intel enrichment   │
 │ fast local watcher            │  (OpenSearch)  • honeyfile corroboration     │
 │   (freeze in < 1 s)           │            │            │                     │
 └──────────────▲────────────────┘            │            ▼                     │
                │   freeze / kill / isolate   │  Risk Fusion → ARM response      │
                └─────────────────────────────┼── (airdr-detect, Flask)          │
                                              │            │                     │
                                              │  AICM cases + analyst dashboard  │
                                              └──────────────────────────────────┘
```

## Repository layout

| Path | What it is | Main contributors |
|---|---|---|
| [`platform/`](platform/) | The integrated, deployed system: Flask backend (ARM response engine, Risk Fusion, IRDP pipeline, PathPredict, AICM case manager), event-driven ML pipeline (Kafka + Faust), M4 threat-intel service, trained models, analyst dashboard (React + TypeScript) and ~1,150 automated tests | Vadim |
| [`ansible/`](ansible/) | Infrastructure as code: builds the five-VM lab from bare Ubuntu hosts | Vadim |
| [`m2/`](m2/) | Behavioural ML research package: dataset normalisation, leakage-safe windowing, feature engineering, model comparison, TreeSHAP | Pavel |
| [`m3/`](m3/) | Adaptive deception: honeyfile placement and inotify monitoring | Habiba |
| [`m4/`](m4/) | Threat-intelligence enrichment (abuse.ch, OTX) | Kiana |
| [`m5/`](m5/) | Automated response actions and risk matrix | Rost |
| [`m6/`](m6/) | Dashboard design and module-integration prototype | Alam |
| [`docs/`](docs/) | Architecture and the installation guide | Team |

The `m2/`–`m6/` folders hold each member's module as developed and evaluated on
its own. `platform/` and `ansible/` are where they run together as one system:

- M2's model contract and feature design underpin the platform's ML scoring.
- M3's honeyfile watcher is deployed on the protected host by Ansible, and its
  alerts feed risk fusion.
- M4 is vendored as a service (`platform/m4_threat_intel/`) that is consulted on
  every detection.
- The dashboard uses M6's visual design.
- M5 is a standalone prototype of the response actions; the platform's ARM
  engine implements its own graded playbooks along the same lines.

## Getting started

- **See the whole pipeline work on one Linux machine (Docker Compose, about 15 minutes):**
  [`docs/INSTALL.md`, Part D](docs/INSTALL.md#part-d--full-pipeline-in-docker-compose-one-linux-machine).
  It brings up OpenSearch, Kafka, Falco, the ML pipeline, the backend, the dashboard and a
  protected target container, and includes a safe attack demo that ends in automatic
  containment:

  ```bash
  cd docker && cp .env.example .env   # set the two secrets in .env
  docker compose up -d --build
  docker compose exec airdr-target /opt/airdr-test/attack_demo.sh
  ```

- **Install and run the full lab:** [`docs/INSTALL.md`](docs/INSTALL.md)
- **Architecture:** [`docs/system-architecture.md`](docs/system-architecture.md)
- **Run the tests locally (no lab needed):**

  ```bash
  cd platform
  python3.10 -m venv .venv
  .venv/bin/pip install -r backend/requirements.txt -r ml_pipeline/requirements.txt \
      -r ml_pipeline/faust_app/requirements.txt -r m4_threat_intel/requirements.txt pytest
  .venv/bin/python -m pytest -q backend pipeline ml_pipeline m4_threat_intel
  ```

## Results in brief

- **Model v5** (Random Forest + XGBoost ensemble on 30-second per-process
  windows) is trained on real Linux ransomware (ELFEN), real Windows samples
  (EN2025), simulated attack stages (recon, exfiltration, encryption) and
  paired benign activity. It scored a real LockBit 5.0 Linux sample as
  ransomware.
- **Fast local containment:** in live tests the watcher on the protected host
  froze a mass-encrypting process in about 0.8 s. Every freeze is held for an
  analyst to release or kill.
- **No single signal acts alone:** a honeyfile touch or a threat-intel match on
  its own is reported but never isolates a host. Containment needs
  corroboration from the ML model.

Known limits are documented in
[`docs/system-architecture.md`](docs/system-architecture.md#known-limitations).
