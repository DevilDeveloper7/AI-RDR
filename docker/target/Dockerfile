# AI-RDR protected endpoint for the Docker Compose lab: the equivalent of
# the lab's airdr-target VM. Runs sshd (for ARM containment over SSH, as the
# least-privilege arm-executor user), the M3 honeyfile watcher, the fast
# local watcher and the decoy files. Falco watches it from the host.
# Build context: the repository root.
FROM ubuntu:22.04

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       openssh-server sudo iptables e2fsprogs procps python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# ARM executor account: key-only SSH, scoped sudo (same rule as the lab).
RUN useradd --create-home --shell /bin/bash arm-executor \
    && passwd -l arm-executor \
    && mkdir -p /run/sshd /etc/airdr /var/lib/airdr/quarantine /var/lib/airdr/backups \
    && touch /etc/airdr/blocklist.rules /etc/airdr/policy.rules \
    && printf 'PasswordAuthentication no\nPermitRootLogin no\nPubkeyAuthentication yes\n' > /etc/ssh/sshd_config.d/airdr.conf
COPY docker/target/sudoers-arm-executor /etc/sudoers.d/arm-executor
RUN chmod 0440 /etc/sudoers.d/arm-executor && visudo -cf /etc/sudoers.d/arm-executor

# Decoy files (same paths as the lab) and the safe-test marker.
RUN mkdir -p /srv/finance /srv/records \
    && for f in finance/Q3_2026_Payroll_Master.xlsx finance/Vendor_Payments_2026.xlsx \
                finance/Executive_Compensation_2026.xlsx records/Employee_SSN_Records.pdf \
                records/Client_Contracts_Signed.pdf records/patient_database_backup.sql \
                records/customer_pii_export.sql; do \
         head -c 4096 /dev/urandom | base64 > /srv/$f; chmod 0640 /srv/$f; \
       done \
    && touch /srv/.airdr-test-safe

# M3 honeyfile watcher: the team's M3 module plus the production entrypoint.
COPY m3/decoy_registry.py m3/m3_checkpoint3.py /opt/airdr-m3-honeyfile/
COPY ansible/files/airdr/m3_honeyfile/run_m3_watcher.py ansible/files/airdr/m3_honeyfile/inotify_simple.py /opt/airdr-m3-honeyfile/

# Fast local watcher: the lab's sub-second containment path. Tails Falco's
# event file (shared volume) and freezes a bursting process with SIGSTOP.
COPY ansible/files/airdr/fast_local_watcher/run_fast_local_watcher.py ansible/files/airdr/fast_local_watcher/airdr_containment.py ansible/files/airdr/falco_forwarder/falco_file_tail.py /opt/airdr-fast-local-watcher/

# Safe mock-ransomware test script (renames/rewrites only inside /srv).
COPY ansible/files/airdr/testing/mock_ransomware_behavior.py ansible/files/airdr/testing/honeyfile_registry.json docker/scripts/attack_demo.sh /opt/airdr-test/

COPY docker/target/entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
