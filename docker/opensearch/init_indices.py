#!/usr/bin/env python3
"""Create the ai-rdr-* index templates in OpenSearch.

Reads the template definitions straight from the Ansible playbook that sets
them up in the lab (ansible/playbooks/10_siem/setup_airdr_index_mappings.yml),
so the Docker stack and the lab share one source of truth.
"""
import os
import sys
import time

import requests
import urllib3
import yaml

urllib3.disable_warnings()

HOST = os.environ.get("OPENSEARCH_HOST", "opensearch")
PORT = os.environ.get("OPENSEARCH_PORT", "9200")
AUTH = ("admin", os.environ["OPENSEARCH_ADMIN_PASSWORD"])
BASE = f"https://{HOST}:{PORT}"
PLAYBOOK = os.environ.get("MAPPINGS_PLAYBOOK", "/ansible/setup_airdr_index_mappings.yml")


def wait_for_cluster() -> None:
    for _ in range(90):
        try:
            r = requests.get(f"{BASE}/_cluster/health", auth=AUTH, verify=False, timeout=5)
            if r.ok and r.json().get("status") in ("green", "yellow"):
                return
        except requests.RequestException:
            pass
        time.sleep(2)
    sys.exit("OpenSearch did not become ready")


def main() -> None:
    play = yaml.safe_load(open(PLAYBOOK, encoding="utf-8"))[0]
    templates = play["vars"]["templates"]
    settings = play["vars"]["default_settings"]
    wait_for_cluster()
    for t in templates:
        body = {
            "index_patterns": t["index_patterns"],
            "template": {"settings": settings, "mappings": {"properties": t["properties"]}},
        }
        r = requests.put(f"{BASE}/_index_template/{t['name']}", json=body, auth=AUTH, verify=False, timeout=10)
        r.raise_for_status()
        print(f"template {t['name']}: ok")
    # Single node: indices created by hand elsewhere must not wait for replicas.
    requests.put(
        f"{BASE}/_index_template/ai-rdr-zz-no-replicas",
        json={"index_patterns": ["ai-rdr-*"], "priority": 0, "template": {"settings": {"index": {"number_of_replicas": "0"}}}},
        auth=AUTH, verify=False, timeout=10,
    )
    print("OpenSearch index templates ready")


if __name__ == "__main__":
    main()
