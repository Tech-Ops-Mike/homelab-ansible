# Homelab Ansible

> Public copy: IP addresses, MAC addresses and internal domain names are examples, not my real network.

Left out of this copy: `known_hosts`, the real OPNsense variables (short examples are in `opnsense/vars/`), and three Wazuh files that some playbooks copy (`wazuh_homelab_rules.xml`, `wazuh_homelab_decoders.xml`, `wazuh_authentik_meta.xml`). Add your own versions before running those playbooks.

Runs from the automation LXC (108, 192.0.2.30). Semaphore UI: https://semaphore.example.internal

| File | What it does |
|---|---|
| ansible.cfg | Settings: inventory file, login user (ansible), SSH key, known_hosts |
| inventory.yml | The machines, grouped by VLAN |
| group_vars/all/ | Variables for every host (metrics folder, ntfy URL) |
| ping.yml | Can Ansible reach and log in to everything? |
| check-updates.yml | Counts pending updates, publishes them to Prometheus (daily) |
| patch.yml | Installs updates one host at a time, reboots only when needed, notifies ntfy (Sundays 04:00) |
| `baseline.yml` | Same packages, timezone, auto security updates, motd and node-exporter on every guest; never touches SSH (drift check Mondays 06:30) |
| `check-certs.yml` | Reads every HTTPS certificate, publishes expiry to Prometheus, ntfy if any expire within 30 days (daily 07:00) |
| `netbox-sync.yml` | Updates NetBox VMs from Ansible facts + Proxmox sizes via pve-exporter; never renames, deletes or moves an IP (daily 06:45) |
| `opnsense/` | Map of the OPNsense firewall as Ansible variables. **Documentation only, never run** (see opnsense/README.md) |

## Common commands (run in /opt/ansible)
    ansible homelab -m ping                  # ad-hoc: one module against every host
    ansible web -a "uptime"                  # ad-hoc: run a command on one host
    ansible-playbook ping.yml
    ansible-playbook check-updates.yml
    ansible-playbook patch.yml --check       # dry run
    ansible-playbook patch.yml --limit web   # only one host

## How access works
Each guest has a local user "ansible": password locked, SSH key only, key accepted only from
192.0.2.30 (from= in authorized_keys), passwordless sudo via /etc/sudoers.d/ansible.
Host keys are pinned in known_hosts. If you rebuild a guest:
    ssh-keygen -f known_hosts -R <ip> && ssh-keyscan -t ed25519 <ip> >> known_hosts

## Not managed
pve (Proxmox host): patch by hand. automation (this LXC): unattended-upgrades.

## Docker containers
| File | What it does |
|---|---|
| files/homelab-docker.py | Helper Ansible runs on each guest: list / check / dbdump / update |
| check-images.yml | Finds containers with a newer image for their tag (downloads nothing). Daily 06:15 |
| docker-update.yml | Backs up DBs, pulls, recreates only changed containers, health-checks, ntfy, re-checks |

Semaphore: 5. Check container images, 6. Update containers (backup first; manual), 7. Update low-risk containers (Sundays 05:00).

    ansible-playbook check-images.yml
    ansible-playbook docker-update.yml -e update_projects=netbox     # one Compose project
    ansible-playbook docker-update.yml --limit web                   # one guest
    ansible-playbook docker-update.yml -e low_risk_only=true         # monitoring containers only

Backups before an update: VM 101 runs /usr/local/sbin/homelab-appdata-backup.sh; other guests dump
postgres/mariadb/mongo containers to /var/backups/docker-update (last 5 per container).
Not covered: Semaphore itself on LXC 108 (cd /opt/semaphore && docker compose pull && docker compose up -d).
Pinned tags (authentik 2026.11.1, cadvisor v0.55.1, postgres:17, mariadb:11, mongo:7.0) only get updates
within that tag; change the tag in the compose file for a version jump.

## Repository
A post-commit hook pushes every commit automatically. group_vars/all/ntfy.yml is git-ignored.

## Wazuh (SIEM)

VM 109, 192.0.2.40, built by the homelab-terraform repo. Dashboard: https://192.0.2.40 (user admin).

| Playbook | What it does |
|---|---|
| wazuh-server.yml | Installs Wazuh 4.14 all in one, 30-day alert retention, holds its packages |
| wazuh-agents.yml | Installs the agent on every host in the wazuh_agents group |

- **Upgrades are manual.** Weekly patching updates Ubuntu but skips Wazuh. Upgrade the server first, then the agents.
- **Adding an agent:** add the host to wazuh_agents in inventory.yml. Hosts on VLAN 20 and 99 also need TCP 1514 and 1515 opened to 192.0.2.40 on OPNsense.
- **Why curl and not get_url/uri:** ansible-core 2.14 cannot make HTTPS calls on Python 3.12.

**Sign-in:** wazuh-sso.yml adds Authentik (SAML) for the homelab-admins group. The local admin login stays as a backup. Address: https://wazuh.example.internal (needs the NPM proxy host and an OPNsense rule from 198.51.100.100 to 192.0.2.40 port 443). Undo with the files in /root/wazuh-sso-backup on the VM.

**Tuning:** wazuh-tuning.yml quiets alerts that were checked and are harmless (Proxmox /dev/.lxc files, first CIS checklist results, package installs), reads Suricata alerts sent by OPNsense over syslog (UDP 514, only from 192.0.2.1), and publishes numbers for Grafana every 5 minutes.

## Adding a new VM or container

1. Add it to inventory.yml under its VLAN, and to wazuh_agents. Terraform VMs already have the ansible login.
2. Run: ansible-playbook new-guest.yml

That sets up the baseline, metrics, the Wazuh agent, Grafana and update checks. Grafana needs no edits: monitoring-sync.yml builds Prometheus's target list from the inventory (also hourly, from /etc/cron.d/monitoring-sync on LXC 108). The "Guests not monitored" tile in Grafana turns red until this is done.

OPNsense rules for agents (TCP 1514-1515 to 192.0.2.40) exist for SERVERS and DMZ. Any other VLAN needs its own.

**Protection:** wazuh-protect.yml does two things.

- **Blocks SSH password guessing.** About 8 failed logins from one address in 2 minutes blocks that address on that machine for 10 minutes. The never_block list in the playbook covers the router (Tailscale logins arrive from it), Proxmox and every homelab server.
- **Watches important files** on every agent: SSH keys, sudo and cron files, Docker compose and .env files, and Nginx Proxy Manager configs. Changes show as rule 100110, level 10. Alerts name the file, never its contents. The list is in files/wazuh_agent.conf.

Your own edits and playbooks trigger file alerts too. That is normal.
