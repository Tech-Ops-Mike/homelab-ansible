# OPNsense map

The layout of an OPNsense firewall written as Ansible variables. **It has never been run against the firewall**, and nothing is scheduled. It is documentation first.

The files in `vars/` are short, made-up examples. The real ones are not published.

| File | What it describes |
|---|---|
| `vars/system.yml` | VLANs and aliases |
| `vars/rules.yml` | firewall rules, in order |
| `vars/dhcp_dns.yml` | DHCP reservations and DNS overrides |
| `vars/services.yml` | other services |
| `site.yml` | how the map would be applied with the `ansibleguy.opnsense` collection (guarded, never run) |
