#!/usr/bin/env python3
"""Write Wazuh numbers for Grafana (node exporter textfile). Runs every 5 minutes from cron as root."""
import base64, json, os, re, ssl, subprocess, tarfile, time, urllib.request
OUT = '/var/lib/prometheus/node-exporter/wazuh.prom'
with tarfile.open('/root/wazuh-install-files.tar') as t:
    pw = t.extractfile('wazuh-install-files/wazuh-passwords.txt').read().decode()
pw = re.search(r"indexer_username: 'admin'\s+indexer_password: '([^']+)'", pw).group(1)

def ask(body):
    r = urllib.request.Request('https://127.0.0.1:9200/wazuh-alerts-*/_search', data=json.dumps(body).encode(), headers={
        'Content-Type': 'application/json', 'Authorization': 'Basic ' + base64.b64encode(f'admin:{pw}'.encode()).decode()})
    return json.load(urllib.request.urlopen(r, context=ssl._create_unverified_context(), timeout=30))

def size(*paths):
    out = subprocess.run(['du', '-sbc', *[p for p in paths if os.path.exists(p)]], capture_output=True, text=True).stdout
    return int(out.strip().splitlines()[-1].split()[0])

levels = {'low': (0, 6), 'medium': (7, 11), 'high': (12, 14), 'critical': (15, 99)}
res = ask({'size': 0, 'query': {'range': {'timestamp': {'gte': 'now-24h'}}}, 'aggs': {'s': {'filters': {'filters': {
    k: {'range': {'rule.level': {'gte': a, 'lte': b}}} for k, (a, b) in levels.items()}}}}})
ag = [l for l in subprocess.run(['/var/ossec/bin/agent_control', '-l'], capture_output=True, text=True).stdout.splitlines()
      if 'ID:' in l and 'ID: 000' not in l]
up = sum(l.rstrip().endswith(', Active') for l in ag)
L = ['# TYPE wazuh_agents gauge', f'wazuh_agents{{status="active"}} {up}', f'wazuh_agents{{status="offline"}} {len(ag) - up}',
     '# TYPE wazuh_alerts_24h gauge']
L += [f'wazuh_alerts_24h{{severity="{k}"}} {v["doc_count"]}' for k, v in res['aggregations']['s']['buckets'].items()]
L += ['# TYPE wazuh_storage_bytes gauge',
      f'wazuh_storage_bytes{{part="Vulnerability database"}} {size("/var/ossec/queue/vd", "/var/ossec/queue/vd_updater")}',
      f'wazuh_storage_bytes{{part="Alerts and logs"}} {size("/var/ossec/logs", "/var/lib/wazuh-indexer")}',
      f'wazuh_storage_bytes{{part="Queues"}} {size("/var/ossec/queue") - size("/var/ossec/queue/vd", "/var/ossec/queue/vd_updater")}',
      '# TYPE wazuh_metrics_last_run_timestamp_seconds gauge', f'wazuh_metrics_last_run_timestamp_seconds {int(time.time())}']
with open(OUT + '.tmp', 'w') as f: f.write('\n'.join(L) + '\n')
os.chmod(OUT + '.tmp', 0o644)
os.replace(OUT + '.tmp', OUT)
