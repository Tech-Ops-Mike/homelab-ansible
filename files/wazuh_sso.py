#!/usr/bin/env python3
"""Turn on Authentik (SAML) sign-in for Wazuh and keep the local admin login.
Run by wazuh-sso.yml. Safe to run again. Restores the old config if admin login breaks."""
import base64, json, os, re, secrets, shutil, ssl, subprocess, sys, tarfile, time
import urllib.error, urllib.request
import xml.etree.ElementTree as ET
import yaml

URL = sys.argv[1]
SEC = '/etc/wazuh-indexer/opensearch-security/'
CFG, MAP, META = SEC + 'config.yml', SEC + 'roles_mapping.yml', SEC + 'wazuh_authentik_meta.xml'
DASH = '/etc/wazuh-dashboard/opensearch_dashboards.yml'
BAK = '/root/wazuh-sso-backup/'
ROLE = 'wazuh-admin'
CTX = ssl._create_unverified_context()   # localhost only, Wazuh's own certificate
changed = []

def http(url, user=None, pw=None, token=None, data=None, method=None):
    h = {'Content-Type': 'application/json'}
    if user: h['Authorization'] = 'Basic ' + base64.b64encode(f'{user}:{pw}'.encode()).decode()
    if token: h['Authorization'] = 'Bearer ' + token
    r = urllib.request.Request(url, headers=h, method=method, data=json.dumps(data).encode() if data else None)
    return urllib.request.urlopen(r, context=CTX, timeout=20).read().decode()

def load_security(path, kind):
    c = '/etc/wazuh-indexer/certs/'
    r = subprocess.run(['bash', '/usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh',
        '-f', path, '-t', kind, '-icl', '-nhnv', '-h', '127.0.0.1',
        '-key', c + 'admin-key.pem', '-cert', c + 'admin.pem', '-cacert', c + 'root-ca.pem'],
        env={**os.environ, 'JAVA_HOME': '/usr/share/wazuh-indexer/jdk'}, capture_output=True, text=True)
    if r.returncode: sys.exit(f'securityadmin failed for {kind}: ' + r.stdout[-600:])

with tarfile.open('/root/wazuh-install-files.tar') as t:
    pw = t.extractfile('wazuh-install-files/wazuh-passwords.txt').read().decode()
admin_pw = re.search(r"indexer_username: 'admin'\s+indexer_password: '([^']+)'", pw).group(1)
api_pw = re.search(r"api_username: 'wazuh'\s+api_password: '([^']+)'", pw).group(1)

os.makedirs(BAK, mode=0o700, exist_ok=True)
for f in (CFG, MAP, DASH):
    if not os.path.exists(BAK + os.path.basename(f)): shutil.copy2(f, BAK)

# 1. Indexer: add the SAML login next to the password login
cfg = yaml.safe_load(open(CFG))
authc = cfg['config']['dynamic']['authc']
old = json.dumps(authc, sort_keys=True)
key = authc.get('saml_auth_domain', {}).get('http_authenticator', {}).get('config', {}).get('exchange_key') or secrets.token_hex(32)
authc['basic_internal_auth_domain']['order'] = 0
authc['basic_internal_auth_domain']['http_authenticator']['challenge'] = False
authc['saml_auth_domain'] = {
    'http_enabled': True, 'transport_enabled': False, 'order': 1,
    'http_authenticator': {'type': 'saml', 'challenge': True, 'config': {
        'idp': {'metadata_file': META, 'entity_id': ET.parse(META).getroot().get('entityID')},
        'sp': {'entity_id': 'wazuh-saml'},
        'kibana_url': URL, 'roles_key': 'Roles', 'exchange_key': key}},
    'authentication_backend': {'type': 'noop'}}
if json.dumps(authc, sort_keys=True) != old:
    with open(CFG, 'w') as f: yaml.safe_dump(cfg, f, sort_keys=False)
    load_security(CFG, 'config'); changed.append('login')
    time.sleep(5)
    try:
        http('https://127.0.0.1:9200/', 'admin', admin_pw)
    except Exception as e:
        with open(CFG, 'w') as f: f.write(open(BAK + 'config.yml').read())
        load_security(CFG, 'config')
        sys.exit(f'admin login broke ({e}); old config restored')

# 2. Indexer: people with the wazuh-admin role get full access
rm = yaml.safe_load(open(MAP))
if ROLE not in rm['all_access']['backend_roles']:
    rm['all_access']['backend_roles'].append(ROLE)
    with open(MAP, 'w') as f: yaml.safe_dump(rm, f, sort_keys=False)
    load_security(MAP, 'rolesmapping'); changed.append('role mapping')

# 3. Wazuh API: same role becomes administrator (needed because run_as is on)
A = 'https://127.0.0.1:55000'
tok = http(A + '/security/user/authenticate?raw=true', 'wazuh', api_pw, method='POST')
rules = json.loads(http(A + '/security/rules?limit=500', token=tok))['data']['affected_items']
if not any(r['name'] == 'authentik-admins' for r in rules):
    r = json.loads(http(A + '/security/rules', token=tok, method='POST',
        data={'name': 'authentik-admins', 'rule': {'FIND': {'backend_roles': ROLE}}}))
    rid = r['data']['affected_items'][0]['id']
    http(A + f'/security/roles/1/rules?rule_ids={rid}', token=tok, method='POST')
    changed.append('API role')

# 4. Dashboard: show both login options
want = '''# Authentik single sign-on (wazuh-sso.yml)
opensearch_security.auth.type: ["basicauth", "saml"]
opensearch_security.auth.multiple_auth_enabled: true
server.xsrf.allowlist: ["/_opendistro/_security/saml/acs", "/_opendistro/_security/saml/logout", "/_opendistro/_security/saml/acs/idpinitiated"]
opensearch_security.session.keepalive: false
'''
cur = open(DASH).read()
if want not in cur:
    drop = ('opensearch_security.auth.', 'server.xsrf.allowlist', 'opensearch_security.session.keepalive', '# Authentik single sign-on')
    keep = [l for l in cur.splitlines() if not l.startswith(drop)]
    with open(DASH, 'w') as f: f.write('\n'.join(keep) + '\n' + want)
    subprocess.run(['systemctl', 'restart', 'wazuh-dashboard'], check=True); changed.append('dashboard')
print('CHANGED: ' + ', '.join(changed) if changed else 'OK: nothing to change')
