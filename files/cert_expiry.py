#!/usr/bin/env python3
"""cert_expiry.py: report when TLS certificates expire. Used by check-certs.yml.
Reads targets (host:port) and PEM files from argv, prints JSON. Never validates trust:
it only reads the certificate each server presents, so self-signed and homelab-CA certs work."""
import json, os, socket, ssl, sys, tempfile, time

def decode(pem):
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
        f.write(pem); path = f.name
    try:
        return ssl._ssl._test_decode_cert(path)
    finally:
        os.unlink(path)

def check_endpoint(target):
    host, _, port = target.rpartition(":") if ":" in target else (target, "", "443")
    host, port = host or target, int(port or 443)
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=10) as s:
        with ctx.wrap_socket(s, server_hostname=host) as t:
            der = t.getpeercert(binary_form=True)
    return decode(ssl.DER_cert_to_PEM_cert(der))

out = []
for item in sys.argv[1:]:
    r = {"target": item}
    try:
        c = decode(open(item[5:]).read()) if item.startswith("file:") else check_endpoint(item)
        exp = ssl.cert_time_to_seconds(c["notAfter"])
        r.update(status="ok", not_after=c["notAfter"], expires=int(exp),
                 days_left=round((exp - time.time()) / 86400, 1),
                 subject=dict(x[0] for x in c.get("subject", ())).get("commonName", ""),
                 issuer=dict(x[0] for x in c.get("issuer", ())).get("commonName", ""))
    except Exception as e:
        r.update(status="error", error=str(e)[:150])
    out.append(r)
print(json.dumps(out))
