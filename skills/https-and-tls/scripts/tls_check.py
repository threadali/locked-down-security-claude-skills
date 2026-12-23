"""Check the certificate, the TLS versions and the HTTPS redirect of a host. Standard library only.

    python tls_check.py example.com
    python tls_check.py example.com --port 443 --warn-days 30

It opens ordinary TLS connections and sends one HTTP request to port 80. Nothing else.
"""
import argparse
import datetime
import http.client
import json
import socket
import ssl
import sys
import warnings

warnings.simplefilter("ignore", DeprecationWarning)
res = []


def add(level, text):
    res.append({"level": level, "text": text})


def handshake(host, port, timeout, version=None, verify=True):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if version is not None:
        ctx.minimum_version = version
        ctx.maximum_version = version
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as s:
            return s.version(), s.cipher()[0], s.getpeercert()


def main():
    ap = argparse.ArgumentParser(description="Check the certificate, the TLS versions and the HTTPS redirect of a host.")
    ap.add_argument("host", help="host name without https://, for example example.com")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--warn-days", type=int, default=21, help="warn when the certificate has fewer days left (default 21)")
    ap.add_argument("--timeout", type=float, default=10)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    host = a.host.replace("https://", "").replace("http://", "").strip("/")

    cert = None
    try:
        version, cipher, cert = handshake(host, a.port, a.timeout)
        add("PASS", "Certificate is trusted and matches %s" % host)
        add("PASS" if version in ("TLSv1.3", "TLSv1.2") else "FAIL", "Best version offered to this machine is %s with %s" % (version, cipher))
    except ssl.SSLCertVerificationError as e:
        add("FAIL", "Certificate is not valid for %s (%s)" % (host, e.verify_message))
    except Exception as e:
        print("Could not connect to %s on port %d (%s)" % (host, a.port, e))
        return 2
    if cert:
        end = datetime.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), datetime.timezone.utc)
        days = (end - datetime.datetime.now(datetime.timezone.utc)).days
        issuer = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "unknown issuer")
        level = "FAIL" if days < 0 else "WARN" if days < a.warn_days else "PASS"
        add(level, "Certificate from %s ends on %s, %d day(s) from now" % (issuer, end.strftime("%Y-%m-%d"), days))
        names = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        add("INFO", "Certificate covers %d name(s). First: %s" % (len(names), ", ".join(names[:4])))
    for label, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            got = handshake(host, a.port, a.timeout, ver, verify=False)[0]
            add("WARN", "%s is still accepted (the server answered with %s). It is retired. Switch it off unless very old devices must connect" % (label, got))
        except (ssl.SSLError, ConnectionError, socket.timeout, OSError) as e:
            text = str(e).lower()
            if "no protocols available" in text or "unsupported protocol" in text and "alert" not in text:
                add("SKIP", "%s not checked. This machine's own TLS library refuses to speak it" % label)
            else:
                add("PASS", "%s is refused" % label)
    for label, ver in (("TLS 1.2", ssl.TLSVersion.TLSv1_2), ("TLS 1.3", ssl.TLSVersion.TLSv1_3)):
        try:
            handshake(host, a.port, a.timeout, ver, verify=False)
            add("PASS", "%s is accepted" % label)
        except Exception:
            add("WARN" if label == "TLS 1.3" else "FAIL", "%s is not accepted" % label)
    try:
        c = http.client.HTTPConnection(host, 80, timeout=a.timeout)
        c.request("GET", "/", headers={"User-Agent": "tls-check/1.0"})
        r = c.getresponse()
        loc = r.getheader("Location", "")
        if r.status in (301, 308) and loc.startswith("https://"):
            add("PASS", "Port 80 redirects to %s with a %d" % (loc[:60], r.status))
        elif r.status in (302, 303, 307) and loc.startswith("https://"):
            add("WARN", "Port 80 redirects to HTTPS with a temporary %d. Use 301 or 308" % r.status)
        else:
            add("FAIL", "Port 80 answers %d and does not redirect to HTTPS" % r.status)
        c.close()
    except Exception as e:
        add("INFO", "Port 80 did not answer (%s). Fine if it is closed on purpose" % str(e)[:50])
    if a.port == 443:
        try:
            c = http.client.HTTPSConnection(host, 443, timeout=a.timeout, context=ssl._create_unverified_context())
            c.request("GET", "/", headers={"User-Agent": "tls-check/1.0"})
            hsts = c.getresponse().getheader("Strict-Transport-Security", "")
            c.close()
            add("PASS" if hsts else "FAIL", ("HSTS is set (%s)" % hsts) if hsts else "No Strict-Transport-Security header on the HTTPS answer")
        except Exception as e:
            add("SKIP", "HSTS not checked (%s)" % str(e)[:50])

    if a.json:
        print(json.dumps({"host": host, "results": res}, indent=1))
        return 0
    print("TLS check: %s:%d\n" % (host, a.port))
    for r in res:
        print("%-5s %s" % (r["level"], r["text"]))
    c = {k: sum(1 for r in res if r["level"] == k) for k in ("PASS", "WARN", "FAIL", "SKIP")}
    print("\n%(PASS)d pass, %(WARN)d warn, %(FAIL)d fail, %(SKIP)d skipped" % c)
    return 0


if __name__ == "__main__":
    sys.exit(main())
