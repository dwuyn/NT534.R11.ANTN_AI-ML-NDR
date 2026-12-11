#!/usr/bin/env python3
# Copied from qth24/NDR commit feb2ed5 (sim/kali/c2_listener.py) for the PVE
# lab. Local changes: optional TLS (--tls-cert/--tls-key) for the D5
# beacon_https evasive variant, and the log file write is best-effort so a
# missing ~/lab never breaks a response.
"""NDR lab (NT534) - fake "C2 server" for the beaconing use case.

CHỈ LÀ MÔ PHỎNG CHO LAB NDR. Minimal HTTP(S) server on 0.0.0.0:8080 (stdlib only).
Every request gets 200 + {"cmd":"sleep"}; it never sends a real command and the
beacon client never executes anything it receives. Logs time, source IP and path
of each request to stdout and ~/lab/c2_listener.log. Run by hand, stop with Ctrl+C.
"""
import argparse
import datetime as dt
import http.server
import os
import ssl
import sys

LOG = os.path.expanduser("~/lab/c2_listener.log")


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def do_GET(self):
        body = b'{"cmd":"sleep"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        line = (f"{dt.datetime.now().isoformat(timespec='milliseconds')} src={self.client_address[0]} "
                f"method={self.command} path={self.path} ua={self.headers.get('User-Agent', '-')!r}")
        print(line, flush=True)
        try:
            with open(LOG, "a") as f:
                f.write(line + "\n")
        except OSError:
            pass


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--tls-cert", help="PEM certificate; enables HTTPS when set")
    ap.add_argument("--tls-key", help="PEM private key for --tls-cert")
    a = ap.parse_args()
    if bool(a.tls_cert) != bool(a.tls_key):
        sys.exit("--tls-cert and --tls-key must be given together")
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", a.port), Handler)
    if a.tls_cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(a.tls_cert, a.tls_key)
        srv.socket = context.wrap_socket(srv.socket, server_side=True)
    scheme = "https" if a.tls_cert else "http"
    print(f"c2_listener (lab simulation) listening on {scheme}://0.0.0.0:{a.port}, log {LOG}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)


if __name__ == "__main__":
    main()
