#!/usr/bin/env python3
"""Shows which server certificates and TLS versions sign-in accepts.

    tests/e2e/certificates.py CLIENT [CLIENT ...]

Each CLIENT is an npclient or gpclient program. For every case it is asked to
connect to a server on this computer, which notes whether a request arrived.
The certificates only live in a file that SSL_CERT_FILE points at on Linux;
with --install they go into the system's store, so use a disposable computer.
"""
import argparse
import http.server
import os
import pathlib
import platform
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading

NAME = "localhost"
SAN = f"subjectAltName=DNS:{NAME}"
LEAF = f"{SAN}\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth"
ROOT = "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash"


def openssl(folder, *arguments):
    done = subprocess.run(["openssl", *arguments], cwd=folder, capture_output=True, text=True, check=False)
    if done.returncode:
        sys.exit(f"openssl {' '.join(arguments)}\n{done.stderr}")


class Authority:
    """Makes certificates in one folder. `issue` returns the name of the files."""

    def __init__(self, folder):
        self.folder = folder
        self.count = 0

    def issue(self, name, extensions, signer=None, key="rsa:2048", digest="sha256", days=30):
        self.count += 1
        file = f"c{self.count}"
        (self.folder / f"{file}.cnf").write_text("[e]\n" + extensions + "\n")
        algorithm = ["-newkey", key] if ":" in key else ["-newkey", "ec", "-pkeyopt", f"ec_paramgen_curve:{key}"]
        request = ["req", "-nodes", *algorithm, "-keyout", f"{file}.key", "-subj", f"/O=Test/CN={name}", "-out", f"{file}.csr"]
        (self.folder / "req.cnf").write_text("[req]\ndistinguished_name=n\n[n]\n")
        openssl(self.folder, *request, "-config", "req.cnf")
        sign = ["-signkey", f"{file}.key"] if signer is None else ["-CA", f"{signer}.crt", "-CAkey", f"{signer}.key", "-CAcreateserial"]
        extra = ["-extfile", f"{file}.cnf", "-extensions", "e"] if extensions else []
        openssl(self.folder, "x509", "-req", "-in", f"{file}.csr", *sign, f"-{digest}", "-days", str(days), "-out", f"{file}.crt", *extra)
        return file


def cases(authority):
    """(what it is, files the server sends, file to trust, limits of the server)"""
    issue = authority.issue
    root = issue("Company root", ROOT)
    middle = issue("Company issuing", ROOT, root)
    leaf = issue(NAME, LEAF, root)
    behind = issue(NAME, LEAF, middle)
    yield "company CA in the system store", [leaf], root, {}
    yield "company CA, with intermediate", [behind, middle], root, {}
    yield "company CA, intermediate not sent", [behind], root, {}
    yield "company CA, only a common name", [issue(NAME, "basicConstraints=CA:FALSE", root)], root, {}
    yield "company CA, no extensions but the name", [issue(NAME, SAN, root)], root, {}
    yield "company CA, valid for 5 years", [issue(NAME, LEAF, root, days=1825)], root, {}
    yield "company CA, SHA-1 signature", [issue(NAME, LEAF, root, digest="sha1")], root, {}
    yield "company CA, 1024-bit key", [issue(NAME, LEAF, root, key="rsa:1024")], root, {}
    yield "company CA, 4096-bit key", [issue(NAME, LEAF, root, key="rsa:4096")], root, {}
    yield "company CA, P-256 key", [issue(NAME, LEAF, root, key="P-256")], root, {}
    yield "company CA, P-521 key", [issue(NAME, LEAF, root, key="P-521")], root, {}
    old_root = issue("Old company root", "", digest="sha1")
    yield "CA without extensions (version 1)", [issue(NAME, LEAF, old_root)], old_root, {}
    sha1_root = issue("SHA-1 company root", ROOT, digest="sha1")
    yield "CA that signed itself with SHA-1", [issue(NAME, LEAF, sha1_root)], sha1_root, {}
    own = issue(NAME, f"{SAN}\nbasicConstraints=critical,CA:TRUE")
    yield "self-signed as a CA, trusted", [own], own, {}
    own = issue(NAME, LEAF)
    yield "self-signed as a server, trusted", [own], own, {}
    own = issue(NAME, "basicConstraints=critical,CA:TRUE")
    yield "self-signed, only a common name, trusted", [own], own, {}
    for name, cipher in [
        ("ECDHE, AES-GCM", "ECDHE-RSA-AES256-GCM-SHA384"),
        ("ECDHE, AES-CBC, SHA-384", "ECDHE-RSA-AES256-SHA384"),
        ("ECDHE, AES-CBC, SHA-1", "ECDHE-RSA-AES256-SHA"),
        ("DHE, AES-GCM", "DHE-RSA-AES256-GCM-SHA384"),
        ("RSA key exchange, AES-GCM", "AES256-GCM-SHA384"),
        ("RSA key exchange, AES-CBC", "AES256-SHA256"),
    ]:
        yield f"TLS 1.2, {name}", [leaf], root, {"cipher": cipher}
    yield "TLS 1.1", [leaf], root, {"version": ssl.TLSVersion.TLSv1_1}
    yield "wrong name", [issue("other.test", LEAF.replace(NAME, "other.test"), root)], root, {}
    yield "untrusted, self-signed", [issue(NAME, LEAF)], root, {}


class Handler(http.server.BaseHTTPRequestHandler):
    def answer(self):
        self.server.reached = True
        self.send_response(503)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_POST = answer

    def log_message(self, *_):
        pass


class Server(http.server.ThreadingHTTPServer):
    reached = False

    def server_bind(self):
        # Without the name lookup of HTTPServer, which can take half a minute.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address

    def handle_error(self, *_):
        pass


def try_client(client, folder, chain, trusted, limits):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.set_ciphers(limits.get("cipher", "ALL") + ":@SECLEVEL=0")
    if "cipher" in limits:
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    if "version" in limits:
        context.minimum_version = context.maximum_version = limits["version"]
    if limits.get("cipher", "").startswith("DHE"):
        context.load_dh_params(folder / "dh.pem")
    pem = folder / "chain.pem"
    pem.write_text("".join((folder / f"{name}.crt").read_text() for name in chain))
    context.load_cert_chain(pem, folder / f"{chain[0]}.key")
    server = Server(("127.0.0.1", 0), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    environment = {key: value for key, value in os.environ.items() if "proxy" not in key.lower() and not key.startswith("SSL_CERT")}
    environment["SSL_CERT_FILE"] = str(folder / f"{trusted}.crt")
    command = [client, "connect", f"{NAME}:{server.server_port}", "--user", "tester", "--passwd-on-stdin"]
    try:
        done = subprocess.run(command, env=environment, input="secret\n", capture_output=True, text=True, timeout=30, check=False)
        output = done.stderr + done.stdout
    except subprocess.TimeoutExpired:
        output = "timeout"
    server.shutdown()
    server.server_close()
    return server.reached, output


def serial(folder, name):
    done = subprocess.run(["openssl", "x509", "-noout", "-serial", "-in", f"{name}.crt"], cwd=folder, capture_output=True, text=True, check=True)
    return done.stdout.strip().partition("=")[2]


def store(folder, trusted, install):
    file = str(folder / f"{trusted}.crt")
    if platform.system() == "Windows":
        verb = ["-addstore", "Root", file] if install else ["-delstore", "Root", serial(folder, trusted)]
        subprocess.run(["certutil", *verb], check=False, capture_output=True)
    elif platform.system() == "Darwin":
        keychain = "/Library/Keychains/System.keychain"
        verb = ["add-trusted-cert", "-d", "-r", "trustRoot", "-k", keychain] if install else ["remove-trusted-cert", "-d"]
        subprocess.run(["sudo", "security", *verb, file], check=False, capture_output=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("clients", nargs="+")
    parser.add_argument("--install", action="store_true", help="put the test certificates into the system's store")
    parser.add_argument("--verbose", action="store_true", help="say why a server was refused")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as name:
        folder = pathlib.Path(name)
        openssl(folder, "dhparam", "-dsaparam", "-out", "dh.pem", "2048")
        for what, chain, trusted, limits in cases(Authority(folder)):
            if options.install:
                store(folder, trusted, True)
            results = [try_client(client, folder, chain, trusted, limits) for client in options.clients]
            if options.install:
                store(folder, trusted, False)
            print(f"{what:44}", *("accepted" if reached else "refused " for reached, _ in results), sep="  ", flush=True)
            if options.verbose:
                for reached, output in results:
                    if not reached:
                        reasons = [line for line in output.splitlines() if "error" in line.lower() or "certificate" in line.lower()]
                        print("    " + (reasons[0] if reasons else output)[:400])


if __name__ == "__main__":
    main()
