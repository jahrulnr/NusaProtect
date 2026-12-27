#!/usr/bin/env python3
"""A GlobalProtect portal and gateway for tests, with a small network behind it.

It accepts the user "tester" with the password "correct horse", then carries
packets like a real gateway. Behind it, 10.77.0.0/16 and 198.51.100.77 answer
pings, and 10.77.0.53 answers DNS for two names that exist nowhere else:

  intranet.corp.test  10.77.1.10      inside the usual work range
  outside.corp.test   198.51.100.77   outside it, so it needs its own route

It speaks the parts of the protocol that OpenConnect documents and nothing
more. Only the standard library is used. Never point a real client at it.
"""
import argparse
import base64
import html
import http.server
import ipaddress
import json
import secrets
import socket
import socketserver
import ssl
import struct
import threading
import time
import urllib.parse

USER, PASSWORD, CODE = "tester", "correct horse", "246810"
CLIENT_IP = "10.77.2.2"
NAMES = {"intranet.corp.test": "10.77.1.10", "outside.corp.test": "198.51.100.77"}
ANSWERS_PING = [ipaddress.ip_network("10.77.0.0/16"), ipaddress.ip_network("198.51.100.77/32")]
DNS = ipaddress.ip_address("10.77.0.53")
HEADER = struct.Struct(">IHHII")  # magic, ethertype, length, one, zero
MAGIC = 0x1A2B3C4D


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f">{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def reply_packet(request, protocol, payload):
    head = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, protocol, 0, request[16:20], request[12:16])
    return head[:10] + struct.pack(">H", checksum(head)) + head[12:] + payload


def dns_answer(query, names):
    ident, _, questions = struct.unpack(">HHH", query[:6])
    labels, at = [], 12
    while query[at]:
        labels.append(query[at + 1 : at + 1 + query[at]].decode("ascii", "replace"))
        at += query[at] + 1
    question = query[12 : at + 5]
    kind = struct.unpack(">H", query[at + 1 : at + 3])[0]
    name = ".".join(labels).lower()
    address = names.get(name)
    records = b""
    if address and kind == 1:
        records = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + ipaddress.ip_address(address).packed
    code = 0 if address else 3
    header = struct.pack(">HHHHHH", ident, 0x8580 | code, questions and 1, 1 if records else 0, 0, 0)
    return name, header + question + records


def answer(packet, log):
    """What the network behind the gateway sends back for one IPv4 packet."""
    if len(packet) < 28 or packet[0] >> 4 != 4:
        return None
    size = (packet[0] & 15) * 4
    target = ipaddress.ip_address(packet[16:20])
    body = packet[size:]
    if packet[9] == 1 and body[0] == 8 and any(target in network for network in ANSWERS_PING):
        log("ping", target=str(target))
        echo = b"\0\0\0\0" + body[4:]
        return reply_packet(packet, 1, echo[:2] + struct.pack(">H", checksum(echo)) + echo[4:])
    if packet[9] == 17 and target == DNS:
        source, port = struct.unpack(">HH", body[:4])
        if port == 53:
            name, data = dns_answer(body[8:], NAMES)
            log("dns", name=name)
            return reply_packet(packet, 17, struct.pack(">HHHH", 53, source, 8 + len(data), 0) + data)
    return None


def public_answer(query, gateway, truncate):
    """An everyday resolver: it knows the gateway and one site, and nothing of corp.test."""
    known = {"vpn.nusaprotect.test": gateway, "site.example": "203.0.113.9", "long.example": "203.0.113.10"}
    name, data = dns_answer(query, known)
    if truncate and name == "long.example":  # only TCP has room for this one
        flags = struct.unpack(">H", data[2:4])[0] | 0x0200
        data = data[:2] + struct.pack(">HHHHH", flags, 1, 0, 0, 0) + data[12 : 12 + len(name) + 6]
    return name, data


def serve_public_dns(address, log):
    def udp():
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
            listener.bind((address, 53))
            while True:
                query, peer = listener.recvfrom(4096)
                name, data = public_answer(query, address, True)
                log("public-dns", name=name, over="udp")
                listener.sendto(data, peer)

    def tcp():
        with socket.create_server((address, 53)) as listener:
            while True:
                peer = listener.accept()[0]
                with peer, peer.makefile("rb") as stream:
                    size = stream.read(2)
                    if len(size) == 2:
                        name, data = public_answer(stream.read(struct.unpack(">H", size)[0]), address, False)
                        log("public-dns", name=name, over="tcp")
                        peer.sendall(struct.pack(">H", len(data)) + data)

    for work in (udp, tcp):
        threading.Thread(target=work, daemon=True).start()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "fake-gp"

    def log_message(self, *_):
        pass

    def send(self, body, status=200, kind="application/xml", headers=()):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        form = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        self.fields = {key: values[0] for key, values in urllib.parse.parse_qs(form).items()}
        self.route()

    def do_GET(self):
        self.fields = {}
        self.route()

    def route(self):
        url = urllib.parse.urlsplit(self.path)
        server = self.server
        server.log("request", path=url.path)
        method = {
            "/global-protect/prelogin.esp": self.prelogin,
            "/ssl-vpn/prelogin.esp": self.prelogin,
            "/global-protect/getconfig.esp": self.portal,
            "/ssl-vpn/login.esp": self.login,
            "/ssl-vpn/getconfig.esp": self.config,
            "/ssl-vpn/hipreportcheck.esp": self.hip_check,
            "/ssl-vpn/hipreport.esp": self.hip_report,
            "/ssl-vpn/logout.esp": self.logout,
            "/ssl-tunnel-connect.sslvpn": self.tunnel,
            "/company/sign-in": self.company_sign_in,
            "/company/done": self.company_done,
        }.get(url.path)
        if method:
            method()
        else:
            self.send("not here", 404, "text/plain")

    def company_sign_in(self):
        # Moves on by itself: nobody is there to type.
        self.send(
            '<!doctype html><title>Company sign-in</title><meta http-equiv="refresh" content="2;url=/company/done">'
            "<h1>Company sign-in</h1><p>Signing you in.</p>",
            kind="text/html",
        )

    def company_done(self):
        values = {"saml-auth-status": "1", "saml-username": USER, "prelogin-cookie": self.server.ticket}
        comment = "".join(f"<{name}>{value}</{name}>" for name, value in values.items())
        self.send(f"<!doctype html><p>Signed in.</p><!-- {comment} -->", kind="text/html", headers=values.items())

    def prelogin(self):
        if self.server.saml:
            address = base64.b64encode(f"https://{self.server.address}/company/sign-in".encode()).decode()
            return self.send(
                "<prelogin-response><status>Success</status><ccusername/><autosubmit>false</autosubmit><msg/><newmsg/>"
                "<saml-auth-status>0</saml-auth-status><saml-auth-method>REDIRECT</saml-auth-method>"
                f"<saml-request>{address}</saml-request><panos-version>1</panos-version><region>ID</region></prelogin-response>"
            )
        self.send(
            "<prelogin-response><status>Success</status><ccusername/><autosubmit>false</autosubmit><msg/><newmsg/>"
            "<authentication-message>Test network sign-in</authentication-message>"
            "<username-label>Work user name</username-label><password-label>Work password</password-label>"
            "<panos-version>1</panos-version><region>ID</region></prelogin-response>"
        )

    def allowed(self):
        fields, server = self.fields, self.server
        if fields.get("portal-userauthcookie") == server.cookie:
            return True
        if server.saml:
            return fields.get("prelogin-cookie") == server.ticket
        return fields.get("user") == USER and fields.get("passwd") == PASSWORD

    def portal(self):
        if not self.allowed():
            server_header = [("X-Private-Pan-Globalprotect", "auth-failed")]
            return self.send("Invalid username or password", 512, "text/plain", server_header)
        entries = "".join(
            f'<entry name="{html.escape(self.server.address)}"><description>{name}</description>'
            '<priority-rule><entry name="Any"><priority>1</priority></entry></priority-rule><priority>1</priority></entry>'
            for name in self.server.gateways
        )
        self.send(
            "<policy><portal-name>portal</portal-name><version>6.0.1-19</version>"
            f"<portal-userauthcookie>{self.server.cookie}</portal-userauthcookie>"
            "<portal-prelogonuserauthcookie>empty</portal-prelogonuserauthcookie>"
            f"<gateways><external><list>{entries}</list></external></gateways></policy>"
        )

    def login(self):
        if not self.allowed():
            server_header = [("X-Private-Pan-Globalprotect", "auth-failed")]
            return self.send("Invalid username or password", 512, "text/plain", server_header)
        if self.server.code and self.fields.get("passwd") != CODE and not self.fields.get("inputStr"):
            return self.send(
                'var respStatus = "Challenge";\nvar respMsg = "Enter the code from your phone";\n'
                'thisForm.inputStr.value = "5ca1ab1e";\n',
                200,
                "text/html",
            )
        values = [
            "(null)", self.server.session, "PersistentCookie", "portal", USER, "TestAuth", "vsys1", "corp.test", "(null)",
            "", "", "", "tunnel", "-1", "4100", CLIENT_IP, self.server.cookie, "empty", "",
        ]  # fmt: skip
        self.server.signed_in = True
        arguments = "".join(f"<argument>{value}</argument>" for value in values)
        self.send(f'<?xml version="1.0" encoding="utf-8"?><jnlp><application-desc>{arguments}</application-desc></jnlp>')

    def config(self):
        if self.fields.get("authcookie") != self.server.session:
            return self.send("errors getting SSL/VPN config", 200, "text/plain")
        self.send(
            '<?xml version="1.0" encoding="UTF-8" ?><response status="success">'
            "<need-tunnel>yes</need-tunnel><ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url>"
            "<portal>portal</portal><user>tester</user><lifetime>3600</lifetime><timeout>3600</timeout>"
            f"<gw-address>{self.server.address.split(':')[0]}</gw-address>"
            f"<ip-address>{CLIENT_IP}</ip-address><netmask>255.255.255.255</netmask><mtu>1400</mtu>"
            f"<dns><member>{DNS}</member></dns><dns-suffix><member>corp.test</member></dns-suffix>"
            "<access-routes><member>10.77.0.0/16</member></access-routes></response>"
        )

    def hip_check(self):
        need = "no" if self.server.hip_seen else "yes"
        self.send(f"<response status='success'><hip-report-needed>{need}</hip-report-needed></response>")

    def hip_report(self):
        report = self.fields.get("report", "")
        self.server.hip_seen = True
        self.server.log("hip", os=report.partition("<os>")[2].partition("</os>")[0], size=len(report))
        if self.server.hip_file:
            with open(self.server.hip_file, "w", encoding="utf-8") as file:
                file.write(report)
        self.send("<response status='success'></response>")

    def logout(self):
        self.server.log("logout")
        self.send("<response status='success'></response>")

    def tunnel(self):
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        if query.get("authcookie") != [self.server.session]:
            return self.send("", 502)
        self.close_connection = True
        self.connection.sendall(b"START_TUNNEL")
        self.server.log("tunnel-up", tls=self.connection.version(), cipher=self.connection.cipher()[0])
        try:
            while True:
                header = self.rfile.read(HEADER.size)
                if len(header) < HEADER.size:
                    break
                magic, kind, length, one, zero = HEADER.unpack(header)
                if magic != MAGIC:
                    self.server.log("bad-frame")
                    break
                packet = self.rfile.read(length)
                if not length:  # keepalive
                    self.connection.sendall(header)
                    continue
                response = answer(packet, self.server.log)
                if response:
                    self.connection.sendall(HEADER.pack(MAGIC, 0x0800, len(response), 1, 0) + response)
        except (OSError, ssl.SSLError):
            pass
        self.server.log("tunnel-down")


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    lock = threading.Lock()

    def server_bind(self):
        # Without the name lookup of HTTPServer, which can take half a minute.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address

    def log(self, event, **details):
        line = json.dumps({"at": round(time.time(), 3), "event": event, **details})
        with self.lock:
            print(line, flush=True)

    def finish_request(self, request, client_address):
        # The handshake runs in the thread of its own connection.
        request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            context = self.impostor if self.impostor and self.signed_in else self.context
            request = context.wrap_socket(request, server_side=True)
        except (OSError, ssl.SSLError) as error:
            return self.log("tls-error", detail=str(error))
        super().finish_request(request, client_address)
        try:
            request.close()
        except OSError:
            pass

    def handle_error(self, *_):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--address", required=True, help="host:port that clients use")
    parser.add_argument("--certificate", required=True, help="PEM file with the certificate and its key")
    parser.add_argument("--gateways", nargs="+", default=["Test gateway"])
    parser.add_argument("--code", action="store_true", help="also ask for a one-time code")
    parser.add_argument("--saml", action="store_true", help="sign in on a page of the company, not with a password")
    parser.add_argument("--tls12", action="store_true", help="only TLS 1.2 with ECDHE-RSA-AES256-GCM-SHA384 on P-256")
    parser.add_argument("--impostor", help="certificate for every connection after sign-in, like an attacker's")
    parser.add_argument("--public-dns", metavar="ADDRESS", help="also be the everyday resolver at this address")
    parser.add_argument("--hip-file", help="where to keep the last device report")
    options = parser.parse_args()
    server = Server((options.listen, options.port), Handler)
    server.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.context.load_cert_chain(options.certificate)
    if options.tls12:
        server.context.maximum_version = ssl.TLSVersion.TLSv1_2
        server.context.set_ciphers("ECDHE-RSA-AES256-GCM-SHA384")
        server.context.set_ecdh_curve("prime256v1")
    server.impostor, server.signed_in = None, False
    if options.impostor:
        server.impostor = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.impostor.load_cert_chain(options.impostor)
    server.address, server.gateways, server.code = options.address, options.gateways, options.code
    server.hip_file, server.hip_seen = options.hip_file, False
    server.cookie, server.session, server.ticket = (secrets.token_hex(16) for _ in range(3))
    server.saml = options.saml
    if options.public_dns:
        serve_public_dns(options.public_dns, server.log)
    server.log("listening", address=options.address)
    server.serve_forever()


if __name__ == "__main__":
    main()
