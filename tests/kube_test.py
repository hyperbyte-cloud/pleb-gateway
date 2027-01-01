"""Tests of "pleb-gateway kube" against a real API server: python3 tests/kube_test.py [test ...].

Needs etcd, kube-apiserver and kubectl, root in a container of its own to add addresses, and testdata.py run first. There
are no nodes, so the tests write down endpoints themselves. The release flow tests a whole cluster.
"""
import base64
import http.client
import http.server
import collections
import json
import os
import pathlib
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.request

import harness

DIR = pathlib.Path(__file__).parent.parent
DATA = DIR / "testdata"
TESTS = []
CA = "pleb-gateway"
PODS = [f"10.244.0.{n}" for n in range(1, 6)]


def test(f):
    TESTS.append(f)
    return f


def soon(f, wait=15, why=""):
    """Waits until f() is true, and returns how long that took."""
    start, last = time.time(), None
    while time.time() - start < wait:
        try:
            last = f()
            if last:
                return time.time() - start
        except (OSError, AssertionError, KeyError, TypeError) as e:
            last = e
        time.sleep(0.02)
    raise AssertionError(f"not within {wait} s: {why or last}")


class Cluster:
    def __init__(self, tmp, certificate="rsa"):
        self.tmp, self.certificate = tmp, certificate
        self.procs = {}
        self.env = dict(os.environ, KUBECONFIG=str(tmp / "config"))
        subprocess.run(["openssl", "genrsa", "-out", tmp / "sa.key", "2048"], check=True, capture_output=True)
        (tmp / "tokens").write_text("admin-token,admin,1,system:masters\n")
        (tmp / "config").write_text(json.dumps({
            "apiVersion": "v1", "kind": "Config", "current-context": "c",
            "clusters": [{"name": "c", "cluster": {"server": "https://127.0.0.1:6443", "insecure-skip-tls-verify": True}}],
            "users": [{"name": "a", "user": {"token": "admin-token"}}], "contexts": [{"name": "c", "context": {"cluster": "c", "user": "a"}}]}))
        self.start("etcd", "etcd", "--data-dir", tmp / "etcd", "--unsafe-no-fsync")
        self.start_api()

    def start(self, name, *args):
        self.procs[name] = subprocess.Popen(list(map(str, args)), stdout=open(self.tmp / f"{name}.log", "ab"), stderr=subprocess.STDOUT)

    def start_api(self):
        file = self.tmp / f"api-{self.certificate}"
        self.start("api", "kube-apiserver", "--etcd-servers=http://127.0.0.1:2379", "--service-cluster-ip-range=10.96.0.0/16", "--secure-port=6443", "--advertise-address=10.244.0.5",
                   f"--tls-cert-file={file}.pem", f"--tls-private-key-file={file}.key.pem", f"--client-ca-file={self.tmp / 'ca.pem'}", "--authorization-mode=RBAC",
                   f"--token-auth-file={self.tmp / 'tokens'}", "--service-account-issuer=https://kubernetes.default.svc",
                   f"--service-account-signing-key-file={self.tmp / 'sa.key'}", f"--service-account-key-file={self.tmp / 'sa.key'}")
        soon(lambda: self.kubectl("get", "--raw", "/readyz", check=False).returncode == 0, 90, "the API server is not ready")

    def stop(self, name):
        self.procs[name].kill()
        self.procs.pop(name).wait()

    def kubectl(self, *args, stdin=None, check=True):
        r = subprocess.run(["kubectl", *map(str, args)], input=stdin, capture_output=True, text=True, env=self.env)
        assert not check or r.returncode == 0, (args, r.stderr)
        return r

    def apply(self, *objects):
        self.kubectl("apply", "--server-side", "--force-conflicts", "-f", "-", stdin="\n---\n".join(map(json.dumps, objects)))

    def delete(self, kind, name, space="default"):
        self.kubectl("-n", space, "delete", kind, name, "--wait=false")


C = None
GW = None


def certificates(tmp):
    """An authority for the cluster and certificates for its API, as RSA and as ECDSA."""
    import ipaddress

    import testdata as t
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    kinds = {"rsa": lambda: rsa.generate_private_key(65537, 2048), "ec": lambda: ec.generate_private_key(ec.SECP256R1())}
    ca_key = kinds["rsa"]()
    ca = t.issue("kubernetes", [], ca_key.public_key(), ca_key=ca_key, is_ca=True)
    (tmp / "ca.pem").write_bytes(ca.public_bytes(t.PEM))
    for kind, new in kinds.items():
        key = new()
        cert = t.issue("kube-apiserver", [x509.DNSName("kubernetes"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))], key.public_key(), ca, ca_key)
        (tmp / f"api-{kind}.pem").write_bytes(cert.public_bytes(t.PEM))
        (tmp / f"api-{kind}.key.pem").write_bytes(key.private_bytes(t.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


class Pod(http.server.ThreadingHTTPServer):
    """A backend at the address of a pod, which says who and where it is and what it was asked."""
    daemon_threads = True

    def __init__(self, ip, port=8080, name=None):
        pod = self
        self.said = name or ip

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                body = json.dumps({"pod": pod.said, "path": self.path, "headers": dict(self.headers)}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        super().__init__((ip, port), Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()


class Gateway:
    """kube and serve as they run in a pod, with the rights that the chart gives them."""

    def __init__(self, *options):
        self.dir = pathlib.Path(tempfile.mkdtemp(dir=C.tmp))
        self.out, self.files = self.dir / "out", self.dir / "files"
        self.out.mkdir()
        self.files.mkdir()
        shutil.copy(C.tmp / "ca.pem", self.files / "ca.crt")
        token = (GW.files / "token").read_text() if GW else C.kubectl("-n", CA, "create", "token", "pleb-gateway").stdout
        (self.files / "token").write_text(token)
        self.http, self.https, self.admin = harness.free_port(), harness.free_port(), harness.free_port()
        self.options = options
        self.start_kube()
        self.serve = subprocess.Popen([DIR / "bin" / "main", "serve", "--config", self.out / "gateway.json", "--watch"], stdout=open(self.dir / "access.log", "wb"),
                                      stderr=open(self.dir / "serve.log", "wb"))

    def start_kube(self):
        self.kube = subprocess.Popen([DIR / "bin" / "main", "kube", "--api", "127.0.0.1:6443", "--api-files", self.files, "--out", self.out, "--http", f"127.0.0.1:{self.http}",
                                      "--https", f"127.0.0.1:{self.https}", "--admin", f"127.0.0.1:{self.admin}", "--drain-ms", "1000", *self.options], stderr=open(self.dir / "kube.log", "ab"))

    def log(self, name="kube"):
        return (self.dir / f"{name}.log").read_text()

    def ready(self):
        try:
            return urllib.request.urlopen(f"http://127.0.0.1:{self.admin}/readyz", timeout=2).status == 200
        except OSError:
            return False

    def ask(self, host, path="/", tls=False, headers={}):
        """Returns the status, headers and body, or for https also the name in the certificate."""
        with socket.create_connection(("127.0.0.1", self.https if tls else self.http), 5) as raw:
            s = raw
            if tls:
                c = ssl.create_default_context(cafile=str(DATA / "ca.pem"))
                s = c.wrap_socket(raw, server_hostname=host)
            r = http.client.HTTPConnection(host)
            r.sock = s
            r.request("GET", path, headers={"Host": host, **headers})
            a = r.getresponse()
            body = a.read()
            return a.status, dict(a.getheaders()), json.loads(body) if body.startswith(b"{") else body

    def pod(self, *args, **kw):
        status, _, body = self.ask(*args, **kw)
        return body["pod"] if status == 200 else status

    def stop(self):
        for p in (self.kube, self.serve):
            p.kill()
            p.wait()


def service(name, *ports, space="default", **spec):
    return {"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": space},
            "spec": {"ports": [{"port": n, "name": p, "targetPort": 8080} if p else {"port": n, "targetPort": 8080} for p, n in ports], **spec}}


def slice_of(name, ips, port=8080, port_name="", space="default", down=(), tail="1"):
    return {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4",
            "metadata": {"name": f"{name}-{tail}", "namespace": space, "labels": {"kubernetes.io/service-name": name}},
            "ports": [{"name": port_name, "port": port, "protocol": "TCP"}],
            "endpoints": [{"addresses": [ip], "conditions": {"ready": ip not in down}} for ip in ips]}


def ingress(name, rules, tls=(), space="default", cls="pleb", notes={}, default=None):
    """rules: (host, path, kind, service, port)."""
    def backend(s, p):
        return {"service": {"name": s, "port": {"name": p} if isinstance(p, str) else {"number": p}}}
    spec = {"rules": [{**({"host": h} if h else {}), "http": {"paths": [{"path": path, "pathType": kind, "backend": backend(s, p)}]}} for h, path, kind, s, p in rules]}
    if cls:
        spec["ingressClassName"] = cls
    if tls:
        spec["tls"] = [{"hosts": h, "secretName": s} for h, s in tls]
    if default:
        spec["defaultBackend"] = backend(*default)
    return {"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "metadata": {"name": name, "namespace": space, "annotations": notes}, "spec": spec}


def secret(name, file, space="default"):
    read = lambda f: base64.b64encode((DATA / f).read_bytes()).decode()
    return {"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/tls", "metadata": {"name": name, "namespace": space},
            "data": {"tls.crt": read(f"{file}.pem"), "tls.key": read(f"{file}.key.pem")}}


@test
def routes_by_host_and_path():
    C.apply(service("one", ("", 80)), slice_of("one", PODS[:1]), service("two", ("web", 8000), ("other", 9000)), slice_of("two", PODS[1:2], port_name="web"),
            ingress("first", [("a.test", "/", "Prefix", "one", 80), ("a.test", "/two", "Prefix", "two", "web"), ("a.test", "/two/exact", "Exact", "one", 80),
                              ("b.test", "/", "ImplementationSpecific", "two", 8000), ("*.wild.test", "/", "Prefix", "two", "web")]))
    soon(lambda: GW.pod("a.test") == PODS[0])
    for host, path, want in [("a.test", "/x/y?q=1", 0), ("A.TEST", "/", 0), ("a.test:80", "/", 0), ("a.test", "/two", 1), ("a.test", "/two/", 1), ("a.test", "/two/x", 1), ("a.test", "/twofold", 0),
                             ("a.test", "/two/exact", 0), ("a.test", "/two/exact/", 1), ("b.test", "/", 1), ("x.wild.test", "/", 1)]:
        assert GW.pod(host, path) == PODS[want], (host, path)
    # The star is for one label, and only for hosts below.
    for host in ("x.y.wild.test", "wild.test", "c.test"):
        assert GW.ask(host)[0] == 404, host
    _, _, seen = GW.ask("a.test", "/x?q=1", headers={"X-Forwarded-For": "6.6.6.6"})
    assert seen["path"] == "/x?q=1" and seen["headers"]["X-Forwarded-For"] == "127.0.0.1" and seen["headers"]["X-Forwarded-Proto"] == "http", seen


@test
def default_backends_and_classes():
    C.apply(ingress("rest", [], default=("one", 80)))
    soon(lambda: GW.pod("nobody.test") == PODS[0])
    assert GW.pod("b.test") == PODS[1]
    C.delete("ingress", "rest")
    soon(lambda: GW.pod("nobody.test") == 404)
    # Of another class, of none, and with the old annotation.
    old = {"kubernetes.io/ingress.class": "pleb"}
    C.apply({"apiVersion": "networking.k8s.io/v1", "kind": "IngressClass", "metadata": {"name": "other"}, "spec": {"controller": "example.com/other"}},
            ingress("other", [("other.test", "/", "Prefix", "one", 80)], cls="other"), ingress("none", [("none.test", "/", "Prefix", "one", 80)], cls=None),
            ingress("old", [("old.test", "/", "Prefix", "one", 80)], cls=None, notes=old))
    soon(lambda: GW.pod("old.test") == PODS[0])
    assert GW.pod("other.test") == 404 and GW.pod("none.test") == 404
    usual = {"apiVersion": "networking.k8s.io/v1", "kind": "IngressClass", "metadata": {"name": "pleb", "annotations": {"ingressclass.kubernetes.io/is-default-class": "true"}},
             "spec": {"controller": "pleb-gateway.hyperbyte.cloud/ingress"}}
    C.apply(usual)
    soon(lambda: GW.pod("none.test") == PODS[0])
    usual["metadata"]["annotations"] = {"ingressclass.kubernetes.io/is-default-class": "false"}
    C.apply(usual)
    soon(lambda: GW.pod("none.test") == 404)
    for name in ("other", "none", "old"):
        C.delete("ingress", name)


@test
def the_oldest_wins():
    C.apply(ingress("z-old", [("fight.test", "/", "Prefix", "one", 80)]))
    soon(lambda: GW.pod("fight.test") == PODS[0])
    time.sleep(1.1)
    C.apply(ingress("a-new", [("fight.test", "/", "Prefix", "two", "web"), ("fight.test", "/more", "Prefix", "two", "web")], space="default"))
    soon(lambda: GW.pod("fight.test", "/more") == PODS[1])
    assert GW.pod("fight.test") == PODS[0]
    C.delete("ingress", "z-old")
    soon(lambda: GW.pod("fight.test") == PODS[1])
    C.delete("ingress", "a-new")


@test
def certificates_of_both_kinds():
    def name_at(host):
        with socket.create_connection(("127.0.0.1", GW.https), 5) as raw:
            with ssl.create_default_context(cafile=str(DATA / "ca.pem")).wrap_socket(raw, server_hostname=host) as s:
                return s.getpeercert()["subject"][0][0][1], s.getpeercert()["serialNumber"]
    C.apply(secret("a", "a"), secret("rsa", "rsa"), secret("wild", "wild"),
            ingress("tls", [("a.test", "/tls", "Prefix", "one", 80), ("rsa.test", "/", "Prefix", "one", 80), ("x.wild.test", "/tls", "Prefix", "one", 80)],
                    tls=[(["a.test"], "a"), (["rsa.test"], "rsa"), (["*.wild.test"], "wild")]))
    soon(lambda: GW.pod("rsa.test", tls=True) == PODS[0])
    assert name_at("a.test")[0] == "a.test" and name_at("y.wild.test")[0] == "*.wild.test"
    # Hosts with a certificate redirect.
    for host, path in (("a.test", "/tls/x?y=z"), ("rsa.test", "/"), ("x.wild.test", "/tls")):
        status, headers, _ = GW.ask(host, path)
        assert status == 308 and headers["Location"] == f"https://{host}{path}", (host, status, headers)
    # The answer to an ACME challenge comes from another Ingress, over plain HTTP.
    C.apply(ingress("acme", [("rsa.test", "/.well-known/acme-challenge/abc", "ImplementationSpecific", "two", "web")]))
    soon(lambda: GW.pod("rsa.test", "/.well-known/acme-challenge/abc") == PODS[1])
    assert GW.ask("rsa.test", "/.well-known/acme-challenge/other")[0] == 308
    C.delete("ingress", "acme")
    # A renewed certificate, without one failed request.
    before, bad, going = name_at("a.test"), [], [True]

    def keep_asking():
        while going:
            try:
                if GW.pod("a.test", "/tls", tls=True) != PODS[0]:
                    bad.append("answer")
            except Exception as e:
                bad.append(repr(e))
    threads = [threading.Thread(target=keep_asking) for _ in range(4)]
    for t in threads:
        t.start()
    keep = {f: (DATA / f).read_bytes() for f in ("a.pem", "a.key.pem")}
    try:
        import testdata as td
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        old_key = serialization.load_pem_private_key((DATA / "ca.key.pem").read_bytes(), None)
        old_ca = x509.load_pem_x509_certificate((DATA / "ca.pem").read_bytes())
        key = serialization.load_pem_private_key(keep["a.key.pem"], None)
        (DATA / "a.pem").write_bytes(td.issue("a.test", [x509.DNSName("a.test")], key.public_key(), old_ca, old_key).public_bytes(td.PEM))
        C.apply(secret("a", "a"))
    finally:
        for f, data in keep.items():
            (DATA / f).write_bytes(data)
    took = soon(lambda: name_at("a.test")[1] != before[1])
    going.clear()
    for t in threads:
        t.join()
    assert not bad, bad[:3]
    assert took < 2, took
    # Files of certificates that are gone go too, one change later.
    C.apply(secret("a", "a"))
    soon(lambda: name_at("a.test")[1] == before[1])
    C.delete("secret", "rsa")
    soon(lambda: GW.ask("rsa.test")[0] == 200)
    C.apply(secret("rsa", "rsa"))
    soon(lambda: GW.ask("rsa.test")[0] == 308)
    assert len(list(GW.out.glob("*.key"))) <= 4, list(GW.out.iterdir())


@test
def one_bad_object_harms_nobody():
    broken = secret("broken", "a")
    broken["data"]["tls.key"] = secret("x", "rsa")["data"]["tls.key"]
    C.apply(broken, service("outside", ("", 80), type="ExternalName", externalName="example.com"),
            ingress("bad", [("bad.test", "/", "Prefix", "nowhere", 80), ("bad.test", "/port", "Prefix", "one", 81), ("bad.test", "/outside", "Prefix", "outside", 80),
                            ("bad.test", "/a b", "ImplementationSpecific", "one", 80), ("bad.test", "/good", "Prefix", "one", 80)],
                    tls=[(["bad.test"], "broken"), (["bad.test"], "missing")],
                    notes={"pleb-gateway.hyperbyte.cloud/retries": "many", "pleb-gateway.hyperbyte.cloud/typo": "1", "nginx.ingress.kubernetes.io/rewrite-target": "/$2"}))
    soon(lambda: GW.pod("bad.test", "/good") == PODS[0])
    for path in ("/", "/port", "/outside"):
        assert GW.ask("bad.test", path)[0] == 503, path
    assert GW.pod("b.test") == PODS[1] and GW.pod("a.test", "/tls", tls=True) == PODS[0]
    log = GW.log()
    for part in ("no service default/nowhere", "has no port 81", "ExternalName", "can't have spaces", "does not belong to the certificate", "no TLS secret default/missing", "want a number", "no annotation pleb-gateway.hyperbyte.cloud/typo"):
        assert part in log, (part, log)
    assert "nginx" not in log
    size = len(log)
    C.apply(ingress("another", [("another.test", "/", "Prefix", "one", 80)]))
    soon(lambda: GW.pod("another.test") == PODS[0])
    assert "no service" not in GW.log()[size:], "says the same thing twice"
    C.delete("ingress", "bad")
    C.delete("ingress", "another")


@test
def annotations():
    p = "pleb-gateway.hyperbyte.cloud/"
    C.apply(ingress("notes", [("a.test", "/api", "Prefix", "one", 80)], tls=[(["a.test"], "a")],
                    notes={p + "ssl-redirect": "false", p + "rewrite-prefix": "/v2", p + "request-timeout-ms": "20000", p + "retries": "2"}))
    soon(lambda: GW.ask("a.test", "/api/x?y")[2]["path"] == "/v2/x?y")
    rule = [r for r in json.loads((GW.out / "gateway.json").read_text())["routes"] if r["name"].startswith("default/notes")]
    assert len(rule) == 1 and rule[0]["rules"][0]["retry"]["attempts"] == 2 and rule[0]["rules"][0]["timeouts"]["request_ms"] == 20000
    C.delete("ingress", "notes")


@test
def who_may_come_in_and_how_much():
    p = "pleb-gateway.hyperbyte.cloud/"
    rules = lambda host: [(host, "/", "Prefix", "one", 80)]
    C.apply(ingress("lists", rules("lists.test"), notes={p + "allow": "203.0.113.0/24, 2001:db8::/32", p + "deny": "203.0.113.7", p + "body-bytes": "1000"}),
            ingress("lists-typo", rules("typo.test"), notes={p + "allow": "203.0.113.0/33"}), ingress("lists-empty", rules("empty.test"), notes={p + "allow": " , "}), ingress("lists-none", rules("none.test"), notes={p + "deny": ""}),
            ingress("turned", rules("turned.test"), tls=[(["turned.test"], "a")]))
    # The gateway of the other tests has no proxies, so everybody is who connects.
    soon(lambda: GW.ask("lists.test", headers={"X-Forwarded-For": "203.0.113.5"})[0] == 403)
    # Whoever mistypes a list wanted one.
    assert [GW.ask(h)[0] for h in ("typo.test", "empty.test")] == [503, 503]
    log = GW.log()
    assert '"203.0.113.0/33" is no address or network, so nobody gets in' in log and "allow: is empty, so nobody gets in" in log, log
    assert GW.ask("none.test")[0] == 200
    g = Gateway("--proxies", "127.0.0.1, 10.0.0.0/8")
    try:
        soon(g.ready)
        got = [g.ask("lists.test", headers={"X-Forwarded-For": x})[0] for x in ("203.0.113.5", "2001:db8::1", "203.0.113.7", "8.8.8.8", "203.0.113.5, 10.1.1.1")]
        assert got == [200, 200, 403, 403, 200], got
        assert g.ask("turned.test")[0] == 308 and g.ask("turned.test", headers={"X-Forwarded-Proto": "https"})[0] in (200, 404)
        c = http.client.HTTPConnection("127.0.0.1", g.http, timeout=5)
        c.request("POST", "/", body=b"x" * 1001, headers={"Host": "lists.test", "X-Forwarded-For": "203.0.113.5"})
        assert c.getresponse().status == 413
    finally:
        g.stop()
    g = Gateway("--proxies", "127.0.0.1", "--proxy-protocol")
    try:
        soon(g.ready)
        for ip, want in (("203.0.113.5", b"200"), ("203.0.113.7", b"403")):
            with socket.create_connection(("127.0.0.1", g.http), 5) as s:
                s.sendall(f"PROXY TCP4 {ip} 10.0.0.1 1 2\r\nGET / HTTP/1.1\r\nHost: lists.test\r\nConnection: close\r\n\r\n".encode())
                assert s.recv(100)[9:12] == want, ip
    finally:
        g.stop()
    for options, why in ((("--proxies", "here"), "--proxies: here is no address"), (("--proxy-protocol",), "--proxy-protocol needs --proxies")):
        r = subprocess.run([DIR / "bin" / "main", "kube", "--api", "127.0.0.1:6443", "--api-files", GW.files, "--out", GW.dir, *options], capture_output=True, text=True, timeout=10)
        assert r.returncode and why in r.stderr + r.stdout, r
    for name in ("lists", "lists-typo", "lists-empty", "lists-none", "turned"):
        C.delete("ingress", name)


@test
def logins_and_limits():
    p = "pleb-gateway.hyperbyte.cloud/"
    rules = lambda host: [(host, "/", "Prefix", "one", 80)]
    portal = harness.Portal(host=PODS[4])
    label = {p + "passwords": "true"}
    users = lambda text, name="users", labels=label: {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": name, "namespace": "default", "labels": labels}, "data": {"auth": base64.b64encode(text.encode()).decode()}}
    portal_at = lambda space, name="portal": [service(name, ("web", 80), space=space), {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4", "metadata": {"name": f"{name}-1", "namespace": space,
        "labels": {"kubernetes.io/service-name": name}}, "ports": [{"name": "web", "port": portal.port, "protocol": "TCP"}], "endpoints": [{"addresses": [PODS[4]], "conditions": {"ready": True}}]}]
    if C.kubectl("get", "namespace", "auth", check=False).returncode:
        C.kubectl("create", "namespace", "auth")
    login = {p + "login-path": "/verify", p + "login-headers": "Remote-User, Remote-Groups"}
    C.apply(users(harness.user("ann", "open sesame")), users(harness.user("ann", "x"), "unmarked", {}), users("nonsense", "nonsense"), *portal_at("default"), *portal_at("auth"))
    C.apply(ingress("pw", rules("pw.test"), notes={p + "password-secret": "users", p + "password-realm": "Staff"}), ingress("pw-unmarked", rules("unmarked.test"), notes={p + "password-secret": "unmarked"}),
            ingress("pw-nonsense", rules("nonsense.test"), notes={p + "password-secret": "nonsense"}), ingress("pw-realm", rules("realm.test"), notes={p + "password-secret": "users", p + "password-realm": 'a"b'}),
            ingress("login", rules("login.test"), notes=login | {p + "login-service": "portal:web"}), ingress("login-far", rules("far.test"), notes=login | {p + "login-service": "auth/portal:80"}),
            ingress("login-none", rules("none.test"), notes=login | {p + "login-service": "portal:81"}), ingress("login-bad", rules("bad.test"), notes={p + "login-service": "portal:web", p + "login-path": "verify"}),
            ingress("rate", rules("rate.test"), notes={p + "rate-per-minute": "2", p + "rate-burst": "1"}), ingress("rate-both", rules("both.test"), notes={p + "rate-per-minute": "2", p + "rate-per-second": "1"}),
            ingress("rate-bad", rules("many.test"), notes={p + "rate-per-second": "lots"}))
    soon(lambda: GW.ask("pw.test")[0] == 401 and GW.ask("login.test")[0] == 401 and GW.ask("many.test")[0] == 503)
    assert GW.ask("pw.test")[1]["WWW-Authenticate"].startswith('Basic realm="Staff"')
    assert GW.ask("pw.test", headers=harness.basic("ann", "open sesame"))[0] == 200 and GW.ask("pw.test", headers=harness.basic("ann", "x"))[0] == 401
    assert GW.ask("login.test", headers={"Cookie": "session=good"})[0] == 200 and portal.seen[-1][0] == "/verify"
    closed = {h: GW.ask(h, headers={"Cookie": "session=good"} | harness.basic("ann", "x"))[0] for h in ("unmarked.test", "nonsense.test", "realm.test", "far.test", "none.test", "bad.test", "both.test", "many.test")}
    assert set(closed.values()) == {503}, closed
    log = GW.log()
    for why in ("no secret unmarked with the label", "secret nonsense: line 1", "password-realm: must not have quotes", "auth/portal is in another namespace", "no service default/portal with a port 81",
                "login-service: path: want a path", "set this or rate-per-minute", "rate-per-second: want a number"):
        assert why in log, (why, log[-3000:])
    assert [GW.ask("rate.test")[0] for _ in range(4)] == [200, 200, 429, 429]
    # A changed secret counts at once, and one that is gone lets nobody in.
    C.apply(users(harness.user("ann", "changed")))
    soon(lambda: GW.ask("pw.test", headers=harness.basic("ann", "changed"))[0] == 200 and GW.ask("pw.test", headers=harness.basic("ann", "open sesame"))[0] == 401)
    C.delete("secret", "users")
    soon(lambda: GW.ask("pw.test", headers=harness.basic("ann", "changed"))[0] == 503)
    g = Gateway("--login-services", "auth/portal")
    try:
        soon(g.ready)
        assert g.ask("far.test")[0] == 401 and g.ask("far.test", headers={"Cookie": "session=good"})[0] == 200
    finally:
        g.stop()
    for name in ("pw", "pw-unmarked", "pw-nonsense", "pw-realm", "login", "login-far", "login-none", "login-bad", "rate", "rate-both", "rate-bad"):
        C.delete("ingress", name)


@test
def everyday_annotations():
    p = "pleb-gateway.hyperbyte.cloud/"
    rules = lambda host, svc="one", port=80: [(host, "/", "Prefix", svc, port)]
    C.apply(service("many", ("", 80)), slice_of("many", PODS[:3]))
    C.apply(ingress("heads", rules("heads.test"), notes={p + "request-headers": "X-From: gateway\nX-Gone:\n", p + "response-headers": "Strict-Transport-Security: max-age=60\n  X-Two: a: b \n"}),
            ingress("cors", rules("cors.test"), notes={p + "cors-origins": "https://app.test, https://*.good.test", p + "cors-credentials": "true", p + "cors-max-age": "5", p + "cors-methods": "GET, PUT"}),
            ingress("stick", rules("stick.test", "many"), notes={p + "sticky-cookie": "stay", p + "sticky-max-age": "60"}),
            ingress("turn", rules("turn.test"), notes={p + "redirect-to": "https://new.test", p + "redirect-status": "301"}), ingress("turn-path", rules("turn-path.test"), notes={p + "redirect-to": "https://new.test:8443/there"}),
            ingress("split", rules("split.test"), notes={p + "split": "two:web=50"}), ingress("split-all", rules("all.test"), notes={p + "split": "two:web=100"}),
            ingress("both", rules("both-ways.test"), notes={p + "split": "two:web=50", p + "sticky-cookie": "stay"}), ingress("packed", rules("packed.test"), notes={p + "compress": "true"}),
            ingress("wrong", rules("wrong.test"), notes={p + "request-headers": "Host: x", p + "cors-origins": "app.test", p + "sticky-cookie": "a b", p + "redirect-to": "ftp://x", p + "split": "two:web=101", p + "compress": "yes"}))
    soon(lambda: GW.ask("heads.test")[1].get("X-Two") == "a: b" and GW.ask("wrong.test")[0] == 200 and GW.ask("packed.test")[0] == 200)
    status, heads, body = GW.ask("heads.test", headers={"X-Gone": "1"})
    assert heads["Strict-Transport-Security"] == "max-age=60" and "x-from" in str(body).lower() and "x-gone" not in str(body).lower(), (heads, body)
    assert GW.ask("cors.test", headers={"Origin": "https://a.good.test"})[1]["Access-Control-Allow-Origin"] == "https://a.good.test" and "Access-Control-Allow-Origin" not in GW.ask("cors.test", headers={"Origin": "https://evil.test"})[1]
    _, heads, body = GW.ask("stick.test")
    cookie = heads["Set-Cookie"].split(";")[0]
    assert cookie.startswith("stay=") and {GW.pod("stick.test", headers={"Cookie": cookie}) for _ in range(20)} == {body["pod"]}
    assert len({GW.pod("stick.test") for _ in range(60)}) == 3
    assert GW.ask("turn.test", "/a?b")[0] == 301 and GW.ask("turn.test", "/a?b")[1]["Location"] == "https://new.test/a?b" and GW.ask("turn-path.test", "/a")[1]["Location"] == "https://new.test:8443/there"
    got = collections.Counter(GW.pod("split.test") for _ in range(300))
    assert set(got) == set(PODS[:2]) and min(got.values()) > 90, got
    assert {GW.pod("all.test") for _ in range(20)} == {PODS[1]}
    _, heads, body = GW.ask("both-ways.test")
    assert {GW.pod("both-ways.test", headers={"Cookie": heads["Set-Cookie"].split(";")[0]}) for _ in range(20)} == {body["pod"]}
    assert GW.ask("packed.test")[1]["Vary"] == "Accept-Encoding"
    log = GW.log()
    for why in ("request-headers: request_headers.set.Host: the gateway writes this header itself", 'cors-origins: origins: "app.test" is no origin', "sticky-cookie: cookie: not a name", "redirect-to: scheme: want http or https", '"two:web=101" is no service', "compress: want true or false"):
        assert why in log, (why, log[-3000:])
    for name in ("heads", "cors", "stick", "turn", "turn-path", "split", "split-all", "both", "packed", "wrong"):
        C.delete("ingress", name)


def gw_object(kind, name, spec, space="default", **meta):
    version = "v1beta1" if kind == "ReferenceGrant" else "v1"
    return {"apiVersion": f"gateway.networking.k8s.io/{version}", "kind": kind, "metadata": {"name": name} | ({} if kind == "GatewayClass" else {"namespace": space}) | meta, "spec": spec}


@test
def gateways():
    crds = DIR / "bin" / "gateway-api.yaml"
    if not crds.exists():
        print("      no bin/gateway-api.yaml, so it is left out")
        return
    get = lambda kind, name, space="default": json.loads(C.kubectl("-n", space, "get", kind, name, "-o", "json").stdout)
    said = lambda conditions: {c["type"]: (c["status"] == "True", c["reason"]) for c in conditions}
    # Ingresses are served before there is any of this, and all the while.
    C.apply(ingress("beside", [("beside.test", "/", "Prefix", "one", 80)]))
    soon(lambda: GW.pod("beside.test") == PODS[0])
    C.kubectl("apply", "--server-side", "-f", crds)
    C.kubectl("wait", "--for=condition=Established", "crd", "--all", "--timeout=30s")
    C.kubectl("label", "namespace", "default", "team=a", "--overwrite")
    if C.kubectl("get", "namespace", "other", check=False).returncode:
        C.kubectl("create", "namespace", "other")
    has_cors = '"cors"' in C.kubectl("get", "crd", "httproutes.gateway.networking.k8s.io", "-o", "json").stdout
    has_grpc = not C.kubectl("get", "crd", "grpcroutes.gateway.networking.k8s.io", check=False).returncode
    sites = lambda *filters: [{"type": "CORS", "cors": f} for f in filters if has_cors]
    http, https = {"name": "http", "port": 80, "protocol": "HTTP"}, {"name": "https", "port": 443, "protocol": "HTTPS", "hostname": "a.test", "tls": {"certificateRefs": [{"name": "a"}]}}
    match = lambda path: [{"path": {"type": "PathPrefix", "value": path}}]
    route = lambda name, gates, rules, hosts=(), space="default", kind="HTTPRoute": gw_object(kind, name, {"parentRefs": [g if isinstance(g, dict) else {"name": g, "namespace": "default"} for g in gates], "rules": rules} | ({"hostnames": list(hosts)} if hosts else {}), space)
    back = lambda name, port=80, **more: {"name": name, "port": port} | more
    C.apply(gw_object("GatewayClass", "pleb", {"controllerName": "pleb-gateway.hyperbyte.cloud/gateway"}), gw_object("GatewayClass", "foreign", {"controllerName": "else.where/x"}),
            gw_object("Gateway", "first", {"gatewayClassName": "pleb", "listeners": [http, https]}), gw_object("Gateway", "second", {"gatewayClassName": "pleb", "listeners": [http | {"allowedRoutes": {"namespaces": {"from": "Selector", "selector": {"matchLabels": {"team": "a"}}}}}]}),
            gw_object("Gateway", "not-ours", {"gatewayClassName": "foreign", "listeners": [http]}),
            gw_object("Gateway", "poor", {"gatewayClassName": "pleb", "listeners": [http, https | {"name": "twin", "port": 80}, {"name": "tcp", "port": 9, "protocol": "TCP"}, https | {"name": "none", "port": 8443, "tls": {"certificateRefs": [{"name": "nowhere"}]}}, http | {"name": "odd", "port": 81, "allowedRoutes": {"kinds": [{"kind": "TLSRoute"}]}}]}),
            route("one", ["first"], [{"backendRefs": [back("one")]}, {"matches": match("/two"), "backendRefs": [back("two", 8000)], "filters": [{"type": "URLRewrite", "urlRewrite": {"path": {"type": "ReplacePrefixMatch", "replacePrefixMatch": "/new"}}}, {"type": "RequestHeaderModifier", "requestHeaderModifier": {"set": [{"name": "X-Set", "value": "1"}], "remove": ["X-Gone"]}}]},
                                       {"matches": match("/away"), "filters": [{"type": "RequestRedirect", "requestRedirect": {"scheme": "https", "statusCode": 301}}]}, {"matches": match("/nothing"), "backendRefs": [back("missing")]},
                                       {"matches": match("/share"), "backendRefs": [back("one", weight=1), back("two", 8000, weight=1)]}, {"matches": [{"method": "GET", "path": {"type": "Exact", "value": "/exact"}, "headers": [{"name": "X-A", "value": "b"}], "queryParams": [{"name": "q", "value": "1"}]}], "backendRefs": [back("two", 8000)]}], ["a.test"]),
            route("two", ["second", "not-ours"], [{"backendRefs": [back("two", 8000)]}], ["a.test"]), route("elsewhere", ["second"], [{"backendRefs": [back("one")]}], space="other"),
            route("lost", [{"name": "first", "sectionName": "nope"}], [{"backendRefs": [back("one")]}]), route("wrong-host", [{"name": "first", "sectionName": "https"}], [{"backendRefs": [back("one")]}], ["b.test"]),
            route("regex", ["first"], [{"matches": [{"path": {"type": "RegularExpression", "value": "/x.*"}}], "backendRefs": [back("one")]}], ["regex.test"]),
            route("sites", ["first"], [{"matches": match("/every"), "backendRefs": [back("one")], "filters": sites({"allowOrigins": ["*"], "allowMethods": ["*"], "allowCredentials": True})}, {"matches": match("/one"), "backendRefs": [back("one")], "filters": sites({"allowOrigins": ["https://*.good.test:443"]})}], ["sites.test"]),
            # What the settings can't have is refused by itself.
            route("own-header", ["first"], [{"backendRefs": [back("one")], "filters": [{"type": "RequestHeaderModifier", "requestHeaderModifier": {"set": [{"name": "Content-Length", "value": "1"}]}}]}], ["own.test"]))
    # Each Gateway has a Service with ports of its own, which nothing is ready before.
    ours = lambda: {s["metadata"]["annotations"]["pleb-gateway.hyperbyte.cloud/gateway"]: s for s in json.loads(C.kubectl("-n", CA, "get", "services", "-l", "pleb-gateway.hyperbyte.cloud/gateway=true", "-o", "json").stdout)["items"]}
    soon(lambda: set(ours()) == {"default/first", "default/second", "default/poor"}, 45)
    at = lambda gate, port: next(p["targetPort"] for p in ours()[f"default/{gate}"]["spec"]["ports"] if p["port"] == port)
    ports = [p["targetPort"] for s in ours().values() for p in s["spec"]["ports"]]
    assert len(set(ports)) == len(ports) == 5 and all(20000 <= p < 30000 for p in ports), ports
    main = json.loads(C.kubectl("-n", CA, "get", "service", "pleb-gateway", "-o", "json").stdout)["spec"]
    assert ours()["default/first"]["spec"]["selector"] == main["selector"] and ours()["default/first"]["spec"]["type"] == main["type"]
    assert said(get("gatewayclass", "pleb")["status"]["conditions"])["Accepted"][0] and "HTTPRoute" in str(get("gatewayclass", "pleb")["status"].get("supportedFeatures", "HTTPRoute"))

    def ask(gate, port, host, path="/", headers={}):
        kept = GW.http, GW.https
        GW.http, GW.https = at(gate, port), at(gate, port) if port == 443 else 0
        try:
            return GW.ask(host, path, tls=port == 443, headers=headers)
        finally:
            GW.http, GW.https = kept
    pod = lambda *a, **k: (lambda r: r[2]["pod"] if r[0] == 200 else r[0])(ask(*a, **k))
    # The same host is something else at another Gateway.
    soon(lambda: pod("first", 80, "a.test") == PODS[0] and pod("second", 80, "a.test") == PODS[1] and pod("first", 443, "a.test") == PODS[0])
    assert pod("first", 80, "b.test") == 404 and GW.pod("beside.test") == PODS[0] and pod("first", 80, "beside.test") == 404
    status, _, body = ask("first", 80, "a.test", "/two/x", {"X-Gone": "1"})
    assert body["pod"] == PODS[1] and body["path"] == "/new/x" and body["headers"]["X-Set"] == "1" and "X-Gone" not in body["headers"], body
    status, heads, _ = ask("first", 80, "a.test", "/away?x")
    assert status == 301 and heads["Location"] == "https://a.test/away?x"
    assert pod("first", 80, "a.test", "/nothing") == 500 and {pod("first", 80, "a.test", "/share") for _ in range(30)} == set(PODS[:2])
    assert pod("first", 80, "a.test", "/exact?q=1", {"X-A": "b"}) == PODS[1] and pod("first", 80, "a.test", "/exact?q=1") == PODS[0]
    if has_cors:
        heads = ask("first", 80, "sites.test", "/every", {"Origin": "https://any.test"})[1]
        assert heads["Access-Control-Allow-Origin"] == "https://any.test" and heads["Access-Control-Allow-Credentials"] == "true", heads
        allowed = lambda origin: ask("first", 80, "sites.test", "/one", {"Origin": origin})[1].get("Access-Control-Allow-Origin")
        assert allowed("https://a.good.test") == "https://a.good.test" and allowed("https://evil.test") is None
    # What each of them is told.
    parents = lambda name, space="default": {p["parentRef"]["name"]: said(p["conditions"]) for p in get("httproute", name, space)["status"]["parents"]}
    assert parents("one")["first"] == {"Accepted": (True, "Accepted"), "ResolvedRefs": (False, "BackendNotFound")}, parents("one")
    assert parents("two") == {"second": {"Accepted": (True, "Accepted"), "ResolvedRefs": (True, "ResolvedRefs")}}, parents("two")
    assert parents("elsewhere", "other")["second"]["Accepted"] == (False, "NotAllowedByListeners") and parents("lost")["first"]["Accepted"] == (False, "NoMatchingParent")
    assert parents("wrong-host")["first"]["Accepted"] == (False, "NoMatchingListenerHostname") and parents("regex")["first"]["Accepted"] == parents("own-header")["first"]["Accepted"] == (False, "UnsupportedValue")
    listeners = lambda name: {x["name"]: (x["attachedRoutes"], said(x["conditions"])) for x in get("gateway", name)["status"]["listeners"]}
    first, poor = listeners("first"), listeners("poor")
    assert first["http"][0] == 2 and first["https"][0] == 1 and first["https"][1]["Programmed"][0] and first["https"][1]["ResolvedRefs"][0], first
    assert poor["http"][1]["Conflicted"] == poor["twin"][1]["Conflicted"] == (True, "ProtocolConflict") and poor["tcp"][1]["Accepted"] == (False, "UnsupportedProtocol") and poor["none"][1]["ResolvedRefs"] == (False, "InvalidCertificateRef") \
        and not poor["none"][1]["Programmed"][0] and poor["odd"][1]["ResolvedRefs"] == (False, "InvalidRouteKinds"), poor
    assert "status" not in get("gateway", "not-ours") or not get("gateway", "not-ours")["status"].get("listeners")
    # It has no address until its Service has one.
    assert said(get("gateway", "first")["status"]["conditions"])["Programmed"] == (False, "AddressNotAssigned")
    C.kubectl("-n", CA, "patch", "service", ours()["default/first"]["metadata"]["name"], "--subresource=status", "--type=merge", "-p", json.dumps({"status": {"loadBalancer": {"ingress": [{"ip": "203.0.113.9"}]}}}))
    soon(lambda: said(get("gateway", "first")["status"]["conditions"])["Programmed"][0] and get("gateway", "first")["status"]["addresses"] == [{"type": "IPAddress", "value": "203.0.113.9"}])
    # Another namespace has to agree.
    C.apply(service("far", ("", 80), space="other"), slice_of("far", PODS[2:3], space="other"), route("across", ["first"], [{"backendRefs": [back("far", namespace="other")]}], ["a.test"]), )
    C.apply(route("across", ["second"], [{"matches": match("/far"), "backendRefs": [back("far", namespace="other")]}], ["a.test"]))
    soon(lambda: pod("second", 80, "a.test", "/far") == 500 and parents("across")["second"]["ResolvedRefs"] == (False, "RefNotPermitted"))
    C.apply(gw_object("ReferenceGrant", "far", {"from": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "namespace": "default"}], "to": [{"group": "", "kind": "Service"}]}, "other"))
    soon(lambda: pod("second", 80, "a.test", "/far") == PODS[2] and parents("across")["second"]["ResolvedRefs"][0])
    # gRPC.
    interop = DIR / "bin" / "interop"
    if interop.exists() and has_grpc:
        server = subprocess.Popen([interop, "server", f"{PODS[3]}:50051"])
        try:
            C.apply(service("calls", ("", 50051)), slice_of("calls", PODS[3:4], port=50051), gw_object("Gateway", "calls", {"gatewayClassName": "pleb", "listeners": [http]}), route("calls", ["calls"], [{"backendRefs": [back("calls", 50051)]}], kind="GRPCRoute"))
            soon(lambda: "default/calls" in ours())
            soon(lambda: subprocess.run([interop, "client", f"127.0.0.1:{at('calls', 80)}"], capture_output=True, text=True, timeout=60).returncode == 0, 60)
        finally:
            server.kill()
    # Nothing is written twice, nor sent for nothing.
    time.sleep(1)
    sent = lambda: sum(float(line.split()[-1]) for line in C.kubectl("get", "--raw", "/metrics").stdout.splitlines()
                       if line.startswith("apiserver_request_total{") and 'group="gateway.networking.k8s.io"' in line and 'subresource="status"' in line and 'verb="PATCH"' in line)
    sent_before = sent()
    assert sent_before > 3
    before = [get(*x)["metadata"]["resourceVersion"] for x in (("gateway", "first"), ("gateway", "poor"), ("httproute", "one"), ("gatewayclass", "pleb"))]
    C.apply(ingress("beside", [("beside.test", "/", "Prefix", "two", 8000)]))
    soon(lambda: GW.pod("beside.test") == PODS[1])
    time.sleep(1)
    assert sent() == sent_before, (sent_before, sent())
    assert before == [get(*x)["metadata"]["resourceVersion"] for x in (("gateway", "first"), ("gateway", "poor"), ("httproute", "one"), ("gatewayclass", "pleb"))]
    # Gateways that come at the same moment, in an order that is not that of their names, never share a port.
    many = [f"burst-{n:02}" for n in range(12)]
    C.apply(*(gw_object("Gateway", name, {"gatewayClassName": "pleb", "listeners": [http]}) for name in reversed(many)), *(route(name, [name], [{"backendRefs": [back("one")]}], [name + ".test"]) for name in many))
    targets = lambda: [p["targetPort"] for s in ours().values() for p in s["spec"]["ports"]]
    soon(lambda: all(f"default/{name}" in ours() for name in many))
    soon(lambda: len(set(targets())) == len(targets()), 20, "two Gateways have the same port")
    soon(lambda: all(pod(name, 80, name + ".test") == PODS[0] for name in many), 20)
    # And if it has happened all the same, the older one keeps the port, the other one gets a new one, and everybody is served.
    older, newer = ours()["default/first"], ours()["default/burst-00"]
    C.kubectl("-n", CA, "patch", "service", newer["metadata"]["name"], "--type=json", "-p", json.dumps([{"op": "replace", "path": "/spec/ports/0/targetPort", "value": at("first", 80)}]))
    soon(lambda: len(set(targets())) == len(targets()) and at("first", 80) == older["spec"]["ports"][0]["targetPort"], 20, "the same port stays with two")
    C.apply(route("after", ["second"], [{"backendRefs": [back("one")]}], ["after.test"]))
    soon(lambda: pod("second", 80, "after.test") == PODS[0] and pod("burst-00", 80, "burst-00.test") == PODS[0] and pod("first", 80, "a.test") == PODS[0], 20)
    for name in many:
        C.kubectl("delete", "gateway", name, "--wait=false")
    soon(lambda: not any(key.startswith("default/burst") for key in ours()))
    # A Gateway that goes takes its Service and its port with it.
    port = at("second", 80)
    C.delete("gateway", "second")
    soon(lambda: "default/second" not in ours())

    def closed():
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
        except OSError:
            return True
    soon(closed)
    assert pod("first", 80, "a.test") == PODS[0]
    for name in ("first", "poor", "not-ours", "calls"):
        C.kubectl("delete", "gateway", name, "--ignore-not-found", "--wait=false")
    soon(lambda: not ours())
    C.delete("ingress", "beside")
    assert "says" not in GW.log().split("wrote settings")[-1], GW.log()[-1500:]


@test
def tls_to_backends_and_services_outside():
    p = "pleb-gateway.hyperbyte.cloud/"
    ca = lambda name, file: secret(name, "a") | {"data": secret(name, "a")["data"] | {"ca.crt": base64.b64encode((DATA / file).read_bytes()).decode()}}
    b = harness.Secure("ec", "secure", 8443, PODS[4])
    C.apply(service("safe", ("", 443)), slice_of("safe", PODS[4:5], port=8443), ca("authority", "roots.pem"), ca("stranger", "ca.pem"), ca("broken", "a.key.pem"))
    rules = lambda host: [(host, "/", "Prefix", "safe", 443)]
    on = {p + "backend-tls": "true", p + "backend-tls-name": "api.test", p + "backend-tls-secret": "authority"}
    C.apply(ingress("safe", rules("safe.test"), notes=on), ingress("safe-other", rules("other.test"), notes=on | {p + "backend-tls-name": "evil.test"}),
            ingress("safe-stranger", rules("stranger.test"), notes=on | {p + "backend-tls-secret": "stranger"}),
            ingress("safe-broken", rules("broken.test"), notes=on | {p + "backend-tls-secret": "broken"}),
            ingress("safe-typo", rules("typo.test"), notes=on | {p + "backend-tls": "yes"}),
            ingress("safe-usual", rules("usual.test"), notes={p + "backend-tls": "true"}))
    soon(lambda: GW.ask("safe.test")[2] == b"secure")
    assert [GW.ask(h)[0] for h in ("other.test", "stranger.test", "broken.test", "typo.test")] == [502, 502, 503, 503]
    log = GW.log()
    assert "no TLS secret broken with a ca.crt" in log and "backend-tls: want true or false" in log, log
    said = GW.log("serve")
    assert "not for evil.test" in said and "no trusted" in said, said
    # Without a secret it takes the authorities of the system, who don't know this one, or there are none at all.
    assert GW.ask("usual.test")[0] in (502, 503) and ("not for safe.default.svc" in GW.log("serve") or "no list of authorities" in log), (said, log)
    assert "reload refused" not in said, said
    # Services outside are only for clusters that allow them.
    C.apply(service("far", ("", 8080), type="ExternalName", externalName="far.test"), ingress("far", [("far-away.test", "/", "Prefix", "far", 8080)]))
    soon(lambda: GW.ask("far-away.test")[0] == 503)
    assert "ExternalName, which is not allowed here" in GW.log()
    dns = harness.Names({"far.test": [PODS[1]]})
    (DATA / "resolv.conf").write_text("nameserver 127.0.0.1\n")
    env = {"PLEB_GATEWAY_RESOLV": str(DATA / "resolv.conf"), "PLEB_GATEWAY_DNS_PORT": str(dns.port)}
    os.environ.update(env)
    g = Gateway("--external-names")
    try:
        soon(g.ready)
        soon(lambda: g.pod("far-away.test") == PODS[1])
        assert g.ask("safe.test")[2] == b"secure"
    finally:
        g.stop()
        for name in env:
            del os.environ[name]
        C.kubectl("delete", "ingress", "far", "safe", "safe-other", "safe-stranger", "safe-broken", "safe-typo", "safe-usual")
        b.shutdown()


@test
def backends_with_http2():
    interop = harness.tool("interop")
    p = "pleb-gateway.hyperbyte.cloud/"
    server = subprocess.Popen([interop, "web", f"{PODS[3]}:9090"])
    try:
        C.apply({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "h2", "namespace": "default"},
                 "spec": {"ports": [{"port": 80, "name": "a", "appProtocol": "kubernetes.io/h2c"}, {"port": 81, "name": "b"}]}},
                slice_of("h2", PODS[3:4], port=9090, port_name="a"), slice_of("h2", PODS[3:4], port=9090, port_name="b", tail="2"),
                ingress("h2", [("h2.test", "/", "Prefix", "h2", 80), ("no.test", "/", "Prefix", "h2", 81)]),
                ingress("h2-note", [("yes.test", "/", "Prefix", "h2", "b")], notes={p + "backend-http2": "true"}))
        soon(lambda: GW.ask("h2.test", "/bytes?5")[2] == b"xxxxx")
        soon(lambda: GW.ask("yes.test", "/bytes?5")[2] == b"xxxxx")
        assert GW.ask("no.test", "/bytes?5")[0] == 502
    finally:
        server.kill()
        C.kubectl("delete", "ingress", "h2", "h2-note", check=False)


@test
def endpoints_come_and_go():
    C.apply(service("many", ("", 80)), slice_of("many", PODS[2:4]), slice_of("many", PODS[4:5], tail="2"), ingress("many", [("many.test", "/", "Prefix", "many", 80)]))
    soon(lambda: {GW.pod("many.test") for _ in range(40)} == set(PODS[2:5]))
    C.apply(slice_of("many", PODS[2:4], down=PODS[2:3]))
    took = soon(lambda: {GW.pod("many.test") for _ in range(20)} == set(PODS[3:5]))
    assert took < 2, took
    C.kubectl("delete", "endpointslice", "many-1", "many-2")
    soon(lambda: GW.pod("many.test") == 503)
    # Under load, pods are replaced again and again, each only after it is out of the list.
    C.apply(slice_of("many", PODS[2:4]))
    soon(lambda: GW.pod("many.test") in PODS)
    bad, count, going = [], [0], [True]

    def keep_asking():
        while going:
            got = GW.pod("many.test")
            count[0] += 1
            if got not in PODS:
                bad.append(got)
    threads = [threading.Thread(target=keep_asking) for _ in range(4)]
    for t in threads:
        t.start()
    for n in range(20):
        C.apply(slice_of("many", [PODS[2 + n % 3]]))
        time.sleep(0.15)
    going.clear()
    for t in threads:
        t.join()
    assert not bad and count[0] > 100, (bad[:3], count)
    C.delete("ingress", "many")


@test
def status():
    get = lambda: json.loads(C.kubectl("get", "ingress", "first", "-o", "json").stdout)["status"].get("loadBalancer", {}).get("ingress")
    assert not get()
    lb = [{"ip": "203.0.113.7"}, {"hostname": "lb.example.com"}]

    def patch(v):
        C.kubectl("-n", CA, "patch", "service", "pleb-gateway", "--subresource=status", "--type=merge", "-p", json.dumps({"status": {"loadBalancer": {"ingress": v}}}))
    patch(lb)
    soon(lambda: [(a.get("ip"), a.get("hostname")) for a in get()] == [("203.0.113.7", None), (None, "lb.example.com")])
    patch(lb[:1])
    soon(lambda: len(get()) == 1)
    C.apply(ingress("late", [("late.test", "/", "Prefix", "one", 80)]))
    soon(lambda: json.loads(C.kubectl("get", "ingress", "late", "-o", "json").stdout)["status"]["loadBalancer"]["ingress"][0]["ip"] == "203.0.113.7")
    # Nobody else's is touched.
    C.apply(ingress("foreign", [("foreign.test", "/", "Prefix", "one", 80)], cls="other"))
    time.sleep(1)
    assert "ingress" not in json.loads(C.kubectl("get", "ingress", "foreign", "-o", "json").stdout)["status"].get("loadBalancer", {})
    C.delete("ingress", "foreign")
    C.delete("ingress", "late")


@test
def lives_without_the_api_and_without_kube():
    C.stop("api")
    for _ in range(20):
        assert GW.pod("b.test") == PODS[1]
        time.sleep(0.05)
    soon(lambda: "cannot connect to the API" in GW.log())
    # The certificate of the API is of the other kind now, as after a move.
    C.certificate = "ec"
    C.start_api()
    C.apply(ingress("back", [("back.test", "/", "Prefix", "one", 80)]))
    soon(lambda: GW.pod("back.test") == PODS[0], 40)
    GW.kube.kill()
    GW.kube.wait()
    assert GW.pod("back.test") == PODS[0]
    C.delete("ingress", "back")
    time.sleep(0.5)
    assert GW.pod("back.test") == PODS[0]
    GW.start_kube()
    soon(lambda: GW.pod("back.test") == 404)
    assert GW.pod("b.test") == PODS[1]


@test
def an_expired_token_and_an_old_version():
    # A token that the API refuses, and then a good one in the same file.
    good = (GW.files / "token").read_text()
    GW.kube.kill()
    GW.kube.wait()
    (GW.files / "token").write_text("wrong")
    GW.start_kube()
    soon(lambda: "the API says 401" in GW.log())
    assert GW.pod("b.test") == PODS[1]
    (GW.files / "token").write_text(good)
    C.apply(ingress("token", [("token.test", "/", "Prefix", "one", 80)]))
    soon(lambda: GW.pod("token.test") == PODS[0], 40)
    C.delete("ingress", "token")
    soon(lambda: GW.pod("token.test") == 404)


@test
def ready_only_with_settings():
    C.stop("api")
    g = Gateway()
    try:
        time.sleep(1.5)
        assert not g.ready() and g.serve.poll() is None and g.kube.poll() is None
        C.start_api()
        soon(g.ready, 40)
        assert g.pod("b.test") == PODS[1]
        # Told to stop, it says so at once, takes connections a little longer, and then ends well.
        g.serve.terminate()
        soon(lambda: not g.ready(), 1)
        soon(lambda: g.ask("b.test")[1]["Connection"] == "close", 1)
        assert g.serve.wait(12) == 0
    finally:
        g.stop()


@test
def a_thousand_ingresses():
    hosts = [f"h{n}.many.test" for n in range(1000)]
    for i in range(0, 1000, 250):
        C.apply(*[ingress(f"m{n}", [(hosts[n], "/", "Prefix", "one", 80), (hosts[n], "/two", "Prefix", "two", "web")], tls=[(["a.test"], "a")]) for n in range(i, i + 250)])
    soon(lambda: GW.pod(hosts[999]) == PODS[0] and GW.pod(hosts[0], "/two") == PODS[1], 30)
    took = []
    for n in range(5):
        C.apply(ingress("quick", [(f"q{n}.test", "/", "Prefix", "one", 80)]))
        took.append(soon(lambda: GW.pod(f"q{n}.test") == PODS[0]))
    g = Gateway()
    try:
        start = soon(g.ready, 60)
        rss = {n: int([x for x in pathlib.Path(f"/proc/{p.pid}/status").read_text().splitlines() if x.startswith("VmRSS")][0].split()[1]) // 1024 for n, p in (("kube", g.kube), ("gateway", g.serve))}
    finally:
        g.stop()
    print(f"      1,000 ingresses: a change takes {max(took):.2f} s at most, a start {start:.1f} s; {rss} MB")
    assert max(took) < 2, took
    C.kubectl("delete", "ingress", *[f"m{n}" for n in range(1000)], "quick", "--wait=false")
    soon(lambda: GW.pod(hosts[0]) == 404, 60)


def main():
    global C, GW
    harness.build("main")
    for ip in PODS:
        subprocess.run(["ip", "addr", "add", f"{ip}/32", "dev", "lo"], check=True)
    pods = [Pod(ip) for ip in PODS]
    failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        certificates(tmp)
        C = Cluster(tmp)
        try:
            C.kubectl("apply", "-f", DIR / "deploy" / "pleb-gateway.yaml")
            GW = Gateway("--publish-service", f"{CA}/pleb-gateway")
            soon(GW.ready)
            for f in TESTS:
                if sys.argv[1:] and f.__name__ not in sys.argv[1:]:
                    continue
                start = time.time()
                try:
                    f()
                    print(f"PASS  kube/{f.__name__} ({time.time() - start:.1f}s)", flush=True)
                except Exception:
                    failed += 1
                    print(f"FAIL  kube/{f.__name__}\n{traceback.format_exc()}\nkube: {GW.log()[-1500:]}\nserve: {GW.log('serve')[-800:]}", flush=True)
        finally:
            if GW:
                GW.stop()
            for p in C.procs.values():
                p.kill()
    print("all passed" if not failed else f"{failed} failed")
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
