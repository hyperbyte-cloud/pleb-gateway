"""Installs the chart in a cluster made by kind and tries it: python3 tests/cluster_test.py IMAGE. Needs docker, kind, helm, kubectl and openssl."""
import collections
import http.client
import json
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

DIR = pathlib.Path(__file__).parent.parent
NAME = "pleb-gateway"
CERT_MANAGER = "https://github.com/cert-manager/cert-manager/releases/download/v1.18.2/cert-manager.yaml"
KIND = """
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes: [{role: control-plane}, {role: worker}, {role: worker}]
"""


def run(*args, stdin=None, check=True):
    r = subprocess.run(list(map(str, args)), input=stdin, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{args}: {r.stdout[-2000:]} {r.stderr[-2000:]}")
    return r.stdout


def kubectl(*args, **kw):
    return run("kubectl", *args, **kw)


def apply(*objects):
    kubectl("apply", "-f", "-", stdin="\n---\n".join(o if isinstance(o, str) else json.dumps(o) for o in objects))


def soon(f, wait=60, why=""):
    start, last = time.time(), None
    while time.time() - start < wait:
        try:
            last = f()
            if last:
                return time.time() - start
        except (OSError, http.client.HTTPException, KeyError, AssertionError) as e:
            last = e
        time.sleep(0.1)
    raise AssertionError(f"not within {wait} s: {why or last!r}")


class Site:
    """The gateway as seen from outside: some nodes, at the ports of the service."""

    def __init__(self, nodes, http_port, https_port):
        self.nodes, self.http, self.https = nodes, http_port, https_port

    def connect(self, tls=False, node=0, host="app.test"):
        s = socket.create_connection((self.nodes[node % len(self.nodes)], self.https if tls else self.http), 5)
        if tls:
            c = ssl.create_default_context()
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            s = c.wrap_socket(s, server_hostname=host)
        conn = http.client.HTTPConnection(host, timeout=10)
        conn.sock = s
        return conn

    def ask(self, path="/hostname", tls=False, node=0, host="app.test", conn=None):
        c = conn or self.connect(tls, node, host)
        c.request("GET", path, headers={"Host": host})
        r = c.getresponse()
        body = r.read().decode()
        if not conn:
            c.close()
        return r.status, r, body


class Load:
    """Asks all the time, over new connections and over kept ones, and counts what fails."""

    def __init__(self, site, threads=8):
        self.site, self.going, self.good, self.bad = site, True, 0, []
        self.threads = [threading.Thread(target=self.work, args=(n,)) for n in range(threads)]

    def work(self, n):
        conn, tls = None, n % 4 > 1
        while self.going:
            try:
                keep = n % 2 == 0
                if not conn:
                    conn = self.site.connect(tls, n)
                status, r, body = self.site.ask(tls=tls, conn=conn)
                if status == 200:
                    self.good += 1
                else:
                    self.bad.append(f"{status} {body[:80]}")
                if not keep or r.will_close:
                    conn.close()
                    conn = None
            except Exception as e:
                self.bad.append(repr(e))
                conn = None
            # Slow enough that this machine doesn't run out of ports.
            time.sleep(0.01)

    def __enter__(self):
        for t in self.threads:
            t.start()
        return self

    def __exit__(self, *_):
        self.going = False
        for t in self.threads:
            t.join()


def step(text):
    print(f"{time.strftime('%H:%M:%S')} {text}", flush=True)


APP = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: app}
spec:
  replicas: 3
  selector: {matchLabels: {app: app}}
  template:
    metadata: {labels: {app: app}}
    spec:
      terminationGracePeriodSeconds: 20
      containers:
      - name: app
        image: registry.k8s.io/e2e-test-images/agnhost:2.53
        args: [netexec, --http-port=8080, --delay-shutdown=8]
        ports: [{name: web, containerPort: 8080}]
        readinessProbe: {httpGet: {path: /healthz, port: web}, periodSeconds: 1}
---
apiVersion: v1
kind: Service
metadata: {name: app}
spec:
  selector: {app: app}
  ports: [{name: web, port: 80, targetPort: web}]
---
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: {name: self}
spec: {selfSigned: {}}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app
  annotations: {cert-manager.io/issuer: self, pleb-gateway.hyperbyte.cloud/ssl-redirect: "false"}
spec:
  ingressClassName: pleb
  tls: [{hosts: [app.test], secretName: app-tls}]
  rules:
  - host: app.test
    http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: app, port: {name: web}}}}]}
"""


# An app that speaks HTTPS itself, with a certificate from cert-manager that only its secret knows.
SAFE = """
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: safe}
spec: {secretName: safe, dnsNames: [safe.default.svc], issuerRef: {name: self}, privateKey: {algorithm: ECDSA, size: 384}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: safe}
spec:
  selector: {matchLabels: {app: safe}}
  template:
    metadata: {labels: {app: safe}}
    spec:
      containers:
      - name: safe
        image: registry.k8s.io/e2e-test-images/agnhost:2.53
        args: [netexec, --http-port=8443, --tls-cert-file=/tls/tls.crt, --tls-private-key-file=/tls/tls.key]
        ports: [{name: web, containerPort: 8443}]
        readinessProbe: {httpGet: {path: /healthz, port: web, scheme: HTTPS}, periodSeconds: 1}
        volumeMounts: [{name: tls, mountPath: /tls}]
      volumes: [{name: tls, secret: {secretName: safe}}]
---
apiVersion: v1
kind: Service
metadata: {name: safe}
spec: {selector: {app: safe}, ports: [{port: 443, targetPort: web}]}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: safe
  annotations: {pleb-gateway.hyperbyte.cloud/backend-tls: "true", pleb-gateway.hyperbyte.cloud/backend-tls-secret: safe}
spec:
  ingressClassName: pleb
  rules:
  - host: safe.test
    http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: safe, port: {number: 443}}}}]}
"""


# An app that speaks gRPC, and says so with the port of its service.
CALLS = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: calls}
spec:
  selector: {matchLabels: {app: calls}}
  template:
    metadata: {labels: {app: calls}}
    spec:
      containers:
      - name: calls
        image: registry.k8s.io/e2e-test-images/agnhost:2.53
        args: [grpc-health-checking]
        ports: [{name: grpc, containerPort: 5000}]
        readinessProbe: {grpc: {port: 5000}, periodSeconds: 1}
---
apiVersion: v1
kind: Service
metadata: {name: calls}
spec: {selector: {app: calls}, ports: [{port: 50051, targetPort: grpc, appProtocol: kubernetes.io/h2c}]}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: calls}
spec:
  ingressClassName: pleb
  tls: [{hosts: [calls.test], secretName: app-tls}]
  rules:
  - host: calls.test
    http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: calls, port: {number: 50051}}}}]}
"""


def call(site):
    """Asks for the health of the app over gRPC. Returns the version of HTTP, the message, and the headers and trailers."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        (tmp / "ask").write_bytes(bytes(5))
        version = run("curl", "-sk", "--http2", "--max-time", "10", "--resolve", f"calls.test:{site.https}:{site.nodes[0]}", "-H", "content-type: application/grpc", "-H", "te: trailers",
                      "--data-binary", f"@{tmp}/ask", "-D", tmp / "heads", "-o", tmp / "answer", "-w", "%{http_version}",
                      f"https://calls.test:{site.https}/grpc.health.v1.Health/Check", check=False)
        return version, (tmp / "answer").read_bytes() if (tmp / "answer").exists() else b"", (tmp / "heads").read_text()


def pods():
    all = json.loads(kubectl("-n", NAME, "get", "pods", "-o", "json"))["items"]
    return [p for p in all if "deletionTimestamp" not in p["metadata"]]


def main():
    image = sys.argv[1]
    repository, tag = image.rsplit(":", 1)
    with tempfile.TemporaryDirectory() as tmp:
        (pathlib.Path(tmp) / "kind.yaml").write_text(KIND)
        run("kind", "create", "cluster", "--name", NAME, "--config", f"{tmp}/kind.yaml", "--wait", "120s")
    try:
        # The container runtime of a new node may still be on its way.
        soon(lambda: subprocess.run(["kind", "load", "docker-image", image, "--name", NAME], capture_output=True).returncode == 0, 120, "the image can't be loaded")
        step("installing cert-manager")
        kubectl("apply", "-f", CERT_MANAGER)
        kubectl("-n", "cert-manager", "wait", "deployment", "--all", "--for=condition=Available", "--timeout=180s")

        step("installing the chart under the restricted pod security standard")
        kubectl("create", "namespace", NAME)
        kubectl("label", "namespace", NAME, "pod-security.kubernetes.io/enforce=restricted")
        options = ["--namespace", NAME, "--set", f"image.repository={repository}", "--set", f"image.tag={tag}", "--set", "service.type=NodePort",
                   "--set", "service.externalTrafficPolicy=Cluster", "--set", "publishAddresses={203.0.113.7}", "--wait", "--timeout", "180s"]
        run("helm", "install", NAME, DIR / "deploy" / "chart", *options)
        ports = {p["name"]: p["nodePort"] for p in json.loads(kubectl("-n", NAME, "get", "service", NAME, "-o", "json"))["spec"]["ports"]}
        nodes = {n["metadata"]["name"]: next(a["address"] for a in n["status"]["addresses"] if a["type"] == "InternalIP") for n in json.loads(kubectl("get", "nodes", "-o", "json"))["items"]}
        workers = sorted(n for n in nodes if "worker" in n)
        site = Site([nodes[n] for n in workers], ports["http"], ports["https"])
        assert len({p["spec"]["nodeName"] for p in pods()}) == 2, "both pods are on one node"

        step("an app with an RSA certificate from cert-manager")
        for n in range(30):
            try:
                apply(APP)
                break
            except RuntimeError as e:  # The webhook of cert-manager takes a moment.
                if n == 29:
                    raise
                time.sleep(2)
        kubectl("wait", "deployment", "app", "--for=condition=Available", "--timeout=180s")
        soon(lambda: site.ask()[0] == 200)
        soon(lambda: site.ask(tls=True)[0] == 200)
        with socket.create_connection((site.nodes[0], site.https), 5) as raw:
            c = ssl.create_default_context()
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            with c.wrap_socket(raw, server_hostname="app.test") as s:
                text = run("openssl", "x509", "-noout", "-text", stdin=ssl.DER_cert_to_PEM_cert(s.getpeercert(True)))
                assert s.version() == "TLSv1.3" and "rsaEncryption" in text and "app.test" in text, text
        soon(lambda: json.loads(kubectl("get", "ingress", "app", "-o", "json"))["status"]["loadBalancer"]["ingress"] == [{"ip": "203.0.113.7"}])
        soon(lambda: len({site.ask()[2] for _ in range(60)}) == 3)
        answers = [site.ask()[2] for _ in range(600)]
        share = sorted(answers.count(a) for a in set(answers))
        assert len(share) == 3 and share[0] > 130, share

        step("an app that speaks HTTPS itself")
        apply(SAFE)
        kubectl("wait", "deployment", "safe", "--for=condition=Available", "--timeout=180s")
        soon(lambda: all(site.ask(host="safe.test")[0] == 200 for _ in range(20)))
        assert site.ask(host="safe.test")[2].startswith("safe-")

        step("an app that speaks gRPC")
        apply(CALLS)
        kubectl("wait", "deployment", "calls", "--for=condition=Available", "--timeout=180s")
        # The message says "serving". Each pod of the gateway learns of the app by itself, so one good answer is not enough.
        soon(lambda: all(call(site)[1] == bytes([0, 0, 0, 0, 2, 8, 1]) for _ in range(20)))
        version, _, heads = call(site)
        assert version == "2" and "grpc-status: 0" in heads.lower(), (version, heads)

        with Load(site) as load:
            time.sleep(3)
            step("replacing the pods of the app")
            kubectl("rollout", "restart", "deployment", "app")
            kubectl("rollout", "status", "deployment", "app", "--timeout=180s")
            kubectl("scale", "deployment", "app", "--replicas=1")
            time.sleep(12)
            kubectl("scale", "deployment", "app", "--replicas=4")
            kubectl("rollout", "status", "deployment", "app", "--timeout=180s")
            step(f"  {load.good} requests, {len(load.bad)} failed")
            step("replacing the pods of the gateway")
            for value in ("true", "false"):
                run("helm", "upgrade", NAME, DIR / "deploy" / "chart", *options, "--set", f"accessLog={value}")
                kubectl("-n", NAME, "rollout", "status", "deployment", NAME, "--timeout=180s")
            time.sleep(12)
            step(f"  {load.good} requests, {len(load.bad)} failed")
            step("stopping the Kubernetes API for half a minute")
            run("docker", "pause", f"{NAME}-control-plane")
            time.sleep(30)
            run("docker", "unpause", f"{NAME}-control-plane")
            soon(lambda: "ok" in kubectl("get", "--raw", "/readyz", check=False))
            step(f"  {load.good} requests, {len(load.bad)} failed")
            step("a change after that")
            kubectl("rollout", "restart", "deployment", "app")
            kubectl("rollout", "status", "deployment", "app", "--timeout=180s")
            time.sleep(10)
        assert not load.bad and load.good > 2000, (load.good, collections.Counter(load.bad).most_common(10))
        step(f"  {load.good} requests, none failed")

        assert all(c["restartCount"] == 0 for p in pods() for c in p["status"]["containerStatuses"]), "something restarted"
        step("removing the chart, and installing the plain manifest")
        run("helm", "uninstall", NAME, "--namespace", NAME, "--wait")
        kubectl("delete", "namespace", NAME)
        text = (DIR / "deploy" / "pleb-gateway.yaml").read_text()
        old = next(line for line in text.splitlines() if "image: " in line).split("image: ")[1]
        apply(text.replace(old, f'"{image}"').replace("type: LoadBalancer", "type: NodePort"))
        kubectl("-n", NAME, "rollout", "status", "deployment", NAME, "--timeout=180s")
        ports = {p["name"]: p["nodePort"] for p in json.loads(kubectl("-n", NAME, "get", "service", NAME, "-o", "json"))["spec"]["ports"]}
        # Only nodes with a pod answer now, but they see the client's own address.
        where = {p["spec"]["nodeName"] for p in pods()}
        site = Site([nodes[n] for n in where], ports["http"], ports["https"])
        soon(lambda: site.ask()[0] == 200)
        seen = site.ask("/header?key=X-Forwarded-For")[2]
        assert seen and not seen.startswith("10.244."), seen
        step(f"all well; the app sees a client at {seen}")
    except Exception:
        print(kubectl("get", "pods", "-A", "-o", "wide", check=False))
        print(kubectl("-n", NAME, "describe", "pods", check=False)[-5000:])
        print(kubectl("-n", NAME, "logs", "-l", f"app.kubernetes.io/name={NAME}", "--all-containers", "--tail=40", "--prefix", check=False))
        raise
    finally:
        run("kind", "delete", "cluster", "--name", NAME, check=False)


if __name__ == "__main__":
    main()
