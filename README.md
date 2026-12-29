# pleb-gateway

An HTTP gateway written entirely in [Pleb](https://pleblang.github.io/pleb/), with its own TLS 1.3 server. It routes HTTP/1.x, HTTP/2, gRPC and WebSockets to backends, with health checks, retries, header changes, metrics and an access log, all set in one file. It has no third-party dependencies. See [Speed](#speed) for how it compares with nginx and Traefik.

[Website](https://pleb-gateway.hyperbyte.cloud) · [Documentation](https://pleb-gateway.hyperbyte.cloud/docs.html)

**Don't use it with real keys or on the internet yet.** The cryptography, partly in machine code, is new and nobody has audited it. It is written so that timing should not depend on secrets, but that has not been measured or proven.

## Run it

It runs on Linux on x86-64 and ARM64, and needs nothing else installed.

HTTPS is fast on x86-64 processors with AES, SHA, BMI2 and ADX instructions, as AMD has had since Zen and Intel servers since Ice Lake, and on ARM64 processors with AES and SHA-2 instructions, as servers and Apple's have. On others, such as a Raspberry Pi 4, it works, but encryption is much slower. Plain HTTP doesn't depend on this.

```sh
file=pleb-gateway-linux-$(uname -m).tar.gz       # x86_64 or aarch64
from=https://github.com/hyperbyte-cloud/pleb-gateway/releases/latest/download
curl -fsSLO $from/$file
curl -fsSL $from/SHA256SUMS | grep $file | sha256sum -c -
tar xzf $file
cd pleb-gateway
./pleb-gateway check --config example.toml    # says what is wrong with a file, if anything
./pleb-gateway --config example.toml
```

[example.toml](example.toml) takes requests for `http://localhost:8080` and sends them to servers on ports 9001 and 9002. Any other host name gets a 404, `127.0.0.1` included.

| To do this | Do that |
|---|---|
| Read the configuration and the certificates again | `kill -HUP` |
| Stop | SIGTERM or SIGINT. Idle connections and WebSockets end within a second, and requests in progress have nine seconds |

**A reload drops no requests.** Each request keeps the settings that it started with, and connections to backends stay open. If anything is wrong with the file, or a new address can't be opened, the old settings stay in use and standard error says why. Nothing is reloaded unless you ask: a renewed certificate needs a `kill -HUP` too. With `--watch` it also reloads whenever the settings file changes, but it doesn't look at the certificates.

## Kubernetes

It serves the `Ingress` objects of a cluster, from Kubernetes 1.25 on. Install it with Helm, or without:

```sh
helm install pleb-gateway oci://ghcr.io/hyperbyte-cloud/charts/pleb-gateway \
  --namespace pleb-gateway --create-namespace
```

```sh
kubectl apply -f https://github.com/hyperbyte-cloud/pleb-gateway/releases/latest/download/pleb-gateway.yaml
```

Then give an Ingress the class `pleb`:

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
spec:
  ingressClassName: pleb
  tls:
  - hosts: [shop.example.com]
    secretName: shop-tls
  rules:
  - host: shop.example.com
    http:
      paths:
      - path: /
        pathType: Prefix
        backend: {service: {name: shop, port: {number: 80}}}
```

Certificates come from Secrets of type `kubernetes.io/tls`, so cert-manager works as usual. `Exact`, `Prefix` and `ImplementationSpecific` paths (the last as `Prefix`), wildcard hosts, default backends and ports by name all work. If two Ingresses want the same path of a host, the older one has it.

| Annotation of an Ingress | Meaning | Default |
|---|---|---|
| `pleb-gateway.hyperbyte.cloud/ssl-redirect` | Whether HTTP redirects to HTTPS, for hosts that have a certificate | `"true"` |
| `pleb-gateway.hyperbyte.cloud/rewrite-prefix` | What replaces the path of the rule | |
| `pleb-gateway.hyperbyte.cloud/request-timeout-ms` | Time for a whole request | none |
| `pleb-gateway.hyperbyte.cloud/retries` | How often to try again after a 502, 503 or 504, for GET, HEAD and OPTIONS | `"0"` |
| `pleb-gateway.hyperbyte.cloud/backend-tls` | Whether to speak HTTPS to the pods | `"false"` |
| `pleb-gateway.hyperbyte.cloud/backend-tls-name` | Who the pods have to be | `service.namespace.svc` |
| `pleb-gateway.hyperbyte.cloud/backend-tls-secret` | A TLS secret whose `ca.crt` has the authority to trust, as cert-manager makes them | the usual ones |
| `pleb-gateway.hyperbyte.cloud/backend-http2` | Whether to speak HTTP/2 to the pods, as gRPC needs | `"false"` |

A port of a Service with `appProtocol: kubernetes.io/h2c` or `appProtocol: grpc` gets HTTP/2 without the annotation. Annotations of other ingresses are ignored. Services of type ExternalName only work with `externalNames=true`, as whoever can create one can then make the gateway connect to anything that it can reach.

| Value of the chart | Meaning | Default |
|---|---|---|
| `replicas` | How many pods | 2 |
| `ingressClass.name`, `ingressClass.default` | The class, and whether Ingresses without one are for it | `pleb`, `false` |
| `service.type`, `service.annotations` | How traffic gets in | `LoadBalancer` |
| `service.externalTrafficPolicy` | `Local` keeps the addresses of clients. `Cluster` takes traffic on every node | `Local` |
| `publishAddresses` | What to put into the status of Ingresses, if not the addresses of the service | |
| `defaultCertificate` | `namespace/name` of a TLS secret, for hosts without a certificate of their own | |
| `accessLog` | One line of JSON for each request | `false` |
| `externalNames` | Whether services of type ExternalName may be used | `false` |
| `drainSeconds` | How long a pod goes on taking connections once it is told to stop | 10 |
| `resources`, `autoscaling`, `podDisruptionBudget`, `tolerations` and more | As usual: see `helm show values` | |

**How it runs.** Each pod has two containers. `kube` has the credentials, watches the cluster and writes settings to a folder in memory. `gateway` takes the traffic, has no credentials, and reads the settings again when they change. If the API or `kube` is gone, traffic goes on with the last settings. Pods don't depend on each other. They run as a normal user with a read-only file system and no capabilities, and fit the "restricted" pod security standard.

**If something doesn't work,** `kubectl -n pleb-gateway logs deploy/pleb-gateway -c kube` says what is wrong with which Ingress. A mistake in one leaves out only that part. What has a rule but no ready endpoints answers 503.

## Configuration

TOML in a file that ends in `.toml`, or JSON of the same shape in one that ends in `.json`. Settings that don't exist are errors. TOML floats, dates and strings over several lines are not supported.

```toml
[[listeners]]
name = "web"
address = "[::]:80"               # "::" takes IPv4 connections too

[[listeners]]
name = "secure"
address = "[::]:443"
protocol = "https"                # the default is http

[[certificates]]                  # the first is for clients that name no known host
hosts = ["example.com", "*.example.com"]
cert = "/etc/pleb-gateway/example.pem"
key = "/etc/pleb-gateway/example.key"

[services.api]
endpoints = [{ address = "10.0.0.1:9000" }, { address = "10.0.0.2:9000", weight = 2 }]
health = { path = "/healthz" }

[[routes]]
name = "api"
hosts = ["api.example.com"]
listeners = ["secure"]

[[routes.rules]]
matches = [{ path = "/v1" }]
backends = [{ service = "api" }]
rewrite = { prefix = "/" }
retry = { attempts = 2 }

[[routes]]
name = "to-https"
listeners = ["web"]

[[routes.rules]]
redirect = { scheme = "https", status = 301 }
```

### Services

| Setting | Meaning | Default |
|---|---|---|
| `endpoints` | `address` and `weight`. Weight 0 gets no requests | weight 1 |
| `tls` | Speak HTTPS to the endpoints. `name` is who they have to be, by default the name or address of each endpoint. `ca` is a PEM file with the authorities to trust, by default the system's | plain HTTP |
| `http2` | Speak HTTP/2 to the endpoints, as gRPC needs. With `tls` they have to agree to it, and without they have to expect it | false |
| `health.path` | Path to ask for. Any status from 200 to 399 is good. Without it, taking a connection is enough | |
| `health.interval_ms`, `health.timeout_ms` | How often to check, and how long to wait | 5000, 2000 |

An endpoint can be a name, such as `api.internal:8080`. It stands for all addresses of that name, which are looked up again when they expire, without dropping requests. If a lookup fails, the last addresses stay in use.

**Certificates of backends are always checked**, and there is no setting to skip that. For an authority of your own, set `ca`: `tls = { ca = "/etc/ssl/internal.pem", name = "api.internal" }`. `tls = {}` takes the defaults. Backends need TLS 1.3.

Without `health` there are no checks. With it, three failures in a row take an endpoint out and two passes bring it back. If all are out, requests get a 503. Also without checks, an endpoint that refuses three connections in a row is left alone for ten seconds, unless there is no other.

### HTTP/2 and gRPC

Clients get HTTP/2 over HTTPS if they ask for it, as browsers do, and on plain listeners if they start with it. `http2 = false` on a listener turns it off. To backends it is HTTP/1.1 unless the service says otherwise. For gRPC, set it there:

```toml
[services.greeter]
endpoints = [{ address = "10.0.0.5:50051" }]
http2 = true
```

All four kinds of gRPC call work, over TLS and without. A call may be silent for `timeouts.tunnel_idle_ms`. A client can have 128 requests in progress on a connection, and those that send floods of resets, headers or control frames are cut off.

### Routes

| Setting | Meaning | Default |
|---|---|---|
| `name` | For metrics and the log. Every route needs its own | |
| `hosts` | `a.example.com`, `*.example.com`, which also covers `b.a.example.com`, or `*` | `*` |
| `one_label` | Whether `*` in its hosts stands for a single label, so that `*.example.com` leaves out `b.a.example.com` | false |
| `listeners` | Names of the listeners that it is for | all |
| `rules` | See below | |

A rule can have:

| Setting | Meaning |
|---|---|
| `matches` | A list of which one has to fit: `path` (a prefix of whole segments) or `path_exact`, `method`, `headers` and `query`, with exact values. Without it, everything fits |
| `backends` | A list of `service` and `weight` |
| `request_headers`, `response_headers` | `set`, `add` and `remove`. Not for headers that the gateway writes itself, such as `Host` and `X-Forwarded-For`, and not for answers of its own |
| `rewrite` | `host`, and `path` for the whole path or `prefix` for the part that matched |
| `redirect` | `scheme`, `host`, `port`, `path` or `prefix`, and `status` (302). In place of `backends` |
| `retry` | `attempts` (1), and `on`, a list of statuses (502, 503 and 504). Only for GET, HEAD and OPTIONS without a body, and only before the client has got anything |
| `timeouts` | `request_ms` for everything and `backend_ms` for each attempt. Off by default |

The best fit wins: first an exact host, then the longest wildcard, then `*`. Then an exact path, the longest prefix, a method, more headers, more query parameters, and the first in the file.

### Everything else

| Setting | Meaning | Default |
|---|---|---|
| `admin.address` | Where to serve `/metrics` for Prometheus, `/healthz` and `/readyz`. **It asks for no password, so keep it private** | off |
| `log.access` | `json` for a line on standard output for each request, or `off`. Queries are left out. If nobody reads the lines in time they are dropped and counted, and requests don't wait | `json` |
| `limits.connections` | Connections open at once, up to 30,000. More wait to be accepted | 10000 |
| `timeouts.head_ms` | Time to send a whole request head, TLS handshake included | 10000 |
| `timeouts.idle_ms` | Time an open connection may wait for its next request | 15000 |
| `timeouts.connect_ms` | Time a backend may take to accept a connection. Then the next is tried | 5000 |
| `timeouts.progress_ms` | Time a body or a backend may make no progress | 60000 |
| `timeouts.tunnel_idle_ms` | Time nothing may come over a WebSocket or a gRPC call | 3600000 |
| `timeouts.drain_ms` | Time to go on taking connections after SIGTERM, while `/readyz` already says 503 and answers ask clients to go elsewhere | 0 |

`limits.connections` and `admin.address` only change with a restart.

## Limits

- Certificates must be RSA of 2048 to 4096 bits or ECDSA P-256. ECDSA is the better choice, as each new connection costs about a sixth of the processor time. With cert-manager, set `privateKey.algorithm: ECDSA`. Clients must support TLS 1.3 with AES-128-GCM or ChaCha20-Poly1305, and X25519 or P-256, as current browsers, curl and OpenSSL do.
- No authentication or rate limits.
- HTTP/2 has no server push, no WebSockets (browsers use HTTP/1.1 for those) and no `Upgrade: h2c`. Trailers, which gRPC needs, only get through if both sides speak HTTP/2.
- `X-Forwarded-For` always holds the address that the connection came from. What a client or a CDN in front says there is dropped.
- Connections to backends are kept for up to 30 seconds. If one closes just as a request goes out, `GET`, `HEAD` and `OPTIONS` without a body are sent again on another. Everything else gets a 502, as the backend may have acted on it. nginx does the same.
- Every connection has a task of its own, which stays on one thread. Each thread has its own listeners and its own connections to the backends.
- Metrics may be up to a fifth of a second behind, and longer for a connection that is busy with one long request.

## Speed

The most requests per second, next to nginx 1.27.5 and Traefik 3.8.3, all tuned and with the same 12 hardware threads. The last three columns are requests per second of CPU time.

| Test | pleb-gateway | nginx | Traefik | pleb-gateway, per CPU s | nginx, per CPU s | Traefik, per CPU s |
|---|---|---|---|---|---|---|
| HTTP, 11 bytes, 1 connection | 14,524 | 13,432 | 5,197 | 27,072 | 26,293 | 4,314 |
| HTTP, 11 bytes, 32 connections | 275,280 | 272,168 | 112,100 | 32,220 | 32,797 | 9,770 |
| HTTP, 11 bytes, 128 connections | 416,078 | 415,276 | 122,352 | 37,202 | 37,114 | 10,597 |
| HTTP, 11 bytes, 1,000 connections | 436,343 | 451,796 | 124,786 | 36,677 | 38,084 | 10,517 |
| HTTP, 1 KB, 128 connections | 405,857 | 407,316 | 127,225 | 36,122 | 36,708 | 10,792 |
| HTTP, 100 KB, 32 connections | 98,877 | 92,954 | 62,812 | 10,672 | 10,450 | 5,298 |
| HTTP, 1 KB sent, 128 connections | 389,846 | 374,122 | 114,177 | 33,999 | 32,980 | 9,640 |
| HTTP, 100 KB sent, 32 connections | 92,064 | 92,384 | 55,446 | 10,453 | 9,450 | 4,772 |
| HTTP, 11 bytes, a new connection each, 32 connections | 54,566 | 54,320 | 44,832 | 13,496 | 14,061 | 5,219 |
| HTTPS, 11 bytes, 1 connection | 12,534 | 11,087 | 5,233 | 23,693 | 19,497 | 4,626 |
| HTTPS, 11 bytes, 32 connections | 261,971 | 229,300 | 118,060 | 29,429 | 24,775 | 10,048 |
| HTTPS, 11 bytes, 128 connections | 368,211 | 322,177 | 123,630 | 32,536 | 27,631 | 10,417 |
| HTTPS, 11 bytes, 1,000 connections | 390,431 | 335,424 | 117,244 | 32,829 | 28,340 | 9,903 |
| HTTPS, 1 KB, 128 connections | 363,903 | 314,303 | 121,001 | 31,803 | 27,059 | 10,256 |
| HTTPS, 100 KB, 32 connections | 71,333 | 56,235 | 48,052 | 7,031 | 5,145 | 4,083 |
| HTTPS, 1 KB sent, 128 connections | 342,945 | 318,025 | 107,554 | 30,168 | 27,235 | 9,116 |
| HTTPS, 100 KB sent, 32 connections | 62,654 | 64,558 | 41,798 | 6,453 | 6,321 | 3,620 |
| HTTPS, 11 bytes, a new connection each, 32 connections | 13,141 | 11,535 | 13,307 | 2,876 | 1,983 | 1,943 |

- **HTTPS** is 8 to 27% ahead of nginx, except for 100 KB uploads, where it is 3% behind.
- **Plain HTTP** is close to nginx. nginx is 3% ahead with 1,000 connections, and needs 4% less processor time for new connections.
- **HTTP/2** came later and is not in the table. For small answers over HTTPS it does 20 to 24% fewer requests than nginx, and for 100 KB answers about as many.
- **Traefik** is ahead in one test, new HTTPS connections, by 1% and with more processor time. In the others pleb-gateway does 1.2 to 3.5 times as many requests.

`bench/run.sh` counts a test as won with at least 98% of the other's requests, both per second and per second of CPU time. That makes 15 of 18 against nginx and 18 of 18 against Traefik. In earlier runs against nginx alone it was 14 of 18 with 1,000 host names, and 12 of 18 with access logs on.

What a steady 10,000 requests per second cost, as an ordinary REST service gets them: 100 clients with open connections, four out of five requests fetching 1 KB of JSON, and the fifth sending 512 bytes:

| | pleb-gateway | nginx | Traefik |
|---|---|---|---|
| vCPUs, HTTP | 0.71 | 0.72 | 2.25 |
| vCPUs, HTTPS | 0.78 | 0.92 | 2.33 |
| Memory, HTTP | 7 MB | 32 MB | 145 MB |
| Memory, HTTPS | 8 MB | 35 MB | 156 MB |

At full speed pleb-gateway took 5 to 33 MB of memory, nginx 30 to 55 MB and Traefik 123 to 438 MB. Memory that processes share is counted once.

Measured on 28 December 2026 on an AMD EPYC 7413, in containers on the loopback interface, with one backend. Each number is the median of five rounds. Access logs were off for all, and metrics on for pleb-gateway only. [bench/history](bench/history) has every round. A real network, other processors, and features that the others have and this has not would all give other numbers.

## Tests

- **Unit tests** use published vectors from RFCs 7541, 8439 and 8448.
- **End-to-end tests**, more than 100, connect with OpenSSL, curl and Python, reload a hundred times under load, and throw thousands of damaged requests, handshakes and settings at it.
- **HTTP/2** passes all tests of h2spec that apply to it over HTTPS, and works with the gRPC library for Go in both directions.
- **Cluster tests** (`kube_test.py`) run it against a real Kubernetes API server, with broken objects, expired tokens, an API that goes away, and 1,000 Ingresses. For each release, `cluster_test.py` installs it in a whole cluster on x86-64 and ARM64, and replaces the pods of an app and of the gateway under load without losing a request.
- **A soak test** runs it under load with failing backends.
- `route.pleb` and `health.pleb` have laws that Pleb's compiler proves, such as that an endpoint with weight 0 is never chosen.

### Compliance

| | MUST | SHOULD |
|---|---|---|
| pleb-gateway | 40 of 40 | 6 of 7 |
| nginx 1.27.5 | 37 of 40 | 4 of 7 |

pleb-gateway lacks AES-256-GCM. nginx passes on headers that `Connection` names, in both directions, and takes a 103 for the final answer.

## Files

| File | What it does |
|---|---|
| `main.pleb`, `proxy.pleb` | Start, reload and stop; one connection from start to end |
| `toml.pleb`, `config.pleb` | Reading the configuration |
| `route.pleb`, `change.pleb` | Which rule a request falls under; rewrites and redirects |
| `upstream.pleb`, `health.pleb` | Connections to endpoints; which of them to use |
| `metrics.pleb`, `log.pleb`, `admin.pleb` | Counting, the access log, and the admin address |
| `http1.pleb` | HTTP/1 messages |
| `h2.pleb`, `hpack.pleb` | HTTP/2 connections with their streams; packing headers |
| `streams.pleb`, `h2client.pleb` | Clients that speak HTTP/2; backends that do |
| [interop](interop) | A gRPC client and server for the tests |
| `kube.pleb`, `ingress.pleb`, `kubeapi.pleb` | Watching a cluster; turning its objects into settings; asking its API |
| `tlsclient.pleb`, `x509.pleb` | The TLS client, and checking certificates |
| `wire.pleb` | A connection to a backend, encrypted or not |
| `dns.pleb`, `names.pleb` | Looking up names, and keeping endpoints up to date with them |
| [deploy](deploy) | The Helm chart and the image |
| `tls13.pleb`, `tlsmsg.pleb` | The TLS 1.3 server, which takes and returns bytes and never touches a socket |
| `aead.pleb`, `keys.pleb` | ChaCha20-Poly1305; certificates and keys. The rest of the cryptography is in `std/crypto` |
| [bench](bench), [compliance](compliance) | The comparison with nginx and Traefik, and the RFC tests |
| `ascii.pleb` | A text search that doesn't crash on non-ASCII text, and a faster way to lower case |
| [site](site) | The website. `python3 site/build.py` makes its docs from `docs.md` |

## Licence

MIT: see [LICENSE](LICENSE).
