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

It serves the `Ingress` objects of a cluster, from Kubernetes 1.25 on, and the [Gateway API](#gateway-api). Install it with Helm, or without:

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
| `pleb-gateway.hyperbyte.cloud/allow`, `pleb-gateway.hyperbyte.cloud/deny` | Addresses and networks that may or may not come in, with commas in between. Others get a 403. If the list has a mistake, nobody gets in | everybody |
| `pleb-gateway.hyperbyte.cloud/body-bytes` | The largest request body. Larger ones get a 413 | any |
| `pleb-gateway.hyperbyte.cloud/rate-per-second` or `pleb-gateway.hyperbyte.cloud/rate-per-minute`, `pleb-gateway.hyperbyte.cloud/rate-burst` | How often one client may ask, and how many more it may ask at once. Past it there is a 429 | any, and the same number again |
| `pleb-gateway.hyperbyte.cloud/password-secret`, `pleb-gateway.hyperbyte.cloud/password-realm` | A Secret with names and passwords, see [Passwords](#passwords), and what browsers show when they ask | |
| `pleb-gateway.hyperbyte.cloud/login-service` | A service that decides who may come in, as `service:port` or `namespace/service:port`, see [Login services](#login-services) | |
| `pleb-gateway.hyperbyte.cloud/login-path`, `pleb-gateway.hyperbyte.cloud/login-headers`, `pleb-gateway.hyperbyte.cloud/login-signin` | The path to ask for, the headers of its answer that go on to the pods, and where clients sign in | `/`, none, none |
| `pleb-gateway.hyperbyte.cloud/request-headers`, `pleb-gateway.hyperbyte.cloud/response-headers` | Headers to set, one `Name: value` on each line. A name without a value is removed | |
| `pleb-gateway.hyperbyte.cloud/redirect-to`, `pleb-gateway.hyperbyte.cloud/redirect-status` | An address to redirect to, such as `https://new.example.com`. Without a path in it, clients keep theirs | none, 302 |
| `pleb-gateway.hyperbyte.cloud/split` | Other services that get a share of the requests in percent, such as `web-v2:80=10` | |
| `pleb-gateway.hyperbyte.cloud/cors-origins`, and `cors-methods`, `cors-headers`, `cors-expose`, `cors-credentials`, `cors-max-age` | Which other sites may use the answers, see [Other sites](#other-sites-cors) | |
| `pleb-gateway.hyperbyte.cloud/sticky-cookie`, `pleb-gateway.hyperbyte.cloud/sticky-max-age` | The name of a cookie that keeps a client with one pod, see [One endpoint for each client](#one-endpoint-for-each-client) | |
| `pleb-gateway.hyperbyte.cloud/compress` | Whether to compress text, see [Compression](#compression) | `"false"` |

A port of a Service with `appProtocol: kubernetes.io/h2c` or `appProtocol: grpc` gets HTTP/2 without the annotation. Annotations of other ingresses are ignored. Services of type ExternalName only work with `externalNames=true`, as whoever can create one can then make the gateway connect to anything that it can reach.

### Gateway API

If the cluster has the [Gateway API](https://gateway-api.sigs.k8s.io), from version 1.0 on, `Gateway`, `HTTPRoute`, `GRPCRoute` (from 1.1 on) and `ReferenceGrant` objects are served too, next to Ingresses. It passes the [conformance tests](compliance/gateway-api-v1.7.0.yaml) of version 1.7.0 for the profiles GATEWAY-HTTP and GATEWAY-GRPC.

The chart makes a GatewayClass called `pleb` if the cluster has the Gateway API when you install it. If you add that later, run `helm upgrade`. Without Helm, make it yourself:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata:
  name: pleb
spec:
  controllerName: pleb-gateway.hyperbyte.cloud/gateway
```

Then:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: web
spec:
  gatewayClassName: pleb
  listeners:
  - {name: http, port: 80, protocol: HTTP}
  - name: https
    port: 443
    protocol: HTTPS
    tls:
      certificateRefs: [{name: shop-tls}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: shop
spec:
  parentRefs: [{name: web}]
  hostnames: [shop.example.com]
  rules:
  - matches: [{path: {type: PathPrefix, value: /}}]
    backendRefs: [{name: shop, port: 80}]
```

Each Gateway gets a Service in the namespace of pleb-gateway, of the same type as its own and with an address of its own. All of them are served by the same pods. Ingresses can't be reached at the addresses of Gateways, nor the other way round.

Routes can match hosts, paths, methods, headers and query parameters, share requests out by weight, change headers, rewrite, redirect, set time limits and, if your version of the Gateway API has it, [CORS](#other-sites-cors).

**What it doesn't have:** regular expressions, mirrored requests, filters for a single backend, TLS to backends (`BackendTLSPolicy`), `ListenerSet`, TCP, TLS and UDP routes, and addresses that you pick. A route that needs one of the first three is not served, and its status says so.

### Settings of the chart

| Value of the chart | Meaning | Default |
|---|---|---|
| `replicas` | How many pods | 2 |
| `ingressClass.name`, `ingressClass.default` | The class, and whether Ingresses without one are for it | `pleb`, `false` |
| `gatewayApi`, `gatewayClass.name` | Whether to serve the Gateway API too, and its class | `true`, `pleb` |
| `service.type`, `service.annotations` | How traffic gets in, also for Gateways | `LoadBalancer` |
| `service.externalTrafficPolicy` | `Local` keeps the addresses of clients. `Cluster` takes traffic on every node | `Local` |
| `publishAddresses` | What to put into the status of Ingresses, if not the addresses of the service | |
| `proxies` | Load balancers and CDNs in front, such as `{10.0.0.0/8}`. See [the client's address](#the-address-of-the-client) | |
| `proxyProtocol` | Whether these speak the PROXY protocol | `false` |
| `loginServices` | Services such as `{auth/authelia}` that Ingresses of every namespace may name as their login service. Those of its own namespace an Ingress always may | |
| `defaultCertificate` | `namespace/name` of a TLS secret, for hosts without a certificate of their own | |
| `accessLog` | One line of JSON for each request | `false` |
| `externalNames` | Whether services of type ExternalName may be used | `false` |
| `drainSeconds` | How long a pod goes on taking connections once it is told to stop | 10 |
| `resources`, `autoscaling`, `podDisruptionBudget`, `tolerations` and more | As usual: see `helm show values` | |

**How it runs.** Each pod has two containers. `kube` has the credentials, watches the cluster and writes settings to a folder in memory. `gateway` takes the traffic, has no credentials, and reads the settings again when they change. If the API or `kube` is gone, traffic goes on with the last settings. Pods don't depend on each other. They run as a normal user with a read-only file system and no capabilities, and fit the "restricted" pod security standard.

**If something doesn't work,** `kubectl -n pleb-gateway logs deploy/pleb-gateway -c kube` says what is wrong with which Ingress. What is wrong with a Gateway or a route is in its status. A mistake in one leaves out only that part. What has a rule but no ready endpoints answers 503.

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
| `allow`, `deny` | Lists of addresses and networks that may or may not use this rule. `deny` wins. Others get a 403 |
| `body_bytes` | The largest request body. Larger ones get a 413. There is no limit by default, as bodies are never held in memory |
| `rate`, `password`, `login` | See [Who may come in](#who-may-come-in) |
| `cors`, `compress` | See [Other sites](#other-sites-cors) and [Compression](#compression) |

The best fit wins: first an exact host, then the longest wildcard, then `*`. Then an exact path, the longest prefix, a method, more headers, more query parameters, and the first in the file.

### Who may come in

Besides `allow` and `deny`, a rule can have a `rate`, a `password` and a `login`. All that are set have to agree. They are looked at in this order: `rate`, `allow` and `deny`, `password`, `login`.

#### How often a client may ask

```toml
rate = { per_second = 10, burst = 20 }     # or per_minute
```

Each client address may ask that often, and `burst` times more at once. Without `burst` it is the same number again. Past it there is a 429 with `Retry-After`. All addresses of a /64 network of IPv6 count as one client. Several gateways don't share their counts.

#### Passwords

```toml
password = { file = "/etc/pleb-gateway/users", realm = "Staff" }
```

The file has a name and a hash on each line, as `htpasswd -B` writes them:

```sh
htpasswd -B -c users ann
```

Hashes can be bcrypt, with a cost of 12 at most, or `$apr1$`. Checking bcrypt takes long on purpose: at a cost of 10 about a quarter of a second. It happens apart from everything else, and once for each password that is right. Set a `rate` as well, so that nobody guesses for long. Backends don't get the password.
In Kubernetes the hashes are in a Secret with the key `auth` and a label. The gateway looks at no other Secrets but those for TLS:

```sh
kubectl create secret generic staff --from-file=auth=users
kubectl label secret staff pleb-gateway.hyperbyte.cloud/passwords=true
```

#### Login services

For Authelia, authentik, oauth2-proxy and the like:

```toml
[services.authelia]
endpoints = [{ address = "10.0.0.7:9091" }]

[[routes.rules]]
login = { service = "authelia", path = "/api/authz/forward-auth", headers = ["Remote-User", "Remote-Groups"] }
backends = [{ service = "app" }]
```

Every request is first shown to that service, with its headers and without its body. If the answer is a 2xx it goes on to the backend, together with the `headers` of the answer that you name. Clients can't send these themselves. Any other answer goes to the client as it is, such as a redirect to the login page. If the service answers 401 instead, name the page yourself with `signin = "https://login.example.com/?rd="`. The address that the client wanted is put at the end.
If the service gives no answer, nobody gets in.

#### Paths that can be read in two ways

`/x/../admin` and `/%61dmin` are `/admin`, and are treated and passed on as that. Of others, such as `/x/..%2fadmin`, `//admin` or `/admin;x`, it depends on the backend what they are. Where that would make a difference to who may come in, the answer is a 400. Programs that don't tell `/Admin` from `/admin` need a rule for all paths.

### Other sites (CORS)

```toml
cors = { origins = ["https://app.example.com", "https://*.example.org"], credentials = true }
```

Pages of these sites may use the answers. Besides `origins`, which can also be `*`, there are `methods`, `headers`, `expose`, `credentials` and `max_age_s` (600). Without `headers` any may come, and `*` stands for all methods or headers. `credentials` with the origin `*` lets every site act for your visitors, so it also needs `trust_every_site = true`. The gateway answers the question that browsers ask first by itself, also where a password is needed, and drops what the backend says about it.

### One endpoint for each client

```toml
[services.shop]
endpoints = [{ address = "10.0.0.1:9000" }, { address = "10.0.0.2:9000" }]
sticky = { cookie = "route", max_age_s = 86400 }
```

A cookie brings clients back to the endpoint that they had first. If that is down or gone, they get another. Without `max_age_s` it lasts until the browser is closed. If a rule shares requests out between services, clients stay with one of those too. All gateways with the same endpoints agree, without knowing of each other.

### Compression

```toml
compress = true
```

Text such as HTML, JSON, CSS and JavaScript goes out with gzip, if the client takes that, the backend hasn't compressed it, and it isn't very short. It is sent on as it comes, so streams keep streaming. It takes processor time: about 70 ms for a megabyte. Leave it off for pages that show a secret next to something that others can choose, as the size of the answer can then give the secret away (BREACH).

### The address of the client

Behind a CDN or a load balancer every connection comes from there. Name its addresses, and the gateway finds out who the client is:

```toml
[clients]
proxies = ["10.0.0.0/8", "2001:db8::/32"]
```

The client is then the last address in `X-Forwarded-For` that is none of these. What clients write there themselves makes no difference. The log, `allow` and `deny` go by that address, and backends get it in `X-Forwarded-For` and `X-Real-IP`. `X-Forwarded-Proto` counts as well, so that a client who has HTTPS with the CDN isn't sent there again.

**List only proxies that you trust, and that add the client to `X-Forwarded-For` themselves.** Whoever connects from one of these addresses can claim to be anybody. Whatever else a client says about itself in these headers or in `Forwarded` is dropped.

Load balancers for TCP can use the PROXY protocol, version 1 or 2, instead. Set `proxy_protocol = true` on the listener, next to `proxies`. Every connection then has to start with it, and to come from one of them. The two work together: the load balancer names the CDN, and the CDN names the client.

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
- HTTP/2 has no server push, no WebSockets (browsers use HTTP/1.1 for those) and no `Upgrade: h2c`. Trailers, which gRPC needs, only get through if both sides speak HTTP/2.
- Connections to backends are kept for up to 30 seconds. If one closes just as a request goes out, `GET`, `HEAD` and `OPTIONS` without a body are sent again on another. Everything else gets a 502, as the backend may have acted on it. nginx does the same.
- Every connection has a task of its own, which stays on one thread. Each thread has its own listeners and its own connections to the backends.
- Metrics may be up to a fifth of a second behind, and longer for a connection that is busy with one long request.

## Speed

The most requests per second, next to nginx 1.27.5 and Traefik 3.8.3, all tuned and with the same 12 hardware threads. The last three columns are requests per second of CPU time.

| Test | pleb-gateway | nginx | Traefik | pleb-gateway, per CPU s | nginx, per CPU s | Traefik, per CPU s |
|---|---|---|---|---|---|---|
| HTTP, 11 bytes, 1 connection | 14,129 | 13,477 | 5,561 | 26,741 | 25,919 | 4,786 |
| HTTP, 11 bytes, 16 connections | 184,888 | 183,563 | 90,136 | 30,025 | 28,837 | 9,073 |
| HTTP, 11 bytes, 32 connections | 266,531 | 266,762 | 112,078 | 31,280 | 31,467 | 9,756 |
| HTTP, 11 bytes, 128 connections | 396,744 | 407,481 | 119,719 | 35,504 | 36,499 | 10,459 |
| HTTP, 11 bytes, 1,000 connections | 424,535 | 438,064 | 124,005 | 35,700 | 37,260 | 10,489 |
| HTTP, 1 KB, 128 connections | 389,090 | 404,457 | 126,980 | 34,988 | 36,168 | 10,809 |
| HTTP, 100 KB, 32 connections | 96,770 | 91,859 | 62,183 | 10,475 | 10,100 | 5,258 |
| HTTP, 1 KB sent, 128 connections | 366,778 | 366,987 | 112,128 | 32,396 | 32,492 | 9,495 |
| HTTP, 100 KB sent, 32 connections | 88,096 | 88,623 | 52,247 | 9,683 | 9,255 | 4,473 |
| HTTP, 11 bytes, a new connection each, 32 connections | 53,380 | 54,243 | 42,564 | 13,458 | 14,170 | 5,120 |
| HTTPS, 11 bytes, 1 connection | 12,571 | 11,032 | 5,322 | 23,254 | 19,344 | 4,718 |
| HTTPS, 11 bytes, 16 connections | 166,346 | 148,861 | 93,569 | 27,044 | 22,943 | 9,323 |
| HTTPS, 11 bytes, 32 connections | 249,757 | 225,606 | 116,215 | 28,137 | 24,616 | 9,845 |
| HTTPS, 11 bytes, 128 connections | 352,898 | 312,080 | 122,122 | 31,348 | 27,571 | 10,320 |
| HTTPS, 11 bytes, 1,000 connections | 369,699 | 323,564 | 117,789 | 32,054 | 27,803 | 9,938 |
| HTTPS, 1 KB, 128 connections | 344,171 | 304,833 | 121,031 | 30,417 | 26,826 | 10,175 |
| HTTPS, 100 KB, 32 connections | 70,456 | 54,201 | 47,750 | 7,057 | 5,120 | 4,018 |
| HTTPS, 1 KB sent, 128 connections | 323,975 | 307,606 | 107,423 | 28,571 | 26,695 | 9,078 |
| HTTPS, 100 KB sent, 32 connections | 61,296 | 62,325 | 40,273 | 6,251 | 6,355 | 3,491 |
| HTTPS, 11 bytes, a new connection each, 32 connections | 12,819 | 11,384 | 13,230 | 2,850 | 1,982 | 1,932 |
| HTTP/2, 11 bytes, 32 connections | 168,607 | 196,310 | 72,441 | 17,583 | 22,491 | 6,420 |
| HTTP/2, 11 bytes, 128 connections | 221,454 | 282,292 | 79,656 | 19,635 | 25,476 | 6,975 |
| HTTP/2, 11 bytes, 128 connections, 10 requests at once | 324,144 | 426,967 | 89,548 | 28,141 | 37,145 | 7,801 |
| HTTP/2, 1 KB, 128 connections, 10 requests at once | 316,637 | 411,445 | 88,695 | 27,074 | 34,989 | 7,609 |
| HTTP/2, 100 KB, 32 connections, 4 requests at once | 55,048 | 54,912 | 33,721 | 5,381 | 5,330 | 2,850 |

- **HTTPS** is 5 to 30% ahead of nginx, except for 100 KB uploads, where it is 2% behind.
- **Plain HTTP** is within 5% of nginx. nginx is 3 to 4% ahead for small answers with 128 connections or more, and needs 5% less processor time for new connections.
- **HTTP/2** is where nginx is clearly faster: pleb-gateway does 14 to 24% fewer requests with small answers. With 100 KB answers they are level.
- **Traefik** is ahead in one test, new HTTPS connections, by 3% and with more processor time. In the others pleb-gateway does 1.3 to 3.6 times as many requests.

`bench/run.sh` counts a test as won with at least 98% of the other's requests, both per second and per second of CPU time. That makes 16 of 20 against nginx and 19 of 20 against Traefik. With HTTP/2 (`bench/h2.sh`) it is 1 of 5 against nginx and 5 of 5 against Traefik. In runs of the day before against nginx alone it was 14 of 18 with 1,000 host names, and 12 of 18 with access logs on.

What a steady 10,000 requests per second cost, as an ordinary REST service gets them: 100 clients with open connections, four out of five requests fetching 1 KB of JSON, and the fifth sending 512 bytes:

| | pleb-gateway | nginx | Traefik |
|---|---|---|---|
| vCPUs, HTTP | 0.66 | 0.64 | 2.17 |
| vCPUs, HTTPS | 0.70 | 0.91 | 2.29 |
| Memory, HTTP | 7 MB | 32 MB | 144 MB |
| Memory, HTTPS | 10 MB | 35 MB | 147 MB |

At full speed pleb-gateway took 6 to 36 MB of memory, nginx 30 to 55 MB and Traefik 122 to 470 MB. Memory that processes share is counted once.

Measured on 29 December 2026 with pleb-gateway 0.4.0 on an AMD EPYC 7413, in containers on the loopback interface, with one backend. Each number is the median of five rounds. Access logs were off for all, and metrics on for pleb-gateway only. [bench/history](bench/history) has every round. A real network, other processors, and features that the others have and this has not would all give other numbers.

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
| `kube.pleb`, `ingress.pleb`, `gwapi.pleb`, `kubeapi.pleb` | Watching a cluster; turning Ingresses and the Gateway API into settings; asking its API |
| `tlsclient.pleb`, `x509.pleb` | The TLS client, and checking certificates |
| `wire.pleb` | A connection to a backend, encrypted or not |
| `gate.pleb`, `passwords.pleb` | Passwords and limits; bcrypt and `$apr1$` |
| `share.pleb`, `squeeze.pleb` | CORS and sticky cookies; compression |
| `nets.pleb` | Addresses and networks, and who the client is behind proxies |
| `dns.pleb`, `names.pleb` | Looking up names, and keeping endpoints up to date with them |
| [deploy](deploy) | The Helm chart and the image |
| `tls13.pleb`, `tlsmsg.pleb` | The TLS 1.3 server, which takes and returns bytes and never touches a socket |
| `aead.pleb`, `keys.pleb` | ChaCha20-Poly1305; certificates and keys. The rest of the cryptography is in `std/crypto` |
| [bench](bench), [compliance](compliance) | The comparison with nginx and Traefik, and the RFC tests |
| `ascii.pleb` | A text search that doesn't crash on non-ASCII text, and a faster way to lower case |
| [site](site) | The website. `python3 site/build.py` makes its docs from `docs.md` |

## Licence

MIT: see [LICENSE](LICENSE).
