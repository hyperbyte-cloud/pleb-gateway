# Documentation
pleb-gateway is an HTTP gateway for Linux and a Kubernetes ingress. This page has everything there is to know to install, configure and run it.
! **Not for real traffic yet.** Nobody independent has reviewed the cryptography as a whole. Please don't use pleb-gateway with real keys or on the internet.
@@ Start
## Install
It runs on Linux on x86-64 and ARM64, and needs nothing else installed.
HTTPS is fast on x86-64 processors with AES, SHA, BMI2 and ADX instructions, as AMD has had since Zen and Intel servers since Ice Lake, and on ARM64 processors with AES and SHA-2 instructions, as servers and Apple's have. On others, such as a Raspberry Pi 4, it works, but encryption is much slower. Plain HTTP doesn't depend on this.
```sh
file=pleb-gateway-linux-$(uname -m).tar.gz       # x86_64 or aarch64
from=https://github.com/hyperbyte-cloud/pleb-gateway/releases/latest/download
curl -fsSLO $from/$file
curl -fsSL $from/SHA256SUMS | grep $file | sha256sum -c -
tar xzf $file
cd pleb-gateway
```
## Run it | Run
Save this as `gateway.toml`, with the address of a server of yours in place of `127.0.0.1:9001`:
```toml gateway.toml
[[listeners]]
name = "web"
address = "127.0.0.1:8080"

[services.app]
endpoints = [{ address = "127.0.0.1:9001" }]

[[routes]]
name = "app"

[[routes.rules]]
backends = [{ service = "app" }]
```
```sh
./pleb-gateway check --config gateway.toml    # says what is wrong, if anything
./pleb-gateway --config gateway.toml
curl http://127.0.0.1:8080/
```
## Kubernetes
It serves the Ingress objects of a cluster, from Kubernetes 1.25 on, and the Gateway API. Install it with Helm:
```sh
helm install pleb-gateway oci://ghcr.io/hyperbyte-cloud/charts/pleb-gateway \
  --namespace pleb-gateway --create-namespace
```
Or without Helm:
```sh
kubectl apply -f https://github.com/hyperbyte-cloud/pleb-gateway/releases/latest/download/pleb-gateway.yaml
```
Then give an Ingress the class `pleb`:
```yaml ingress.yaml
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
Certificates come from Secrets of type `kubernetes.io/tls`, so cert-manager works as usual. `Exact`, `Prefix` and `ImplementationSpecific` paths, wildcard hosts, default backends and ports by name all work. If two Ingresses want the same path of a host, the older one has it.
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
| `pleb-gateway.hyperbyte.cloud/password-secret`, `pleb-gateway.hyperbyte.cloud/password-realm` | A Secret with names and passwords, see [Passwords](#access), and what browsers show when they ask | |
| `pleb-gateway.hyperbyte.cloud/login-service` | A service that decides who may come in, as `service:port` or `namespace/service:port`, see [Login services](#access) | |
| `pleb-gateway.hyperbyte.cloud/login-path`, `pleb-gateway.hyperbyte.cloud/login-headers`, `pleb-gateway.hyperbyte.cloud/login-signin` | The path to ask for, the headers of its answer that go on to the pods, and where clients sign in | `/`, none, none |
| `pleb-gateway.hyperbyte.cloud/request-headers`, `pleb-gateway.hyperbyte.cloud/response-headers` | Headers to set, one `Name: value` on each line. A name without a value is removed | |
| `pleb-gateway.hyperbyte.cloud/redirect-to`, `pleb-gateway.hyperbyte.cloud/redirect-status` | An address to redirect to, such as `https://new.example.com`. Without a path in it, clients keep theirs | none, 302 |
| `pleb-gateway.hyperbyte.cloud/split` | Other services that get a share of the requests in percent, such as `web-v2:80=10` | |
| `pleb-gateway.hyperbyte.cloud/cors-origins`, and `cors-methods`, `cors-headers`, `cors-expose`, `cors-credentials`, `cors-max-age` | Which other sites may use the answers, see [Other sites](#sites) | |
| `pleb-gateway.hyperbyte.cloud/sticky-cookie`, `pleb-gateway.hyperbyte.cloud/sticky-max-age` | The name of a cookie that keeps a client with one pod, see [One endpoint for each client](#sites) | |
| `pleb-gateway.hyperbyte.cloud/compress` | Whether to compress text, see [Compression](#sites) | `"false"` |
A port of a Service with `appProtocol: kubernetes.io/h2c` or `appProtocol: grpc` gets HTTP/2 without the annotation. Annotations of other ingresses are ignored. Services of type ExternalName only work with `externalNames=true`, as whoever can create one can then make the gateway connect to anything that it can reach.
### Gateway API
If the cluster has the [Gateway API](https://gateway-api.sigs.k8s.io), from version 1.0 on, `Gateway`, `HTTPRoute`, `GRPCRoute` (from 1.1 on) and `ReferenceGrant` objects are served too, next to Ingresses. It passes the [conformance tests](https://github.com/hyperbyte-cloud/pleb-gateway/blob/main/tests/compliance/gateway-api-v1.7.0.yaml) of version 1.7.0 for the profiles GATEWAY-HTTP and GATEWAY-GRPC.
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
```yaml gateway.yaml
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
Routes can match hosts, paths, methods, headers and query parameters, share requests out by weight, change headers, rewrite, redirect, set time limits and, if your version of the Gateway API has it, [CORS](#sites).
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
| `proxies` | Load balancers and CDNs in front, such as `{10.0.0.0/8}`. See [the client's address](#client-address) | |
| `proxyProtocol` | Whether these speak the PROXY protocol | `false` |
| `loginServices` | Services such as `{auth/authelia}` that Ingresses of every namespace may name as their login service. Those of its own namespace an Ingress always may | |
| `defaultCertificate` | `namespace/name` of a TLS secret, for hosts without a certificate of their own | |
| `accessLog` | One line of JSON for each request | `false` |
| `externalNames` | Whether services of type ExternalName may be used | `false` |
| `drainSeconds` | How long a pod goes on taking connections once it is told to stop | 10 |
| `resources`, `autoscaling`, `podDisruptionBudget`, `tolerations` and more | As usual: see `helm show values` | |
### How it runs
- **Each pod has two containers.** `kube` has the credentials, watches the cluster and writes settings to a folder in memory. `gateway` takes the traffic, has no credentials, and reads the settings again when they change.
- **Traffic doesn't depend on the API.** If the API or `kube` is gone, it goes on with the last settings.
- **Pods are locked down.** They run as a normal user with a read-only file system and no capabilities, and fit the "restricted" pod security standard.
- **Updates drop nothing.** A pod that has to stop says that it is not ready, goes on for ten seconds, and asks clients to go elsewhere.
### If something doesn't work
This says what is wrong with which Ingress. What is wrong with a Gateway or a route is in its status. A mistake in one leaves out only that part.
```sh
kubectl -n pleb-gateway logs deploy/pleb-gateway -c kube
```
A 404 means that no rule fits, and a 503 that the service has no ready endpoints.
@@ Configure
## The settings file | Settings file
The file is TOML if its name ends in `.toml`, or JSON of the same shape if it ends in `.json`. A setting that doesn't exist is an error, and every message names the place, such as `routes[0].rules[1].retry.on`. TOML floats, dates and strings over several lines are not supported.
Addresses are an IP address and a port: `10.0.0.1:80` or `[2001:db8::1]:80`. Endpoints of services can also have names.
## Listeners and certificates | Listeners
```toml
[[listeners]]
name = "secure"
address = "[::]:443"      # "::" takes IPv4 connections too
protocol = "https"        # the default is http

[[certificates]]
hosts = ["example.com", "*.example.com"]
cert = "/etc/pleb-gateway/example.pem"
key = "/etc/pleb-gateway/example.key"
```
The certificate is picked by the host name that the client asks for. The first one is for clients that name no known host. In a certificate's `hosts`, `*.example.com` covers one level: `a.example.com`, but not `b.a.example.com`.
To try it out, make a certificate of your own:
```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -keyout example.key -out example.pem -subj /CN=localhost -addext subjectAltName=DNS:localhost
```
Certificates can be RSA, of 2048 to 4096 bits, or ECDSA P-256. ECDSA is the better choice, as each new connection costs about a sixth of the processor time. With cert-manager, set `privateKey.algorithm: ECDSA`. Clients need TLS 1.3 with AES-128-GCM or ChaCha20-Poly1305, and X25519 or P-256. Current browsers, curl and OpenSSL all have that.
## Services
A service is a group of endpoints that do the same job.
```toml
[services.api]
endpoints = [
  { address = "10.0.0.1:9000", weight = 2 },
  { address = "10.0.0.2:9000" },
]
health = { path = "/healthz" }
```
| Setting | Meaning | Default |
|---|---|---|
| `endpoints` | `address` and `weight`. Weight 0 gets no requests | weight 1 |
| `tls` | Speak HTTPS to the endpoints. `name` is who they have to be, by default the name or address of each endpoint. `ca` is a PEM file with the authorities to trust, by default the system's | plain HTTP |
| `http2` | Speak HTTP/2 to the endpoints, as gRPC needs. With `tls` they have to agree to it, and without they have to expect it | false |
| `health.path` | Path to ask for. Any status from 200 to 399 is good. Without it, taking a connection is enough | |
| `health.interval_ms` | How often to check | 5000 |
| `health.timeout_ms` | How long to wait for an answer | 2000 |
An endpoint can be a name, such as `api.internal:8080`. It stands for all addresses of that name, which are looked up again when they expire, without dropping requests. If a lookup fails, the last addresses stay in use.
**Certificates of backends are always checked**, and there is no setting to skip that. For an authority of your own, set `ca`: `tls = { ca = "/etc/ssl/internal.pem", name = "api.internal" }`. `tls = {}` takes the defaults. Backends need TLS 1.3.
Without `health` there are no checks. With it, three failures in a row take an endpoint out, and two passes bring it back. If all are out, requests get a 503.
Even without checks, an endpoint that refuses three connections in a row is left alone for ten seconds, unless there is no other.
## HTTP/2 and gRPC | HTTP/2, gRPC
Clients get HTTP/2 over HTTPS if they ask for it, as browsers do, and on plain listeners if they start with it. `http2 = false` on a listener turns it off.
To backends it is HTTP/1.1, unless the service says otherwise. gRPC needs that:
```toml
[services.greeter]
endpoints = [{ address = "10.0.0.5:50051" }]
http2 = true
```
In Kubernetes, give the port of the Service `appProtocol: kubernetes.io/h2c`, or the Ingress the annotation `backend-http2`.
All four kinds of gRPC call work, over TLS and without. A call may be silent for as long as `tunnel_idle_ms` says.
A client can have 128 requests in progress on a connection. Those that send floods of resets, headers or control frames are cut off.
## Routes
```toml
[[routes]]
name = "api"
hosts = ["api.example.com"]
listeners = ["secure"]

[[routes.rules]]
matches = [{ path = "/v1", method = "GET" }, { path_exact = "/status" }]
backends = [{ service = "api", weight = 9 }, { service = "api-next", weight = 1 }]
```
| Setting | Meaning | Default |
|---|---|---|
| `name` | For metrics and the log. Every route needs its own | |
| `hosts` | `a.example.com`, `*.example.com`, or `*`. Here `*.example.com` covers every level below | `*` |
| `one_label` | Whether `*` stands for a single label, so that `*.example.com` leaves out `b.a.example.com` | false |
| `listeners` | Names of the listeners that the route is for | all |
| `rules` | What to do with which requests | |
A rule fits if one of its `matches` does. Each can ask for a `path`, which covers everything below it, or a `path_exact`, and for a `method`, `headers` and `query` with exact values. A rule without `matches` fits every request.
**If several rules fit, the most exact one wins:** first an exact host, then the longest wildcard, then `*`. After that an exact path, the longest `path`, a method, more headers, more query parameters, and last the order in the file.
## Changing requests and answers | Changes
```toml
[[routes.rules]]
matches = [{ path = "/old" }]
backends = [{ service = "api" }]
rewrite = { prefix = "/new" }                       # /old/x becomes /new/x
request_headers = { set = { x-from = "gateway" }, remove = ["x-debug"] }
response_headers = { add = { x-served-by = "pleb" } }

[[routes.rules]]
matches = [{ path = "/docs" }]
redirect = { host = "docs.example.com", status = 301 }
```
- `rewrite` takes `host`, and `path` for the whole path or `prefix` for the part that matched. The query stays.
- `redirect` takes `scheme`, `host`, `port`, `path` or `prefix`, and a `status` of 301, 302, 303, 307 or 308. The default is 302.
- `request_headers` and `response_headers` take `set`, `add` and `remove`. They don't apply to answers that the gateway gives by itself.
- The gateway writes some headers itself, such as `Host`, `Content-Length` and `X-Forwarded-For`. Rules can't change those.
## Who may come in | Access
```toml
[[routes.rules]]
matches = [{ path = "/admin" }]
allow = ["192.0.2.0/24", "2001:db8::/32"]
backends = [{ service = "api" }]

[[routes.rules]]
matches = [{ path = "/upload" }]
body_bytes = 10000000
backends = [{ service = "api" }]
```
`allow` lists the addresses and networks that may use a rule, and `deny` those that may not. `deny` wins. Others get a 403.
A rule can also have a `rate`, a `password` and a `login`, which are explained below. All that are set have to agree. They are looked at in this order: `rate`, `allow` and `deny`, `password`, `login`.
`body_bytes` is the largest request body, and larger ones get a 413. There is no limit unless you set one. Bodies are passed on as they come and never held in memory.
### How often a client may ask
```toml
rate = { per_second = 10, burst = 20 }     # or per_minute
```
Each client address may ask that often, and `burst` times more at once. Without `burst` it is the same number again. Past it there is a 429 with `Retry-After`. All addresses of a /64 network of IPv6 count as one client. Several gateways don't share their counts.
### Passwords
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
### Login services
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
### Paths that can be read in two ways
`/x/../admin` and `/%61dmin` are `/admin`, and are treated and passed on as that. Of others, such as `/x/..%2fadmin`, `//admin` or `/admin;x`, it depends on the backend what they are. Where that would make a difference to who may come in, the answer is a 400. Programs that don't tell `/Admin` from `/admin` need a rule for all paths.
## Other sites, cookies and compression | Sites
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
## The address of the client | Client address
Behind a CDN or a load balancer every connection comes from there. Name its addresses, and the gateway finds out who the client is:
```toml
[clients]
proxies = ["10.0.0.0/8", "2001:db8::/32"]
```
The client is then the last address in `X-Forwarded-For` that is none of these. What clients write there themselves makes no difference. The log, `allow` and `deny` go by that address, and backends get it in `X-Forwarded-For` and `X-Real-IP`. `X-Forwarded-Proto` counts as well, so that a client who has HTTPS with the CDN isn't sent there again.
**List only proxies that you trust, and that add the client to `X-Forwarded-For` themselves.** Whoever connects from one of these addresses can claim to be anybody. Whatever else a client says about itself in these headers or in `Forwarded` is dropped.
Load balancers for TCP can use the PROXY protocol, version 1 or 2, instead. Set `proxy_protocol = true` on the listener, next to `proxies`. Every connection then has to start with it, and to come from one of them. The two work together: the load balancer names the CDN, and the CDN names the client.
## Retries and time limits | Retries
```toml
[[routes.rules]]
backends = [{ service = "api" }]
retry = { attempts = 2, on = [502, 503, 504] }
timeouts = { request_ms = 30000, backend_ms = 10000 }
```
There are no retries unless you ask for them. They only happen for GET, HEAD and OPTIONS without a body, and only before anything has gone to the client. A retry goes to another endpoint if there is one.
`request_ms` covers a whole request and `backend_ms` each attempt. Past the limit the client gets a 504, or a cut connection if the answer has begun.
| Under `[timeouts]` | Time for | Default |
|---|---|---|
| `head_ms` | Sending a whole request head, TLS handshake included | 10000 |
| `idle_ms` | The next request on an open connection | 15000 |
| `connect_ms` | A backend to accept a connection. Then the next is tried | 5000 |
| `progress_ms` | Any progress of a body or a backend | 60000 |
| `tunnel_idle_ms` | Anything to come over a WebSocket or a gRPC call | 3600000 |
| `drain_ms` | Going on after `SIGTERM`, while load balancers notice | 0 |
@@ Operate
## Reloading and stopping | Reload and stop
| Send | And it |
|---|---|
| `SIGHUP` | Reads its settings and certificates again |
| `SIGTERM` or `SIGINT` | Stops. Idle connections end within a second, and requests in progress have nine seconds |
**A reload drops no requests.** Each one keeps the settings that it started with, and connections to backends stay open. If something is wrong with the file, or a new address can't be opened, the old settings stay in use and standard error says why.
Nothing is reloaded unless you ask. That goes for renewed certificates too. With `--watch` it also reloads whenever the settings file changes, but it doesn't look at the certificates.
`limits.connections`, which is 10,000 unless set and at most 30,000, and `admin.address` only change with a restart.
## Metrics and logs | Metrics
```toml
[admin]
address = "127.0.0.1:9900"

[log]
access = "json"           # or "off"
```
| Path | What it answers |
|---|---|
| `/metrics` | Metrics for Prometheus: requests, durations, attempts, health, connections, handshakes and reloads |
| `/healthz` | 200 as long as the program runs |
| `/readyz` | 200 while it takes traffic, and 503 once it is stopping |
The numbers may be up to a fifth of a second behind, and longer for a connection that is busy with one long request.
! **Keep the admin address private.** It asks for no password. It is off unless you set it.
The access log goes to standard output, one line for each request. Queries are left out, as they often hold secrets. If nobody reads the log in time, lines are dropped and counted, and requests don't wait.
```json
{"time":"2026-12-28T15:04:05.042Z","client":"10.0.0.9","listener":"web","route":"api","method":"GET","host":"api.example.com","path":"/v1/users","status":200,"received":88,"sent":412,"duration_ms":1.204,"endpoint":"10.0.0.1:9000","attempts":1,"problem":""}
```
@@ Know
## Speed
Next to nginx 1.27.5 and Traefik 3.8.3, all tuned and with the same 12 hardware threads. The bars are requests per second, and longer is better. Each test has a scale of its own.
{{speed}}
### What 10,000 requests a second cost
Full speed is not what most gateways do all day. So this is what each needs for a steady 10,000 requests per second to a REST service: 100 clients with open connections, usual headers and a token. Four out of five requests fetch 1 KB of JSON. The fifth sends 512 bytes and gets 256.
{{cost}}
One vCPU is one hardware thread kept busy all the time. Memory that processes share is counted once.
### What the numbers say
- **HTTPS** is 5 to 30% ahead of nginx, except for 100 KB uploads, where it is 2% behind.
- **Plain HTTP** is within 5% of nginx. nginx is 3 to 4% ahead for small answers with 128 connections or more, and needs 5% less processor time for new connections.
- **HTTP/2** is where nginx is clearly faster: pleb-gateway does 14 to 24% fewer requests with small answers. With 100 KB answers they are level.
- **With 1,000 host names or with access logs on,** nginx does better in a few more tests. That comes from earlier runs without Traefik.
- **Traefik** is ahead in one test, new HTTPS connections, by 3% and with more processor time. In the others pleb-gateway does 1.3 to 3.6 times as many requests.
All of it was measured on 29 December 2026 with pleb-gateway 0.4.0 on an AMD EPYC 7413, in containers on the loopback interface, with one backend. The numbers are medians of five rounds. Access logs were off for all, and metrics on for pleb-gateway only. A real network, other processors, and features that the others have and this has not would all give other numbers. The script and every round are in [bench](https://github.com/hyperbyte-cloud/pleb-gateway/tree/main/bench).
## Standards
| | Mandatory rules | Recommended rules |
|---|---|---|
| pleb-gateway | 40 of 40 | 6 of 7 |
| nginx 1.27.5 | 37 of 40 | 4 of 7 |
These are our own tests of RFC 9110, 9112 and 8446, in `tests/compliance`. pleb-gateway lacks AES-256-GCM. nginx ran with the configuration of the benchmark.
## Limits
- **The cryptography as a whole has had no independent review.** It agrees with OpenSSL on thousands of cases.
- The arithmetic for X25519, P-256, P-384 and RSA is machine code of AWS's [s2n-bignum](https://github.com/awslabs/s2n-bignum). What it computes is formally proven. For most of it there is also a proof that its timing does not depend on secrets. For some parts there is none, among them RSA, and X25519 on ARM64.
- AES-GCM and SHA-256 are AWS's code too. On ARM64, the routines that encrypt and decrypt are from s2n-bignum and proven, for both results and timing. The others are from [AWS-LC](https://github.com/aws/aws-lc), which is widely used, but has no proof that covers this use. x86-64 processors without AVX get our own AES-GCM.
- ChaCha20-Poly1305, the other parts of SHA-2 and everything around them are our own or Pleb's. They are written so that their timing should not depend on secrets, but that has not been proven.
- HTTP/2 has no server push and no `Upgrade: h2c`, and WebSockets need HTTP/1.1, which browsers use for them. Trailers only get through if both sides speak HTTP/2.
- A POST can get a 502 if a backend closes a kept connection just as the request goes out. The gateway can't know whether the backend acted on it, so it doesn't send it again.
- Each thread keeps about 1 MB of memory for reuse.
