# pleb-gateway

An HTTP gateway and Kubernetes ingress written in [Pleb](https://pleblang.github.io/pleb/). It routes HTTP/1.1, HTTP/2, gRPC and WebSockets to your backends over TLS 1.3 or plain connections. It is one file, with nothing else to install.

**[Documentation](https://pleb-gateway.hyperbyte.cloud/docs.html)** · [Website](https://pleb-gateway.hyperbyte.cloud) · [Releases](https://github.com/hyperbyte-cloud/pleb-gateway/releases)

> **Don't use it with real keys or on the internet yet.** Nobody independent has reviewed the cryptography as a whole. The arithmetic for public keys is AWS's [s2n-bignum](https://github.com/awslabs/s2n-bignum), which is formally proven. AES-GCM and SHA-256 are AWS's too. The rest is new.

## What it does

- **Routing** by host, path, method, header and query, with weights, rewrites and redirects
- **Backends** over HTTP, HTTPS or HTTP/2, with health checks, retries and time limits
- **Access**: addresses, rate limits, passwords and login services
- **Also** CORS, sticky sessions, compression, metrics for Prometheus and an access log
- **Kubernetes**: Ingress and the Gateway API, whose [conformance tests](tests/compliance/gateway-api-v1.7.0.yaml) it passes for HTTP and gRPC
- **Reloads** that drop no requests

## Try it

On Linux, x86-64 or ARM64:

```sh
file=pleb-gateway-linux-$(uname -m).tar.gz
from=https://github.com/hyperbyte-cloud/pleb-gateway/releases/latest/download
curl -fsSLO $from/$file
curl -fsSL $from/SHA256SUMS | grep $file | sha256sum -c -
tar xzf $file && cd pleb-gateway
./pleb-gateway --config example.toml
```

[example.toml](example.toml) takes requests for `http://localhost:8080` and sends them to servers on ports 9001 and 9002.

In Kubernetes:

```sh
helm install pleb-gateway oci://ghcr.io/hyperbyte-cloud/charts/pleb-gateway \
  --namespace pleb-gateway --create-namespace
```

Then give an Ingress `ingressClassName: pleb`, or a Gateway `gatewayClassName: pleb`.

## Configure it

| To set up | Read |
|---|---|
| Kubernetes: annotations, the Gateway API, the chart | [Kubernetes](https://pleb-gateway.hyperbyte.cloud/docs.html#kubernetes) |
| Listeners and certificates | [Listeners](https://pleb-gateway.hyperbyte.cloud/docs.html#listeners) |
| Services, HTTPS to them, health checks | [Services](https://pleb-gateway.hyperbyte.cloud/docs.html#services) |
| Which requests go where | [Routes](https://pleb-gateway.hyperbyte.cloud/docs.html#routes) |
| Who may come in | [Access](https://pleb-gateway.hyperbyte.cloud/docs.html#access) |
| Reloading, metrics and logs | [Operating it](https://pleb-gateway.hyperbyte.cloud/docs.html#reload-and-stop) |

## Speed

Plain HTTP is within 5% of nginx. HTTPS is 5 to 30% ahead of it in most tests, and HTTP/2 with small answers 14 to 24% behind. Traefik is behind in all tests but one. [All numbers, and how they were measured](bench/README.md).

## Source

[ARCHITECTURE.md](ARCHITECTURE.md) shows the way around. The [tests](tests) run the whole program with real clients, in real clusters and under load, on both processors, before every release.

[MIT](LICENSE)
