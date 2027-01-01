# How it is built

This is a way into the source for whoever reads it for the first time. Every file begins with what it is for, and every function that isn't plain from its name says what it does.

## Folders

```
src/
  main.pleb    start, reload and stop
  proxy/       one client connection from start to end
  backends/    connections to endpoints, health checks, looking up names
  rules/       what a rule can do: routes, rewrites, CORS, limits, passwords, compression
  settings/    reading the settings file and checking it
  kube/        turning a cluster's Ingresses and Gateways into settings
  http/        HTTP/1, HTTP/2 and its packed headers
  tls/         the TLS 1.3 server and client, certificates and keys
  observe/     metrics, the access log and the admin address
  base/        addresses, sockets, text and TOML
  tools/       two small programs for the tests
tests/         tests of the whole program; cases has them by topic
deploy/        the Helm chart and the image
bench/         the comparison with nginx and Traefik
site/          the website
```

Unit tests are next to what they test, as `x_test.pleb`.

No two folders need each other. From the bottom up: `base`, `tls`, `http`, `rules`, `settings`, `backends`, `observe`, `proxy`. `kube` stands next to `backends`: it only makes settings, and the rest doesn't know about it. A folder uses only those below it.

## The way of a request

1. `main.pleb` opens the listeners on every thread, and starts a task for each connection.
2. `proxy/proxy.pleb`, `serve`: goes from one request to the next. `next_head` waits for the head of a request, and `client.pleb` decrypts what comes on the way.
3. `answer_request`, in the same file, finds the rule with `rules/route.pleb` and sees to what a rule can ask for before anything goes to a backend: CORS, who may come in (`access.pleb`), the largest body, redirects.
4. `proxy/delivery.pleb`: `send_by_rule` writes the head for the backend and picks a service. `send_to_service` goes through its endpoints, and tries another one if that is allowed. `try_endpoint` does it once.
5. `backends/upstream.pleb` says in which order to try the endpoints, and has a connection for each: one that was kept, or a new one. `wire.pleb` hides whether that is plain, encrypted or HTTP/2.
6. `proxy/upload.pleb` carries the body there, and `download.pleb` the answer back. WebSockets go to `tunnel.pleb`.
7. `proxy/record.pleb` counts the request and writes its line for the log.

Answers that the gateway gives by itself come from `proxy/refusal.pleb`, and what the log calls their reasons is in `problems.pleb`.

With **HTTP/2** a connection goes to `proxy/streams.pleb`. Every stream gets a task and a `Client` of its own, and then takes the same way from step 3 on. `http/h2.pleb` turns its headers into the text of an HTTP/1.1 head, so that nothing after it needs to know the difference.

## Things to know

- **Threads share almost nothing.** There is one for each processor, and each has its own listeners, connections to backends, counts and page of the log. A connection stays on its thread, in a task: waiting costs no thread. What a thread's connections share is `Shared` in `proxy/state.pleb`.
- **Settings are never changed, only replaced.** A reload makes a new `Version` (`proxy/state.pleb`). A request keeps the version that it began with. If the new settings have a mistake, there is no new version.
- **In Kubernetes there are two programs**, both from this source. `pleb-gateway kube` watches the cluster and writes a settings file. `pleb-gateway serve --watch` reads it, and is the only one that takes traffic. So every setting is checked in one place, whoever wrote it.
- **The TLS server never touches a socket.** `tls/tls13.pleb` gets bytes and returns bytes, which is also how it is tested. Pleb's own `std/crypto/tls` came out of an early version of it, but a gateway needs more: RSA certificates, AES-128-GCM, P-256, HTTP/2, and the client's side for backends. ChaCha20, AES and the hashes come from `std/crypto`. Under its public-key functions is machine code of AWS's [s2n-bignum](https://github.com/awslabs/s2n-bignum).
- **Positions instead of copies.** `http1::Head` has the places of names and values in the buffer that a head was read from, and not their text.
