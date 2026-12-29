#!/bin/bash
# HTTP/2 next to nginx and Traefik, with h2load, in containers without a network. Beside this script: bench (go build),
# pleb-gateway, default.pem and default.key.pem. ROUNDS, SECS, SERVERS and CASES can be set. A case is size,connections,streams.
# Every result goes to results-h2.jsonl as well.
set -u
cd "$(dirname "$0")"
: "${ROUNDS:=3}" "${SECS:=5}" "${SERVERS:=nginx pleb-gateway}" "${SERVER_CPUS:=0-11}" "${LOAD_CPUS:=12-23,36-47}"
: "${CASES:=11,32,1 11,128,1 11,128,10 1024,128,10 102400,32,4}"
IMG=debian:bookworm-slim
X="--cpu-shares 256 --ulimit nofile=60000:60000 -v $PWD:/w:ro -w /w"
docker image inspect h2load:local >/dev/null 2>&1 || printf 'FROM %s\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends nghttp2-client >/dev/null\n' $IMG | docker build -q -t h2load:local - >/dev/null
clean() { docker rm -f pb-net pb-srv >/dev/null 2>&1; }
trap clean EXIT
clean
cat > pleb-gateway.toml <<EOF
listeners = [{ name = "web", address = "127.0.0.1:28080" }, { name = "secure", address = "127.0.0.1:28443", protocol = "https" }]
certificates = [{ cert = "default.pem", key = "default.key.pem" }]
[services.backend]
endpoints = [{ address = "127.0.0.1:19001" }]
[limits]
connections = 20000
[log]
access = "off"
[[routes]]
name = "all"
[[routes.rules]]
backends = [{ service = "backend" }]
EOF
sed 's/^  server {/  server {\n    http2 on;\n    http2_max_concurrent_streams 128;/' nginx.conf > nginx-run.conf
# shellcheck disable=SC2086
docker run -d --name pb-net --network none --cpuset-cpus "$LOAD_CPUS" $X $IMG ./bench backend 127.0.0.1:19001 >/dev/null
ticks() { cat /proc/"$1"/task/*/children 2>/dev/null | tr ' ' '\n' | cat - <(echo "$1") | while read -r p; do [ -n "$p" ] && awk '{print $14 + $15}' "/proc/$p/stat" 2>/dev/null; done | awk '{s += $1} END {print s}'; }
out_file=results-h2.jsonl
: > "$out_file"
printf '%-6s %-14s %6s %5s %4s %12s %14s %8s\n' round server size conns str requests/s "per CPU-s" failed
for round in $(seq "$ROUNDS"); do
    for name in $SERVERS; do
        what="$IMG ./$name --config pleb-gateway.toml"
        [ "$name" = nginx ] && what="nginx:1.27 nginx -c /w/nginx-run.conf -g 'daemon off;'"
        [ "$name" = traefik ] && what="traefik:v3.8.3 traefik --configFile=/w/traefik.yml"
        eval docker run -d --name pb-srv --network container:pb-net --cpuset-cpus "$SERVER_CPUS" $X $what >/dev/null
        sleep 1.5
        pid=$(docker inspect -f '{{.State.Pid}}' pb-srv)
        for c in $CASES; do
            IFS=, read -r size conns streams <<< "$c"
            a=$(ticks "$pid")
            out=$(docker run --rm --network container:pb-net --cpuset-cpus "$LOAD_CPUS" $X h2load:local h2load -t 12 -c "$conns" -m "$streams" -D "$SECS" --warm-up-time 1 "https://127.0.0.1:28443/$size" 2>&1)
            b=$(ticks "$pid")
            rps=$(echo "$out" | sed -n 's/^finished in .*s, \([0-9.]*\) req.*/\1/p')
            bad=$(echo "$out" | sed -n 's/^requests:.* \([0-9]*\) failed, \([0-9]*\) errored.*/\1+\2/p')
            awk -v r="$round" -v n="$name" -v s="$size" -v c="$conns" -v m="$streams" -v q="${rps:-0}" -v t=$((b - a)) -v d="$SECS" -v f="$bad" \
                'BEGIN {printf "%-6s %-14s %6s %5s %4s %12.0f %14.0f %8s\n", r, n, s, c, m, q, q * (d + 1) / (t / 100 + 0.001), f}'
            awk -v n="$name" -v s="$size" -v c="$conns" -v m="$streams" -v q="${rps:-0}" -v t=$((b - a)) -v d="$SECS" -v f="$bad" \
                'BEGIN {split(f, e, "+"); printf "{\"Name\":\"%s\",\"Test\":\"h2 keep/%s x%s m%s\",\"RPS\":%.1f,\"PerCPU\":%.1f,\"Errors\":%d}\n", n, s, c, m, q, q * (d + 1) / (t / 100 + 0.001), e[1] + e[2]}' >> "$out_file"
        done
        docker rm -f pb-srv >/dev/null
    done
done
