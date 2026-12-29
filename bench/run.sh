#!/bin/bash
# Compares pleb-gateway with nginx and Traefik on one machine, in containers without a network. Needs Docker, and beside this
# script: bench (go build), pleb-gateway, default.pem and default.key.pem.
#
#   run.sh                       everything, 3 rounds, about 25 minutes
#   ROUNDS=1 TESTS="..." run.sh  some of it. A test is scheme:kind:connections
#   FLAVOR=routes run.sh         with 1,000 hosts, of which the last gets the requests
#   FLAVOR=log run.sh            with an access log of the same fields for both, written to /dev/null
#   FLAVOR=api run.sh            what each server needs for 10,000 requests a second to a REST service
#   SERVERS="nginx pleb-gateway"      which servers, of nginx, traefik and pleb-gateway. The last is compared with the others.
#                                A build called x runs with x.toml, if there is one
#
# The servers get SERVER_CPUS; the load generator and the backend share LOAD_CPUS.
set -u
cd "$(dirname "$0")"
: "${ROUNDS:=3}" "${SECS:=5}" "${SERVERS:=nginx pleb-gateway}" "${SERVER_CPUS:=0-11}" "${LOAD_CPUS:=12-23,36-47}"
: "${FLAVOR:=plain}"
[ $FLAVOR = api ] && : "${TESTS:=http:api/10000:100 https:api/10000:100}"
: "${TESTS:=http:keep/11:1 http:keep/11:32 http:keep/11:128 http:keep/11:1000 http:keep/1024:128 http:keep/102400:32 http:post/1024:128 http:post/102400:32 http:new/11:32 https:keep/11:1 https:keep/11:32 https:keep/11:128 https:keep/11:1000 https:keep/1024:128 https:keep/102400:32 https:post/1024:128 https:post/102400:32 https:new/11:32}"
IMG=debian:bookworm-slim
X="--cpu-shares 256 --ulimit nofile=60000:60000 -v $PWD:/w:ro -w /w"
clean() { docker rm -f pb-net pb-srv >/dev/null 2>&1; }
trap clean EXIT
clean
cat > pleb-gateway.toml <<EOF
listeners = [
  { name = "web", address = "127.0.0.1:28080" },
  { name = "secure", address = "127.0.0.1:28443", protocol = "https" },
]
certificates = [{ cert = "default.pem", key = "default.key.pem" }]
[services.backend]
endpoints = [{ address = "127.0.0.1:19001" }]
[limits]
connections = 20000
[log]
access = "$([ $FLAVOR = log ] && echo json || echo off)"
EOF
cp nginx.conf nginx-run.conf
hosts=""
if [ $FLAVOR = routes ]; then
    hosts=$(seq 999)
    for i in $hosts; do printf 'server { listen 127.0.0.1:28080; listen 127.0.0.1:28443 ssl; ssl_certificate /w/default.pem; ssl_certificate_key /w/default.key.pem; server_name h%s.example.com; return 404; }\n' "$i"; done > hosts.conf
    sed -i 's/^  server {/  server_names_hash_max_size 8192; include \/w\/hosts.conf;\n  server { server_name localhost;/' nginx-run.conf
fi
if [ $FLAVOR = log ]; then
    sed -i "s|^  access_log off;|  log_format json escape=json '{\"time\":\"\$time_iso8601\",\"client\":\"\$remote_addr\",\"listener\":\"\$server_port\",\"route\":\"\$server_name\",\"method\":\"\$request_method\",\"host\":\"\$http_host\",\"path\":\"\$uri\",\"status\":\$status,\"received\":\$request_length,\"sent\":\$bytes_sent,\"duration_ms\":\$request_time,\"endpoint\":\"\$upstream_addr\",\"attempts\":\"\$upstream_status\",\"problem\":\"\"}';\n  access_log /dev/null json buffer=32k flush=1s;|" nginx-run.conf
fi
{
    for i in $hosts; do printf '[[routes]]\nname = "h%s"\nhosts = ["h%s.example.com"]\n[[routes.rules]]\n' "$i" "$i"; done
    printf '[[routes]]\nname = "all"\nhosts = ["%s"]\n[[routes.rules]]\nbackends = [{ service = "backend" }]\n' "$([ -n "$hosts" ] && echo localhost || echo '*')"
} >> pleb-gateway.toml
# shellcheck disable=SC2086
docker run -d --name pb-net --network none --cpuset-cpus "$LOAD_CPUS" $X $IMG ./bench backend 127.0.0.1:19001 >/dev/null
out=results.jsonl
: > "$out"
for round in $(seq "$ROUNDS"); do
    for name in $SERVERS; do
        case $name in
        nginx) what="nginx:1.27 nginx -c /w/nginx-run.conf -g 'daemon off;'" ;;
        traefik) what="traefik:v3.8.3 traefik --configFile=/w/traefik.yml" ;;
        *)
            conf=pleb-gateway.toml
            for own in "$name.toml" "$name.json"; do [ -f "$own" ] && conf=$own; done
            what="$IMG sh -c 'exec ./$name --config $conf > /dev/null'"
            ;;
        esac
        # shellcheck disable=SC2086
        eval docker run -d --name pb-srv --network container:pb-net --cpuset-cpus "$SERVER_CPUS" $X $what >/dev/null
        sleep 1.5
        pid=$(docker inspect -f '{{.State.Pid}}' pb-srv)
        for t in $TESTS; do
            IFS=: read -r scheme kind conns <<< "$t"
            port=28080
            [ "$scheme" = https ] && port=28443
            # shellcheck disable=SC2086
            docker run --rm --network container:pb-net --pid host --cap-add SYS_PTRACE --cpuset-cpus "$LOAD_CPUS" $X $IMG \
                ./bench load "$name" "$scheme://127.0.0.1:$port" "$pid" "$conns" "$kind" "$SECS" >> "$out" ||
                { echo "$name failed at $t in round $round" >&2; docker logs --tail 5 pb-srv >&2; }
        done
        docker rm -f pb-srv >/dev/null
    done
done
docker run --rm -i $IMG true
[ $FLAVOR = api ] && { docker run --rm -i $X $IMG ./bench cost < "$out"; exit; }
# The last server against each of the others.
mine=${SERVERS##* }
for other in $SERVERS; do
    [ "$other" = "$mine" ] && continue
    # shellcheck disable=SC2086
    docker run --rm -i $X $IMG ./bench judge "$mine" "$other" < "$out"
done
