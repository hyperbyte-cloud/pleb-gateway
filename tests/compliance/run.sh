#!/bin/bash
# Runs the compliance tests against nginx and pleb-gateway, in containers without a network. Needs Docker, an image
# with Python and its cryptography package in IMG, and what bench/run.sh needs, in the folder W.
#
#   W=/path IMG=image tests/compliance/run.sh [server ...]
set -u
here="$(cd "$(dirname "$0")" && pwd)"
: "${W:?folder with pleb-gateway, default.pem and default.key.pem}" "${IMG:?image with Python and cryptography}"
[ $# -gt 0 ] || set -- nginx pleb-gateway
status=0
clean() { docker rm -f pc-net pc-srv >/dev/null 2>&1; }
trap clean EXIT
clean
cat > "$W/compliance.toml" <<'EOF'
listeners = [
  { name = "web", address = "127.0.0.1:28080" },
  { name = "secure", address = "127.0.0.1:28443", protocol = "https" },
]
certificates = [{ cert = "default.pem", key = "default.key.pem" }]
routes = [{ name = "all", rules = [{ backends = [{ service = "backend" }] }] }]
[services.backend]
endpoints = [{ address = "127.0.0.1:19001" }]
EOF
docker run -d --name pc-net --network none "$IMG" sleep 3600 >/dev/null
for name; do
    case $name in
    nginx) docker run -d --name pc-srv --cpus 4 --network container:pc-net -v "$W:/w:ro" -w /w -v "$here/../../bench/nginx.conf:/nginx.conf:ro" nginx:1.27 nginx -c /nginx.conf -g 'daemon off;' >/dev/null ;;
    *) docker run -d --name pc-srv --cpus 4 --network container:pc-net -v "$W:/w:ro" -w /w debian:bookworm-slim "./$name" --config compliance.toml >/dev/null ;;
    esac
    sleep 1.5
    echo "== $name"
    docker run --rm --network container:pc-net -v "$here:/t:ro" -e PYTHONDONTWRITEBYTECODE=1 "$IMG" timeout 200 \
        python3 /t/run.py --http 127.0.0.1:28080 --https 127.0.0.1:28443 --backend 127.0.0.1:19001 || [ "$name" = nginx ] || status=1
    [ "$(docker inspect -f '{{.State.Running}}' pc-srv)" = true ] || { echo "$name died"; docker logs --tail 5 pc-srv; status=1; }
    docker rm -f pc-srv >/dev/null
done
exit $status
