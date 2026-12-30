#!/bin/bash
# Runs the conformance tests of the Kubernetes Gateway API in a cluster made by kind: tests/conformance.sh IMAGE REPORT [TEST]
# Needs docker, kind, helm, kubectl and Go.
set -euo pipefail
image=$1 report=$PWD/$2 test=${3:-}
version=v1.7.0
metallb=v0.15.2
cd "$(dirname "$0")/.."
kind create cluster --name conformance --wait 120s
trap 'kubectl -n pleb-gateway logs -l app.kubernetes.io/name=pleb-gateway --all-containers --tail=60 --prefix || true; kind delete cluster --name conformance' EXIT
# Addresses for services, out of the network that the nodes are in.
kubectl apply -f "https://raw.githubusercontent.com/metallb/metallb/$metallb/config/manifests/metallb-native.yaml" >/dev/null
kubectl -n metallb-system rollout status deployment controller --timeout=180s
kubectl -n metallb-system rollout status daemonset speaker --timeout=180s
net=$(docker network inspect kind -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' | tr ' ' '\n' | grep -F . | head -1 | cut -d. -f1,2)
until kubectl apply -f - <<Y
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata: {name: all, namespace: metallb-system}
spec: {addresses: [$net.255.1-$net.255.250]}
---
apiVersion: metallb.io/v1beta1
kind: L2Advertisement
metadata: {name: all, namespace: metallb-system}
Y
do sleep 2; done
kubectl apply --server-side -f "https://github.com/kubernetes-sigs/gateway-api/releases/download/$version/standard-install.yaml" >/dev/null
kubectl wait --for=condition=Established crd/gateways.gateway.networking.k8s.io --timeout=60s
kind load docker-image "$image" --name conformance
helm install pleb-gateway deploy/chart --namespace pleb-gateway --create-namespace --set "image.repository=${image%:*}" --set "image.tag=${image##*:}" --set accessLog=true --wait --timeout 180s
work=$(mktemp -d)
git clone -q --depth 1 --branch "$version" https://github.com/kubernetes-sigs/gateway-api "$work"
version_of_ours=$(sed -n "s/^version: /v/p" deploy/chart/Chart.yaml)
features=$(sed -n '/^func features/,/^}/p' src/kube/gateway_api.pleb | grep -o '"[A-Za-z0-9]*"' | tr -d '"' | grep -vxE 'Gateway|HTTPRoute|GRPCRoute|ReferenceGrant' | paste -sd,)
cd "$work/conformance"
GOTOOLCHAIN=auto go test . -run TestConformance -count=1 -timeout 50m -args --gateway-class=pleb --conformance-profiles=GATEWAY-HTTP,GATEWAY-GRPC \
    --supported-features="Gateway,HTTPRoute,GRPCRoute,ReferenceGrant,$features" --cleanup-base-resources=false --organization=hyperbyte-cloud --project=pleb-gateway \
    --url=https://github.com/hyperbyte-cloud/pleb-gateway --version="$version_of_ours" --contact=https://github.com/hyperbyte-cloud/pleb-gateway/issues \
    --report-output="$report" ${test:+--run-test="$test"}
