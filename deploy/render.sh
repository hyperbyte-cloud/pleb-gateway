#!/bin/sh
# Writes deploy/pleb-gateway.yaml, for kubectl apply, from the chart.
set -eu
cd "$(dirname "$0")"
{
    echo "# Made by deploy/render.sh from the chart. kubectl apply -f pleb-gateway.yaml"
    echo "apiVersion: v1"
    echo "kind: Namespace"
    echo "metadata:"
    echo "  name: pleb-gateway"
    echo "  labels: {pod-security.kubernetes.io/enforce: restricted}"
    helm template pleb-gateway chart --namespace pleb-gateway 2>/dev/null | grep -v 'managed-by: Helm\|helm.sh/chart\|^# Source'
} > pleb-gateway.yaml
