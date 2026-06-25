#!/usr/bin/env bash
# version: 1
# path: k8s/run.sh
# project: AyFondation/AyBomVulnScan
#
# Deploy AyBomVulnScan to the active kubectl context. Manifests live in
# k8s/base/ (one file per object) and are applied together via kustomize.
# Wrapper around the denied `kubectl apply` (per .claude/settings.json):
# explicit, auditable entry point.
#
# Usage (from anywhere):
#   k8s/run.sh            # apply all manifests
#   k8s/run.sh --wait     # also wait for the Deployment to become Available
#
# Verify the target cluster BEFORE running:
#   kubectl config current-context

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NS="aybomvulnscan"

WAIT=0
case "${1:-}" in
    --wait) WAIT=1 ;;
    "") ;;
    -h|--help) echo "Usage: $(basename "$0") [--wait]"; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
esac

CONTEXT="$(kubectl config current-context 2>/dev/null || true)"
if [ -z "${CONTEXT}" ]; then
    echo "ERROR: no active kubectl context. Run \`kubectl config use-context <name>\` first." >&2
    exit 1
fi
echo "==> kubectl context: ${CONTEXT}"

echo "==> Applying k8s/base"
kubectl apply -k "${SCRIPT_DIR}/base"

if [ "${WAIT}" -eq 1 ]; then
    echo "==> Waiting for deployment/aybomvulnscan to become Available (5 min cap)"
    kubectl wait --for=condition=Available -n "${NS}" \
        deployment/aybomvulnscan --timeout=5m
fi

echo "==> run OK"
