#!/usr/bin/env bash
# version: 1
# path: k8s/stop.sh
# project: AyFondation/AyBomVulnScan
#
# Tear down AyBomVulnScan from the active kubectl context. Wrapper around the
# denied `kubectl delete` (per .claude/settings.json). The service is stateless
# (no PVCs), so deleting the whole base — namespace included — leaves nothing
# behind and is fully reversible via run.sh.
#
# Usage:
#   k8s/stop.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

case "${1:-}" in
    "") ;;
    -h|--help) echo "Usage: $(basename "$0")"; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; exit 2 ;;
esac

CONTEXT="$(kubectl config current-context 2>/dev/null || true)"
if [ -z "${CONTEXT}" ]; then
    echo "ERROR: no active kubectl context." >&2
    exit 1
fi
echo "==> kubectl context: ${CONTEXT}"

echo "==> Deleting k8s/base"
kubectl delete -k "${SCRIPT_DIR}/base" --ignore-not-found=true

echo "==> stop OK"
