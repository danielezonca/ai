#!/usr/bin/env bash
# Apply the plain-Kubernetes recipe in dependency order. The one-shot init Job
# must complete before the serving Deployment starts or restarts.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KUBECTL=(kubectl)
namespace=()
if [[ -n "${NAMESPACE:-}" ]]; then
  namespace=(--namespace "$NAMESPACE")
fi

k() {
  "${KUBECTL[@]}" "${namespace[@]}" "$@"
}

if grep -q 'REPLACE_WITH' "$ROOT/secret.yaml"; then
  echo "edit secret.yaml and replace every placeholder before deploying" >&2
  exit 2
fi

k apply -f "$ROOT/pvc.yaml" -f "$ROOT/secret.yaml" -f "$ROOT/configmap.yaml"

# Reapplying a completed Job does not run it again. Do not delete and recreate
# it on an initialized PVC: the initializer intentionally refuses a second run.
if k get job/praxis-ai-init >/dev/null 2>&1; then
  echo "using existing init Job praxis-ai-init"
else
  k apply -f "$ROOT/job-init.yaml"
fi
k wait --for=condition=complete --timeout="${INIT_TIMEOUT:-180s}" job/praxis-ai-init

k apply -f "$ROOT/deployment.yaml" -f "$ROOT/service.yaml"
k rollout status deployment/praxis-ai --timeout="${ROLLOUT_TIMEOUT:-180s}"

echo "praxis-ai is ready; port-forward the admin port 9201 to bootstrap an admin key"