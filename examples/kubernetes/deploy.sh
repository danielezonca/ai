#!/usr/bin/env bash
# Apply the plain-Kubernetes recipe in dependency order. The one-shot init Job
# must complete before the serving Deployment starts or restarts.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KUBECTL=(kubectl)
if [[ -n "${NAMESPACE:-}" ]]; then
  k() {
    "${KUBECTL[@]}" --namespace "$NAMESPACE" "$@"
  }
else
  k() {
    "${KUBECTL[@]}" "$@"
  }
fi

if grep -q 'REPLACE_WITH' "$ROOT/secret.yaml"; then
  echo "edit secret.yaml and replace every placeholder before deploying" >&2
  exit 2
fi

rendered="$(mktemp -d)"
trap 'rm -rf "$rendered"' EXIT
kustomize_out="$rendered/all.yaml"
shared="$rendered/shared.yaml"
init_job="$rendered/job.yaml"
serving="$rendered/deployment.yaml"
: > "$shared"
: > "$init_job"
: > "$serving"

# Render through kustomize so image/tag overrides and patches apply to every
# phase, then split only by top-level kind for the required Job-before-serving
# ordering. Splitting avoids applying all resources concurrently.
"${KUBECTL[@]}" kustomize "$ROOT" > "$kustomize_out"
awk -v shared="$shared" -v job="$init_job" -v serving="$serving" '
function flush(    target) {
  if (doc == "") {
    return
  }
  if (doc ~ /(^|\n)kind:[[:space:]]*Job([[:space:]]|\n|$)/) {
    target = job
  } else if (doc ~ /(^|\n)kind:[[:space:]]*Deployment([[:space:]]|\n|$)/) {
    target = serving
  } else {
    target = shared
  }
  printf "---\n%s", doc >> target
  doc = ""
}
/^---[[:space:]]*$/ {
  flush()
  next
}
{
  doc = doc $0 "\n"
}
END {
  flush()
}
' "$kustomize_out"

k apply -f "$shared"

# Reapplying a completed Job does not run it again. Do not delete and recreate
# it on an initialized PVC: the initializer intentionally refuses a second run.
if k get job/praxis-ai-init >/dev/null 2>&1; then
  echo "using existing init Job praxis-ai-init"
else
  k apply -f "$init_job"
fi
k wait --for=condition=complete --timeout="${INIT_TIMEOUT:-180s}" job/praxis-ai-init

k apply -f "$serving"
k rollout status deployment/praxis-ai --timeout="${ROLLOUT_TIMEOUT:-180s}"

echo "praxis-ai is ready; port-forward the admin port 9201 to bootstrap an admin key"