# Plain Kubernetes recipe

Deploy the standalone AI admin and consumer listeners on plain Kubernetes with
a one-shot init Job and a PVC-backed SQLite resource store. This recipe has no
CRDs, operator, service mesh, streaming route, or `:8080` consumer integration.
It is one tenant, one instance, and one replica.

## Files

| File | Purpose |
| --- | --- |
| `pvc.yaml` | `ReadWriteOnce` volume for the SQLite resource store |
| `secret.yaml` | One-time admin bootstrap token, API-key seed material, and upstream token |
| `configmap.yaml` | Core config (`praxis.yaml`) and resource seed (`resources.yaml`) |
| `job-init.yaml` | One-shot `--init-resources` Job; not an initContainer |
| `deployment.yaml` | Admin `9201`, consumer `9202`, and private metrics `9901` ports |
| `service.yaml` | Cluster-internal consumer and admin Service ports |
| `kustomization.yaml` | Render/validate the complete recipe with `kubectl kustomize` |
| `deploy.sh` | Render kustomize, apply shared resources, wait for the init Job, then roll out serving |

## Before you apply

1. Use an image built with `store-sqlite`. The published `-experimental` tags
   contain `full,openai-all,store-all`; the standard `full` image cannot run
   `--init-resources`. Pin a release or digest for production:

   ```console
   cd examples/kubernetes
   kustomize edit set image \
     ghcr.io/praxis-proxy/ai=ghcr.io/praxis-proxy/ai:0.15.1-experimental
   ```

   For a local build, set `--build-arg
   PRAXIS_AI_FEATURES=full,openai-all,store-sqlite` and point `images[].name`
   at the registry that holds it.
2. Edit `secret.yaml`. Replace the bootstrap token, the complete
   `sk-oai-keya_<secret>` value, and the provider token. Keep the `keya` id
   aligned with `resources.yaml` in the ConfigMap.
3. Edit the ConfigMap upstream host, port, target model, and policy subjects
   for your OpenAI-compatible backend. `allow_private_upstreams: true` permits
   in-cluster ClusterIP upstreams; leave resource writes restricted to trusted
   administrators and keep untrusted networks away from it.
4. Set `storageClassName` if the cluster has no suitable default. The
   Deployment uses `Recreate` because SQLite is single-writer on one
   `ReadWriteOnce` volume.

The init Job must finish before the Deployment starts. Use the script or the
same ordering in your delivery system:

```console
export NAMESPACE=praxis-ai   # optional; otherwise use the current namespace
./deploy.sh
```

Do not use a single `kubectl apply -k .` for the first install. Kustomize has no
ordering dependency between the Job and Deployment, so the serving pod could
hydrate before the store exists. `deploy.sh` renders the kustomization, applies
the shared objects and init Job first, waits for completion, and only then
applies the Deployment. Image overrides and patches therefore reach every
phase.

## Bootstrap and call

Get an admin key through the one-time bootstrap route:

```console
BOOTSTRAP=$(kubectl get secret praxis-ai-bootstrap \
  -o jsonpath='{.data.admin-bootstrap-token}' | base64 -d)
kubectl port-forward deployment/praxis-ai 9201:9201
curl -sS -X POST http://127.0.0.1:9201/admin/v1/bootstrap \
  -H "Authorization: Bearer $BOOTSTRAP" \
  -H 'Content-Type: application/json' \
  -d '{"name":"cluster-admin"}'
```

Store the returned `plaintext` admin key in a secret manager. The bootstrap
credential is then invalid. Use the admin API to add more consumer keys:

```console
curl -sS -X POST http://127.0.0.1:9201/admin/v1/api-keys \
  -H "Authorization: Bearer $ADMIN_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"id":"keyb","username":"alice","groups":["ml"],"subscription":"sub-a"}'
```

The seed also created `keya`; its plaintext is the `key-a` value from the
Secret. Call the consumer Service with either that key or the newly created
one:

```console
CONSUMER_KEY='sk-oai-keya_REPLACEWITHALPHANUMERICSECRET'
kubectl port-forward service/praxis-ai 9202:9202
curl -sS http://127.0.0.1:9202/v1/models \
  -H "Authorization: Bearer $CONSUMER_KEY"
curl -sS http://127.0.0.1:9202/v1/chat/completions \
  -H "Authorization: Bearer $CONSUMER_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"model":"model-a-alias","messages":[{"role":"user","content":"hello"}],"stream":false}'
```

The admin and consumer listeners require non-loopback bind acknowledgements
(`PRAXIS_AI_ADMIN_ALLOW_PUBLIC=1` and
`PRAXIS_AI_CONSUMER_ALLOW_PUBLIC=1`) because they bind `0.0.0.0` in the pod.
Keep both Services cluster-internal and put a TLS/authentication boundary in
front of any external exposure. Neither listener has an anonymous health
route.

## Lifecycle and limits

- The init Job is intentionally retained after completion. Reapplying it does
  not rerun initialization. The initializer rejects a second store bootstrap
  without modifying the PVC. Do not delete and recreate the Job on an
  initialized volume.
- Changing the seed ConfigMap does not change an initialized store. Make
  resource changes through admin REST. Editing core-only config also leaves
  the REST-managed graph untouched. The
  [equivalence test](../../server/tests/config_seed_rest_equivalence.rs)
  exercises both cases.
- The `seed` API-key source and bootstrap token are read only by the init Job.
  The serving Deployment mounts only the provider token from the Secret.
  Rotating provider credentials updates the mounted file; deleting or
  recreating keys uses admin REST.
- Liveness uses core `/healthy`; startup and readiness use the consumer TCP
  listener because the AI listeners have no anonymous HTTP health route. A
  successful probe does not prove resource hydration or upstream health.
- Back up the PVC before upgrades. SQLite supports one writer, so scale this
  recipe to one replica only and keep the `Recreate` strategy.

## Validate the manifests

```console
kubectl kustomize examples/kubernetes > /tmp/praxis-ai-kubernetes.yaml
yq eval '.' /tmp/praxis-ai-kubernetes.yaml > /dev/null
kubectl apply --dry-run=client -f /tmp/praxis-ai-kubernetes.yaml
```

Kustomize rendering and YAML parsing work offline. Client dry-run also checks
Kubernetes object shape, but it needs a reachable cluster or cached OpenAPI
schemas. None of these checks validates image contents, admission policy,
storage provisioning, or runtime connectivity. Use a cluster or an offline
Kubernetes schema validator for that coverage.