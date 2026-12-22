# Standalone admin API

The AI admin listener manages the independent resource store for one gateway
instance. It is separate from the consumer listener and from the core admin
API. Consumer `GET /v1/models` and buffered
`POST /v1/chat/completions` are served by the
[consumer listener](consumer-api.md); Responses and dynamic routing are not
part of either surface yet.

## Security boundary

- Every route requires an admin credential. The bootstrap route is the only
  exception: it requires the one-time bootstrap credential and can create only
  the first admin key.
- Admin keys use the `padmin-{key_id}_{secret}` format. Consumer `sk-oai-`
  keys are not accepted, and admin keys are not accepted by consumer routes.
- Only domain-separated SHA-256 verifiers are stored. Plaintext admin and
  consumer keys are returned once at creation and are never stored or logged.
- Admin keys are bound to the configured tenant and instance. A request cannot
  select another tenant with a header or body field.
- The default listener is `127.0.0.1:9201`. A non-loopback bind requires
  `PRAXIS_AI_ADMIN_ALLOW_PUBLIC=1`; use it only behind a TLS-terminating
  boundary. Network location is not authorization.
- The listener has no anonymous health or fallback route. All responses use
  `Cache-Control: no-store` and JSON error envelopes.

## Configuration

The admin listener is enabled when `PRAXIS_AI_RESOURCE_DB` is set:

| Variable | Required | Default | Purpose |
|----------|----------|---------|---------|
| `PRAXIS_AI_RESOURCE_DB` | yes | none | SQLite URL for the independent resource store |
| `PRAXIS_AI_TENANT_ID` | yes | none | Tenant this instance may serve |
| `PRAXIS_AI_INSTANCE_ID` | yes | none | Stable instance identity |
| `PRAXIS_AI_ADMIN_ADDR` | no | `127.0.0.1:9201` | Admin listen address, or `off` |
| `PRAXIS_AI_ADMIN_ALLOW_PUBLIC` | no | unset | Set to `1` to permit a non-loopback bind |
| `PRAXIS_AI_RESOURCE_TABLE_PREFIX` | no | `praxis_ai_resources` | Resource-store table prefix |
| `PRAXIS_AI_ADMIN_BOOTSTRAP_TOKEN` | init only | none | One-time bootstrap credential |

The bootstrap credential can instead be mounted as a file and passed to the
one-shot initializer with `--admin-bootstrap-file`. The serving process never
imports the seed or bootstrap credential.

The [plain Kubernetes recipe](../../examples/kubernetes/README.md) mounts the
seed and bootstrap material into a one-shot init Job, then starts the serving
Deployment against the same PVC.

## Config-seed and REST equivalence

The config seed and admin REST surface manage the same resource contract. The
[equivalence test](../../server/tests/config_seed_rest_equivalence.rs) exports
the tenant-visible collections through admin REST and compares two distinct
instances. It deliberately ignores:

- serving instance identity, bootstrap admin state, instance metadata, and
  audit records;
- store revisions and per-resource optimistic revisions;
- API-key `created_at` and `last_used_at` timestamps;
- API-key source/verifier material, plaintext keys, and other secret values.

Changing a seed after initialization does not rewrite the store. The only
import path, `--init-resources`, rejects an already initialized store, and the
serving process has no seed argument. Editing core-only configuration leaves
the REST-managed resource graph unchanged.

## Initialize

```console
export PRAXIS_AI_RESOURCE_DB='sqlite:///var/lib/praxis/resources.db?mode=rwc'
export PRAXIS_AI_ADMIN_BOOTSTRAP_TOKEN='change-me-before-initialization'

praxis-ai --init-resources examples/ai-admin-seed.yaml
```

The initializer writes the resource graph, instance metadata, and admin state
in one transaction. It rejects a second initialization without changing the
store. The bootstrap credential is hashed with a domain-separated SHA-256
construction; the plaintext is not persisted.

Start serving with the same resource database and the instance identity:

```console
export PRAXIS_AI_TENANT_ID='tenant-a'
export PRAXIS_AI_INSTANCE_ID='gateway-a'
export PRAXIS_AI_ADMIN_ADDR='127.0.0.1:9201'
praxis-ai -c /etc/praxis/praxis.yaml
```

The admin listener may accept connections before hydration finishes. All
mutations return 503 until the initial resource snapshot is published.

## Bootstrap the first admin key

```console
curl -sS -X POST http://127.0.0.1:9201/admin/v1/bootstrap \
  -H "Authorization: Bearer $PRAXIS_AI_ADMIN_BOOTSTRAP_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"initial-admin"}'
```

The response contains `plaintext` once. Store it in a secret manager. The
bootstrap credential becomes invalid immediately; repeating the call fails.
The first admin key receives all scopes. Keys created through
`/admin/v1/admin-keys` may carry an optional RFC 3339 `expires_at`; expired
keys are rejected with 401.

| Scope | Allows |
|-------|--------|
| `resources:read` | Read upstreams, credentials, policies, models, subscriptions, and API-key metadata |
| `resources:write` | Create, update, revoke, and delete resources |
| `audit:read` | Read audit events |
| `admin:keys` | Create, list, and revoke admin keys |

`GET /admin/v1/bootstrap` reports status. It accepts the unconsumed bootstrap
credential or an admin key with `admin:keys`.

## Routes

| Resource | Routes |
|----------|--------|
| Bootstrap | `GET/POST /admin/v1/bootstrap` |
| Admin keys | `GET/POST /admin/v1/admin-keys`<br>`POST /admin/v1/admin-keys/{id}/revoke`<br>`DELETE /admin/v1/admin-keys/{id}` |
| Upstreams | `GET/POST /admin/v1/upstreams`<br>`GET/PUT/DELETE /admin/v1/upstreams/{namespace}/{name}` |
| Upstream credentials | `GET/POST /admin/v1/upstream-credentials`<br>`GET/PUT/DELETE /admin/v1/upstream-credentials/{namespace}/{name}` |
| Auth policies | `GET/POST /admin/v1/auth-policies`<br>`GET/PUT/DELETE /admin/v1/auth-policies/{namespace}/{name}` |
| Models | `GET/POST /admin/v1/models`<br>`GET/PUT/DELETE /admin/v1/models/{namespace}/{name}` |
| Subscriptions | `GET/POST /admin/v1/subscriptions`<br>`GET/PUT/DELETE /admin/v1/subscriptions/{namespace}/{name}` |
| API keys | `GET/POST /admin/v1/api-keys`<br>`GET /admin/v1/api-keys/{id}`<br>`POST /admin/v1/api-keys/{id}/revoke`<br>`DELETE /admin/v1/api-keys/{id}`<br>`POST /admin/v1/api-keys/validate` |
| Audit | `GET /admin/v1/audit` |

List routes accept `limit` (1–200, default 50) and an opaque `cursor`.
Responses contain `items` and `next_cursor`. Audit additionally accepts exact
`actor`, `action`, and `target` filters.

### Revisions

Every successful response carries the current `revision`. Send it as
`If-Match: "<revision>"` on update, delete, and revoke operations. Creates may
send `If-Match` to make the create conditional. A missing required revision
returns 428; a stale revision returns 409 and writes nothing.

Resource documents also carry their own `revision`. Audit records share the
store revision, so always use the most recent revision returned by a read or
mutation.

### API keys

API-key creation accepts the same fields as the seed contract. The response
contains `plaintext` in the form `sk-oai-{key_id}_{secret}` once. The stored
resource contains only the MaaS-compatible verifier:

```text
lowercase_hex(SHA-256(key_id + "\x00" + secret))
```

`POST /admin/v1/api-keys/validate` accepts `{"key":"sk-oai-..."}` and returns
`valid`, a non-secret reason, and public metadata. Validation never persists or
returns the submitted plaintext.

Upstream credential values remain env/file references. The API does not accept
a plaintext `value` member for an upstream credential.

## Errors

```json
{
  "error": {
    "code": "revision_conflict",
    "message": "resource revision conflict: expected 4, current 5",
    "request_id": "req-..."
  }
}
```

| Status | Meaning |
|--------|---------|
| 400 | Malformed JSON, invalid resource, dangling reference, tenant mismatch, or invalid pagination |
| 401 | Missing, malformed, unknown, revoked, or consumed credential |
| 403 | Authenticated key lacks the route scope |
| 404 | Resource or route not found |
| 409 | Duplicate identity or optimistic revision conflict |
| 413 | Request body exceeds 64 KiB |
| 428 | Required `If-Match` revision missing |
| 503 | Store unavailable, hydration incomplete, or committed revision not yet published |

Errors never include request bodies, credential values, key hashes, or
plaintext keys.

## Audit and recovery

Every allowed mutation writes an audit event with actor, action, target,
revision, result, request id, and timestamp. Authentication, scope, and
validation denials write `result: "deny"` events on a best-effort basis. Audit
events are stored in the independent resource store.

After a post-boot snapshot publication failure, consumer publication fails
closed. Authenticated admin mutations use the recovery store and the same
revision-fenced publication path, so an operator can repair the committed
resource graph without restarting or restoring a backup. Recovery mutations
remain unavailable before the first successful hydration.