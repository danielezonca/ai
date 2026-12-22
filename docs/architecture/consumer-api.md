# Consumer Models API

The consumer listener exposes authenticated model discovery for one gateway
instance. `GET /v1/models` is the only route in this vertical slice. Chat
Completions, Responses, and dynamic inference routing are not served by this
listener yet.

## Listener and wiring

The listener is separate from the core consumer pipeline and from the admin
listener. The built-in core listener remains on `127.0.0.1:8080`; this slice
does not add routes to it.

The consumer listener is enabled when `PRAXIS_AI_RESOURCE_DB` is set. It uses
the same `ResourceService` instance as the admin listener, so a resource
mutation published through the admin API is visible to the next consumer
request.

| Variable | Required | Default | Purpose |
|----------|----------|---------|---------|
| `PRAXIS_AI_RESOURCE_DB` | yes | none | SQLite URL for the independent resource store |
| `PRAXIS_AI_TENANT_ID` | yes | none | Tenant this instance may serve |
| `PRAXIS_AI_INSTANCE_ID` | yes | none | Stable instance identity |
| `PRAXIS_AI_CONSUMER_ADDR` | no | `127.0.0.1:9202` | Consumer listen address, or `off` |
| `PRAXIS_AI_CONSUMER_ALLOW_PUBLIC` | no | unset | Set to `1` to permit a non-loopback bind |
| `PRAXIS_AI_RESOURCE_TABLE_PREFIX` | no | `praxis_ai_resources` | Resource-store table prefix |

The default bind is loopback. A non-loopback bind requires
`PRAXIS_AI_CONSUMER_ALLOW_PUBLIC=1`; place it behind a TLS-terminating
boundary. The listener has no anonymous route.

Initialize the store with a seed, then start the server with the same database
and instance identity:

```console
export PRAXIS_AI_RESOURCE_DB='sqlite:///var/lib/praxis/resources.db?mode=rwc'
export PRAXIS_AI_ADMIN_BOOTSTRAP_TOKEN='change-me-before-initialization'
praxis-ai --init-resources examples/ai-consumer-seed.yaml

export PRAXIS_AI_TENANT_ID='tenant-a'
export PRAXIS_AI_INSTANCE_ID='gateway-a'
export PRAXIS_AI_CONSUMER_ADDR='127.0.0.1:9202'
praxis-ai -c examples/configs/consumer-models.yaml
```

The listener accepts connections before hydration finishes, but returns 503
until the initial resource snapshot is published.

## Authentication

Send the consumer key in either header:

```console
curl -sS http://127.0.0.1:9202/v1/models \
  -H "Authorization: Bearer $PRAXIS_AI_CONSUMER_KEY"
curl -sS http://127.0.0.1:9202/v1/models \
  -H "x-api-key: $PRAXIS_AI_CONSUMER_KEY"
```

The tenant comes from `PRAXIS_AI_TENANT_ID`, never from a request header or
body. A key must be active, unexpired, and bound to a subscription in that
tenant. The key is looked up by its MaaS-compatible verifier; plaintext keys
and key hashes are never returned or logged.

## Response

A successful response uses the OpenAI list shape:

```json
{
  "object": "list",
  "data": [
    {
      "id": "model-a",
      "object": "model",
      "created": 0,
      "owned_by": "praxis"
    }
  ]
}
```

`id` is the client-facing `model_id`, not the canonical `namespace/name`
resource identity. `created` is `0` because resource models carry no creation
timestamp, and `owned_by` is the stable fallback `praxis`. The response never
includes upstream endpoints, credential references, target model IDs, key
hashes, or resources from another tenant.

A model is listed only when all of these hold:

1. the authenticated key's subscription contains the model;
2. the subscription and model `AuthPolicy` references grant the key's
   immutable user/group snapshot for that model;
3. the subscription and model are ready.

## Status semantics

| Status | Meaning |
|--------|---------|
| 200 | The caller is entitled to at least one model. `data` may be empty when readiness filters every entitled model. |
| 401 | The credential is missing, malformed, unknown, revoked, or expired. |
| 403 | The credential is valid but has no applicable entitlement: the bound subscription cannot be selected, the owner does not match, or the subscription/AuthPolicy intersection grants no model. |
| 503 | The resource store is unhydrated, unavailable, or its last publication failed. |

Errors use the OpenAI error envelope with `message`, `type`, `param`, and
`code`. Responses use `Cache-Control: no-store`.