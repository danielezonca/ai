# Consumer API

The consumer listener exposes authenticated model discovery and buffered Chat
Completions for one gateway instance:

- `GET /v1/models`
- `POST /v1/chat/completions` (non-streaming)

Responses and dynamic inference routing are not served by this listener.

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

## Chat Completions

`POST /v1/chat/completions` accepts an OpenAI-compatible JSON body. The
`model` member must be present exactly once and must be a string; unknown or
unauthorized models fail closed before any upstream connection.

The request is authorized through the same subscription, `AuthPolicy`, owner,
alias, and readiness checks as model listing. The listener then resolves the
model's resource-defined upstream and credential from the same immutable
snapshot. The outbound JSON body keeps every field except `model`, which is
rewritten to the resource's `target_model`.

Only `Content-Type`, `Accept`, `Host`, and the upstream credential are sent to
the provider. Consumer `Authorization`, `x-api-key`, tenant headers, and other
inbound headers are not forwarded. The upstream credential comes from the
model's `credential` reference, falling back to the upstream's reference. Its
header defaults to `Authorization`; `header_prefix` is prepended verbatim, so
set `header_prefix: "Bearer "` for a bearer token. An absent prefix sends the
raw token.

The listener buffers the upstream response and returns its status, body, and
`Content-Type`, with `Cache-Control: no-store`. Known consumer and upstream
secrets echoed in an upstream body are redacted. Transport failures return
`502`; an expired upstream deadline returns `504`.

Streaming is not served. A request with `stream: true` returns `400` without
contacting the upstream; use `stream: false` or omit the field. The request
body is bounded by `body_limits.max_request_bytes`.

Resource upstreams use `insecure_options.allow_private_upstreams` for the
private-address policy. Loopback and other private upstream endpoints are
refused unless that option is enabled, which is appropriate only for an
isolated local deployment.

## Response

A successful model-list response uses the OpenAI list shape:

```json
{
  "object": "list",
  "data": [
    {
      "id": "model-a",
      "object": "model",
      "created": 0,
      "owned_by": "praxis",
      "ready": true
    }
  ]
}
```

`id` is the client-facing `model_id`, not the canonical `namespace/name`
resource identity. `created` is `0` because resource models carry no creation
timestamp, and `owned_by` is the stable fallback `praxis`. `ready` is `true`
because `visible_models()` has already applied subscription and model
readiness filtering; if unready models are ever listed, this field must become
the evaluated per-model value in the same change. The response never includes
upstream endpoints, credential references, target model IDs, key hashes, or
resources from another tenant.

A model is listed only when all of these hold:

1. the authenticated key's subscription contains the model;
2. the subscription and model `AuthPolicy` references grant the key's
   immutable user/group snapshot for that model;
3. the subscription and model are ready.

## Status semantics

| Status | Meaning |
|--------|---------|
| 200 | Model list returned, or the upstream Chat Completions status/body was returned unchanged. |
| 400 | The chat body is malformed, repeats `model`, has a non-string `model`, or requests `stream: true`. |
| 401 | The credential is missing, malformed, unknown, revoked, or expired. |
| 403 | The credential is valid but has no applicable entitlement: the bound subscription cannot be selected, the owner does not match, the subscription/AuthPolicy intersection grants no model, or the model is not ready. |
| 404 | The chat model is unknown, or the route does not exist. |
| 405 | The route exists with another method. `Allow` names the supported method. |
| 413 | The chat request body exceeded `body_limits.max_request_bytes`. |
| 502 | The upstream exchange failed or returned an invalid transport response. |
| 503 | The resource store is unhydrated, unavailable, or its last publication failed; or the selected upstream/credential cannot be resolved. |
| 504 | The upstream did not complete within the listener deadline. |

Errors use the OpenAI error envelope with `message`, `type`, `param`, and
`code`. Responses use `Cache-Control: no-store`.