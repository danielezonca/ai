# Behavior fixture corpus

This directory is the home for the PoC's versioned behavior fixtures. Only this
README exists today; no fixture runner or behavior suite is claimed yet.

The corpus is data, not a snapshot of a running server. A fixture must be
reviewable, deterministic, and small enough that a behavior change is visible
in the diff.

## Layout

```text
behavior/
  maas-compat/       # MaaS inputs and normalized expected behavior
  product-contract/  # config-seed/REST parity and consumer scenarios
  runtime-parity/    # old-runtime versus new-runtime comparisons
  regressions/       # one minimal fixture per discovered bug
```

Create a subdirectory when its first fixture lands. Do not add empty fixture
files to imply coverage.

## Fixture record

Each fixture records:

- **Provenance:** the source test path, issue, or review finding that motivated
  it. Name the source revision when the behavior comes from another repository.
- **Input:** resource seed and, where relevant, the request or mutation.
- **Expected result:** normalized output. Sort lists by a stable key, ignore
  timestamps, request IDs, generated UUIDs, and secret values, and compare
  error category separately from human-readable text.
- **Intentional differences:** each difference with a reason and owner; never
  leave a difference implicit.
- **Tier:** the test tier that runs it (T0, T1, T2, or T3).

Fixtures must not contain plaintext credentials, API keys, private key
material, or customer data. Store only environment/file reference names and
synthetic values. Live credentialed recordings require explicit authorization
and retain provider, model, and provenance metadata.

## MaaS compatibility sources

Seed the `maas-compat` corpus from the source-backed cases in:

- `maas-api/internal/api_keys/keygen_test.go` and `service_test.go`;
- `maas-api/internal/subscription/selector_test.go`,
  `selector_internal_test.go`, and `model_access_test.go`;
- `maas-api/internal/handlers/models_test.go` and `models_internal_test.go`;
- `maas-controller/pkg/controller/maas/maasauthpolicy_authorino_test.go`;
- `maas-controller/pkg/controller/maas/subscription_ratelimit_id_test.go`.

The MaaS `test/fixtures/` directory is test plumbing, not the behavior oracle.

## Status

No MaaS-compat, product-contract, runtime-parity, or regression fixtures are
committed yet. Add the first fixture with the test that executes it and record
the exact test command with the change.