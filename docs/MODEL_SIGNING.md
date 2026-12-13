# Model signing (who signs production models, and where)

Ghost IT loads an ONNX model only if two signatures verify:

1. **The Ed25519 model signature** (`<model>.onnx.sig`), checked against `GHOST_MODEL_KEYS_DIR/model_signing.pub`. On the server that is `/etc/ghostit/model-pub`.
2. **The hybrid trust-policy signature** (`<model>.onnx.trust.sig`, Ed25519 + ML-DSA-65), checked against `GHOST_TRUST_DIR`. On the server that is `/etc/ghostit/trust-pub`, and it covers key status, expiry and revocation.

Rules:

- **Production models are trained on real telemetry and signed only on the release machine.** The private keys never leave it: the model key is in `/etc/ghostit/signing`, and the trust keys are sealed.
- **CI never receives a production key.** `.github/workflows/model_pipeline.yml` signs with a throwaway key it generates for that job. It also checks that the production public key *refuses* its model, and it uploads and releases nothing.
- A model trained on synthetic bootstrap data is never signed with a production key.

Key history:

- **13 Dec 2026:** the Ed25519 model key was rotated. The previous key had been given to GitHub Actions as a repository secret, and a manual run on 10 Dec used it. The secret and all workflow runs were deleted.
  - `isolation_forest_v2` was re-signed with the new key.
  - `isolation_forest` (v1, trained on synthetic bootstrap data) was deliberately **not** re-signed, so it is now refused.
  - The trust-policy keys were never in CI and are unchanged.

Open: add a model id, a monotonic version and an expiry to the signed manifest, and refuse versions lower than the highest one accepted (anti-rollback).
