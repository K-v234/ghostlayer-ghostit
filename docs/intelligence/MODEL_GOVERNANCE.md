# Model governance

States: candidate -> shadow -> approved -> active -> retired (or rejected). Modes: legacy_active (default), shadow_candidate, approved_active, disabled (kill switch).

Before activation, all of these must hold (each fails closed): artifact hash equals manifest; signature valid and signed hash equal; signed `model_version` equals registry version; schema equals runtime schema; version at or above the anti-rollback floor; approval signed by a listed approver over (artifact hash, gate result, version). The floor is written before the pointer moves; if it cannot be written, activation is refused.

Rollback reinstalls the last known-good artifact after re-verifying it, signs it again under a new higher version (the runtime refuses lower signed versions), and switches the pointer. Without a signer it refuses and nothing changes.

Manifest fields: model_name, feature_schema_id, label_schema, training_commit, dependencies, datasets (hashes), sample_counts, evaluation_report_sha256, metrics, thresholds, intended_use, limitations, approval, gate.

Keys: CI uses throwaway keys only. The release signing key lives off the platform VM and differs from the command-signing key. Owner items: approvers.json, release policy, signing key custody.
