# WinIR package schemas

The schemas in this directory define the v1 machine-readable protocol.

- analysis-report.schema.json describes immutable-package offline analysis outputs and their fact/inference/unknown separation.
- analysis-rule-pack.schema.json describes bounded, non-executable offline analysis rules.

- package.schema.json describes the immutable descriptor inside the ZIP.
- checkpoint.schema.json describes the configuration-bound, atomic stage checkpoint used for rollback and resume.
- artifact-sets.schema.json describes snapshot identity and logical multi-file consistency.
- capability-matrix.schema.json describes host support and feature probes.
- collector-contracts.schema.json describes the common Plan/Collect/Result/Coverage lifecycle.
- candidate-policy.schema.json describes the versioned, explainable candidate-selection policy.
- sensitive-data-policy.schema.json describes signed user/application/data-class/time scoping for privacy-sensitive acquisition.
- event-profile.schema.json describes versioned high-value event queries for each collection profile.
- event-query-coverage.schema.json describes every configured event query, its bounded attempts, and its conservative terminal state.
- coverage.schema.json describes source-level acquisition coverage and objective aggregation before packaging.
- final-receipt.schema.json describes the authoritative external status written after ZIP validation.
- protocol-compatibility.schema.json validates the machine-readable compatibility declaration.
- protocol-compatibility-v1.json is the exact compatibility declaration required in every v1 package.
- release-provenance.schema.json describes deterministic release source identity, builder identity, and payload hashes.

The separation is intentional. A file inside an archive cannot truthfully claim that the archive containing it has already been validated. The external receipt binds the verified ZIP hash to the final outcome.

The verifier supports exactly the protocol versions declared in `protocol-compatibility-v1.json`; malformed, legacy, and future major/minor versions are rejected rather than guessed. Breaking changes require a protocol major-version change. Additive compatible fields require a minor-version change and must remain optional where the schema allows extension. Migration and deprecation rules are documented in [COMPATIBILITY.md](COMPATIBILITY.md).

The independent verifier treats the schemas installed beside its authenticated module as the trusted interpretation contract. It validates JSON types, constants, enumerations, required/additional properties, numeric/string/array bounds, date-times, uniqueness, and local `$ref` targets before cross-document reconciliation. Every schema copy embedded in an evidence ZIP must also be byte-identical to that trusted local copy. A package cannot replace its embedded schema, recompute its own catalog and receipt, and thereby redefine validation.
