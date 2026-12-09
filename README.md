# ECO Media Audit Registry

An append-only Rust audit log for media asset changes and publishing events.
Every event records the actor, time, action, asset, description, SHA-256
fingerprint of the supplied content, previous entry hash, and its own
SHA-256 chain hash. The chain detects edits, deletion, reordering, and broken
links when verified.

## Run

```powershell
cargo run
```

The example records a publication event in memory. For durable history, open a
JSON Lines log with `AuditRegistry::open("media-audit.jsonl")`; each append is
written and flushed before it is added to the in-memory view. Reopening verifies
the complete log before returning a registry.

## Use

Create an `AuditEvent` for `AssetCreated`, `AssetUpdated`, `Published`, or
`PublicationRetracted`, then append it with the original asset bytes. The
returned entry includes the recorded content digest. Use `verify()` to validate
the chain and `payload_matches` to check a candidate artifact against a
recorded sequence.

The hash chain is tamper-evident, not a signature: trusted backups and access
controls are still required to prevent a privileged actor from rewriting the
entire log.

## Validate

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --all-targets
```

See [Architecture](docs/architecture.md) and the [project overview](docs/index.html).
