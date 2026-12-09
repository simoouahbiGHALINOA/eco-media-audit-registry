# Architecture

The registry provides an append-only event model for media publishing and asset
provenance. `AuditEvent` holds the event metadata; the content bytes are passed
separately so the registry stores a fingerprint rather than duplicating large
images, video, or source files.

## Entry and chain

Each entry contains a sequence number, event time, actor, action, asset ID,
description, SHA-256 content digest, previous entry hash, and SHA-256 entry
hash. Hash inputs are length-prefixed fields in a fixed order, making the hash
independent of JSON formatting. The first entry links to the `GENESIS` marker.
Verification checks sequence continuity, predecessor links, and every entry
hash.

## Persistence

`AuditRegistry::new` creates an in-memory registry. `AuditRegistry::open(path)`
loads newline-delimited JSON, validates the entire chain before returning, and
creates the file on the first append. Appends write the serialized record,
terminate the line, and call `sync_data` before updating the registry's memory
view. A malformed or tampered log is rejected rather than silently repaired.

## Security boundary

Hash chaining exposes accidental or partial changes but does not authenticate
who wrote an event. A privileged user who can replace the full log can
recompute its hashes. Production deployments should combine immutable or
versioned storage, backups, access controls, and signed checkpoints.
