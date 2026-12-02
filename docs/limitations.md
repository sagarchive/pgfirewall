# v0.1 limitations

pgfirewall deliberately fails closed outside its certified safety contract.

- One protected logical stream per instance is the recommended v0.1 deployment.
- pgoutput protocol v1 is the compatibility target.
- Streamed transactions and two-phase logical decoding are not certified in v0.1.
- A virtual slot rewind does not rewind an external connector's own offset store.
- pgfirewall prevents downstream-consumer-induced source retention; it cannot remove PostgreSQL retention caused by source-side long-running transactions or decoder requirements.
- Initial snapshotting still depends on PostgreSQL's exported-snapshot lifetime and can temporarily retain source WAL while the snapshot is in progress.
- A required mirror prioritizes correctness over availability: mirror failure intentionally stops source-safe advancement.
- At-least-once downstream systems can replay duplicate transactions after crashes. pgfirewall protects completeness/recoverability; it does not promise end-to-end exactly-once side effects in arbitrary destinations.
