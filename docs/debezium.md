# Debezium deployment

## Supported v0.1 profile

- PostgreSQL 16-18
- Debezium PostgreSQL connector using `pgoutput`
- pgoutput protocol v1 semantics
- one protected stream per pgfirewall instance

Keep the existing slot and publication configuration. Point Debezium's PostgreSQL endpoint at pgfirewall. pgfirewall proxies ordinary SQL to the source while virtualizing the replication-slot control-plane state that must reflect the downstream consumer rather than the hidden source reader.

## Initial snapshots

For a new slot, pgfirewall creates the real PostgreSQL logical slot and returns PostgreSQL's real consistent point/exported snapshot token to Debezium. The source replication session that owns the exported snapshot remains alive while Debezium imports the snapshot through its SQL connection. Streaming starts after snapshot handoff.

## Rewind

Rewinding the pgfirewall virtual slot does not automatically rewind Debezium's own offset store. Recovery to an older position must reconcile both sides. Treat rewind as an operator recovery primitive, not automatic exactly-once rollback.

## Unsupported modes

pgfirewall rejects pgoutput combinations it cannot preserve safely. Do not force unsupported streamed transactions or two-phase decoding through the v0.1 safety path.
