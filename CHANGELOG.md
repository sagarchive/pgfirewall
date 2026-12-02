# Changelog

## 0.1.0-rc1 - 2026-09-11

- Transaction-safe source acknowledgements using pgoutput COMMIT end LSN.
- Crash-safe persisted source-safe watermark.
- Virtual PostgreSQL replication slots and Debezium control-plane virtualization.
- PostgreSQL snapshot-lease bridge.
- Local durable spool with capacity fail-closed behavior.
- Optional required filesystem/S3-compatible recovery mirror and empty-node restoration.
- PostgreSQL system-identifier pinning and reconnect/failover support.
- TLS/SCRAM security for exposed listeners and authenticated administration API.
- Prometheus metrics, readiness, slot inspection, rewind and safe compaction.
- PostgreSQL 16/17/18 + Debezium external certification harness.
