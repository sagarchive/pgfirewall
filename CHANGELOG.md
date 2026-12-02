# Changelog

## Unreleased

- Fix: a reconnecting consumer now resumes at the start of a transaction, as PostgreSQL does. Previously, when Debezium had confirmed a position inside a transaction, replay could start at that transaction's COMMIT and Debezium failed with `this.transactionId is null`.
- Fix: overlapping source transactions no longer stop the upstream reader. A transaction's BEGIN and row frames may carry positions below an earlier commit; only commit boundaries must now increase.
- Build with Go 1.27 (minimum Go 1.26). Go 1.23 is out of support and its standard library has known TLS and X.509 vulnerabilities.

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
