# Testing and certification

pgfirewall has two separate validation layers: local engine verification and external PostgreSQL/Debezium certification.

## One-command release check

```bash
./scripts/release-check.sh
```

It performs:

1. `gofmt` cleanliness check
2. `go test ./...`
3. `go test -race ./...`
4. `go vet ./...`
5. static production binary build
6. `pgfirewall selftest`
7. when a Docker daemon is available, the real PostgreSQL + unmodified Debezium integration suite

A missing Docker daemon causes only the external integration stage to be skipped; it is not reported as a pass.

## Real integration certification

Requirements:

- Docker Engine or Docker Desktop
- Docker Compose v2
- `curl`
- Python 3 on the host

Run:

```bash
./integration/run.sh
```

The harness starts PostgreSQL, pgfirewall, Kafka and unmodified Debezium. It then:

1. creates the Debezium connector and completes snapshot/startup;
2. writes live rows;
3. stops Debezium;
4. writes 20,000 rows while Debezium is offline;
5. proves the real PostgreSQL slot continues advancing through pgfirewall;
6. restarts pgfirewall while Debezium remains offline;
7. proves the hidden source reader automatically resumes;
8. writes additional rows;
9. starts the same Debezium connector again;
10. waits for virtual consumer catch-up;
11. drains the concrete Kafka table topic from the beginning;
12. compares the exact set of source row IDs with Kafka;
13. fails on any missing or unexpected source row;
14. safely compacts caught-up relay history.

CI runs this test against PostgreSQL 16.15, 17.11 and 18.6.

## Production acceptance tests

Before protecting a production database, also rehearse these environment-specific failures:

- kill pgfirewall with SIGKILL during sustained source traffic;
- stop the downstream connector for longer than your normal incident window;
- exhaust the configured spool ceiling in a staging environment;
- interrupt the required S3-compatible recovery store;
- destroy the pgfirewall local volume and restore onto an empty node from the recovery mirror;
- fail over/promote the PostgreSQL source endpoint and verify system-identifier continuity;
- confirm alerts fire for upstream unavailable, mirror unhealthy, spool pressure, and virtual-slot lag.

The supported-product claim should be limited to combinations actually passed by the external certification matrix.
