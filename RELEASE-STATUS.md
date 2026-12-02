# pgfirewall 0.1.0-rc1 release status

Generated: 2026-09-11

## Product

pgfirewall is the complete product: a PostgreSQL CDC safety layer that durably decouples source logical-replication progress from downstream consumer progress while preserving a PostgreSQL/Debezium-compatible interface.

## Local release gates executed in this build

The following commands were executed successfully against this exact source tree:

```text
gofmt cleanliness     PASS
go test ./...         PASS
go test -race ./...   PASS
go vet ./...          PASS
CGO_ENABLED=0 build   PASS
pgfirewall selftest   PASS
```

Selftest result:

```text
frames=1200
safe_lsn=0/004D5800
log=4.87MiB
restart/replay=PASS
```

## External certification status

The Docker-based external certification suite is included under `integration/` and CI is configured for PostgreSQL 16.15, 17.11 and 18.6 with an unmodified Debezium connector.

It was NOT executed in the artifact-generation sandbox because this environment does not have an available Docker daemon. The one-command checker reports this as SKIP, never PASS.

On a Docker-capable machine run:

```bash
./scripts/release-check.sh
```

or directly:

```bash
./integration/run.sh
```

The integration test fails if the downstream Kafka row-ID set differs from the PostgreSQL source after consumer outage and pgfirewall restart.

## Release classification

Implementation: complete for the documented v0.1 contract.
Local engine verification: passed.
External PostgreSQL/Debezium certification: packaged but still must be executed on a Docker-capable host/CI before removing the RC label for production use.
