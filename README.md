# pgfirewall

**PostgreSQL CDC failure isolation.** pgfirewall sits between PostgreSQL and a logical-replication consumer such as Debezium. It durably spools PostgreSQL logical changes before advancing the source slot, then exposes a virtual PostgreSQL replication slot to the downstream consumer.

The result is a separate durability boundary:

```text
PostgreSQL -> pgfirewall durable spool -> virtual slot -> Debezium
```

A slow, crashed, or offline downstream consumer can lag in pgfirewall without directly pinning consumer-induced WAL retention on the production PostgreSQL source.

## v0.1 contract

pgfirewall v0.1 intentionally supports a narrow, correctness-first surface:

- PostgreSQL 16, 17 and 18
- `pgoutput` protocol v1
- one protected logical stream per pgfirewall instance
- Debezium-compatible PostgreSQL wire protocol and slot-control virtualization
- transaction-boundary source acknowledgements
- local crash-safe spool
- optional required filesystem or S3-compatible recovery mirror
- TLS and SCRAM-SHA-256 for downstream clients
- PostgreSQL TLS/SCRAM/MD5 authentication upstream
- initial snapshot bridge using PostgreSQL's real exported snapshot
- virtual slot rewind within retained history
- Prometheus metrics and authenticated administration API
- fail-closed behavior for unsupported pgoutput modes

It does **not** silently emulate streamed transactions, two-phase logical decoding, or arbitrary pgoutput protocol versions. Unsupported modes are rejected deliberately.

## Core safety invariant

pgfirewall tracks three independent positions:

```text
VirtualConsumerLSN <= SourceSafeLSN <= DurableLSN
```

- **DurableLSN**: highest PostgreSQL progress represented in the local durable spool.
- **SourceSafeLSN**: highest complete transaction that has passed every configured durability barrier and may be acknowledged to PostgreSQL.
- **VirtualConsumerLSN**: highest position durably acknowledged by the downstream consumer.

When a required recovery mirror is enabled, `SourceSafeLSN` cannot advance until the corresponding committed data and recovery manifest are durable remotely.

## Build and local verification

```bash
go test ./...
go test -race ./...
go vet ./...
CGO_ENABLED=0 go build -o pgfirewall ./cmd/pgfirewall
./pgfirewall selftest
```

Or:

```bash
make verify
```

## Configuration

A production configuration should use TLS and SCRAM on exposed listeners. pgfirewall rejects insecure non-loopback listeners unless `allow_insecure` is explicitly enabled.

Example:

```json
{
  "listen": "0.0.0.0:5432",
  "admin_listen": "0.0.0.0:9090",
  "data_dir": "/var/lib/pgfirewall",
  "max_spool_bytes": 107374182400,
  "source_addr": "postgres.internal:5432",
  "source_user": "pgfirewall",
  "source_password": "REPLACE_ME",
  "source_database": "app",
  "source_tls_mode": "verify-full",
  "source_tls_ca_file": "/etc/pgfirewall/source-ca.pem",
  "tls_cert_file": "/etc/pgfirewall/server.pem",
  "tls_key_file": "/etc/pgfirewall/server-key.pem",
  "client_users": {"debezium": "REPLACE_ME"},
  "admin_token": "REPLACE_ME",
  "admin_tls_cert_file": "/etc/pgfirewall/admin.pem",
  "admin_tls_key_file": "/etc/pgfirewall/admin-key.pem",
  "mirror_type": "s3",
  "mirror_required": true,
  "mirror_batch_bytes": 8388608,
  "s3_endpoint": "https://s3.example.com",
  "s3_bucket": "pgfirewall-recovery",
  "s3_prefix": "prod/app",
  "s3_region": "us-east-1",
  "s3_access_key": "REPLACE_ME",
  "s3_secret_key": "REPLACE_ME"
}
```

Run preflight before serving:

```bash
pgfirewall doctor -config /etc/pgfirewall/config.json
pgfirewall serve -config /etc/pgfirewall/config.json
```

## Debezium migration

The intended migration is deliberately small:

```diff
- database.hostname=production-postgres
+ database.hostname=pgfirewall
```

Keep the logical slot name, publication name, database and pgoutput configuration unchanged. If pgfirewall terminates TLS, update the connector's certificate trust configuration as needed.

See [docs/debezium.md](docs/debezium.md).

## Recovery mirror

For critical production streams, configure a required recovery mirror. pgfirewall will stop advancing PostgreSQL if the mirror cannot durably accept committed history; it never drops protected CDC history merely to keep the source slot moving.

See [docs/disaster-recovery.md](docs/disaster-recovery.md).

## Operations

Endpoints:

- `GET /healthz`
- `GET /readyz`
- `GET /metrics`
- `GET /v1/status`
- `GET /v1/slots`
- `POST /v1/slots/<slot>/rewind`
- `POST /v1/compact`

See [docs/operations.md](docs/operations.md) and [docs/durability-model.md](docs/durability-model.md).

Testing and certification: [docs/testing.md](docs/testing.md).

## Certification

The repository contains an external certification harness using an **unmodified Debezium connector**. It verifies initial snapshot, downstream outage isolation, pgfirewall restart while the consumer is offline, catch-up, and exact downstream row IDs.

```bash
./integration/run.sh
```

CI runs the integration against PostgreSQL 16.15, 17.11 and 18.6.

## Security

The spool contains database row data and is treated as database material. Persistent files are owner-only; remote client and admin listeners require explicit security configuration unless insecure mode is intentionally enabled for test environments.

See [SECURITY.md](SECURITY.md).

## Non-goals for v0.1

- active-active PostgreSQL
- generic CDC destinations
- Kafka replacement
- transformations as part of the safety path
- multi-publication shared decoding
- transparent pgoutput v2-v4 streamed/two-phase transactions

Those are intentionally outside the first production contract.

## Repository layout

The ZIP/repository is the complete product, not only the proxy binary:

- `cmd/pgfirewall/` — product executable and lifecycle
- `internal/` — durability, PostgreSQL protocol, authentication, archive/recovery, admin and CDC internals
- `integration/` — real PostgreSQL + Kafka + unmodified Debezium certification
- `docs/` — deployment, durability, DR, operations, testing and limitations
- `examples/` — production-oriented configuration
- `packaging/` — service packaging
- `scripts/` — installation and release verification
- `.github/workflows/` — integration, security and release automation
- `dist/pgfirewall` — locally built Linux amd64 binary in this package

`RELEASE-STATUS.md` records which validation gates were executed for this exact package.

## License

pgfirewall is source-available under the [Business Source License 1.1](LICENSE).

- **Free:** all non-production use, and production use by organizations with under US $1M in annual revenue.
- **Commercial license required:** production use by larger organizations. Contact dev.sagarparmar@gmail.com.
- **Becomes open source:** each version converts to Apache-2.0 on its Change Date (four years after release).
