# pgfirewall

**PostgreSQL CDC failure isolation.** pgfirewall sits between PostgreSQL and a logical-replication consumer such as Debezium. It durably spools PostgreSQL logical changes before advancing the source slot, then serves a virtual replication slot to the consumer.

```text
PostgreSQL  ->  pgfirewall (durable spool)  ->  virtual slot  ->  Debezium
```

A slow, crashed or offline consumer lags inside pgfirewall instead of pinning WAL on your production database.

[![License: BSL 1.1](https://img.shields.io/badge/license-BSL%201.1-blue)](LICENSE)
![PostgreSQL 16 | 17 | 18](https://img.shields.io/badge/PostgreSQL-16%20%7C%2017%20%7C%2018-336791)
![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8)

Homepage: <https://sagarchive.github.io/pgfirewall/>

---

## Contents

- [The problem](#the-problem)
- [How it works](#how-it-works)
- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Configuration](#configuration)
- [Pointing Debezium at pgfirewall](#pointing-debezium-at-pgfirewall)
- [Operations](#operations)
- [Testing](#testing)
- [Limitations](#limitations)
- [Documentation](#documentation)
- [Security](#security)
- [License](#license)

## The problem

A PostgreSQL logical replication slot keeps WAL until its consumer confirms it. When Debezium or Kafka Connect stops, WAL accumulates on the primary until the disk fills and the database goes down.

The usual mitigations each cost something:

| Mitigation | Cost |
| --- | --- |
| `max_slot_wal_keep_size` | PostgreSQL invalidates the slot. The consumer loses its position and must re-snapshot. |
| Lag alerting | Someone has to respond before the disk fills. |
| Larger disks | Delays the outage; does not prevent it. |

pgfirewall moves the backlog off the primary. PostgreSQL's slot keeps advancing as soon as changes are durable in pgfirewall, regardless of what the consumer is doing.

## How it works

pgfirewall holds the real logical slot on PostgreSQL and exposes a virtual slot, over the PostgreSQL wire protocol, to the consumer. It tracks three positions and never lets them cross:

```text
VirtualConsumerLSN  <=  SourceSafeLSN  <=  DurableLSN
```

| Position | Meaning |
| --- | --- |
| `DurableLSN` | Highest PostgreSQL progress written to the local spool and fsynced. |
| `SourceSafeLSN` | Highest complete transaction past every durability barrier. Only this is acknowledged to PostgreSQL. |
| `VirtualConsumerLSN` | Highest position the downstream consumer has durably acknowledged. |

Acknowledgements happen only at transaction boundaries. When a required recovery mirror is configured, `SourceSafeLSN` does not advance until the data is also durable in the mirror. Details: [docs/durability-model.md](docs/durability-model.md).

## Features

- PostgreSQL 16, 17 and 18 with `pgoutput` protocol v1
- Debezium-compatible wire protocol and slot-control virtualization; ordinary SQL is proxied to the source
- Initial snapshots through PostgreSQL's real exported snapshot
- Crash-safe local spool with fail-closed capacity limits
- Optional required recovery mirror on a filesystem or S3-compatible storage, with empty-node restore
- Virtual slot rewind within retained history
- Source system-identifier pinning, reconnect and failover handling
- TLS and SCRAM-SHA-256 for downstream clients; TLS, SCRAM and MD5 to the source
- Prometheus metrics and an authenticated admin API
- Unsupported pgoutput modes are rejected, never emulated

## Requirements

**Source PostgreSQL**

- PostgreSQL 16, 17 or 18
- `wal_level = logical`
- A free slot in `max_replication_slots` and a free `max_wal_senders` connection
- A role with `REPLICATION` and `LOGIN`, allowed for both replication and normal connections in `pg_hba.conf`
- A publication for the tables you capture (Debezium usually creates or uses one already)

**pgfirewall host**

- Linux or macOS, amd64 or arm64
- Local disk sized for the longest consumer outage you want to absorb (`max_spool_bytes`)
- Go 1.26+ to build from source, or Docker

## Installation

There are no published release binaries yet. Build from source or with Docker.

### From source

```bash
git clone https://github.com/sagarchive/pgfirewall.git
cd pgfirewall
make build              # writes dist/pgfirewall
./dist/pgfirewall selftest
./dist/pgfirewall version
```

### Docker

```bash
docker build -t pgfirewall .
docker run --rm \
  -v /etc/pgfirewall:/etc/pgfirewall:ro \
  -v pgfirewall-data:/var/lib/pgfirewall \
  -p 5432:5432 -p 9090:9090 \
  pgfirewall serve -config /etc/pgfirewall/config.json
```

The image runs as a non-root `pgfirewall` user and has a health check on `/healthz`. Tagged releases will publish multi-arch images to `ghcr.io/sagarchive/pgfirewall`.

### systemd

```bash
make build
sudo ./scripts/install-systemd.sh
sudo $EDITOR /etc/pgfirewall/config.json      # replace every CHANGE_ME
pgfirewall doctor -config /etc/pgfirewall/config.json
sudo systemctl enable --now pgfirewall
```

The script installs the binary, creates a `pgfirewall` system user, an owner-only data directory and the service unit.

## Configuration

Configuration is a JSON file passed with `-config`. Most fields can also be set through `PGFIREWALL_*` environment variables (for example `PGFIREWALL_SOURCE_PASSWORD`), which is the recommended way to supply secrets.

Production example ([examples/pgfirewall.json](examples/pgfirewall.json)):

```json
{
  "listen": "0.0.0.0:5432",
  "admin_listen": "0.0.0.0:9090",
  "data_dir": "/var/lib/pgfirewall",
  "max_spool_bytes": 107374182400,

  "source_addr": "postgres.internal:5432",
  "source_user": "pgfirewall",
  "source_password": "CHANGE_ME",
  "source_database": "app",
  "source_tls_mode": "verify-full",
  "source_tls_ca_file": "/etc/pgfirewall/source-ca.pem",

  "tls_cert_file": "/etc/pgfirewall/server.pem",
  "tls_key_file": "/etc/pgfirewall/server-key.pem",
  "client_users": { "debezium": "CHANGE_ME" },

  "admin_token": "CHANGE_ME",
  "admin_tls_cert_file": "/etc/pgfirewall/admin.pem",
  "admin_tls_key_file": "/etc/pgfirewall/admin-key.pem",

  "mirror_type": "s3",
  "mirror_required": true,
  "mirror_batch_bytes": 8388608,
  "s3_endpoint": "https://s3.example.com",
  "s3_bucket": "pgfirewall-recovery",
  "s3_prefix": "prod/app",
  "s3_region": "us-east-1",
  "s3_access_key": "CHANGE_ME",
  "s3_secret_key": "CHANGE_ME"
}
```

Key settings:

| Field | Purpose |
| --- | --- |
| `listen` | Address Debezium connects to (PostgreSQL protocol). |
| `admin_listen` | Admin API and metrics. |
| `data_dir` | Spool location. Contains row data; keep it owner-only and encrypted if required. |
| `max_spool_bytes` | Spool cap. When full, pgfirewall stops acknowledging the source rather than drop history. |
| `source_addr` | Source PostgreSQL. `source_sql_addr` and `source_replication_addr` override it per connection type. |
| `source_tls_mode` | `disable`, `prefer`, `require` or `verify-full`. Use `verify-full` across untrusted networks. |
| `client_users` | Downstream users and passwords, authenticated with SCRAM-SHA-256. |
| `admin_token` | Bearer token for the admin API. |
| `mirror_type` | `filesystem` or `s3`. Omit for no mirror. |
| `mirror_required` | When `true`, the source is acknowledged only after the mirror has the data. |
| `allow_insecure` | Permits plaintext non-loopback listeners. Test environments only. |

pgfirewall refuses to start with insecure non-loopback listeners unless `allow_insecure` is set.

## Pointing Debezium at pgfirewall

Change one connector setting:

```diff
- database.hostname=production-postgres
+ database.hostname=pgfirewall
```

Keep the slot name, publication, database and `plugin.name=pgoutput` unchanged. If pgfirewall terminates TLS, update the connector's trust store. Details, including snapshots and rewind: [docs/debezium.md](docs/debezium.md).

## Operations

### Commands

| Command | Purpose |
| --- | --- |
| `pgfirewall serve -config FILE` | Run the service. |
| `pgfirewall doctor -config FILE` | Preflight: authentication, PostgreSQL version, `wal_level`, replication privileges, slot capacity, local fsync and the mirror. Run before first start and after credential changes. |
| `pgfirewall restore -config FILE` | Rebuild an empty node from the recovery mirror. |
| `pgfirewall selftest` | Built-in correctness checks. |
| `pgfirewall version` | Print the version. |

### Admin API

| Endpoint | Purpose |
| --- | --- |
| `GET /healthz` | Liveness. |
| `GET /readyz` | Readiness, including upstream connection state. |
| `GET /metrics` | Prometheus metrics. |
| `GET /v1/status` | LSN positions, spool usage and mirror state. |
| `GET /v1/slots` | Virtual slots and their positions. |
| `POST /v1/slots/<slot>/rewind` | Rewind a virtual slot within retained history. |
| `POST /v1/compact` | Reclaim spool space below every consumer's position. |

Rewinding a virtual slot does not rewind Debezium's offset store; reconcile both. See [docs/operations.md](docs/operations.md) and [docs/disaster-recovery.md](docs/disaster-recovery.md).

## Testing

```bash
make verify         # gofmt, unit tests, race detector, go vet, build, selftest
make integration    # PostgreSQL + Kafka + unmodified Debezium in Docker
```

The integration harness runs an unmodified Debezium connector and checks the initial snapshot, consumer-outage isolation, pgfirewall restarts while the consumer is offline, catch-up, and exact row IDs downstream. CI runs it against PostgreSQL 16.15, 17.11 and 18.6. See [docs/testing.md](docs/testing.md).

## Limitations

v0.1 deliberately supports a narrow contract:

- One protected logical stream per pgfirewall instance
- `pgoutput` protocol v1 only; streamed (v2–v4) and two-phase transactions are rejected
- No active-active PostgreSQL, generic CDC destinations or Kafka replacement
- No transformations in the safety path
- No multi-publication shared decoding

See [docs/limitations.md](docs/limitations.md).

## Documentation

| Document | Covers |
| --- | --- |
| [docs/durability-model.md](docs/durability-model.md) | The three LSN positions and every durability barrier |
| [docs/debezium.md](docs/debezium.md) | Connector setup, snapshots and rewind |
| [docs/operations.md](docs/operations.md) | Running, monitoring and capacity |
| [docs/disaster-recovery.md](docs/disaster-recovery.md) | Mirror setup and node restore |
| [docs/testing.md](docs/testing.md) | Test and certification suites |
| [docs/limitations.md](docs/limitations.md) | What v0.1 does not do |
| [CHANGELOG.md](CHANGELOG.md) | Release history |

## Security

The spool holds database row data; treat it like the database itself. Persistent files are created owner-only. Exposed listeners require TLS and SCRAM unless insecure mode is enabled explicitly.

Report vulnerabilities privately to dev.sagarparmar@gmail.com, not in public issues. See [SECURITY.md](SECURITY.md).

## License

pgfirewall is source-available under the [Business Source License 1.1](LICENSE).

| Use | Terms |
| --- | --- |
| Development, testing, evaluation | Free |
| Production, organizations under US $1M annual revenue | Free |
| Production, larger organizations | Commercial license: dev.sagarparmar@gmail.com |

Each version converts to the Apache License 2.0 four years after its release. Version 0.1.0-rc1 converts on 2030-12-02.

Contributions are accepted only if you agree they may be distributed under these license terms, including the commercial license. Open an issue before sending a large change.
