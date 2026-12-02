# Disaster recovery

For critical streams, configure `mirror_required=true` with a filesystem or S3-compatible mirror.

## Recovery contract

A committed source position is not acknowledged upstream until the required recovery barrier has completed. The remote recovery manifest includes stream identity, protected-slot state, compaction floor and virtual consumer state. Transaction objects form a checked chain so restoration fails closed on missing or altered middle history.

## Empty-node restore

Restoring is an explicit step. It is **not** performed automatically by `pgfirewall serve`.

On the replacement node, with the same recovery-mirror configuration and an empty data directory:

```bash
pgfirewall restore -config /etc/pgfirewall/config.json   # rebuild local relay state from the mirror
pgfirewall doctor  -config /etc/pgfirewall/config.json   # preflight
pgfirewall serve   -config /etc/pgfirewall/config.json
```

`restore` reports the restored relay size and the manifest's source-safe LSN. Confirm those are non-zero before starting `serve`; a restore that reports an empty relay against a non-empty mirror means the mirror manifest is missing or was overwritten, and serving at that point would resume from a false starting position.

Do not run `serve` against a populated mirror while the local data directory is still empty. `serve` publishes the local recovery manifest to the mirror at startup, so starting empty would overwrite the mirror's manifest with a zeroed one and orphan the retained transaction bundles. pgfirewall refuses to start in that state rather than overwriting it; the fix is to run `restore` first, not to clear the mirror.

## Mirror directory permissions

pgfirewall writes the mirror as the service user and creates directories it owns with mode `0700`. A pre-provisioned mirror volume (Kubernetes `fsGroup` volume, NFS export, bind mount) is frequently owned by a different user; that is supported as long as the service user can write to it. Provision the mirror path so the pgfirewall user has write access, and prefer restricting it to that user. Archive objects are written `0600` regardless of the directory's mode.

## Source identity

pgfirewall persists PostgreSQL's system identifier. A reconnect to a different PostgreSQL cluster is rejected. Timeline changes are permitted because they are expected during legitimate PostgreSQL failover.

## Required test before production

Every production environment should rehearse destroying the local pgfirewall volume, restoring onto an empty node, reconnecting the source and consumer, and verifying downstream checksums.
