# Operations

## Preflight

Run `pgfirewall doctor` before first start and after source/authentication changes. It validates SQL and replication authentication, PostgreSQL version, `wal_level=logical`, replication privileges, slot capacity, local fsync, and the configured mirror.

## Alerts

At minimum alert on:

- `pgfirewall_upstream_ready == 0`
- `pgfirewall_mirror_healthy == 0`
- sustained growth in `pgfirewall_relay_log_bytes`
- sustained growth in `pgfirewall_virtual_slot_lag_bytes`
- data directory free space approaching the configured spool ceiling

## Compaction

Compaction is allowed only when protected consumer history is no longer needed. pgfirewall will refuse unsafe compaction. Keep a recovery window appropriate to your incident response requirements.

## Spool pressure

When the spool ceiling is reached, pgfirewall fails the durability barrier and stops advancing PostgreSQL rather than deleting protected history. Increase capacity or restore downstream progress; never work around this by deleting relay files manually.

## Upgrades

Stop accepting configuration changes, verify `/readyz`, stop pgfirewall cleanly, preserve the data directory/recovery mirror, replace the binary/image, and start the new version. Verify source identity, virtual slot position and downstream lag before declaring the upgrade complete.

## High availability

pgfirewall v0.1 runs as a single instance and does not provide warm standby or automatic cross-node failover; that is a deliberate scope decision, not an oversight. Two failure modes are covered:

- **Process crash, data directory intact**: the packaged systemd unit (`packaging/systemd`) sets `Restart=on-failure`, so pgfirewall restarts in place on the same node and resumes from local spool state. No manual action is required.
- **Node/disk loss**: requires a required recovery mirror (`mirror_required=true`). Start a fresh instance with an empty data directory and the same mirror configuration; see [disaster-recovery.md](disaster-recovery.md) for the restore path. This is a manual, operator-driven restore, not automatic failover — plan your RTO accordingly, and rehearse it (see "Required test before production" in that doc).

Without `mirror_required=true`, node/disk loss loses exactly the CDC history pgfirewall exists to protect. There is currently no supported way to run a live standby pgfirewall instance that can take over without an explicit restore.
