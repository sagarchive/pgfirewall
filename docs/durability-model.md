# Durability model

pgfirewall's safety model separates receipt, source acknowledgement and downstream acknowledgement.

## Watermarks

`DurableLSN` means bytes are durably represented locally. It is not automatically safe to acknowledge to PostgreSQL because the bytes may belong to an incomplete transaction.

`SourceSafeLSN` advances only at a transaction-safe pgoutput COMMIT `end_lsn` after all required durability barriers complete. If a required recovery mirror is configured, remote durability is part of this barrier.

`VirtualConsumerLSN` advances only from downstream standby-status feedback or an explicitly validated virtual slot operation. It cannot advance past `SourceSafeLSN`.

## Crash rule

The persisted source-safe watermark is authoritative after process restart. A later local tail is not assumed source-safe merely because it contains bytes that look like a complete transaction. Unsafe tail data is rolled back and requested again from PostgreSQL.

## Mirror failure

When a required mirror is unavailable, pgfirewall may continue receiving/local-spooling data until normal backpressure applies, but it does not advance `SourceSafeLSN` through unmirrored committed history. PostgreSQL therefore remains the final recovery buffer.

## Consumer outage

A downstream consumer outage advances neither its virtual slot nor garbage-collection floor. Source progress can continue while pgfirewall has capacity and every configured durability barrier succeeds.

## Long-running PostgreSQL transactions

pgfirewall eliminates downstream-consumer-induced retention. It does not eliminate WAL/logical-decoding retention caused by PostgreSQL itself, including long-running transactions or source-side logical decoding constraints.
