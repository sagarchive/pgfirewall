#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
compose="docker compose -f docker-compose.yml"
cleanup(){ $compose down -v --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT INT TERM
cleanup
$compose up -d --build

wait_http(){ url="$1"; shift; i=0; until curl -fsS "$@" "$url" >/dev/null 2>&1; do i=$((i+1)); [ "$i" -lt 90 ] || { echo "timeout: $url"; $compose logs; exit 1; }; sleep 2; done; }
wait_http http://localhost:58091/connectors
wait_http http://localhost:59090/readyz

curl -fsS -X POST -H 'Content-Type: application/json' --data @connector.json http://localhost:58091/connectors >/tmp/pgfirewall-connector.json

i=0
until curl -fsS http://localhost:58091/connectors/pgfirewall-postgres/status | grep -q '"state":"RUNNING"'; do i=$((i+1)); [ "$i" -lt 90 ] || { echo connector-not-running; $compose logs connect pgfirewall postgres; exit 1; }; sleep 2; done

echo "[1/6] initial snapshot + live CDC"
$compose exec -T postgres psql -U postgres -d postgres -v ON_ERROR_STOP=1 -c "INSERT INTO events(payload) SELECT 'live-'||g FROM generate_series(1,100) g" >/dev/null
sleep 2

echo "[2/6] kill downstream Debezium; source slot must keep advancing"
$compose stop connect >/dev/null
before="$($compose exec -T postgres psql -U postgres -d postgres -Atc "SELECT confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name='dbz_firewall'")"
$compose exec -T postgres psql -U postgres -d postgres -v ON_ERROR_STOP=1 -c "INSERT INTO events(payload) SELECT repeat(md5(g::text),20) FROM generate_series(1,20000) g" >/dev/null
i=0
while :; do
  after="$($compose exec -T postgres psql -U postgres -d postgres -Atc "SELECT confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name='dbz_firewall'")"
  [ -n "$after" ] && [ "$after" != "$before" ] && break
  i=$((i+1)); [ "$i" -lt 90 ] || { echo "source slot did not advance while Debezium was offline: $before -> $after"; $compose logs pgfirewall postgres; exit 1; }; sleep 2
done
lag="$($compose exec -T postgres psql -U postgres -d postgres -Atc "SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), confirmed_flush_lsn)::bigint FROM pg_replication_slots WHERE slot_name='dbz_firewall'")"
[ "$lag" -lt 33554432 ] || { echo "source WAL lag unexpectedly high: $lag"; exit 1; }
status="$(curl -fsS -H 'Authorization: Bearer integration-token' http://localhost:59090/v1/status)"
echo "$status" | grep -q 'dbz_firewall' || { echo "virtual slot missing"; exit 1; }

echo "[3/6] restart firewall while consumer remains offline; hidden reader must auto-resume"
$compose restart pgfirewall >/dev/null
wait_http http://localhost:59090/readyz
resume_before="$($compose exec -T postgres psql -U postgres -d postgres -Atc "SELECT confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name='dbz_firewall'")"
$compose exec -T postgres psql -U postgres -d postgres -v ON_ERROR_STOP=1 -c "INSERT INTO events(payload) SELECT 'after-firewall-restart-'||g FROM generate_series(1,1000) g" >/dev/null
sleep 4
resume_after="$($compose exec -T postgres psql -U postgres -d postgres -Atc "SELECT confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name='dbz_firewall'")"
[ "$resume_before" != "$resume_after" ] || { echo "hidden reader did not auto-resume after firewall restart"; $compose logs pgfirewall; exit 1; }

echo "[4/6] bring unchanged Debezium back and require catch-up"
$compose start connect >/dev/null
wait_http http://localhost:58091/connectors
sleep 8
i=0
until curl -fsS http://localhost:58091/connectors/pgfirewall-postgres/status | grep -q '"state":"RUNNING"'; do i=$((i+1)); [ "$i" -lt 60 ] || { $compose logs connect pgfirewall; exit 1; }; sleep 2; done
# Wait until virtual lag returns close to zero. Heartbeats can move the source head,
# so allow a small byte window instead of requiring exact equality.
i=0
while :; do
  lagjson="$(curl -fsS -H 'Authorization: Bearer integration-token' http://localhost:59090/v1/slots)"
  lagv="$(printf '%s' "$lagjson" | sed -n 's/.*"lag_bytes":\([0-9][0-9]*\).*/\1/p')"
  [ -n "$lagv" ] && [ "$lagv" -lt 1048576 ] && break
  i=$((i+1)); [ "$i" -lt 90 ] || { echo "virtual slot did not catch up: $lagjson"; $compose logs connect pgfirewall; exit 1; }; sleep 2
done

echo "[5/6] verify exact downstream data IDs in Kafka"
expected_count="$($compose exec -T postgres psql -U postgres -d postgres -Atc "SELECT count(*) FROM events")"
expected_max_id="$($compose exec -T postgres psql -U postgres -d postgres -Atc "SELECT max(id) FROM events")"
# Drain the concrete table topic from the beginning. Inserts are the only mutations in
# this certification path, so each source row must appear at least once and the set of
# row IDs must exactly equal PostgreSQL. Duplicates are reported but tolerated because
# the connector contract is at-least-once across crashes/restarts.
$compose exec -T kafka /kafka/bin/kafka-console-consumer.sh \
  --bootstrap-server kafka:9092 \
  --topic pgfirewall_test.public.events \
  --from-beginning --timeout-ms 15000 2>/dev/null \
  | python3 ./verify_kafka.py "$expected_count" "$expected_max_id"

echo "[6/6] compact caught-up relay safely"
curl -fsS -X POST -H 'Authorization: Bearer integration-token' http://localhost:59090/v1/compact | grep -q '"compacted":true'

echo "PASS real PostgreSQL + unmodified Debezium blast-radius integration with exact row-set verification"
