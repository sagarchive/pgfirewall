#!/usr/bin/env sh
set -eu
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
: "${PGFIREWALL_BINARY:=./dist/pgfirewall}"
install -d -m 0750 /etc/pgfirewall
install -d -o pgfirewall -g pgfirewall -m 0700 /var/lib/pgfirewall 2>/dev/null || {
  getent group pgfirewall >/dev/null 2>&1 || addgroup --system pgfirewall
  id pgfirewall >/dev/null 2>&1 || adduser --system --ingroup pgfirewall --home /var/lib/pgfirewall --no-create-home pgfirewall
  install -d -o pgfirewall -g pgfirewall -m 0700 /var/lib/pgfirewall
}
install -m 0755 "$PGFIREWALL_BINARY" /usr/local/bin/pgfirewall
install -m 0644 packaging/systemd/pgfirewall.service /etc/systemd/system/pgfirewall.service
if [ ! -f /etc/pgfirewall/config.json ]; then
  install -m 0600 examples/pgfirewall.json /etc/pgfirewall/config.json
  echo "created /etc/pgfirewall/config.json; replace CHANGE_ME values before starting"
fi
systemctl daemon-reload
echo "run: pgfirewall doctor -config /etc/pgfirewall/config.json"
echo "then: systemctl enable --now pgfirewall"
