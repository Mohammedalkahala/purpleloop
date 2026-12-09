#!/usr/bin/env bash
# Detection #4 simulation: one or more HTTP requests with Basic credentials over plain HTTP.
# Safe by design: the credentials are fixed dummy text, nothing is uploaded or changed, and the
# request is a GET for a path of your choice. It reproduces the network telemetry only.
#
# The request must cross the firewall sensor (source and target in different zones),
# otherwise Suricata never sees it.
#
#   ./simulate.sh <target-private-ip> [count] [path]
#   ./simulate.sh 10.0.0.20            # 1 request  -> expect 100530 x1
#   ./simulate.sh 10.0.0.20 6          # 6 requests -> expect 100530 x6 and 100531 x1
set -euo pipefail
TARGET="${1:?target private IP required}"
COUNT="${2:-1}"
URLPATH="${3:-/}"
if ! [[ "$TARGET" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]]; then
  echo "Refusing: $TARGET is not a private address." >&2; exit 1
fi
for i in $(seq 1 "$COUNT"); do
  code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' \
         -A "curl PLSIM-cleartext-$i" -u 'plsim-user:plsim-not-a-real-password' \
         "http://$TARGET$URLPATH" || true)
  echo "request $i -> HTTP $code"
  sleep 2
done
echo "Done. Nothing to clean up: no state was created."
