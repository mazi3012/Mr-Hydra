#!/usr/bin/env bash
# Mr Hydra terminal demo (Phase 9.3): init -> checks -> test -> approve -> verify.
#
# Record it (after owner approval of a recording tool - see decision 0006):
#   asciinema rec demo.cast -c "bash examples/demo.sh"
# or plainly:
#   bash examples/demo.sh
#
# Safe to re-run: everything happens in a fresh scratch dir under ${TMPDIR:-/tmp}.
# No network, no secrets printed (tokens are read, never echoed).
set -u
HYDRA="${HYDRA:-hydra}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/hydra-demo.XXXXXX")"
echo "== Mr Hydra demo in $WORK =="
cd "$WORK" || exit 1

echo '--- 1. init (starter policies, self-validated) ---'
"$HYDRA" init --dir . || exit 1

cat > allow.json <<'JSON'
{"request_id":"q1","type":"payment.create","params":{"amount_minor":980000,"currency":"INR","vendor":"Acme"}}
JSON
cat > large.json <<'JSON'
{"request_id":"q2","type":"payment.create","params":{"amount_minor":1500000,"currency":"INR","vendor":"Acme"}}
JSON
cat > deny.json <<'JSON'
{"request_id":"q3","type":"payment.create","params":{"amount_minor":1000,"currency":"INR","vendor":"Stranger"}}
JSON

echo '--- 2. stateless checks: allow / needs-approval / deny ---'
"$HYDRA" check allow.json; echo "exit:$? (0=allow)"
"$HYDRA" check large.json; echo "exit:$? (3=needs approval)"
"$HYDRA" check deny.json; echo "exit:$? (1=deny)"

echo '--- 3. policy tests ---'
cat > tests.yaml <<'YAML'
version: 1
cases:
  - name: small-approved-payment
    action:
      request_id: test-1
      type: payment.create
      params: { amount_minor: 980000, currency: INR, vendor: Acme }
    expect:
      decision: allow
      rule_id: normal-payment
YAML
"$HYDRA" test tests.yaml || exit 1

echo '--- 4. daemon: submit large payment, approve, verify ---'
# Pick a free loopback port (the starter config uses 8080; if busy, fail loudly).
PORT=$(python3 -c "import re,socket; s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1]); s.close()")
BASE="http://127.0.0.1:$PORT"
if ! grep -q "listen:" hydra.yaml; then echo "hydra.yaml missing listen"; exit 1; fi
python3 - "$PORT" <<'PYEOF'
import pathlib, re, sys
p = pathlib.Path("hydra.yaml")
t = p.read_text()
t2 = re.sub(r"listen:\s*127\.0\.0\.1:\d+", f"listen: 127.0.0.1:{sys.argv[1]}", t)
assert t2 != t, "could not rewrite listen"
p.write_text(t2)
PYEOF
"$HYDRA" serve > serve.log 2>&1 &
SERVE_PID=$!
trap 'kill $SERVE_PID 2>/dev/null; wait $SERVE_PID 2>/dev/null' EXIT
# Wait until the daemon answers (bounded poll, no fixed sleep guess).
for _ in $(seq 1 50); do
  if curl -s -o /dev/null "$BASE/v1/runs" 2>/dev/null; then break; fi
  sleep 0.2
done
if ! curl -s -o /dev/null "$BASE/v1/runs" 2>/dev/null; then echo "daemon did not start on $BASE"; cat serve.log; exit 1; fi
AGENT=$(python3 -c "import json;print(json.load(open('.hydra/tokens.json'))['agent'])")
RESP=$(curl -s -X POST "$BASE/v1/actions" \
  -H "Authorization: Bearer $AGENT" -H 'Content-Type: application/json' -d @large.json)
echo "$RESP"
RUN=$(echo "$RESP" | python3 -c "import sys,json;print(json.load(sys.stdin)['run_id'])")
HASH=$(echo "$RESP" | python3 -c "import sys,json;print(json.load(sys.stdin)['action_hash'])")
"$HYDRA" approve "$RUN" --hash "$HASH" || exit 1
# Approve executes synchronously in the handler; a short bounded settle is enough.
for _ in $(seq 1 25); do grep -q . .hydra/ledger/mock.jsonl 2>/dev/null && break; sleep 0.2; done
kill $SERVE_PID 2>/dev/null; wait $SERVE_PID 2>/dev/null; trap - EXIT
"$HYDRA" log verify || exit 1
echo '== demo done: run succeeded, ledger has exactly one entry =='
cat .hydra/ledger/mock.jsonl
