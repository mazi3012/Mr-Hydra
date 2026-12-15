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
"$HYDRA" serve > serve.log 2>&1 &
SERVE_PID=$!
trap 'kill $SERVE_PID 2>/dev/null' EXIT
sleep 2
AGENT=$(python3 -c "import json;print(json.load(open('.hydra/tokens.json'))['agent'])")
RESP=$(curl -s -X POST http://127.0.0.1:8080/v1/actions \
  -H "Authorization: Bearer $AGENT" -H 'Content-Type: application/json' -d @large.json)
echo "$RESP"
RUN=$(echo "$RESP" | python3 -c "import sys,json;print(json.load(sys.stdin)['run_id'])")
HASH=$(echo "$RESP" | python3 -c "import sys,json;print(json.load(sys.stdin)['action_hash'])")
"$HYDRA" approve "$RUN" --hash "$HASH" || exit 1
sleep 1
kill $SERVE_PID 2>/dev/null; wait $SERVE_PID 2>/dev/null; trap - EXIT
"$HYDRA" log verify || exit 1
echo '== demo done: run succeeded, ledger has exactly one entry =='
cat .hydra/ledger/mock.jsonl
