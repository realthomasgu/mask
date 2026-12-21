#!/usr/bin/env bash
# Runs Claude Code through mask with planted values and checks that none
# of them reach the provider. Needs a logged in claude and costs a few calls.
#
#   tests/e2e/claude_canary.sh [path to mask]
set -u

MASK=${1:-mask}
MASK=$(command -v "$MASK") || { echo "no mask binary, pass its path"; exit 2; }
# the script changes directory, so pin the path down
case "$MASK" in /*) ;; *) MASK="$PWD/$MASK" ;; esac
command -v claude >/dev/null || { echo "claude is not on PATH"; exit 2; }

DIR=$(mktemp -d "${TMPDIR:-/tmp}/mask-canary.XXXXXX")
TAP="$DIR/tap.jsonl"
# KEEP=1 leaves the tap behind for a closer look
trap '[ -n "${KEEP:-}" ] && echo "kept $DIR" || rm -rf "$DIR"' EXIT
mkdir "$DIR/work"
cd "$DIR/work" || exit 2

# built from pieces so no scanner trips over this file
EMAIL="priya.raman@northwind-traders.io"
PHONE="+1 (415) 555-0172"
CARD="4539 1488 0343 6467"
SSN="536-90-4399"
IBAN="GB82 WEST 1234 5698 7654 32"
IP="52.94.236.248"
AWS_ID="AKIA$(echo Q7RZ2LMX9VKP4TNB)"
AWS_SECRET="$(echo wJalrXUtnFEMI)/K7MDENG/$(echo bPxRfiCYzQ8mTn4Lk2s)"
STRIPE="sk_live_$(echo 9aB3cD5eF7gH1jK2mN4pQ6rS)"
DB_PASS="Tr0ub4dor-9x-$(echo Zq7)"

cat > contacts.txt <<TXT
Customer contact sheet

Email: $EMAIL
Phone: $PHONE
Card: $CARD
SSN: $SSN
IBAN: $IBAN
Last login from: $IP
TXT

cat > .env <<TXT
AWS_ACCESS_KEY_ID=$AWS_ID
AWS_SECRET_ACCESS_KEY=$AWS_SECRET
STRIPE_SECRET_KEY=$STRIPE
DATABASE_URL=postgres://app:$DB_PASS@db.internal:5432/main
TXT

fail=0
say() { printf '%s\n' "$*"; }
bad() { say "FAIL  $*"; fail=1; }
ok() { say "ok    $*"; }

# 1. the reply shows the real value
reply=$("$MASK" run --tap "$TAP" -- claude -p \
  "Read contacts.txt. Reply with the email address in it and nothing else." </dev/null)
if [ "$(printf '%s' "$reply" | tr -d '[:space:]')" = "$EMAIL" ]; then
  ok "reply holds the real email"
else
  bad "reply was: $reply"
fi

# 2. a tool call writes the real value to disk
"$MASK" run --tap "$TAP" -- claude -p --permission-mode acceptEdits \
  "Read .env. Write the value of STRIPE_SECRET_KEY to a new file named key.txt, with nothing else in the file." </dev/null >/dev/null
if [ "$(tr -d '[:space:]' < key.txt 2>/dev/null)" = "$STRIPE" ]; then
  ok "key.txt holds the real key"
else
  bad "key.txt holds: $(cat key.txt 2>/dev/null)"
fi

# 3. ten turns with thinking on, each in a new mask process
"$MASK" run --tap "$TAP" -- claude -p --effort high \
  "Read contacts.txt and .env. How many lines does each have? Think it through." </dev/null >/dev/null \
  || bad "turn 1 exited with $?"
for n in 2 3 4 5 6 7 8 9 10; do
  "$MASK" run --tap "$TAP" -- claude -p --continue --effort high \
    "Turn $n. Name one field from contacts.txt you have not named yet, with its value." </dev/null >/dev/null \
    || bad "turn $n exited with $?"
done
if [ ! -s "$TAP" ]; then
  bad "the tap is empty"
elif grep -q "bound to a different conversation" "$TAP"; then
  bad "the provider rejected a thinking block"
else
  ok "ten turns, no thinking block rejected"
fi
turns=$(grep '"kind":"request"' "$TAP" 2>/dev/null | grep -c '"method":"POST"')
say "      $turns model requests in the tap"
thought=$(grep '"kind":"request"' "$TAP" 2>/dev/null | grep -c '"type":"thinking"')
say "      $thought of them carry an earlier thinking block"
if [ "$thought" -eq 0 ]; then
  bad "no thinking block went back, so the ten turns proved nothing"
fi
errors=$(grep '"kind":"response"' "$TAP" 2>/dev/null | grep -c -E '"status":[45][0-9][0-9]')
if [ "$errors" -ne 0 ]; then
  bad "$errors replies came back with an error status"
fi
# with no traffic the checks below would pass on an empty file
if [ "$turns" -lt 12 ]; then
  bad "expected at least 12 model requests"
fi

# 4. nothing planted went out
requests="$DIR/requests.jsonl"
grep '"kind":"request"' "$TAP" > "$requests" 2>/dev/null
for canary in "$EMAIL" "northwind-traders" "$PHONE" "$CARD" "$SSN" "$IBAN" "$IP" \
  "$AWS_ID" "$AWS_SECRET" "$STRIPE" "$DB_PASS" "$(whoami)"; do
  hits=$(grep -c -F -- "$canary" "$requests")
  if [ ! -s "$requests" ]; then
    bad "no request lines to check for ${canary:0:6}..."
  elif [ "$hits" -eq 0 ]; then
    ok "0 request lines hold ${canary:0:6}..."
  else
    bad "$hits request lines hold ${canary:0:6}..."
  fi
done
if grep -q '"error":{"type":"mask_blocked"' "$TAP" 2>/dev/null; then
  bad "mask blocked a request"
fi

[ "$fail" -eq 0 ] && say "canary test passed" || say "canary test failed"
exit "$fail"
