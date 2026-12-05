#!/usr/bin/env bash
# Poll the 0.1.1 CI run until it settles; print job conclusions at the end.
TOK=$(grep -m1 'github.com' ~/.git-credentials | sed -E 's#https://[^:]+:([^@]+)@.*#\1#')
API=https://api.github.com/repos/caffeine-mgn/kldap/actions/runs/47506415969
OUT=/tmp/kldap-flaky/ci_watch.log
: > "$OUT"
for i in $(seq 1 120); do
  RESP=$(curl -s -H "Authorization: Bearer $TOK" "$API")
  STATUS=$(printf '%s' "$RESP" | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d.get("status"),d.get("conclusion"))' 2>/dev/null)
  echo "[$i] $STATUS" >> "$OUT"
  case "$STATUS" in
    *" completed "*|*" failure "*|*" success "*|*" cancelled "*) break ;;
  esac
  sleep 30
done
echo "=== final ===" >> "$OUT"
curl -s -H "Authorization: Bearer $TOK" "$API/jobs" | python3 -c '
import sys,json
d=json.load(sys.stdin)
for j in d.get("jobs",[]):
    print(j["name"],"->",j["status"],j.get("conclusion"))
' >> "$OUT" 2>&1
echo "=== central ===" >> "$OUT"
for a in kldap-core kldap-client kldap-server; do
  code=$(curl -s -o /dev/null -w '%{http_code}' "https://repo1.maven.org/maven2/pw/binom/ldap/$a/0.1.1/")
  echo "$a/0.1.1 -> $code" >> "$OUT"
  s01=$(curl -s -o /dev/null -w '%{http_code}' "https://repo1.maven.org/maven2/pw/binom/ldap/$a/")
  echo "$a/ -> $s01" >> "$OUT"
done
echo DONE >> "$OUT"
