#!/usr/bin/env bash
# brokr integration lab. Needs Docker, OpenSSL and Python 3; runs in GitHub Actions (CI job `lab`).
#
#   BROKR=target/release/brokr lab/run.sh
#
# 1. throwaway PKI and random passwords      4. scan every broker with the same flags
# 2. bring up five brokers                   5. lint the lab configs
# 3. users, ACLs and retained seed messages  6. compare finding ids with lab/golden/*.json
set -euo pipefail

LAB="$(cd "$(dirname "$0")" && pwd)"
BROKR="$(realpath "${BROKR:-target/release/brokr}")"
OUT="$LAB/out"
rm -rf "$OUT"
mkdir -p "$OUT/mosquitto-bad" "$OUT/mosquitto-hardened" "$OUT/emqx-hardened"
chmod 777 "$OUT/mosquitto-bad" "$OUT/mosquitto-hardened"
export BROKR_CONFIG_DIR="$OUT/.brokr"

pw() { openssl rand -hex 12; }
export LAB_PW_ALICE="$(pw)" LAB_PW_BOB="$(pw)" LAB_PW_SEEDER="$(pw)" LAB_PW_ADMIN="$(pw)"
export LAB_EMQX_COOKIE="$(pw)$(pw)" LAB_EMQX_DASHBOARD="$(pw)"

echo "::group::certificates and credentials"
bash "$LAB/gen-certs.sh" "$LAB/certs"
docker run --rm --user 1883:1883 -v "$OUT/mosquitto-bad:/work" eclipse-mosquitto:2.0.15 \
  sh -c "mosquitto_passwd -b -c /work/passwd alice '$LAB_PW_ALICE' && mosquitto_passwd -b /work/passwd bob '$LAB_PW_BOB'"
docker run --rm --user 1883:1883 -v "$OUT/mosquitto-hardened:/work" eclipse-mosquitto:2.0.23 \
  mosquitto_ctrl dynsec init /work/dynamic-security.json admin "$LAB_PW_ADMIN"
printf 'user_id,password,is_superuser\nalice,%s,false\nbob,%s,false\nseeder,%s,false\n' \
  "$LAB_PW_ALICE" "$LAB_PW_BOB" "$LAB_PW_SEEDER" > "$OUT/emqx-hardened/lab-users.csv"
chmod 644 "$OUT/emqx-hardened/lab-users.csv"
echo "::endgroup::"

echo "::group::start brokers"
docker compose -f "$LAB/docker-compose.yml" up -d --quiet-pull
wait_port() {
  for _ in $(seq 1 120); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; then return 0; fi
    sleep 1
  done
  echo "::error::port $1 did not open"
  return 1
}
fail_logs() {
  # GitHub keeps 10 annotations per type and step: report only containers that are not running.
  docker compose -f "$LAB/docker-compose.yml" ps -a || true
  for s in mosquitto-bad mosquitto-hardened emqx-bad emqx-hardened hivemq; do
    id="$(docker compose -f "$LAB/docker-compose.yml" ps -aq "$s")"
    state="$(docker inspect -f '{{.State.Status}} exit={{.State.ExitCode}}' "$id" 2>/dev/null || echo missing)"
    case "$state" in running*) continue ;; esac
    echo "::error title=$s::container $state"
    docker logs --tail 60 "$id" 2>&1 | grep -viE "chown|read-only file system" | tail -8 |
      while IFS= read -r l; do echo "::error title=$s log::$l"; done
  done
}
trap 'fail_logs' ERR
for p in 11883 18883 28883 31883 38883 48883 51883; do wait_port "$p"; done
sleep 5 # let EMQX finish loading authn/authz after its listeners open
echo "::endgroup::"

echo "::group::users, ACLs and retained messages"
ctl() {
  docker compose -f "$LAB/docker-compose.yml" exec -T mosquitto-hardened \
    mosquitto_ctrl -h 127.0.0.1 -p 1883 -u admin -P "$LAB_PW_ADMIN" dynsec "$@" >/dev/null
}
for u in alice bob; do
  ctl createRole "device-$u"
  ctl addRoleACL "device-$u" publishClientSend "devices/$u/#" allow
  ctl addRoleACL "device-$u" subscribePattern "devices/$u/#" allow
  ctl addRoleACL "device-$u" subscribeLiteral "config/$u" allow
done
ctl createRole seeder
ctl addRoleACL seeder publishClientSend "config/#" allow
ctl addRoleACL seeder publishClientSend "site/#" allow
ctl createClient alice -c alice -p "$LAB_PW_ALICE"
ctl addClientRole alice device-alice
ctl createClient bob -c bob -p "$LAB_PW_BOB"
ctl addClientRole bob device-bob
ctl createClient seeder -c seeder -p "$LAB_PW_SEEDER"
ctl addClientRole seeder seeder

SECRET='{"ssid": "plant-3", "password": "Hunter2-Factory!"}'
CONFIG='{"interval": 30}'
seed_plain() { python3 "$LAB/seed.py" --port "$1" --topic "$2" --payload "$3"; }
seed_tls() {
  python3 "$LAB/seed.py" --port "$1" --tls --ca "$LAB/certs/ca.pem" --cert "$LAB/certs/seeder.pem" \
    --key "$LAB/certs/seeder.key" --user seeder --password-env LAB_PW_SEEDER --client-id seeder \
    --topic "$2" --payload "$3"
}
for p in 11883 31883 51883; do
  seed_plain "$p" config/alice "$CONFIG"
  seed_plain "$p" site/3/wifi "$SECRET"
done
for p in 28883 48883; do
  seed_tls "$p" config/alice "$CONFIG"
  seed_tls "$p" site/3/wifi "$SECRET" # present but unreadable for alice
done
echo "::endgroup::"
trap - ERR

COMMON=(--username alice --password-env LAB_PW_ALICE --client-id alice
  --username2 bob --password2-env LAB_PW_BOB --client-id2 bob
  --namespace-template 'devices/{username}/#' --read-only-topic config/alice --policy-max-qos 1
  --i-am-authorized --listen 4 --timeout 5 --fail-on none --no-color)
CERTS=(--ca "$LAB/certs/ca.pem" --server-name localhost --expect-mtls)
MTLS=(--cert "$LAB/certs/alice.pem" --key "$LAB/certs/alice.key"
  --cert2 "$LAB/certs/bob.pem" --key2 "$LAB/certs/bob.key" --probe-prefix devices/alice/brokr)

scan() {
  local name="$1" target="$2"
  shift 2
  echo "::group::scan $name ($target)"
  "$BROKR" scan "$target" "${COMMON[@]}" "$@" \
    --json -o "$OUT/$name.json" --write "sarif=$OUT/$name.sarif" --write "markdown=$OUT/$name.md" \
    --write "table=$OUT/$name.txt" || true
  cat "$OUT/$name.txt"
  echo "::endgroup::"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      echo "<details><summary><code>brokr scan</code> $name</summary>"
      echo
      echo '```text'
      cat "$OUT/$name.txt"
      echo '```'
      echo "</details>"
      echo
    } >> "$GITHUB_STEP_SUMMARY"
  fi
}
scan mosquitto-bad mqtts://127.0.0.1:18883 "${CERTS[@]}" --plain-ports 11883 --ws-ports 18083 --insecure
scan mosquitto-hardened mqtts://127.0.0.1:28883 "${CERTS[@]}" "${MTLS[@]}" --plain-ports 21883 --ws-ports 28083
scan emqx-bad mqtts://127.0.0.1:38883 "${CERTS[@]}" --plain-ports 31883 --ws-ports 38083 --insecure
scan emqx-hardened mqtts://127.0.0.1:48883 "${CERTS[@]}" "${MTLS[@]}" --plain-ports 41883 --ws-ports 48083
scan hivemq mqtt://127.0.0.1:51883 --insecure

echo "::group::lint lab configs"
lint() {
  local name="$1"
  shift
  "$BROKR" lint "$@" --json -o "$OUT/$name.lint.json" --write "table=$OUT/$name.lint.txt" --fail-on none --no-color
  cat "$OUT/$name.lint.txt"
}
(cd "$LAB/.." &&
  lint mosquitto-bad lab/mosquitto/bad/mosquitto.conf &&
  lint mosquitto-hardened lab/mosquitto/hardened/mosquitto.conf &&
  lint emqx-bad lab/emqx/bad/emqx.conf &&
  lint emqx-hardened lab/emqx/hardened/emqx.conf)
echo "::endgroup::"

docker compose -f "$LAB/docker-compose.yml" down -v --remove-orphans >/dev/null 2>&1 || true
python3 "$LAB/check_golden.py" "$OUT" "$LAB/golden"
