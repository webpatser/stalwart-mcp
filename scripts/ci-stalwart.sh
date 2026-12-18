#!/usr/bin/env bash
# Start a throwaway Stalwart in Docker and bootstrap it for the integration
# tests: domain example.org, a test user and a second local user that the send
# test delivers to. Plain http on 127.0.0.1 only; nothing is relayed outside.
#
# Usage:
#   eval "$(scripts/ci-stalwart.sh start)"   # prints `export STALWART_...` lines
#   scripts/ci-stalwart.sh logs              # dump the server log
#   scripts/ci-stalwart.sh stop              # remove the container and its data
#
# Under GitHub Actions the variables are also appended to $GITHUB_ENV and the
# passwords are masked. Override with STALWART_IMAGE, STALWART_CONTAINER and
# STALWART_PORT (default 8080 on 127.0.0.1).

set -euo pipefail

IMAGE="${STALWART_IMAGE:-stalwartlabs/stalwart:v1.3.1@sha256:da0483a0799aee8ceba5233e85c89ca7aff26ad07c4b14aeab4c56a2e37d402a}"
CONTAINER="${STALWART_CONTAINER:-stalwart-mcp-test}"
PORT="${STALWART_PORT:-8080}"
BASE="http://127.0.0.1:${PORT}"
DOMAIN="example.org"

log() { echo "ci-stalwart: $*" >&2; }

genpass() { openssl rand -hex 16; }

wait_ready() {
    for _ in $(seq 1 60); do
        if curl -fsS -o /dev/null "${BASE}/healthz/ready" 2>/dev/null; then
            return 0
        fi
        sleep 1
    done
    log "server not ready after 60s"
    docker logs "$CONTAINER" >&2 || true
    return 1
}

# jmap USER:PASS METHOD_CALLS_JSON: POST one JMAP request, print the response.
jmap() {
    curl -fsS -u "$1" -H 'Content-Type: application/json' "${BASE}/jmap/" \
        -d "{\"using\":[\"urn:ietf:params:jmap:core\",\"urn:stalwart:jmap\"],\"methodCalls\":$2}"
}

# jmap_mail USER:PASS METHOD_CALLS_JSON: the same with the mail capability.
jmap_mail() {
    curl -fsS -u "$1" -H 'Content-Type: application/json' "${BASE}/jmap/" \
        -d "{\"using\":[\"urn:ietf:params:jmap:core\",\"urn:ietf:params:jmap:mail\"],\"methodCalls\":$2}"
}

# json_get EXPR: evaluate a Python expression over the JSON on stdin (as `r`).
json_get() { python3 -I -c "import json,sys; r=json.load(sys.stdin); print($1)"; }

start() {
    docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
    local recovery admin_secret test_pass inbox_pass resp
    recovery="$(genpass)"
    log "starting $IMAGE on ${BASE}"
    # STALWART_PUBLIC_URL makes the JMAP session advertise the plain http
    # listener instead of https://<hostname>.
    docker run -d --name "$CONTAINER" -p "127.0.0.1:${PORT}:8080" \
        -e "STALWART_RECOVERY_ADMIN=admin:${recovery}" \
        -e "STALWART_PUBLIC_URL=${BASE}" "$IMAGE" >/dev/null
    wait_ready

    # Bootstrap mode: one x:Bootstrap/set creates the data store, the domain
    # and a permanent administrator whose password comes back in the response.
    resp="$(jmap "admin:${recovery}" '[["x:Bootstrap/set",{"update":{"singleton":{
        "defaultHostname":"mail.'"$DOMAIN"'","defaultDomain":"'"$DOMAIN"'",
        "requestTlsCertificate":false,"generateDkimKeys":false,
        "tracer":{"@type":"Stdout","level":"info","enable":true}}}},"0"]]')"
    admin_secret="$(printf '%s' "$resp" | json_get \
        'r["methodResponses"][0][1]["updated"]["singleton"]["secret"]')" || {
        log "bootstrap failed: $resp"
        return 1
    }

    # The configured listeners and stores only apply after a restart.
    docker restart "$CONTAINER" >/dev/null
    wait_ready

    local admin="admin@${DOMAIN}:${admin_secret}" domain_id
    domain_id="$(jmap "$admin" '[["x:Domain/get",{},"0"]]' | json_get \
        "[d['id'] for d in r['methodResponses'][0][1]['list'] if d['name']=='$DOMAIN'][0]")"

    # The test user may also create spam training samples (test_spam_training).
    test_pass="$(genpass)"
    inbox_pass="$(genpass)"
    resp="$(jmap "$admin" '[["x:Account/set",{"create":{
        "test":{"@type":"User","name":"test","domainId":"'"$domain_id"'",
            "credentials":{"0":{"@type":"Password","secret":"'"$test_pass"'"}},
            "permissions":{"@type":"Merge",
                "enabledPermissions":{"sysSpamTrainingSampleCreate":true}}},
        "inbox":{"@type":"User","name":"inbox","domainId":"'"$domain_id"'",
            "credentials":{"0":{"@type":"Password","secret":"'"$inbox_pass"'"}}}}},"0"]]')"
    printf '%s' "$resp" | json_get \
        'sorted(r["methodResponses"][0][1].get("created", {})) == ["inbox", "test"] or sys.exit(1)' \
        >/dev/null || {
        log "account creation failed: $resp"
        return 1
    }

    # Seed one message in the test user's Inbox, so the read tools (recent,
    # get, thread) have something to work on. This also checks the login.
    local user="test@${DOMAIN}:${test_pass}" account_id inbox_id
    account_id="$(curl -fsS -u "$user" "${BASE}/jmap/session" | json_get \
        'r["primaryAccounts"]["urn:ietf:params:jmap:mail"]')"
    inbox_id="$(jmap_mail "$user" '[["Mailbox/query",{"accountId":"'"$account_id"'",
        "filter":{"role":"inbox"}},"0"]]' | json_get 'r["methodResponses"][0][1]["ids"][0]')"
    resp="$(jmap_mail "$user" '[["Email/set",{"accountId":"'"$account_id"'","create":{"seed":{
        "mailboxIds":{"'"$inbox_id"'":true},
        "from":[{"name":"Inbox","email":"inbox@'"$DOMAIN"'"}],
        "to":[{"name":"Test","email":"test@'"$DOMAIN"'"}],
        "subject":"Welcome to the test server",
        "bodyValues":{"b":{"value":"Seeded by scripts/ci-stalwart.sh."}},
        "textBody":[{"partId":"b","type":"text/plain"}]}}},"0"]]')"
    printf '%s' "$resp" | json_get '"seed" in r["methodResponses"][0][1].get("created", {}) or sys.exit(1)' \
        >/dev/null || {
        log "seeding the Inbox failed: $resp"
        return 1
    }
    log "ready: test@${DOMAIN} and inbox@${DOMAIN}"

    local vars=(
        "STALWART_TEST_URL=${BASE}"
        "STALWART_TEST_USER=test@${DOMAIN}"
        "STALWART_PASSWORD=${test_pass}"
        "STALWART_TEST_ADDRESS=test@${DOMAIN}"
        "STALWART_TEST_SEND_TO=inbox@${DOMAIN}"
        "STALWART_TEST_SPAM_TRAIN=1"
    )
    if [ -n "${GITHUB_ENV:-}" ]; then
        echo "::add-mask::${test_pass}"
        echo "::add-mask::${inbox_pass}"
        echo "::add-mask::${admin_secret}"
        echo "::add-mask::${recovery}"
        printf '%s\n' "${vars[@]}" >>"$GITHUB_ENV"
    fi
    local v
    for v in "${vars[@]}"; do
        printf 'export %s=%q\n' "${v%%=*}" "${v#*=}"
    done
}

case "${1:-}" in
    start) start ;;
    logs) docker logs "$CONTAINER" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' ;;
    stop) docker rm -f "$CONTAINER" >/dev/null ;;
    *)
        echo "usage: $0 start|logs|stop" >&2
        exit 2
        ;;
esac
