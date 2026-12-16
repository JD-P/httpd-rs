#!/usr/bin/env bash
set -euo pipefail

if (($# < 1 || $# > 2)); then
    echo "Usage: $0 HTTPD_RS.deb [PEBBLE_LINUX_AMD64.tar.gz]" >&2
    exit 2
fi

package=$(realpath -- "$1")
[[ -f "$package" ]] || {
    echo "Certbot integration package does not exist: $package" >&2
    exit 1
}

# Pebble is Let's Encrypt's small local ACME test CA. This pinned release is
# used only to perform a real HTTP-01 issuance and renewal without contacting a
# public CA. It can be reconstructed from the v2.10.3 source tag with Go 1.24;
# an equivalent substitute needs an ACME v2 directory, HTTP-01 validation, and
# repeat issuance for one DNS identifier.
pebble_version=v2.10.3
pebble_sha256=7e33cf3e426b67e9e647c44e8cc91683caa8ab331f7a99e5e27fcee291c4c7e2
fixture_work=
cleanup_fixture() {
    [[ -z "$fixture_work" ]] || rm -rf -- "$fixture_work"
}
trap cleanup_fixture EXIT
if (($# == 2)); then
    pebble_archive=$(realpath -- "$2")
else
    fixture_work=$(mktemp -d)
    pebble_archive=$fixture_work/pebble-linux-amd64.tar.gz
    curl --proto '=https' --tlsv1.2 --fail --location --retry 3 \
        --output "$pebble_archive" \
        "https://github.com/letsencrypt/pebble/releases/download/$pebble_version/pebble-linux-amd64.tar.gz"
fi
[[ -f "$pebble_archive" ]] || {
    echo "Pebble archive does not exist: $pebble_archive" >&2
    exit 1
}
printf '%s  %s\n' "$pebble_sha256" "$pebble_archive" | sha256sum --check --strict -

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
docker run --rm -i \
    -v "$(dirname -- "$package"):/release:ro" \
    -v "$pebble_archive:/fixtures/pebble.tar.gz:ro" \
    -v "$repo_root:/source:ro" \
    debian:13-slim@sha256:f6b08b09a05725f9431502d3b5714f5c4576e82c1a84fa1debe0c24a7e0c3ec4 \
    bash -s -- "$(basename -- "$package")" <<'CONTAINER'
set -euo pipefail

report_error() {
    status=$?
    line=$1
    echo "Certbot renewal integration failed at container line $line" >&2
    for log in /tmp/switch.log /tmp/issue.log /tmp/renew.log \
        /tmp/httpd-rs.log /tmp/pebble.log /tmp/systemctl.calls; do
        if [[ -f "$log" ]]; then
            echo "--- $log" >&2
            tail -80 "$log" >&2
        fi
    done
    return "$status"
}
trap 'report_error "$LINENO"' ERR

package_name=$1
export DEBIAN_FRONTEND=noninteractive
apt-get update >/dev/null
apt-get install -y --no-install-recommends \
    apache2 certbot python3-certbot-apache curl openssl >/dev/null

dpkg -i "/release/$package_name" >/dev/null
# Exercise the scripts under test even when the supplied release package
# predates a local packaging change.
install -m 0755 /source/packaging/httpd-rs-switch /usr/sbin/httpd-rs-switch
install -m 0755 /source/packaging/httpd-rsctl /usr/sbin/httpd-rsctl
install -m 0755 /source/packaging/httpd-rs-certbot-apachectl \
    /usr/lib/httpd-rs/certbot-apachectl
install -m 0755 /source/packaging/httpd-rs-certbot-deploy-hook \
    /usr/lib/httpd-rs/certbot-deploy-hook
install -m 0755 /source/packaging/httpd-rs-certbot-cleanup \
    /usr/lib/httpd-rs/certbot-cleanup
install -m 0644 /source/packaging/httpd-rs-control-common \
    /usr/lib/httpd-rs/control-common

a2dissite 000-default >/dev/null
cat >/etc/apache2/sites-available/example.test.conf <<'EOF'
<VirtualHost *:80>
    ServerName example.test
    DocumentRoot /var/www/html
    # httpd-rs implements Header directly. Keep mod_headers disabled so this
    # fixture proves Certbot does not require an inactive Apache parser to
    # accept the configuration before validating the selected Rust daemon.
    Header set X-Certbot-Shim httpd-rs
    <Directory /var/www/html>
        Require all granted
    </Directory>
</VirtualHost>
EOF
a2ensite example.test >/dev/null
printf '%s\n' '127.0.0.1 example.test' >>/etc/hosts

cat >/tmp/systemctl <<'EOF'
#!/bin/sh
set -eu
printf '%s\n' "$*" >>/tmp/systemctl.calls

server_is_running() {
    pid=$(cat /run/apache2/apache2.pid 2>/dev/null || true)
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

start_server() {
    server_is_running && return 0
    nohup /usr/sbin/httpd-rsctl foreground >>/tmp/httpd-rs.log 2>&1 </dev/null &
    attempt=0
    while [ "$attempt" -lt 200 ]; do
        server_is_running && return 0
        attempt=$((attempt + 1))
        sleep 0.05
    done
    cat /tmp/httpd-rs.log >&2
    return 1
}

stop_server() {
    /usr/sbin/httpd-rsctl stop >/dev/null 2>&1 || true
    attempt=0
    while [ "$attempt" -lt 200 ]; do
        server_is_running || return 0
        attempt=$((attempt + 1))
        sleep 0.05
    done
    return 1
}

case "$1" in
    is-active)
        service=${3:-}
        [ "$service" = certbot.timer ] && exit 0
        if [ "$service" = apache2.service ] && [ ! -e /tmp/switched ]; then
            exit 0
        fi
        case "$service" in
            httpd.service|httpd-rs.service) server_is_running ;;
            *) exit 1 ;;
        esac
        ;;
    is-enabled)
        [ "${3:-}" = certbot.timer ] && exit 0
        [ "${3:-}" = apache2.service ] && [ ! -e /tmp/switched ]
        ;;
    list-unit-files)
        case "${2:-}" in
            apache2.service) printf '%s\n' 'apache2.service enabled' ;;
            certbot.timer) printf '%s\n' 'certbot.timer enabled' ;;
        esac
        ;;
    disable)
        case "${3:-}" in
            apache2.service) : >/tmp/switched ;;
            httpd-rs.service) stop_server ;;
        esac
        ;;
    daemon-reload|enable) ;;
    start) start_server ;;
    stop) stop_server ;;
    restart)
        stop_server
        start_server
        ;;
    reload) /usr/sbin/httpd-rsctl graceful ;;
    status) server_is_running ;;
    *) exit 1 ;;
esac
EOF
chmod 0755 /tmp/systemctl
: >/tmp/systemctl.calls

tar -xzf /fixtures/pebble.tar.gz -C /tmp
pebble=/tmp/pebble-linux-amd64/linux/amd64/pebble
chmod 0755 "$pebble"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 \
    -keyout /tmp/pebble.key -out /tmp/pebble.pem >/dev/null 2>&1
cat >/tmp/pebble-config.json <<'EOF'
{
  "pebble": {
    "listenAddress": "127.0.0.1:14000",
    "managementListenAddress": "127.0.0.1:15000",
    "certificate": "/tmp/pebble.pem",
    "privateKey": "/tmp/pebble.key",
    "httpPort": 80,
    "tlsPort": 443,
    "ocspResponderURL": "",
    "externalAccountBindingRequired": false,
    "domainBlocklist": [],
    "retryAfter": {"authz": 0, "order": 0},
    "keyAlgorithm": "ecdsa"
  }
}
EOF
PEBBLE_VA_NOSLEEP=1 PEBBLE_WFE_NONCEREJECT=0 \
    "$pebble" -config /tmp/pebble-config.json \
    >/tmp/pebble.log 2>&1 &
pebble_pid=$!
cleanup() {
    HTTPD_RS_SYSTEMCTL=/tmp/systemctl /tmp/systemctl stop httpd.service \
        >/dev/null 2>&1 || true
    kill "$pebble_pid" >/dev/null 2>&1 || true
    wait "$pebble_pid" >/dev/null 2>&1 || true
}
trap cleanup EXIT

ready=0
for attempt in $(seq 1 100); do
    if curl --silent --insecure --fail https://127.0.0.1:14000/dir \
        >/dev/null; then
        ready=1
        break
    fi
    if ! kill -0 "$pebble_pid" 2>/dev/null; then
        cat /tmp/pebble.log >&2
        exit 1
    fi
    sleep 0.1
done
test "$ready" -eq 1

HTTPD_RS_SYSTEMCTL=/tmp/systemctl /usr/sbin/httpd-rs-switch --yes \
    >/tmp/switch.log 2>&1 || {
        cat /tmp/switch.log >&2
        exit 1
    }

if apache2ctl configtest >/tmp/apache-inactive-configtest.log 2>&1; then
    echo 'fixture unexpectedly enabled mod_headers for inactive Apache' >&2
    exit 1
fi
grep -q "Invalid command 'Header'" /tmp/apache-inactive-configtest.log
/usr/sbin/httpd-rsctl configtest >/dev/null

certbot_args=(
    --server https://127.0.0.1:14000/dir
    --no-verify-ssl
    --non-interactive
    --agree-tos
    --register-unsafely-without-email
    --no-eff-email
)
HTTPD_RS_SYSTEMCTL=/tmp/systemctl certbot certonly --apache \
    "${certbot_args[@]}" -d example.test >/tmp/issue.log 2>&1 || {
        cat /tmp/issue.log >&2
        cat /tmp/httpd-rs.log >&2
        cat /tmp/pebble.log >&2
        exit 1
    }
test -s /etc/letsencrypt/live/example.test/fullchain.pem
grep -Eq '^apache_ctl[[:space:]]*=[[:space:]]*/usr/lib/httpd-rs/certbot-apachectl$' \
    /etc/letsencrypt/renewal/example.test.conf
first_fingerprint=$(openssl x509 \
    -in /etc/letsencrypt/live/example.test/cert.pem -noout -fingerprint -sha256)

# Once lineages exist, the switch itself must exercise their complete staging
# renewal path before considering the migration complete. Certbot normally
# substitutes Let's Encrypt's public staging directory for --dry-run; keep this
# hermetic test on Pebble by wrapping only that invocation.
mv /usr/bin/certbot /usr/bin/certbot.real
cat >/usr/bin/certbot <<'EOF'
#!/bin/sh
for argument in "$@"; do
    [ "$argument" = --dry-run ] && exit 71
done
exec /usr/bin/certbot.real "$@"
EOF
chmod 0755 /usr/bin/certbot
if HTTPD_RS_SYSTEMCTL=/tmp/systemctl /usr/sbin/httpd-rs-switch --yes \
    >/tmp/failed-reswitch.log 2>&1; then
    echo 'httpd-rs-switch accepted a failed staging renewal' >&2
    exit 1
fi
grep -q "Certbot's staging renewal test failed" /tmp/failed-reswitch.log
HTTPD_RS_SYSTEMCTL=/tmp/systemctl /tmp/systemctl is-active --quiet httpd.service

cat >/usr/bin/certbot <<'EOF'
#!/bin/sh
set -eu
for argument in "$@"; do
    if [ "$argument" = --dry-run ]; then
        exec /usr/bin/certbot.real "$@" \
            --server https://127.0.0.1:14000/dir --no-verify-ssl
    fi
done
exec /usr/bin/certbot.real "$@"
EOF
chmod 0755 /usr/bin/certbot
HTTPD_RS_SYSTEMCTL=/tmp/systemctl /usr/sbin/httpd-rs-switch --yes \
    >/tmp/reswitch.log 2>&1 || {
        cat /tmp/reswitch.log >&2
        exit 1
    }
grep -q "Testing every Certbot lineage against the staging CA" /tmp/reswitch.log
grep -q "Renewing any lineages that are currently due" /tmp/reswitch.log

a2enmod ssl >/dev/null
cat >>/etc/apache2/sites-available/example.test.conf <<'EOF'
<VirtualHost *:443>
    ServerName example.test
    DocumentRoot /var/www/html
    SSLEngine On
    SSLCertificateFile /etc/letsencrypt/live/example.test/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/example.test/privkey.pem
    <Directory /var/www/html>
        Require all granted
    </Directory>
</VirtualHost>
EOF
HTTPD_RS_SYSTEMCTL=/tmp/systemctl /tmp/systemctl restart httpd.service

HTTPD_RS_SYSTEMCTL=/tmp/systemctl certbot renew --cert-name example.test \
    --force-renewal --no-random-sleep-on-renew --no-verify-ssl \
    >/tmp/renew.log 2>&1 || {
        cat /tmp/renew.log >&2
        cat /tmp/httpd-rs.log >&2
        cat /tmp/pebble.log >&2
        exit 1
    }
second_fingerprint=$(openssl x509 \
    -in /etc/letsencrypt/live/example.test/cert.pem -noout -fingerprint -sha256)
test "$second_fingerprint" != "$first_fingerprint"

presented_fingerprint=$(printf '' \
    | openssl s_client -connect 127.0.0.1:443 -servername example.test 2>/dev/null \
    | openssl x509 -noout -fingerprint -sha256)
test "$presented_fingerprint" = "$second_fingerprint"
grep -qx 'reload httpd.service' /tmp/systemctl.calls

echo 'Certbot end-to-end renewal integration: pass'
CONTAINER
