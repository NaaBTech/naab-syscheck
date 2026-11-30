#!/usr/bin/env bash
# Real PHP-FPM + Nginx storage regression tests for NaaB SysCheck (dev only).
#
# Builds an isolated Alpine Linux chroot with php84-fpm and nginx, then runs
# the application as an unprivileged service account (uid 48) whose home
# directory (/usr/share/httpd) is NOT writable - the reported production
# situation. Verifies storage discovery, permissions, persistence across
# requests/workers, CLI vs web context, symlink rejection and concurrency.
#
# Requirements: Linux, root, curl, tar, chroot, network access to
# dl-cdn.alpinelinux.org (first run only).
# Usage: sudo bash tools/fpm-storage-test.sh [path-to-naab-syscheck.php]

set -u

APP_SRC="${1:-$PWD/naab-syscheck.php}"
ROOT=/tmp/naab-fpm-test
R="$ROOT/root"
FPM_PORT=8199
WEB_PORT=8180
BASE="http://127.0.0.1:$WEB_PORT"
PW='Test-Passphrase-2026!'
UID_TEST=48
pass=0
fail=0

ok() { echo "PASS: $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; fail=$((fail + 1)); }
contains() { if grep -qF -- "$3" "$2"; then ok "$1"; else bad "$1 (missing: $3)"; fi; }
not_contains() { if grep -qF -- "$3" "$2"; then bad "$1 (found: $3)"; else ok "$1"; fi; }
csrf_from() { grep -o 'name="csrf" value="[^"]*"' "$1" | head -1 | sed 's/.*value="//;s/"$//'; }

[ "$(id -u)" = "0" ] || { echo "run as root" >&2; exit 2; }
[ -f "$APP_SRC" ] || { echo "app not found: $APP_SRC" >&2; exit 2; }

echo "== 0. Build Alpine chroot with php84-fpm + nginx =="
if [ ! -x "$R/usr/sbin/php-fpm84" ] || [ ! -x "$R/usr/sbin/nginx" ]; then
  mkdir -p "$R"
  f=$(curl -fsSL https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/x86_64/ \
      | grep -o 'alpine-minirootfs-3\.22\.[0-9]*-x86_64\.tar\.gz' | sort -V | tail -1)
  [ -n "$f" ] || { echo "cannot find Alpine rootfs" >&2; exit 2; }
  curl -fsSL -o /tmp/alpine.tgz "https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/x86_64/$f"
  tar -xzf /tmp/alpine.tgz -C "$R"
  cp /etc/resolv.conf "$R/etc/resolv.conf"
  chroot "$R" /bin/sh -c 'apk add --no-cache php84 php84-fpm php84-session nginx curl' >/dev/null 2>&1 \
    || { echo "apk add failed" >&2; exit 2; }
fi
PHPV=$(chroot "$R" /usr/bin/php84 -r 'echo PHP_VERSION;')
FPMV=$(chroot "$R" /usr/sbin/php-fpm84 -v 2>&1 | head -1)
NGINXV=$(chroot "$R" /usr/sbin/nginx -v 2>&1 | head -1)
echo "php: $PHPV | $FPMV | $NGINXV"
ok "chroot ready (PHP $PHPV, php-fpm, nginx)"

# Service account with a home directory it cannot write to.
chroot "$R" /bin/sh -c "
  grep -q '^naabtest:' /etc/passwd || adduser -u $UID_TEST -D -H -h /usr/share/httpd -s /sbin/nologin naabtest
  grep -q '^naabtest:' /etc/group || addgroup -g $UID_TEST naabtest
  mkdir -p /usr/share/httpd /var/www/html /home/naabtest
  chown root:root /usr/share/httpd /var/www/html
  chmod 755 /usr/share/httpd /var/www/html
  chown $UID_TEST:$UID_TEST /home/naabtest
  rm -rf /tmp/.naab-syscheck /var/tmp/.naab-syscheck /usr/share/httpd/.naab-syscheck /home/naabtest/.naab-syscheck
"
cp "$APP_SRC" "$R/var/www/html/naab-syscheck.php"
chmod 644 "$R/var/www/html/naab-syscheck.php"

write_configs() {
  cat > "$R/tmp/naab-fpm.conf" <<EOF
[global]
error_log = /tmp/fpm.log
daemonize = no
[naab]
user = naabtest
group = naabtest
listen = 127.0.0.1:$FPM_PORT
pm = static
pm.max_children = 4
chdir = /var/www/html
catch_workers_output = yes
env[HOME] = $1
env[TMPDIR] = $2
php_admin_value[error_log] = /tmp/php-error.log
php_admin_flag[log_errors] = on
php_admin_value[error_reporting] = E_ALL
EOF
  cat > "$R/etc/nginx/naab.conf" <<EOF
worker_processes 1;
error_log /tmp/nginx-error.log warn;
pid /tmp/nginx.pid;
events { worker_connections 64; }
http {
  include /etc/nginx/mime.types;
  default_type text/html;
  access_log off;
  client_body_temp_path /tmp/nginx-body;
  fastcgi_temp_path /tmp/nginx-fcgi;
  uwsgi_temp_path /tmp/nginx-uwsgi;
  scgi_temp_path /tmp/nginx-scgi;
  server {
    listen 127.0.0.1:$WEB_PORT;
    root /var/www/html;
    index naab-syscheck.php;
    location / { try_files \$uri =404; }
    location = /naab-syscheck.php {
      include /etc/nginx/fastcgi_params;
      fastcgi_param SCRIPT_FILENAME /var/www/html/naab-syscheck.php;
      fastcgi_param DOCUMENT_ROOT /var/www/html;
      fastcgi_pass 127.0.0.1:$FPM_PORT;
    }
  }
}
EOF
}

FPM_PID=""
NGINX_PID=""
start_stack() {
  write_configs "$1" "$2"
  : > "$R/tmp/fpm.log"; : > "$R/tmp/php-error.log"; : > "$R/tmp/nginx-error.log"
  chroot "$R" /usr/sbin/php-fpm84 -F -y /tmp/naab-fpm.conf >/dev/null 2>&1 &
  FPM_PID=$!
  chroot "$R" /usr/sbin/nginx -c /etc/nginx/naab.conf -g 'daemon off;' >/dev/null 2>&1 &
  NGINX_PID=$!
  for i in $(seq 1 60); do
    if curl -s -o /dev/null "$BASE/naab-syscheck.php"; then return 0; fi
    sleep 0.25
  done
  echo "stack did not start"
  tail -5 "$R/tmp/fpm.log" "$R/tmp/nginx-error.log" 2>/dev/null
  return 1
}
stop_stack() {
  [ -n "$NGINX_PID" ] && { kill "$NGINX_PID" 2>/dev/null; wait "$NGINX_PID" 2>/dev/null; NGINX_PID=""; }
  [ -n "$FPM_PID" ] && { kill "$FPM_PID" 2>/dev/null; wait "$FPM_PID" 2>/dev/null; FPM_PID=""; }
  # Wait for both FastCGI and HTTP listeners to disappear so the next case
  # cannot be served by a process left over from the previous one.
  for i in $(seq 1 40); do
    if ! ss -ltn 2>/dev/null | grep -qE ":($WEB_PORT|$FPM_PORT) " \
       && ! curl -s -o /dev/null --max-time 1 "$BASE/naab-syscheck.php"; then
      sleep 0.5
      return 0
    fi
    sleep 0.25
  done
  echo "warning: a listener on $WEB_PORT/$FPM_PORT survived stop"
  return 0
}

store_dirs() { find "$R/tmp" "$R/usr/share/httpd" "$R/home/naabtest" -maxdepth 2 -type d -name '.naab-syscheck' 2>/dev/null; }
install_dirs() { find "$R/tmp" "$R/usr/share/httpd" "$R/home/naabtest" -maxdepth 3 -type d -path '*/.naab-syscheck/*' 2>/dev/null; }

trap 'stop_stack' EXIT

WORK=$(mktemp -d)
JAR="$WORK/jar"
HDR="$WORK/hdr"
BODY="$WORK/body"

echo "== 1. Reported environment: unwritable HOME, writable /tmp =="
start_stack /usr/share/httpd /tmp || exit 1
code=$(curl -sS -c "$JAR" -b "$JAR" -D "$HDR" -o "$BODY" -w '%{http_code}' "$BASE/naab-syscheck.php")
[ "$code" = "200" ] && ok "first visit returns 200 (was 500 before the fix)" || bad "first visit status $code"
contains "setup page is offered" "$BODY" 'Welcome to NaaB SysCheck'
not_contains "no storage failure page" "$BODY" 'Private storage is unavailable'
DIRS=$(install_dirs)
[ "$(echo "$DIRS" | grep -c .)" = "1" ] && ok "one install directory created" || bad "install directory count: $(echo "$DIRS" | wc -l)"
DIR=$(echo "$DIRS" | head -1)
case "$DIR" in
  "$R"/tmp/.naab-syscheck/*) ok "storage fell back to the system temporary directory" ;;
  *) bad "unexpected storage location: $DIR" ;;
esac
[ "$(stat -c '%a' "$DIR")" = "700" ] && ok "install directory mode is 0700" || bad "install directory mode $(stat -c '%a' "$DIR")"
[ "$(stat -c '%u' "$DIR")" = "$UID_TEST" ] && ok "install directory owned by the PHP-FPM user" || bad "owner $(stat -c '%u' "$DIR")"
[ "$(stat -c '%a' "$R/tmp/.naab-syscheck")" = "700" ] && ok "application container directory is 0700" || bad "container mode $(stat -c '%a' "$R/tmp/.naab-syscheck")"

CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR" -b "$JAR" -D "$HDR" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=setup" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "password=$PW" --data-urlencode "password_confirm=$PW" \
  "$BASE/naab-syscheck.php?action=setup")
[ "$code" = "303" ] && ok "first-time setup succeeds" || bad "setup status $code"
[ -f "$DIR/state.json" ] && ok "state file created in private temp storage" || bad "state file missing"
[ "$(stat -c '%a' "$DIR/state.json" 2>/dev/null)" = "600" ] && ok "state file mode is 0600" || bad "state mode $(stat -c '%a' "$DIR/state.json" 2>/dev/null)"
not_contains "plain password not stored" "$DIR/state.json" "$PW"

code=$(curl -sS -c "$JAR" -b "$JAR" -o "$BODY" -w '%{http_code}' "$BASE/naab-syscheck.php?lang=en")
[ "$code" = "200" ] && ok "dashboard loads after setup" || bad "dashboard status $code"
contains "dashboard rendered" "$BODY" 'id="sec-overview"'
code=$(curl -sS -c "$JAR" -b "$JAR" -o "$BODY" -w '%{http_code}' "$BASE/naab-syscheck.php?view=settings")
[ "$code" = "200" ] && ok "settings page loads" || bad "settings status $code"
contains "settings report the temporary backend" "$BODY" 'Temporary (system temp directory)'
contains "settings show the temp data directory" "$BODY" '/tmp/.naab-syscheck/'
contains "temporary storage notice is shown" "$BODY" 'may remove this directory'

echo "== 2. Login/logout persistence across requests =="
CSRF=$(csrf_from "$BODY")
curl -sS -c "$JAR" -b "$JAR" -o /dev/null -X POST --data-urlencode "action=logout" \
  --data-urlencode "csrf=$CSRF" "$BASE/naab-syscheck.php?action=logout"
code=$(curl -sS -c "$JAR" -b "$JAR" -o "$BODY" -w '%{http_code}' "$BASE/naab-syscheck.php")
contains "login page after logout" "$BODY" 'name="password"'
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR" -b "$JAR" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=login" --data-urlencode "csrf=$CSRF" --data-urlencode "password=$PW" \
  "$BASE/naab-syscheck.php?action=login")
[ "$code" = "303" ] && ok "login with the stored password succeeds" || bad "login status $code"

echo "== 3. Same storage path for every request and worker (4 workers) =="
BEFORE="$DIR"
for i in 1 2 3 4 5 6; do curl -sS -o /dev/null -b "$JAR" "$BASE/naab-syscheck.php"; done
AFTER=$(install_dirs)
[ "$(echo "$AFTER" | grep -c .)" = "1" ] && ok "still exactly one install directory" || bad "install directories: $(echo "$AFTER" | tr '\n' ' ')"
[ "$BEFORE" = "$AFTER" ] && ok "storage path is deterministic across workers" || bad "storage path changed: $BEFORE -> $AFTER"

echo "== 4. Concurrent requests =="
PAR=()
for i in 1 2 3 4 5 6 7 8; do curl -sS -o /dev/null "$BASE/naab-syscheck.php" & PAR+=($!); done
for p in "${PAR[@]}"; do wait "$p"; done
[ "$(install_dirs | grep -c .)" = "1" ] && ok "parallel requests share one directory" || bad "parallel requests created extra directories"
CSRF=$(curl -sS -c "$JAR" -b "$JAR" "$BASE/naab-syscheck.php?view=settings" | grep -o 'name="csrf" value="[^"]*"' | head -1 | sed 's/.*value="//;s/"$//')
PAR=()
for i in 1 2 3 4; do
  curl -sS -o /dev/null -b "$JAR" -c "$JAR" -X POST \
    --data-urlencode "action=save_settings" --data-urlencode "csrf=$CSRF" \
    --data-urlencode "language=en" --data-urlencode "allowed_ips=" --data-urlencode "trusted_proxies=" \
    --data-urlencode "session_idle_timeout=1800" --data-urlencode "login_max_attempts=5" \
    --data-urlencode "login_lockout_seconds=300" \
    "$BASE/naab-syscheck.php?action=save_settings" &
  PAR+=($!)
done
for p in "${PAR[@]}"; do wait "$p"; done
chroot "$R" /usr/bin/php84 -r '$s=json_decode(file_get_contents($argv[1]),true); exit(is_array($s) && isset($s["password_hash"]) ? 0 : 1);' "${DIR#$R}/state.json" \
  && ok "state stays valid JSON after concurrent writes" || bad "state corrupted by concurrent writes"

echo "== 5. CLI context reports its own identity and the same path =="
CLI_OUT=$(chroot --userspec="$UID_TEST:$UID_TEST" "$R" /usr/bin/env HOME=/usr/share/httpd TMPDIR=/tmp \
  /usr/bin/php84 /var/www/html/naab-syscheck.php --storage 2>&1)
echo "$CLI_OUT" | grep -q '^execution context: CLI (cli)' && ok "CLI labels its execution context" || bad "CLI context line"
echo "$CLI_OUT" | grep -qE "^effective user: .*(uid )?$UID_TEST\b" && ok "CLI reports the effective user" || bad "CLI effective user line: $(echo "$CLI_OUT" | sed -n 's/^effective user: //p')"
echo "$CLI_OUT" | grep -q '^storage backend: temporary' && ok "CLI resolves temporary storage" || bad "CLI backend line"
CLI_DIR=$(echo "$CLI_OUT" | sed -n 's/^data directory: //p' | tr -d '\r')
[ "$CLI_DIR" = "${DIR#$R}" ] && ok "CLI and PHP-FPM resolve the same directory" || bad "CLI dir $CLI_DIR vs web ${DIR#$R}"
echo "$CLI_OUT" | grep -q 'web server may run as a different user' && ok "CLI warns about context differences" || bad "CLI context warning missing"
echo "$CLI_OUT" | grep -q 'not_writable' && ok "CLI lists the rejected unwritable home" || bad "CLI candidate report missing"
stop_stack

echo "== 6. Writable private HOME is preferred over /tmp =="
rm -rf "$R/tmp/.naab-syscheck"
start_stack /home/naabtest /tmp || exit 1
curl -sS -o /dev/null "$BASE/naab-syscheck.php"
HDIR=$(install_dirs | head -1)
case "$HDIR" in
  "$R"/home/naabtest/.naab-syscheck/*) ok "persistent home directory preferred over temp" ;;
  *) bad "unexpected location: $HDIR" ;;
esac
curl -sS -c "$WORK/j2" -b "$WORK/j2" -o "$BODY" "$BASE/naab-syscheck.php"
CSRF=$(csrf_from "$BODY")
curl -sS -c "$WORK/j2" -b "$WORK/j2" -o /dev/null -X POST --data-urlencode "action=setup" \
  --data-urlencode "csrf=$CSRF" --data-urlencode "password=$PW" --data-urlencode "password_confirm=$PW" \
  "$BASE/naab-syscheck.php?action=setup"
code=$(curl -sS -c "$WORK/j2" -b "$WORK/j2" -o "$BODY" -w '%{http_code}' "$BASE/naab-syscheck.php?view=settings")
[ "$code" = "200" ] && ok "settings page loads on persistent storage" || bad "settings status $code"
contains "settings report a persistent backend" "$BODY" '<dd>Persistent</dd>'
not_contains "no temporary-storage notice for persistent storage" "$BODY" 'may remove this directory'
stop_stack

echo "== 7. Symlinked temp storage into the public root is never followed =="
chroot "$R" /bin/sh -c "rm -rf /tmp/.naab-syscheck /var/tmp/.naab-syscheck /home/naabtest/.naab-syscheck; chown root:root /home/naabtest; chmod 755 /home/naabtest; ln -sfn /var/www/html /tmp/.naab-syscheck"
[ -L "$R/tmp/.naab-syscheck" ] && ok "test symlink is in place before the request" || bad "test symlink missing (leftover process recreated the directory)"
[ "$(chroot "$R" /bin/sh -c 'readlink /tmp/.naab-syscheck')" = "/var/www/html" ] && ok "symlink points at the public document root" || bad "symlink target unexpected"
ROOT_BEFORE=$(chroot "$R" /bin/sh -c 'ls -A /var/www/html')
start_stack /usr/share/httpd /tmp || exit 1
code=$(curl -sS -o "$BODY" -w '%{http_code}' "$BASE/naab-syscheck.php")
[ "$code" = "200" ] && ok "app keeps working on a safe candidate instead" || bad "status $code"
[ -L "$R/tmp/.naab-syscheck" ] && ok "symlink was not replaced by a directory" || bad "symlink replaced"
[ -n "$(find "$R/var/tmp" -maxdepth 3 -path '*/.naab-syscheck/*' -type d 2>/dev/null)" ] \
  && ok "storage moved to the other private temp candidate" || bad "no storage under /var/tmp"
ROOT_AFTER=$(chroot "$R" /bin/sh -c 'ls -A /var/www/html')
[ "$ROOT_BEFORE" = "$ROOT_AFTER" ] && ok "nothing written into the document root" || bad "document root changed: $ROOT_AFTER"
[ ! -e "$R/var/www/html/.naab-syscheck" ] && ok "no private directory created inside the web root" || bad "web root polluted"
stop_stack

 echo "== 7b. No acceptable candidate at all fails closed =="
chroot "$R" /bin/sh -c "rm -rf /var/tmp/.naab-syscheck && ln -sfn /var/www/html /var/tmp/.naab-syscheck; ls -ld /tmp/.naab-syscheck /var/tmp/.naab-syscheck" >/dev/null
ROOT_BEFORE=$(chroot "$R" /bin/sh -c 'ls -A /var/www/html')
start_stack /usr/share/httpd /tmp || exit 1
code=$(curl -sS -o "$BODY" -w '%{http_code}' "$BASE/naab-syscheck.php")
[ "$code" = "500" ] && ok "all-symlinked candidates fail closed (500)" || bad "fail-closed status $code"
contains "failure page explains the problem" "$BODY" 'Private storage is unavailable'
not_contains "no setup form on failure" "$BODY" 'Welcome to NaaB SysCheck'
not_contains "no diagnostics shown to visitors" "$BODY" 'sec-php_runtime'
ROOT_AFTER=$(chroot "$R" /bin/sh -c 'ls -A /var/www/html')
[ "$ROOT_BEFORE" = "$ROOT_AFTER" ] && ok "no state written into the document root" || bad "document root changed: $ROOT_AFTER"
stop_stack
chroot "$R" /bin/sh -c "rm -f /tmp/.naab-syscheck /var/tmp/.naab-syscheck; chown $UID_TEST:$UID_TEST /home/naabtest"

echo "== 8. PHP error log =="
if [ -s "$R/tmp/php-error.log" ]; then
  bad "PHP errors logged: $(head -3 "$R/tmp/php-error.log" | tr '\n' ' ')"
else
  ok "no PHP warnings/notices in the FPM error log"
fi

echo
echo "passed: $pass   failed: $fail"
echo "configs: $R/tmp/naab-fpm.conf $R/etc/nginx/naab.conf"
[ "$fail" = "0" ] || exit 1
