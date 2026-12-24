#!/usr/bin/env bash
# HTTP functional and security tests for NaaB SysCheck.
# Requires a running server rooted at this repository:
#   php -S 127.0.0.1:8099 -t .
# Copies naab-syscheck.php to temporary test entrypoints so private state is
# isolated and cleaned up on exit.
set -u

# Resolve the repository root from this script's location so the suite
# works from any caller working directory (the server docroot must be the
# repository root, matching the documented `php -S ... -t .` invocation).
SCRIPT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$SCRIPT_ROOT" || { echo "cannot cd to repository root" >&2; exit 2; }

PORT="${HTTP_TEST_PORT:-8099}"
BASE="http://127.0.0.1:$PORT"
FILE_PROD="naab-syscheck.php"
TMP_APP=".tmp-http-syscheck-$$.php"
TMP_IP=".tmp-http-ip-$$.php"
APP="$BASE/$TMP_APP"
PROD="$BASE/naab-syscheck.php"

WORK="$(mktemp -d)"
JAR="$WORK/jar"
JAR2="$WORK/jar2"
JAR3="$WORK/jar3"
JAR4="$WORK/jar4"
HDR="$WORK/hdr"
BODY="$WORK/body"
PW="Test-Passphrase-2026!"
pass=0
fail=0

ok() { echo "PASS: $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; fail=$((fail + 1)); }
contains() { if grep -qF -- "$3" "$2"; then ok "$1"; else bad "$1 (missing: $3)"; fi; }
not_contains() { if grep -qF -- "$3" "$2"; then bad "$1 (found: $3)"; else ok "$1"; fi; }
csrf_from() { grep -o 'name="csrf" value="[^"]*"' "$1" | head -1 | sed 's/.*value="//;s/"$//'; }
storage_path() { php "$1" --storage 2>/dev/null | sed -n 's/^data directory: //p' | tr -d '\r'; }

reset_store() {
  local dir="$1"
  [ -n "$dir" ] || return 0
  php -r '
    function rr($p) {
      if (is_link($p) || is_file($p)) { @unlink($p); return; }
      if (!is_dir($p)) { return; }
      foreach (scandir($p) as $e) {
        if ($e === "." || $e === "..") { continue; }
        rr($p . DIRECTORY_SEPARATOR . $e);
      }
      @rmdir($p);
    }
    $p = $argv[1];
    if (strpos(str_replace("\\", "/", $p), "/.naab-syscheck/") !== false) { rr($p); }
  ' "$dir"
}

cleanup() {
  rm -rf "$WORK"
  reset_store "$(storage_path "$TMP_APP")"
  reset_store "$(storage_path "$TMP_IP")"
  rm -f "$TMP_APP" "$TMP_IP"
}
trap cleanup EXIT

[ -f "$FILE_PROD" ] || { echo "naab-syscheck.php not found; run php build.php first" >&2; exit 2; }
cp "$FILE_PROD" "$TMP_APP"

echo "== 0. Reset isolated test installation =="
reset_store "$(storage_path "$TMP_APP")"
APP_STORE=$(storage_path "$TMP_APP")
[ -n "$APP_STORE" ] && ok "private storage path available" || bad "no private storage path"
[ -f "$APP_STORE/state.json" ] && bad "state should not exist before setup" || ok "no state before first run"

# Fail fast when the server is not actually serving this repository:
# otherwise every check cascades into misleading failures (and vacuous
# passes against a 404 body). Retry briefly: a just-started server may
# need a moment before it accepts connections.
ready=0
for attempt in $(seq 1 15); do
  if curl -sS --max-time 5 -o "$WORK/ready" "$APP" 2>/dev/null && grep -qF 'Welcome to NaaB SysCheck' "$WORK/ready"; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" != "1" ]; then
  echo "server at $BASE is not serving this repository (expected the setup page from $APP)" >&2
  echo "start it with: php -S 127.0.0.1:$PORT -t .   (from the repository root)" >&2
  exit 2
fi

echo "== 1. First-run setup page =="
code=$(curl -sS -c "$JAR" -b "$JAR" -D "$HDR" -o "$BODY" -w '%{http_code}' "$APP")
[ "$code" = "200" ] && ok "setup page returns 200" || bad "setup page status $code"
contains "English LTR document" "$BODY" '<html lang="en" dir="ltr">'
contains "NaaB monogram SVG present" "$BODY" 'class="naab-logo"'
contains "inline favicon present" "$BODY" 'href="data:image/svg+xml,'
contains "NaaB Tech footer attribution present" "$BODY" 'https://naabtech.ir'
not_contains "no language switcher" "$BODY" '?lang=fa'
contains "setup welcome" "$BODY" 'Welcome to NaaB SysCheck'
contains "create password field" "$BODY" 'id="setup-pw"'
contains "confirm password field" "$BODY" 'id="setup-pw2"'
contains "password strength indicator" "$BODY" 'data-strength-for="setup-pw"'
contains "show/hide password" "$BODY" 'data-toggle-password="setup-pw"'
contains "password minimum explained" "$BODY" 'At least 12 characters'
not_contains "no diagnostics before setup" "$BODY" 'id="sec-php_runtime"'
not_contains "no username required" "$BODY" 'name="username"'
not_contains "no hash generation instructions" "$BODY" 'password_hash('
contains "dark theme declared" "$BODY" 'color-scheme" content="dark"'
contains "dark theme surface" "$BODY" '--card:#1b2330'
contains "CSP header present" "$HDR" "Content-Security-Policy:"
contains "CSP has nonce" "$HDR" "script-src 'nonce-"
contains "X-Frame-Options DENY" "$HDR" "X-Frame-Options: DENY"
contains "nosniff" "$HDR" "X-Content-Type-Options: nosniff"
contains "no-store" "$HDR" "no-store"
contains "HttpOnly session cookie" "$HDR" "HttpOnly"
contains "SameSite=Lax session cookie" "$HDR" "SameSite=Lax"
not_contains "no inline event handlers" "$BODY" 'onsubmit='
not_contains "no inline style attributes" "$BODY" ' style="'
not_contains "no external scripts" "$BODY" '<script src='

old_cookie=$(grep -i 'NAAB' "$JAR" | awk '{print $7}')
CSRF=$(csrf_from "$BODY")

echo "== 2. Setup validation =="
code=$(curl -sS -c "$JAR" -b "$JAR" -o "$BODY" -w '%{http_code}' -X POST \
  --data "action=setup&password=short&password_confirm=short" "$APP?action=setup")
[ "$code" = "403" ] && ok "setup without CSRF rejected (403)" || bad "setup CSRF status $code"
code=$(curl -sS -c "$JAR" -b "$JAR" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=setup" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "password=short" --data-urlencode "password_confirm=short" "$APP?action=setup")
[ "$code" = "200" ] && ok "short password rejected" || bad "short password status $code"
contains "short password message" "$BODY" 'at least 12 characters'
not_contains "no state after rejected setup" "$BODY" 'id="sec-php_runtime"'
[ -f "$APP_STORE/state.json" ] && bad "state created by rejected setup" || ok "no state after rejected setup"

CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR" -b "$JAR" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=setup" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "password=$PW" --data-urlencode "password_confirm=Different-Passphrase-2026" "$APP?action=setup")
[ "$code" = "200" ] && ok "mismatched confirmation rejected" || bad "mismatch status $code"
contains "mismatch message" "$BODY" 'do not match'
[ -f "$APP_STORE/state.json" ] && bad "state created by mismatch" || ok "no state after mismatch"

echo "== 3. Complete setup & dashboard =="
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR" -b "$JAR" -D "$HDR" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=setup" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "password=$PW" --data-urlencode "password_confirm=$PW" "$APP?action=setup")
[ "$code" = "303" ] && ok "setup completes with redirect (303)" || bad "setup status $code"
contains "redirect to dashboard" "$HDR" "Location: /$TMP_APP"
[ -f "$APP_STORE/state.json" ] && ok "private state file created" || bad "state file missing"
php -r '$s=json_decode(file_get_contents($argv[1]),true); exit(is_array($s) && isset($s["password_hash"]) && strlen($s["password_hash"])>20 ? 0 : 1);' "$APP_STORE/state.json" \
  && ok "state contains a hashed password" || bad "state hash invalid"
not_contains "plain password not stored" "$APP_STORE/state.json" "$PW"
[ "$(php "$TMP_APP" --storage | grep -c 'outside web root: yes')" = "1" ] && ok "storage is outside the web root" || bad "storage not outside web root"
new_cookie=$(grep -i 'NAAB' "$JAR" | awk '{print $7}')
if [ -n "$new_cookie" ] && [ "$new_cookie" != "$old_cookie" ]; then ok "session regenerated during setup"; else bad "session not regenerated during setup"; fi
APP_COOKIE_NAME=$(grep -i 'NAAB' "$JAR" | awk '{print $6}' | head -1)
if [ -n "$APP_COOKIE_NAME" ] && [ "$APP_COOKIE_NAME" != "NAABSYSCHECK" ]; then ok "session cookie name is per-install"; else bad "session cookie name is not per-install ($APP_COOKIE_NAME)"; fi

code=$(curl -sS -c "$JAR" -b "$JAR" -o "$BODY" -w '%{http_code}' "$APP")
[ "$code" = "200" ] && ok "dashboard after setup returns 200" || bad "dashboard status $code"
contains "overview section open by default" "$BODY" 'class="section" id="sec-overview"'
contains "php runtime section collapsed by default" "$BODY" 'class="section is-collapsed" id="sec-php_runtime"'
contains "toggle sections toolbar button" "$BODY" 'id="toggle-sections"'
contains "has-js flag in dashboard head" "$BODY" "classList.add('has-js')"
contains "overview metric cards" "$BODY" 'class="metric-grid"'
contains "settings link" "$BODY" 'view=settings'
contains "dark dashboard surface" "$BODY" '--card:#1b2330'
contains "summary counts" "$BODY" 'Total checks'
not_contains "no PHP warning text" "$BODY" 'Warning:'
not_contains "no fatal error text" "$BODY" 'Fatal error'
not_contains "no plain password in dashboard" "$BODY" "$PW"
not_contains "no password hash in dashboard" "$BODY" '$2y$'

CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR" -b "$JAR" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=setup" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "password=Another-Passphrase-2026" --data-urlencode "password_confirm=Another-Passphrase-2026" "$APP?action=setup")
[ "$code" = "400" ] && ok "setup route disabled after initialization" || bad "setup route status $code"
contains "setup unavailable message" "$BODY" 'no longer available'

echo "== 4. Login =="
curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" "$APP"
contains "login page no username field" "$BODY" 'name="password"'
not_contains "login page has no username input" "$BODY" 'name="username"'
contains "password recovery instructions" "$BODY" 'Forgot your password?'
contains "recovery mentions private directory" "$BODY" '.naab-syscheck'
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=login" --data-urlencode "csrf=$CSRF" --data-urlencode "password=wrong-password" "$APP?action=login")
[ "$code" = "200" ] && ok "invalid password rejected" || bad "invalid password status $code"
contains "invalid password message" "$BODY" 'Incorrect password'
not_contains "no dashboard after failed login" "$BODY" 'id="sec-php_runtime"'
CSRF=$(csrf_from "$BODY")
old_login_cookie=$(grep -i 'NAAB' "$JAR2" | awk '{print $7}')
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o /dev/null -w '%{http_code}' -X POST \
  --data-urlencode "action=login" --data-urlencode "csrf=$CSRF" --data-urlencode "password=$PW" "$APP?action=login")
[ "$code" = "303" ] && ok "valid login redirects (303)" || bad "login status $code"
new_login_cookie=$(grep -i 'NAAB' "$JAR2" | awk '{print $7}')
if [ -n "$new_login_cookie" ] && [ "$new_login_cookie" != "$old_login_cookie" ]; then ok "session ID regenerated on login"; else bad "session not regenerated on login"; fi

echo "== 5. Settings =="
curl -sS -c "$JAR3" -b "$JAR3" -o "$BODY" "$APP?view=settings"
contains "settings requires authentication" "$BODY" 'name="password"'
not_contains "no settings without auth" "$BODY" 'id="set-ips"'

curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" "$APP?view=settings"
contains "settings page renders" "$BODY" 'id="set-ips"'
contains "settings has general card" "$BODY" 'General'
not_contains "settings has no language dropdown" "$BODY" 'id="set-lang"'
contains "settings storage information" "$BODY" '.naab-syscheck'
contains "settings recovery hint" "$BODY" 'delete the .naab-syscheck folder'
contains "settings dark surface" "$BODY" '--card:#1b2330'
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" -w '%{http_code}' -X POST \
  --data "action=save_settings" "$APP?action=save_settings")
[ "$code" = "403" ] && ok "settings without CSRF rejected (403)" || bad "settings CSRF status $code"

curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" "$APP?view=settings"
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=save_settings" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "session_idle_timeout=10" "$APP?action=save_settings")
[ "$code" = "200" ] && ok "invalid timeout rejected" || bad "invalid timeout status $code"
contains "timeout error message" "$BODY" 'between 300 and 86400'

CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=save_settings" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "session_idle_timeout=1800" \
  --data-urlencode "allowed_ips=999.999.999.999" "$APP?action=save_settings")
[ "$code" = "200" ] && ok "invalid IP rejected" || bad "invalid IP status $code"
contains "invalid IP message" "$BODY" 'not valid'

CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=save_settings" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "session_idle_timeout=900" \
  --data-urlencode "command_probes=1" --data-urlencode "allowed_ips=" --data-urlencode "trusted_proxies=" \
  "$APP?action=save_settings")
[ "$code" = "200" ] && ok "sensitive settings without current password rejected" || bad "step-up status $code"
contains "step-up reauthentication message" "$BODY" 'Enter your current password correctly'

CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -D "$HDR" -o /dev/null -w '%{http_code}' -X POST \
  --data-urlencode "action=save_settings" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "current_password=$PW" \
  --data-urlencode "session_idle_timeout=900" \
  --data-urlencode "command_probes=1" --data-urlencode "allowed_ips=" --data-urlencode "trusted_proxies=" \
  "$APP?action=save_settings")
[ "$code" = "303" ] && ok "valid settings saved" || bad "save settings status $code"
php -r '$s=json_decode(file_get_contents($argv[1]),true); $x=$s["settings"]??[]; exit(($x["session_idle_timeout"]??0)===900 && !empty($x["command_probes"]) ? 0 : 1);' "$APP_STORE/state.json" \
  && ok "settings persisted to private state" || bad "settings not persisted"

echo "== 6. Change password and session invalidation =="
curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" "$APP?view=settings"
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=change_password" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "current_password=nope" --data-urlencode "new_password=New-Test-Passphrase-2026" \
  --data-urlencode "new_password_confirm=New-Test-Passphrase-2026" "$APP?action=change_password")
[ "$code" = "200" ] && ok "wrong current password rejected" || bad "wrong password status $code"
contains "wrong current password message" "$BODY" 'current password is incorrect'
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o /dev/null -w '%{http_code}' -X POST \
  --data-urlencode "action=change_password" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "current_password=$PW" --data-urlencode "new_password=New-Test-Passphrase-2026" \
  --data-urlencode "new_password_confirm=New-Test-Passphrase-2026" "$APP?action=change_password")
[ "$code" = "303" ] && ok "password changed" || bad "change password status $code"

curl -sS -c "$JAR" -b "$JAR" -o "$BODY" "$APP"
contains "other sessions invalidated by password change" "$BODY" 'name="password"'
not_contains "no report for old sessions" "$BODY" 'id="sec-php_runtime"'

curl -sS -c "$JAR3" -b "$JAR3" -o "$BODY" "$APP"
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR3" -b "$JAR3" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=login" --data-urlencode "csrf=$CSRF" --data-urlencode "password=$PW" "$APP?action=login")
[ "$code" = "200" ] && ok "old password rejected after change" || bad "old password status $code"
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR3" -b "$JAR3" -o /dev/null -w '%{http_code}' -X POST \
  --data-urlencode "action=login" --data-urlencode "csrf=$CSRF" --data-urlencode "password=New-Test-Passphrase-2026" "$APP?action=login")
[ "$code" = "303" ] && ok "new password works" || bad "new password status $code"

echo "== 7. Export and print =="
curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" "$APP"
contains "settings persisted probes visible" "$BODY" 'Version probes'
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -D "$HDR" -o "$WORK/report.json" -w '%{http_code}' -X POST \
  --data-urlencode "action=export" --data-urlencode "csrf=$CSRF" "$APP?action=export")
[ "$code" = "200" ] && ok "export returns 200" || bad "export status $code"
contains "export content type" "$HDR" "application/json"
contains "export disposition" "$HDR" "Content-Disposition: attachment"
php -r '$d=json_decode(file_get_contents($argv[1]), true); exit(is_array($d) && isset($d["sections"]) && count($d["sections"])===17 ? 0 : 1);' "$WORK/report.json" \
  && ok "export JSON is valid with 17 sections" || bad "export JSON invalid"
not_contains "export has no password hash" "$WORK/report.json" '$2y$'
not_contains "export has no plain password" "$WORK/report.json" 'New-Test-Passphrase-2026'
contains "export declares redacted CSP nonce" "$WORK/report.json" '"csp_nonce_redacted": true'
if grep -qE 'nonce-[0-9a-f]{16,}' "$WORK/report.json"; then bad "export still contains a CSP nonce"; else ok "export redacts CSP nonce values"; fi
contains "export states path masking" "$WORK/report.json" '"path_masking": "enabled"'
php -r '
  $d = json_decode(file_get_contents($argv[1]), true);
  $c = ["good"=>0,"warning"=>0,"critical"=>0,"unknown"=>0,"info"=>0,"total"=>0];
  $ids=[]; $emitted=0; $refs=0; $findings=[];
  foreach ($d["sections"] as $s) { foreach ($s["groups"] as $g) { if (isset($g["rows"])) { exit(2); } foreach ($g["items"] as $it) {
    $emitted++;
    if (isset($it["counted"]) && !$it["counted"]) { $refs++; continue; }
    $st=$it["status"]; if(!isset($c[$st])){$st="unknown";} $c[$st]++; $c["total"]++;
    $ids[$it["id"]]=1;
    if (($st==="warning"||$st==="critical") && empty($it["reference"])) { $findings[$it["id"]]=1; }
  } } }
  $c["unique_checks"]=count($ids); $c["unique_findings"]=count($findings);
  $c["emitted_total"]=$emitted; $c["referenced_items"]=$refs;
  if ($d["schema"] !== "naab-syscheck.report/2" || ($d["schema_version"] ?? null) !== 2) { exit(3); }
  exit($c === $d["summary"] ? 0 : 1);
' "$WORK/report.json" \
  && ok "exported summary matches canonical unique checks" || bad "exported summary does not match serialized checks"

curl -sS -c "$WORK/jar-anon" -b "$WORK/jar-anon" -o "$WORK/loginpage" "$APP"
anon_csrf=$(csrf_from "$WORK/loginpage")
code=$(curl -sS -c "$WORK/jar-anon" -b "$WORK/jar-anon" -o "$WORK/unauth.json" -w '%{http_code}' -X POST \
  --data-urlencode "action=export" --data-urlencode "csrf=$anon_csrf" "$APP?action=export")
[ "$code" = "401" ] && ok "unauthenticated export is 401" || bad "unauth export status $code"
contains "unauthorized JSON body" "$WORK/unauth.json" 'unauthorized'
code=$(curl -sS -o /dev/null -w '%{http_code}' "$APP?action=export")
[ "$code" = "405" ] && ok "GET export rejected (405)" || bad "GET export status $code"

code=$(curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" -w '%{http_code}' "$APP?action=print")
[ "$code" = "200" ] && ok "authenticated print returns report" || bad "print status $code"
contains "print report has sections" "$BODY" 'id="sec-overview"'
not_contains "print view has no collapsed sections" "$BODY" 'class="section is-collapsed"'
not_contains "print view has no toolbar" "$BODY" 'id="diagnostic-search"'
not_contains "print view has no script" "$BODY" '<script'
contains "print metric cards" "$BODY" 'class="metric-grid"'

# Non-GET/HEAD/POST methods are refused before routing, even authenticated:
# a PUT to the print route must not return the report.
code=$(curl -sS -c "$JAR2" -b "$JAR2" -D "$HDR" -o "$BODY" -w '%{http_code}' -X PUT "$APP?action=print")
[ "$code" = "405" ] && ok "authenticated PUT print rejected (405)" || bad "PUT print status $code"
contains "405 advertises allowed methods" "$HDR" "Allow: GET, HEAD, POST"
not_contains "PUT print returns no report" "$BODY" 'id="sec-overview"'

echo "== 8. Refresh, logout and auth boundaries =="
curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" "$APP"
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o /dev/null -w '%{http_code}' -X POST \
  --data-urlencode "action=refresh" --data-urlencode "csrf=$CSRF" "$APP?action=refresh")
[ "$code" = "303" ] && ok "refresh redirects (303)" || bad "refresh status $code"
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o /dev/null -w '%{http_code}' -X POST \
  --data-urlencode "action=logout" --data-urlencode "csrf=$CSRF" "$APP?action=logout")
[ "$code" = "303" ] && ok "logout redirects (303)" || bad "logout status $code"
curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" "$APP"
contains "session ended after logout" "$BODY" 'name="password"'
not_contains "no report after logout" "$BODY" 'id="sec-php_runtime"'
code=$(curl -sS -o /dev/null -w '%{http_code}' "$APP?action=print")
[ "$code" = "200" ] && ok "print requires authentication" || bad "unauth print status $code"

echo "== 9. Forwarded header spoofing =="
curl -sS -c "$JAR4" -b "$JAR4" -H 'X-Forwarded-For: 1.2.3.4' -H 'X-Real-IP: 1.2.3.4' -o "$BODY" "$APP"
not_contains "spoofed X-Forwarded-For ignored" "$BODY" '1.2.3.4'
not_contains "spoofed X-Real-IP ignored" "$BODY" '1.2.3.4'

echo "== 10. Production file first run =="
# Section 10 assumes the production file was never initialized on this
# machine. If a developer already ran first-time setup against it, skip
# the stateful checks instead of failing (and never reset real state).
PROD_STORE="$(storage_path "$FILE_PROD")"
if [ -n "$PROD_STORE" ] && [ -f "$PROD_STORE/state.json" ]; then
  echo "SKIP: production file is already initialized on this machine; first-run checks skipped"
else
  code=$(curl -sS -o "$BODY" -w '%{http_code}' "$PROD")
  [ "$code" = "200" ] && ok "production file shows setup wizard" || bad "production status $code"
  contains "production setup page" "$BODY" 'Welcome to NaaB SysCheck'
  not_contains "production exposes no diagnostics" "$BODY" 'id="sec-php_runtime"'
  not_contains "production has no embedded demo password" "$BODY" 'demo-password'
fi
[ "$(grep -c 'REPLACE_WITH_PASSWORD_HASH' "$FILE_PROD")" = "0" ] && ok "production has no hash placeholder" || bad "placeholder remains"
[ "$(grep -c 'naab-demo-password' "$FILE_PROD")" = "0" ] && ok "production has no demo credential" || bad "demo credential present"

echo "== 11. IP allowlist (isolated installation) =="
cp "$FILE_PROD" "$TMP_IP"
IP_URL="$BASE/$TMP_IP"
reset_store "$(storage_path "$TMP_IP")"
IP_JAR="$WORK/ipjar"
curl -sS -c "$IP_JAR" -b "$IP_JAR" -o "$BODY" "$IP_URL"
CSRF=$(csrf_from "$BODY")
curl -sS -c "$IP_JAR" -b "$IP_JAR" -o /dev/null -X POST \
  --data-urlencode "action=setup" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "password=Ip-Test-Passphrase-2026" --data-urlencode "password_confirm=Ip-Test-Passphrase-2026" "$IP_URL?action=setup"
curl -sS -c "$IP_JAR" -b "$IP_JAR" -o "$BODY" "$IP_URL?view=settings"
IP_COOKIE_NAME=$(grep -i 'NAAB' "$IP_JAR" | awk '{print $6}' | head -1)
if [ -n "$IP_COOKIE_NAME" ] && [ -n "$APP_COOKIE_NAME" ] && [ "$IP_COOKIE_NAME" != "$APP_COOKIE_NAME" ]; then ok "same-directory installs use distinct session cookies"; else bad "same-directory installs share a session cookie ($APP_COOKIE_NAME vs $IP_COOKIE_NAME)"; fi
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$IP_JAR" -b "$IP_JAR" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=save_settings" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "current_password=Ip-Test-Passphrase-2026" \
  --data-urlencode "session_idle_timeout=1800" \
  --data-urlencode "allowed_ips=203.0.113.7" "$IP_URL?action=save_settings")
contains "settings save that would lock out the current client is refused" "$BODY" 'lock you out'
# Stage the allowlist directly in state (the recovery path an administrator
# with file access would use), then verify the gate itself on the next request.
IP_STORE=$(storage_path "$TMP_IP")
php -r '
  $p = $argv[1];
  $s = json_decode(file_get_contents($p), true);
  $s["settings"]["allowed_ips"] = ["203.0.113.7"];
  file_put_contents($p, json_encode($s));
' "$IP_STORE/state.json"
code=$(curl -sS -o "$BODY" -w '%{http_code}' "$IP_URL")
[ "$code" = "403" ] && ok "IP allowlist blocks unknown client (403)" || bad "IP allowlist status $code"
contains "IP denied message" "$BODY" 'not allowed'
not_contains "no diagnostics for blocked IP" "$BODY" 'id="sec-php_runtime"'
reset_store "$(storage_path "$TMP_IP")"
rm -f "$TMP_IP"

echo "== 12. Corrupt state fails closed =="
cp "$APP_STORE/state.json" "$WORK/state.bak"
printf '{corrupt' > "$APP_STORE/state.json"
code=$(curl -sS -o "$BODY" -w '%{http_code}' "$APP")
[ "$code" = "500" ] && ok "corrupt state rejected (500)" || bad "corrupt state status $code"
contains "storage failure page" "$BODY" 'Private storage is unavailable'
not_contains "no setup offered on corrupt state" "$BODY" 'Welcome to NaaB SysCheck'
not_contains "no diagnostics on corrupt state" "$BODY" 'id="sec-php_runtime"'
cp "$WORK/state.bak" "$APP_STORE/state.json"

echo "== 13. Login throttling =="
php -r 'foreach (glob($argv[1] . "/.throttle-*") as $f) { @unlink($f); }' "$APP_STORE"
JAR5="$WORK/jar5"
curl -sS -c "$JAR5" -b "$JAR5" -o "$BODY" "$APP"
CSRF=$(csrf_from "$BODY")
locked=0
for i in 1 2 3 4 5 6; do
  code=$(curl -sS -c "$JAR5" -b "$JAR5" -o "$BODY" -w '%{http_code}' -X POST \
    --data-urlencode "action=login" --data-urlencode "csrf=$CSRF" --data-urlencode "password=bad-$i" "$APP?action=login")
  if [ "$code" = "429" ]; then locked=1; fi
  CSRF=$(csrf_from "$BODY")
done
[ "$locked" = "1" ] && ok "repeated failures trigger 429 lockout" || bad "no lockout after repeated failures"

echo "== 14. Session User-Agent binding =="
curl -sS -c "$JAR3" -b "$JAR3" -o "$BODY" "$APP"
contains "session valid with original user agent" "$BODY" 'id="sec-overview"'
curl -sS -c "$JAR3" -b "$JAR3" -A "NaaB-Other-Agent/1.0" -o "$BODY" "$APP"
contains "user-agent mismatch drops privileges" "$BODY" 'name="password"'
not_contains "no report after user-agent mismatch" "$BODY" 'id="sec-php_runtime"'

echo
echo "RESULT: $pass passed, $fail failed"
[ "$fail" -eq 0 ] || exit 1
