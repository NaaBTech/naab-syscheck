#!/usr/bin/env bash
# HTTP functional and security tests for NaaB SysCheck (development only).
# Requires a running server: php -S 127.0.0.1:8099 -t .
# The suite resets only this installation's private data directory.
set -u

BASE="http://127.0.0.1:8099"
DEV="$BASE/dev/naab-syscheck-dev.php"
PROD="$BASE/naab-syscheck.php"
FILE_DEV="dev/naab-syscheck-dev.php"
FILE_PROD="naab-syscheck.php"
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

setup_instance() {
  local url="$1" jar="$2" body="$3" password="$4"
  curl -sS -c "$jar" -b "$jar" -o "$body" "$url?lang=en"
  local token
  token=$(csrf_from "$body")
  curl -sS -c "$jar" -b "$jar" -o /dev/null -X POST \
    --data-urlencode "action=setup" --data-urlencode "csrf=$token" \
    --data-urlencode "password=$password" --data-urlencode "password_confirm=$password" \
    "$url?action=setup"
}

cleanup() {
  rm -rf "$WORK"
  reset_store "$(storage_path "$FILE_DEV")"
  reset_store "$(storage_path dev/naab-syscheck-ip.php)"
  rm -f dev/naab-syscheck-ip.php
}
trap cleanup EXIT

echo "== 0. Reset development installation =="
reset_store "$(storage_path "$FILE_DEV")"
DEV_STORE=$(storage_path "$FILE_DEV")
[ -n "$DEV_STORE" ] && ok "private storage path available" || bad "no private storage path"
[ -f "$DEV_STORE/state.json" ] && bad "state should not exist before setup" || ok "no state before first run"

echo "== 1. First-run setup page =="
code=$(curl -sS -c "$JAR" -b "$JAR" -D "$HDR" -o "$BODY" -w '%{http_code}' "$DEV")
[ "$code" = "200" ] && ok "setup page returns 200" || bad "setup page status $code"
contains "English is default (ltr)" "$BODY" 'dir="ltr"'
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

old_cookie=$(grep -i 'NAABSYSCHECK' "$JAR" | awk '{print $7}')
CSRF=$(csrf_from "$BODY")

echo "== 2. Setup validation =="
code=$(curl -sS -c "$JAR" -b "$JAR" -o "$BODY" -w '%{http_code}' -X POST \
  --data "action=setup&password=short&password_confirm=short" "$DEV?action=setup")
[ "$code" = "403" ] && ok "setup without CSRF rejected (403)" || bad "setup CSRF status $code"
code=$(curl -sS -c "$JAR" -b "$JAR" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=setup" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "password=short" --data-urlencode "password_confirm=short" "$DEV?action=setup")
[ "$code" = "200" ] && ok "short password rejected" || bad "short password status $code"
contains "short password message" "$BODY" 'at least 12 characters'
not_contains "no state after rejected setup" "$BODY" 'id="sec-php_runtime"'
[ -f "$DEV_STORE/state.json" ] && bad "state created by rejected setup" || ok "no state after rejected setup"

CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR" -b "$JAR" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=setup" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "password=$PW" --data-urlencode "password_confirm=Different-Passphrase-2026" "$DEV?action=setup")
[ "$code" = "200" ] && ok "mismatched confirmation rejected" || bad "mismatch status $code"
contains "mismatch message" "$BODY" 'do not match'
[ -f "$DEV_STORE/state.json" ] && bad "state created by mismatch" || ok "no state after mismatch"

echo "== 3. Complete setup =="
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR" -b "$JAR" -D "$HDR" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=setup" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "password=$PW" --data-urlencode "password_confirm=$PW" "$DEV?action=setup")
[ "$code" = "303" ] && ok "setup completes with redirect (303)" || bad "setup status $code"
contains "redirect to dashboard" "$HDR" "Location: /dev/naab-syscheck-dev.php"
[ -f "$DEV_STORE/state.json" ] && ok "private state file created" || bad "state file missing"
php -r '$s=json_decode(file_get_contents($argv[1]),true); exit(is_array($s) && isset($s["password_hash"]) && strlen($s["password_hash"])>20 ? 0 : 1);' "$DEV_STORE/state.json" \
  && ok "state contains a hashed password" || bad "state hash invalid"
not_contains "plain password not stored" "$DEV_STORE/state.json" "$PW"
[ "$(php "$FILE_DEV" --storage | grep -c 'outside web root: yes')" = "1" ] && ok "storage is outside the web root" || bad "storage not outside web root"
new_cookie=$(grep -i 'NAABSYSCHECK' "$JAR" | awk '{print $7}')
if [ -n "$new_cookie" ] && [ "$new_cookie" != "$old_cookie" ]; then ok "session regenerated during setup"; else bad "session not regenerated during setup"; fi

code=$(curl -sS -c "$JAR" -b "$JAR" -o "$BODY" -w '%{http_code}' "$DEV?lang=en")
[ "$code" = "200" ] && ok "dashboard after setup returns 200" || bad "dashboard status $code"
contains "overview section" "$BODY" 'id="sec-overview"'
contains "php runtime section" "$BODY" 'id="sec-php_runtime"'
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
  --data-urlencode "password=Another-Passphrase-2026" --data-urlencode "password_confirm=Another-Passphrase-2026" "$DEV?action=setup")
[ "$code" = "400" ] && ok "setup route disabled after initialization" || bad "setup route status $code"
contains "setup unavailable message" "$BODY" 'no longer available'

echo "== 4. Login =="
curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" "$DEV?lang=en"
contains "login page no username field" "$BODY" 'name="password"'
not_contains "login page has no username input" "$BODY" 'name="username"'
contains "password recovery instructions" "$BODY" 'Forgot your password?'
contains "recovery mentions private directory" "$BODY" '.naab-syscheck'
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=login" --data-urlencode "csrf=$CSRF" --data-urlencode "password=wrong-password" "$DEV?action=login")
[ "$code" = "200" ] && ok "invalid password rejected" || bad "invalid password status $code"
contains "invalid password message" "$BODY" 'Incorrect password'
not_contains "no dashboard after failed login" "$BODY" 'id="sec-php_runtime"'
CSRF=$(csrf_from "$BODY")
old_login_cookie=$(grep -i 'NAABSYSCHECK' "$JAR2" | awk '{print $7}')
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o /dev/null -w '%{http_code}' -X POST \
  --data-urlencode "action=login" --data-urlencode "csrf=$CSRF" --data-urlencode "password=$PW" "$DEV?action=login")
[ "$code" = "303" ] && ok "valid login redirects (303)" || bad "login status $code"
new_login_cookie=$(grep -i 'NAABSYSCHECK' "$JAR2" | awk '{print $7}')
if [ -n "$new_login_cookie" ] && [ "$new_login_cookie" != "$old_login_cookie" ]; then ok "session ID regenerated on login"; else bad "session not regenerated on login"; fi

echo "== 5. Settings =="
curl -sS -c "$JAR3" -b "$JAR3" -o "$BODY" "$DEV?view=settings&lang=en"
contains "settings requires authentication" "$BODY" 'name="password"'
not_contains "no settings without auth" "$BODY" 'id="set-ips"'

curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" "$DEV?view=settings&lang=en"
contains "settings page renders" "$BODY" 'id="set-ips"'
contains "settings has general card" "$BODY" 'Default language'
contains "settings storage information" "$BODY" '.naab-syscheck'
contains "settings recovery hint" "$BODY" 'delete the .naab-syscheck folder'
contains "settings dark surface" "$BODY" '--card:#1b2330'
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" -w '%{http_code}' -X POST \
  --data "action=save_settings" "$DEV?action=save_settings")
[ "$code" = "403" ] && ok "settings without CSRF rejected (403)" || bad "settings CSRF status $code"

# A 403 page has no form; fetch the settings page again for a current token.
curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" "$DEV?view=settings&lang=en"
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=save_settings" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "language=en" --data-urlencode "session_idle_timeout=10" "$DEV?action=save_settings")
[ "$code" = "200" ] && ok "invalid timeout rejected" || bad "invalid timeout status $code"
contains "timeout error message" "$BODY" 'between 300 and 86400'

CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=save_settings" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "language=en" --data-urlencode "session_idle_timeout=1800" \
  --data-urlencode "allowed_ips=999.999.999.999" "$DEV?action=save_settings")
[ "$code" = "200" ] && ok "invalid IP rejected" || bad "invalid IP status $code"
contains "invalid IP message" "$BODY" 'not valid'

CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -D "$HDR" -o /dev/null -w '%{http_code}' -X POST \
  --data-urlencode "action=save_settings" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "language=fa" --data-urlencode "session_idle_timeout=900" \
  --data-urlencode "command_probes=1" --data-urlencode "allowed_ips=" --data-urlencode "trusted_proxies=" \
  "$DEV?action=save_settings")
[ "$code" = "303" ] && ok "valid settings saved" || bad "save settings status $code"
php -r '$s=json_decode(file_get_contents($argv[1]),true); $x=$s["settings"]??[]; exit(($x["language"]??"")==="fa" && ($x["session_idle_timeout"]??0)===900 && !empty($x["command_probes"]) ? 0 : 1);' "$DEV_STORE/state.json" \
  && ok "settings persisted to private state" || bad "settings not persisted"

curl -sS -c "$JAR4" -b "$JAR4" -o "$BODY" "$DEV"
contains "stored default language applies to new visitors (rtl)" "$BODY" 'dir="rtl"'
curl -sS -c "$JAR4" -b "$JAR4" -o "$BODY" "$DEV?lang=en"
contains "language switch to English" "$BODY" 'dir="ltr"'
curl -sS -c "$JAR4" -b "$JAR4" -o "$BODY" "$DEV"
contains "language choice persists in browser" "$BODY" 'dir="ltr"'
not_contains "no script injection via lang" "$BODY" 'lang=<'
curl -sS -c "$JAR4" -b "$JAR4" -o "$BODY" "$DEV?lang=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
not_contains "invalid lang not reflected" "$BODY" '<script>alert(1)</script>'

echo "== 6. Change password and session invalidation =="
curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" "$DEV?view=settings&lang=en"
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=change_password" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "current_password=nope" --data-urlencode "new_password=New-Test-Passphrase-2026" \
  --data-urlencode "new_password_confirm=New-Test-Passphrase-2026" "$DEV?action=change_password")
[ "$code" = "200" ] && ok "wrong current password rejected" || bad "wrong password status $code"
contains "wrong current password message" "$BODY" 'current password is incorrect'
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o /dev/null -w '%{http_code}' -X POST \
  --data-urlencode "action=change_password" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "current_password=$PW" --data-urlencode "new_password=New-Test-Passphrase-2026" \
  --data-urlencode "new_password_confirm=New-Test-Passphrase-2026" "$DEV?action=change_password")
[ "$code" = "303" ] && ok "password changed" || bad "change password status $code"

curl -sS -c "$JAR" -b "$JAR" -o "$BODY" "$DEV"
contains "other sessions invalidated by password change" "$BODY" 'name="password"'
not_contains "no report for old sessions" "$BODY" 'id="sec-php_runtime"'

curl -sS -c "$JAR3" -b "$JAR3" -o "$BODY" "$DEV"
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR3" -b "$JAR3" -o "$BODY" -w '%{http_code}' -X POST \
  --data-urlencode "action=login" --data-urlencode "csrf=$CSRF" --data-urlencode "password=$PW" "$DEV?action=login")
[ "$code" = "200" ] && ok "old password rejected after change" || bad "old password status $code"
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR3" -b "$JAR3" -o /dev/null -w '%{http_code}' -X POST \
  --data-urlencode "action=login" --data-urlencode "csrf=$CSRF" --data-urlencode "password=New-Test-Passphrase-2026" "$DEV?action=login")
[ "$code" = "303" ] && ok "new password works" || bad "new password status $code"

echo "== 7. Export and print =="
curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" "$DEV?lang=en"
contains "settings persisted probes visible" "$BODY" 'Version probes'
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -D "$HDR" -o "$WORK/report.json" -w '%{http_code}' -X POST \
  --data-urlencode "action=export" --data-urlencode "csrf=$CSRF" "$DEV?action=export")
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

# Use a fresh, definitely anonymous session.
curl -sS -c "$WORK/jar-anon" -b "$WORK/jar-anon" -o "$WORK/loginpage" "$DEV"
anon_csrf=$(csrf_from "$WORK/loginpage")
code=$(curl -sS -c "$WORK/jar-anon" -b "$WORK/jar-anon" -o "$WORK/unauth.json" -w '%{http_code}' -X POST \
  --data-urlencode "action=export" --data-urlencode "csrf=$anon_csrf" "$DEV?action=export")
[ "$code" = "401" ] && ok "unauthenticated export is 401" || bad "unauth export status $code"
contains "unauthorized JSON body" "$WORK/unauth.json" 'unauthorized'
code=$(curl -sS -o /dev/null -w '%{http_code}' "$DEV?action=export")
[ "$code" = "405" ] && ok "GET export rejected (405)" || bad "GET export status $code"

code=$(curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" -w '%{http_code}' "$DEV?lang=en&action=print")
[ "$code" = "200" ] && ok "authenticated print returns report" || bad "print status $code"
contains "print report has sections" "$BODY" 'id="sec-overview"'
not_contains "print view has no toolbar" "$BODY" 'id="diagnostic-search"'
not_contains "print view has no script" "$BODY" '<script'
contains "print metric cards" "$BODY" 'class="metric-grid"'

echo "== 8. Refresh, logout and auth boundaries =="
CSRF=$(csrf_from "$BODY")
# print view has no CSRF field in the toolbar; fetch dashboard for a token.
curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" "$DEV?lang=en"
CSRF=$(csrf_from "$BODY")
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o /dev/null -w '%{http_code}' -X POST \
  --data-urlencode "action=refresh" --data-urlencode "csrf=$CSRF" "$DEV?action=refresh")
[ "$code" = "303" ] && ok "refresh redirects (303)" || bad "refresh status $code"
code=$(curl -sS -c "$JAR2" -b "$JAR2" -o /dev/null -w '%{http_code}' -X POST \
  --data-urlencode "action=logout" --data-urlencode "csrf=$CSRF" "$DEV?action=logout")
[ "$code" = "303" ] && ok "logout redirects (303)" || bad "logout status $code"
curl -sS -c "$JAR2" -b "$JAR2" -o "$BODY" "$DEV"
contains "session ended after logout" "$BODY" 'name="password"'
not_contains "no report after logout" "$BODY" 'id="sec-php_runtime"'
code=$(curl -sS -o /dev/null -w '%{http_code}' "$DEV?action=print")
[ "$code" = "200" ] && ok "print requires authentication" || bad "unauth print status $code"

echo "== 9. Forwarded header spoofing =="
curl -sS -c "$JAR4" -b "$JAR4" -H 'X-Forwarded-For: 1.2.3.4' -H 'X-Real-IP: 1.2.3.4' -o "$BODY" "$DEV"
not_contains "spoofed X-Forwarded-For ignored" "$BODY" '1.2.3.4'
not_contains "spoofed X-Real-IP ignored" "$BODY" '1.2.3.4'

echo "== 10. Production file first run =="
code=$(curl -sS -o "$BODY" -w '%{http_code}' "$PROD?lang=en")
[ "$code" = "200" ] && ok "production file shows setup wizard" || bad "production status $code"
contains "production setup page" "$BODY" 'Welcome to NaaB SysCheck'
not_contains "production exposes no diagnostics" "$BODY" 'id="sec-php_runtime"'
not_contains "production has no embedded demo password" "$BODY" 'demo-password'
[ "$(grep -c 'REPLACE_WITH_PASSWORD_HASH' "$FILE_PROD")" = "0" ] && ok "production has no hash placeholder" || bad "placeholder remains"
[ "$(grep -c 'naab-demo-password' "$FILE_PROD")" = "0" ] && ok "production has no demo credential" || bad "demo credential present"

echo "== 11. IP allowlist (isolated installation) =="
cp "$FILE_PROD" dev/naab-syscheck-ip.php
IP_FILE="dev/naab-syscheck-ip.php"
IP_URL="$BASE/dev/naab-syscheck-ip.php"
reset_store "$(storage_path "$IP_FILE")"
IP_JAR="$WORK/ipjar"
curl -sS -c "$IP_JAR" -b "$IP_JAR" -o "$BODY" "$IP_URL?lang=en"
CSRF=$(csrf_from "$BODY")
curl -sS -c "$IP_JAR" -b "$IP_JAR" -o /dev/null -X POST \
  --data-urlencode "action=setup" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "password=Ip-Test-Passphrase-2026" --data-urlencode "password_confirm=Ip-Test-Passphrase-2026" "$IP_URL?action=setup"
curl -sS -c "$IP_JAR" -b "$IP_JAR" -o "$BODY" "$IP_URL?view=settings&lang=en"
CSRF=$(csrf_from "$BODY")
curl -sS -c "$IP_JAR" -b "$IP_JAR" -o /dev/null -X POST \
  --data-urlencode "action=save_settings" --data-urlencode "csrf=$CSRF" \
  --data-urlencode "language=en" --data-urlencode "session_idle_timeout=1800" \
  --data-urlencode "allowed_ips=203.0.113.7" "$IP_URL?action=save_settings"
code=$(curl -sS -o "$BODY" -w '%{http_code}' "$IP_URL?lang=en")
[ "$code" = "403" ] && ok "IP allowlist blocks unknown client (403)" || bad "IP allowlist status $code"
contains "IP denied message" "$BODY" 'not allowed'
not_contains "no diagnostics for blocked IP" "$BODY" 'id="sec-php_runtime"'
IP_STORE=$(storage_path "$IP_FILE")
rm -f "$IP_FILE"
reset_store "$IP_STORE"

echo "== 12. Corrupt state fails closed =="
cp "$DEV_STORE/state.json" "$WORK/state.bak"
printf '{corrupt' > "$DEV_STORE/state.json"
code=$(curl -sS -o "$BODY" -w '%{http_code}' "$DEV")
[ "$code" = "500" ] && ok "corrupt state rejected (500)" || bad "corrupt state status $code"
contains "storage failure page" "$BODY" 'Private storage is unavailable'
not_contains "no setup offered on corrupt state" "$BODY" 'Welcome to NaaB SysCheck'
not_contains "no diagnostics on corrupt state" "$BODY" 'id="sec-php_runtime"'
cp "$WORK/state.bak" "$DEV_STORE/state.json"

echo "== 13. Login throttling =="
php -r 'foreach (glob($argv[1] . "/.throttle-*") as $f) { @unlink($f); }' "$DEV_STORE"
JAR5="$WORK/jar5"
curl -sS -c "$JAR5" -b "$JAR5" -o "$BODY" "$DEV"
CSRF=$(csrf_from "$BODY")
locked=0
for i in 1 2 3 4 5 6; do
  code=$(curl -sS -c "$JAR5" -b "$JAR5" -o "$BODY" -w '%{http_code}' -X POST \
    --data-urlencode "action=login" --data-urlencode "csrf=$CSRF" --data-urlencode "password=bad-$i" "$DEV?action=login")
  if [ "$code" = "429" ]; then locked=1; fi
  CSRF=$(csrf_from "$BODY")
done
[ "$locked" = "1" ] && ok "repeated failures trigger 429 lockout" || bad "no lockout after repeated failures"

echo
echo "RESULT: $pass passed, $fail failed"
[ "$fail" -eq 0 ] || exit 1
