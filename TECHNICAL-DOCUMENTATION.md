# NaaB SysCheck — Technical Documentation

This document describes the internals of the single-file application
`naab-syscheck.php`: architecture, request lifecycle, private storage,
authentication, diagnostics, theming, security and build process.

It is intended for maintainers, reviewers and security auditors.

---

## 1. Design constraints

- Production runtime is exactly **one PHP file**, PHP ≥ 7.4, no dependencies.
- No framework, autoloader, Composer package, database or external service.
- All PHP, HTML, CSS, JavaScript, SVG icons and the English UI dictionary are embedded.
- Collection, rendering, authentication and storage are separate layers.
- Every collector is independent and error-isolated.
- Missing information is reported as **Unknown**, never fabricated.
- The interface is **English / LTR** with a professional dark theme and embedded NaaB Tech monogram branding.

---

## 2. Source layout and build

Development sources live in `src/` as PHP bodies (no opening `<?php` tag).
`build.php` concatenates them into the distributable file.

| Source part | Responsibility |
| --- | --- |
| `00_header.php` | File header, inline documentation, the single-file contract |
| `01_config.php` | Default configuration array — **no password hash or secret** |
| `02_core.php` | Status model, configuration merge, formatting, redaction, file/command helpers, sessions, CSRF, headers, throttling, `NaabAuth` |
| `02_storage.php` | `NaabStore`: private directory resolution, state validation, atomic persistence |
| `03_collectors_system.php` | OS/container/virtualization, hardware, memory, storage, network collectors |
| `03_i18n.php` | Embedded English UI labels and diagnostic descriptions |
| `03_lifecycle.php` | Offline, date-stamped upstream lifecycle registry for PHP, Python and Node.js |
| `04_collectors_php.php` | Web server, PHP runtime, extensions, INI, database, software, cache, security, permissions, time, advanced collectors |
| `05_report_core.php` | Report assembly; overview, hardware, OS, memory, storage, network, web sections |
| `06_report_php.php` | PHP runtime/extensions/INI, software, database, cache, security, permissions, time, advanced sections |
| `06b_css.php` | The complete dark theme, collapsible sections, responsive rules and print stylesheet |
| `07_render.php` | NaaB SVG logo/favicon, UI icons, HTML renderer, dashboard, setup, login, settings, error/print views |
| `08_js.php` | Embedded client script and the bootstrap/router (`naab_dispatch`, handlers, CLI) |

Build command:

```bash
php build.php          # builds naab-syscheck.php
```

`build.php` performs no credential injection. The production file starts
uninitialized and shows the setup wizard on first visit.

`tools/check.php` loads `naab-syscheck.php` in no-boot mode (`NAAB_SYSCHECK_NO_BOOT`)
to build a report, render every page, and verify labels, brand assets, and
default collapsed/expanded section state. `tools/http-test.sh` runs the
HTTP/security suite against an isolated temporary copy served via `php -S`.
`tests/report-regression.php` asserts report consistency, units, lifecycle,
provenance, aliases, references, UI contracts, and schema invariants;
`tests/report-invariant.php` independently validates a serialized export;
`tools/cli-report-check.sh` produces a real CLI export through private storage
and runs that invariant.

---

## 3. Request lifecycle

```text
naab_bootstrap($config)
  ├─ normalize configuration
  ├─ CLI? → --report / --storage helpers, exit
  ├─ generate CSP nonce, send security headers, start output buffer
  └─ naab_dispatch($config, $nonce)
       ├─ NaabStore::init()                no → storage error page, stop
       ├─ corrupt existing state           → storage error page, stop
       ├─ merge persisted settings over file defaults
       ├─ start hardened session (or stop with error page)
       ├─ IP allowlist check               no → 403, stop
       ├─ not initialized?
       │    ├─ POST setup with CSRF        → validate, hash, initialize, session, 303
       │    └─ GET                          → setup wizard, stop
       ├─ POST?
       │    ├─ validate action + CSRF
       │    ├─ login                       → throttle, verify, regenerate, 303
       │    ├─ logout                      → destroy session, 303
       │    ├─ refresh                     → auth check, 303
       │    ├─ export                      → auth check, JSON download
       │    ├─ save_settings               → auth check, validate, persist, 303
       │    └─ change_password             → auth check, verify, bump auth_version, 303
       ├─ GET action=export                → 405
       ├─ GET action=print                 → auth check, report, print view
       ├─ GET view=settings                → auth check, settings page
       ├─ authenticated                    → collect, render dashboard
       └─ otherwise                        → login page
```

Diagnostics are collected **after** authentication, inside the rendering request.
Nothing is cached server-side; each dashboard refresh is a new snapshot.

---

## 4. Configuration and settings

`01_config.php` defines defaults only:

```php
$NAAB_SYSCHECK_CONFIG = [
    'allowed_ips'          => [],
    'trusted_proxies'      => [],
    'command_probes'       => false,
    'show_sensitive_paths' => false,
    'session_idle_timeout' => 1800,
    'login_max_attempts'   => 5,
    'login_lockout_seconds'=> 300,
];
```

There is deliberately no password hash. `naab_config_load()` normalizes file
values and clamps ranges. After setup, persisted settings merge over the file
defaults (`naab_config_with_settings()`); allowed persisted keys are IP allowlist,
trusted proxies, probes, sensitive paths and idle timeout.

The Settings page submits all values in one POST. `naab_settings_from_post()`
clamps the timeout to 300–86400 seconds, parses IP lists, and returns invalid
entries for display. `NaabStore::updateSettings()` re-reads the current state
under the exclusive state lock before persisting the normalized array, so it
cannot overwrite a concurrent password change. Login attempt/lockout limits remain
file-level defaults and are intentionally not exposed as an ordinary setting.

---

## 5. Private runtime storage

`NaabStore` (in `02_storage.php`) is the only component that writes persistent
data. It is initialized before configuration is finalized and before any
collector runs.

### 5.1 Location resolution

Candidates, in order (`persistent` unless noted):

1. `NAAB_SYSCHECK_DATA_DIR`, when the administrator defines that constant;
2. `HOME` environment/`$_SERVER` value;
3. `USERPROFILE`;
4. POSIX home of the effective user (`posix_getpwuid(posix_geteuid())`), if available;
5. parent of the document root;
6. parent of the application directory (`dirname(__DIR__)`);
7. system temporary storage, marked `temporary`: `sys_get_temp_dir()`,
   `TMPDIR`/`TMP`/`TEMP` from the environment, then `/tmp` and `/var/tmp`
   (existing directories only, POSIX platforms).

`get_current_user()` is deliberately **not** used to identify the execution
user: it returns the owner of the script file, which is usually `root` even
when PHP-FPM serves the request as an unprivileged pool user.

In a web SAPI the store requires a real `DOCUMENT_ROOT`; without one it fails
closed (`document_root_unavailable`) rather than treating the script directory
as the document root, which could misclassify a nested script's parent as
outside the web root. The script-directory proxy is used only for trusted CLI
diagnostics, and as an exclusion root (never as an allowance) otherwise. If a
state exists in any candidate backend or layout (primary or anti-squatting
alternate) but the selected directory is empty, selection is refused
(`backend_changed`) instead of resurrecting first-run setup. This covers a
higher-priority backend becoming writable after state was created elsewhere
and a squatted primary container being removed after the alternate layout
was used. The administrator must deliberately move or delete the old state
directory to proceed.

For each existing, writable candidate directory, the store builds
`<base>/.naab-syscheck`. Checks performed before use:

- reject if `.naab-syscheck` is a symbolic link (checked before and after
  `mkdir()`, so a race cannot substitute one);
- reject if it exists but is not a directory;
- create it with mode `0700` if missing (then `chmod(0700)` so the process umask
  cannot widen it);
- resolve `realpath()` and verify it is a directory;
- reject any path inside the document root (case-insensitive on Windows);
- require it to be writable;
- on POSIX, require mode bits no more permissive than `0700`;
- create and delete a random `.write-probe-*` file: this proves the process can
  write there and yields the process's real effective UID from the file owner,
  so ownership is verified even when the `posix` extension is absent (common in
  minimal PHP-FPM builds);
- require the directory owner to equal that UID.

Creating the child directory first and then requiring `0700` plus ownership
means a world-writable parent such as `/tmp` (`1777`) is acceptable: another OS
user cannot read the application's directory, and a pre-created directory owned
by someone else is rejected with `owner_mismatch`.

Then an installation directory is created as
`<base>/.naab-syscheck/<key>/`, where

```text
key = substr(sha256(normalized __FILE__), 0, 16)
```

The same checks are applied to the installation directory. This separates two
copies of the file at different paths on the same account.

On Windows, POSIX mode and ownership checks are skipped because Windows ACLs are
not represented by mode bits; the outside-document-root and symlink checks still
apply.

### 5.2 Fail-closed behavior

If no candidate passes every check, `init()` returns false. `naab_dispatch()`
then returns HTTP 500 with a generic storage-error page and logs only the reason
code. There is **no fallback** to the document root or a public file, and setup
is not offered because a password could not be stored privately.

The system temporary directory is a validated candidate, not a blind fallback:
it must pass the same canonical-path, symlink, ownership and permission checks,
and the application always writes into its own `0700` child directory.

### 5.2.1 Backend kind and operator notice

`NaabStore::kind()` returns `persistent` or `temporary`;
`NaabStore::isTemporary()` is true for the temporary backend. The authenticated
Settings card shows the backend together with the resolved path and mode. When
the backend is temporary it also renders one informational note explaining that
temporary-file cleanup, host maintenance or a restart may delete the directory
and require a new password. Nothing is shown on the login or dashboard pages, so
this never becomes a repeated warning.

If the directory disappears, the store simply resolves the same deterministic
path again and `stateExists()` is false, so the normal first-time setup flow runs
with no error. The path is derived from `sha256(__FILE__)`, which is stable
across workers, requests and restarts for a given deployment.

### 5.2.2 CLI versus web context

`--storage` prints `execution context`, `effective user`, `document root`, the
selected backend/path and every candidate with its rejection reason, ending with
a note that a web server may run as a different user. The CLI never mutates
state. Because the CLI runs as the shell user (often `root`), its location may
differ from the web process's; only the authenticated Settings card describes
the web execution context.

### 5.3 State file

`state.json` (mode `0600` where supported) holds:

```json
{
  "version": 1,
  "install_id": "…random 16 bytes…",
  "created_at": 1795681266,
  "password_hash": "$2y$…",
  "password_changed_at": 1795681266,
  "auth_version": "…random 8 bytes…",
  "settings": { }
}
```

Validation on read:

- file readable, at most 64 KB;
- valid JSON object;
- non-empty password hash that `password_get_info()` recognises;
- missing optional fields receive safe defaults (the `version` field is kept for
  future migrations).

A file that exists but fails validation is treated as **corrupt**: the app shows
the storage error page and refuses setup, so a damaged state cannot silently
reset authentication.

### 5.4 Atomic writes and locking

- A `.lock` file is opened with `fopen('c')` and `flock()`; reads take a shared
  lock, writes an exclusive lock.
- Writes go to a random temporary file in the same directory, `file_put_contents`
  with `LOCK_EX`, `chmod 0600`, then `rename()`.
- If `rename()` cannot replace the destination (some Windows configurations), the
  code falls back to a locked in-place write.
- Settings and password updates use a read-modify-write under that exclusive
  lock. A password write also checks the hash it was derived from; if another
  request changed the password first, the stale write is rejected instead of
  restoring the old credential. Settings writes preserve the current
  `auth_version` and hash.
- Setup takes `setup.lock`, re-reads state under the lock, and refuses to
  overwrite an existing installation. A concurrent losing request is redirected
  to login instead of destroying the winner's state.

### 5.5 Throttle files

`NaabThrottle` stores failures in `<install-dir>/.throttle-<hash>.json` files,
keyed by installation seed plus a normalised client key: IPv4 is exact,
IPv4-mapped IPv6 becomes its IPv4 form, and IPv6 collapses to its `/64`, so
address rotation inside one allocation cannot reset the budget. A second,
install-wide bucket with a higher threshold (40 failures, or 8× the per-address
limit) applies across all addresses, and is also the bucket used when no valid
client IP can be determined. Each file is limited to 2 KB on read and written
under `LOCK_EX`; expired per-address files are pruned opportunistically. A
session counter mirrors the primary bucket as a fallback if storage is
momentarily unavailable, bound to its seed+client identity so counters can
never leak across IPs or seeds through a shared browser session. Files are
mode `0600`; a successful login/setup/password change resets only the
per-client bucket under its lock (the install-wide bucket is left to decay
naturally), and pruning unlinks already-zero expired files under their lock
while never touching a bucket whose `until` is still in the future. When a
bucket lock cannot be acquired at all, attempts fail closed (429 without
verification) rather than trusting the session mirror. Login,
password-change and settings step-up
attempts are counted atomically (`reserveAttempt()`) before password
verification, and each handler then checks `reserveAttemptExhausted()`:
a burst member that lands beyond the budget — or arrives while the bucket
is already locked — is refused with `429` without any verification, so a
parallel batch cannot exceed the attempt budget. Extra burst attempts do
not extend the lockout.

---

## 6. Authentication and sessions

### 6.1 Setup

`naab_handle_setup()`:

1. rejects if already initialized;
2. applies a setup throttle (10 failures / 300 s, `Retry-After`);
3. requires `password` and `password_confirm` strings;
4. requires at least 12 characters (Unicode length when `mbstring` exists) and at
   most 1024 bytes;
5. requires both values to match using `hash_equals()`;
6. hashes with `password_hash($password, PASSWORD_DEFAULT)`;
7. calls `NaabStore::initialize()` under the setup lock;
8. clears throttle state, regenerates the session ID, marks the session
   authenticated, stores the current `auth_version`, rotates CSRF, redirects.

No username, hash, secret or configuration value is requested.

### 6.2 Login

`naab_handle_login()` checks the throttle, rejects an empty password, calls
`password_verify()`, transparently rehashes if `password_needs_rehash()` is true,
regenerates the session ID, sets authenticated state and the current
`auth_version`, and redirects. Failures increment the throttle and apply a small
increasing delay. Once the threshold is crossed, the response is `429` with
`Retry-After`.

There is no username and no password reset endpoint. Recovery is deleting the
private installation directory and repeating setup.

### 6.3 Sessions

`NaabSession::start()`:

- refuses if sessions are unavailable or headers were already sent;
- cookie name `NAAB` + first 10 hex chars of the install key (per-install,
  so two copies in the same directory never share a session cookie;
  cookies issued under the previous fixed name are ignored, causing one
  re-login after upgrade);
- `HttpOnly`, `SameSite=Lax`, `Secure` when HTTPS is detected, path scoped to
  the script directory (falling back to `/`), no persistent lifetime;
- `session.use_strict_mode=1`, `use_only_cookies=1`, `use_trans_sid=0`;
- on PHP before 8.4, `sid_length=48`, `sid_bits_per_character=6`; PHP 8.4+
  deprecates changing these and already uses a 32-character hexadecimal ID, so
  the application leaves the defaults alone there;
- binds the session to a SHA-256 hash of the User-Agent; a mismatch clears the
  session and regenerates the ID;
- regenerates an ID supplied by the client (fixation case) and again on login;
  a brand-new session already has a fresh ID and is not rotated twice.

`NaabAuth::isAuthenticated()` checks the session flag, compares the session's
`auth_version` with the state file (so a password change signs out other
sessions), and enforces the idle timeout plus a 24-hour absolute lifetime that
activity cannot extend. On expiry it resets session data but keeps a valid
session and a fresh CSRF token so the login form still works. Session-ID
regeneration failures at login/setup/password-change abort the transition
instead of continuing on the pre-authentication ID.

### 6.4 Password change

The Settings page requires the current password, a new password of at least 12
characters, and confirmation. Current-password verification is throttled with
the same bucket and lockout as login (429 + `Retry-After` while locked), because
an authenticated session alone must not become a guessing oracle. On success
the hash is replaced and `auth_version` is regenerated. The current session is
updated to the new version; all other sessions fail their next authentication
check. Saving Settings also simulates client-IP resolution under the proposed
trusted-proxy list and refuses a configuration that would lock out the current
client; `/0` trusted-proxy entries are rejected. Enabling command probes or
full-path display, or changing the allowlist/trusted proxies, additionally
requires step-up re-authentication with the current password (same throttle
bucket as login).

---

## 7. CSRF and request policy

- CSRF token: 32 random bytes, hex encoded, stored in the session.
- Every POST requires an `action` and a matching `csrf` field; validation uses
  `hash_equals()`.
- A POST without an action or token receives `400`/`403` before any handler.
- All state-changing operations are POST: setup, login, logout, refresh,
  settings, password change and export.
- Export via GET is `405` with `Allow: POST`.
- Only `GET`/`HEAD`/`POST` are routed at all; any other method is refused
  with `405` (`Allow: GET, HEAD, POST`) before storage, session or routing,
  so e.g. an authenticated `PUT ?action=print` never reaches the report.
- The token rotates after login, setup, password change and session reset.
- Forms are same-origin (`form-action 'self'` in CSP).

---

## 8. Security headers and CSP

`naab_send_security_headers()` emits:

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Permissions-Policy: geolocation=(), microphone=(), camera=(), usb=()`
- `Cross-Origin-Opener-Policy: same-origin`
- `Cross-Origin-Resource-Policy: same-origin`
- `X-Robots-Tag: noindex, nofollow, noarchive`
- `Cache-Control: no-store, no-cache, must-revalidate, private, max-age=0`
- `Pragma: no-cache`, `Expires: 0`
- on HTTPS responses only: `Strict-Transport-Security: max-age=31536000`
  (host-scoped; no `includeSubDomains`, no preload)
- a nonce-based CSP:

```text
default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none';
img-src 'self' data:; font-src 'none'; connect-src 'none'; object-src 'none';
style-src 'nonce-…'; script-src 'nonce-…'
```

All CSS and JavaScript are inline but nonce-authorized. There are no inline event
handlers or `style` attributes. No external fonts, images, scripts or requests.
Stricter domain-wide HSTS remains a web-server/CDN decision.

---

## 9. Diagnostic data model

A report is an ordered list of 17 sections. Each section contains groups; every
group has exactly one diagnostic list, `items`. Key/value groups render as a
key/value table; table groups add `columns` and each item supplies `cells`.

```php
section = [
  'id' => 'php_runtime',
  'label' => 'section.php_runtime',   // translation key
  'icon' => 'code',                   // inline SVG id
  'groups' => [ group, ... ],
  'notes' => [ 'note.php_runtime' ],
]

item = [
  'id' => 'php.version',              // stable identifier
  'label' => 'php.version',
  'value' => '8.2.12',
  'status' => 'warning',              // good | warning | critical | info | unknown
  'availability' => 'available',      // see below
  'desc' => 'php_eol_soon',
  'source' => '/proc/meminfo',
  'rec' => 'rec.php_eol|2026-12-31',
  'details' => [ ['label' => 'details.path', 'value' => '...'] ],
  'available' => true,
  'progress' => 78.7,                 // optional 0–100 bar
  'cells' => null,                    // table groups only
  'search' => null,
  'overridden' => false,              // INI rows
  'raw' => '21600',                   // unformatted value where applicable
  'unit' => 'seconds',                // directive-aware unit or null
  'version_kind' => null,             // php_extension | linked_library | api_identifier
  'reference' => null,                // primary ID when this is a secondary view
  'counted' => true,                  // false for referenced views
]
```

### 9.1 Schema version and canonical identities

The export declares `schema: "naab-syscheck.report/2"` and
`schema_version: 2`. Schema 1 exported table data in `rows` while also emitting an
empty `items` list; schema 2 removes `rows` and puts every diagnostic, including
table rows, in `items[].cells`. This is a deliberate breaking change, documented
in `README.md`; consumers must not read schema 1 `rows` from a schema 2 report.

One measurement has one **primary** item and one ID. When the same result is
useful in another section, that section emits a secondary view with its own ID,
`reference` pointing at the primary ID, and `counted: false`. It reuses the same
value and status instead of recalculating the condition. This covers the HTTPS
result (Web primary; Network/Security references), response headers, the
PHP-configuration/security INI rows, and writable application paths
(Permissions primary; Security references).

States are `good`, `warning`, `critical`, `info`, `unknown`. Unavailable data is
always `unknown`; `info` is used for neutral facts. `availability` is one of
`available`, `unknown`, `not_available`, `not_configured`, `not_supported`,
`not_detected`, `detected`, `disabled`, `restricted`, `not_observable`,
`installed`, `not_installed` and `name_only`, so “not configured” is not
reported as “unknown” and a policy-disabled probe is not reported as a
missing feature. Item `label` values are translation keys except for dynamic
entities (extension, interface, directive, driver and environment/server
variable names), which are literal display names; INI groups additionally
carry `"type": "ini"` and the Overview section alone carries `metrics`.

`naab_summarize_sections()` counts **each primary item exactly once**; it
ignores `metrics`, `columns`, notes, display-only copies and references. Overview
metrics carry `"counted": false` and `derived_from`. `total` is therefore the
number of unique primary checks; `unique_checks` repeats that count by distinct
ID, `unique_findings` counts distinct warning/critical checks,
`emitted_total` is every serialized item including references, and
`emitted_total = total + referenced_items`. The invariant
`good + warning + critical + unknown + info = total` is tested against the
serialized JSON, and a separate test asserts that every `reference` target
exists with the identical status. References whose target section degraded
are promoted to primary items at assembly time, so a dangling reference can
never be serialized. There is no synthetic health score.

---

## 10. Collectors

`naab_collect_all()` calls each collector inside `try/catch (Throwable)`. A
failure records `collector_errors` and returns `null`; the rest of the report
still renders. Collectors are read-only.

| Collector | Primary sources | Notes |
| --- | --- | --- |
| OS | `php_uname()`, `/etc/os-release`, `/proc/uptime`, `/proc/1/cgroup`, `/proc/self/cgroup`, `/.dockerenv`, `/run/.containerenv`, DMI files | Container detection uses multiple indicators; evidence is displayed |
| Hardware | `/proc/cpuinfo`, `sys_getloadavg()`, cgroup `cpu.max` / v1 quota, `sys/class/drm`, DMI | Physical cores use `(physical id, core id)` pairs; logical count may be container-visible |
| Memory | `/proc/meminfo`, cgroup v2 `memory.max/current`, cgroup v1 `memory.limit_in_bytes/usage_in_bytes`, `memory_get_usage/peak_usage`, `memory_limit` | Host, cgroup and PHP memory are separate metrics |
| Storage | `disk_total_space/free_space`, `is_readable/writable`, `/proc/mounts` | No recursive scans; no test files |
| Network | `$_SERVER` allow-list, trusted-proxy resolution, `net_get_interfaces()`, `sys/class/net` (bounded 20), `/etc/resolv.conf` (≤5), cURL/OpenSSL | Interface names and addresses when readable; loopback marked; no scanning |
| Web | `SERVER_SOFTWARE`, SAPI mapping, `headers_list()`, `apache_get_modules/version`, MPM module filenames | Header absence is reported as inconclusive |
| PHP runtime | `phpversion`, `zend_version`, `php_ini_*`, `ini_get`, `getrusage`, `memory_*`, Zend constants | `phpinfo()` is never used |
| Extensions | `get_loaded_extensions(false/true)`, `phpversion($ext)`, `get_extension_funcs`, library constants and PDO driver identifiers | One canonical module identity; justified aliases (for example ionCube) merge with every detected name preserved; `version`, `version_kind` and raw API counts stay separate; a loaded module without a version is `available`, never Not Available |
| PHP config | `ini_get_all(null, true)` with per-directive fallback | A directive-aware unit registry (bytes, MB, seconds, count, percent, boolean, enum, string, bitmask); 54 directives in six groups; master/local preserved; effective value kept distinct from a non-empty configured value; runtime overrides detected semantically; absent directives marked Not supported |
| Database | extension checks, `PDO::getAvailableDrivers`, client library getters | No connection attempts; service state is explicitly `Connection not tested` |
| Software | fixed binary path allow-list; optional `proc_open` version probes; product-specific banner parsers | Detection, executable discovery, execution and version extraction are separate; the current server's `SERVER_SOFTWARE` value is `request_metadata`, not a command result |
| Cache | `opcache_get_status(false)`, `opcache_get_configuration`, APCu ini, `realpath_cache_*` | No cached script list exposed |
| Security | PHP security directives, response headers, `/sys/fs/selinux/enforce`, AppArmor sysctl, `/proc/self/attr/current`, `/etc/shadow` readability | Evidence only; no changes |
| Permissions | `is_readable/writable/executable`, `fileowner/group`, `fileperms` | Read-only |
| Time | `time`, `date`, `/etc/timezone`, `/etc/localtime`, `chronyc tracking` when permitted, systemd-timesyncd marker, clocksource | Provider-aware: Chrony is queried separately from systemd-timesyncd, and an absent systemd marker is not treated as proof of unsynchronized time |
| Advanced | scanned INI files, allow-listed env/`$_SERVER` vars, `posix_getrlimit`, selected constants | Values redacted/masked |

Bounds: file reads ≤64 KB except `/proc/cpuinfo` and `/proc/mounts` (128 KB
and 512 KB respectively); directory listings ≤200 by default (the Apache MPM
probe allows ≤500); network interfaces ≤20; command output ≤4 KB and ≤800 ms.

---

## 11. Command execution policy

`naab_run_command()` returns immediately unless `command_probes` is true. When
enabled:

- the command is an **array**: fixed executable path plus fixed arguments;
- `proc_open()` uses `bypass_shell` on Windows; no shell string is built;
- non-blocking pipes have a deadline; `proc_terminate()` runs on timeout;
- output is bounded and the exit status is checked;
- executable paths come from `naab_software_definitions()` only — never request
  data, never a filesystem search;
- no mutating/service-management command and no privilege elevation.

Each software item has an explicit state: detected with a version, detected via
request metadata, binary present but probes disabled, binary present but
execution unavailable, or not detected. A command that timed out or exited
non-zero keeps its executable, its reason and its exit code; it is
`Detected — version unavailable`, not absent. Only a probe that actually ran and
read a version can be a health candidate. A binary being present is reported
separately from a successful version probe; neither proves that a related
service is running.

Banner parsing is product-aware. For MySQL/MariaDB the `Distrib` token supplies
the distribution version and product, while a bare `Ver 15.1` is kept as
`utility_version` (client/protocol), never presented as the server version. No
database connection is made, and the Database section continues to say
`Connection not tested`.

### 11.1 Upstream lifecycle registry

`src/03_lifecycle.php` embeds a small, offline registry for PHP, Python and
Node.js with a source URL, a verification date and active-support/EOL dates. It
is compared with the current date; metadata older than 365 days is reported as
Unknown rather than as a stale verdict. Detected versions add lifecycle stage,
EOL date, source, verification date and scope to the item details. Python 3.9
and Node.js 16 resolve to upstream EOL; PHP 8.3 resolves to security-fixes-only.
The registry describes **upstream** support only: distribution or vendor
backports are not inferred and must be verified separately.

---

## 12. Redaction and path masking

Sensitive names are detected centrally (password, secret, token, key, auth,
cookie, session, private, credential and similar patterns), and matching values
are replaced with a redaction marker. The full environment is never rendered;
only allow-listed environment/server variables are shown.

Filesystem paths are masked by default so reports can be shared. Enabling
“Show full filesystem paths” in Settings disables that masking and shows a
warning on the Settings page; the report's `privacy` block records
`sensitive_paths_included` and `path_masking`. Exported JSON uses the same rules
and masks document roots, script paths, INI paths, include paths, home and
temporary directories together.

Masking also applies to path-bearing INI values (`open_basedir`,
`session.save_path`, `include_path`, `upload_tmp_dir`, `sys_temp_dir`), their
`raw` values and their search strings, and to path-like values nested in
Advanced constants. Software battery paths are masked in cells and in search
text. Tests serialize the report with masking on and assert that no obvious
absolute path appears in any value, search string or nested detail.

CSP nonces are per-request secrets: the collector keeps the policy structure but
replaces every nonce token with `'nonce-<redacted>'`. The real header delivered to
the browser is unchanged. Request query strings are exported as an empty value,
and password hashes, session IDs, cookies, authorization headers, raw private keys
and database credentials are never part of a report.

---

## 13. UI architecture and theming

`06b_css.php` defines the whole visual system:

- deep navy/charcoal backgrounds (`#10141c`, `#151b26`, `#1b2330`, elevated
  `#222d3b`), subtle borders, restrained shadows;
- a blue primary accent (`#648ff0`) and muted cyan secondary, with distinct
  success/warning/critical colors;
- system font stack only; monospace is limited to values where it aids reading,
  not used as the page aesthetic;
- responsive metric grid, summary stats, cards, collapsible section accordions,
  tables, navigation, forms, settings and authentication pages;
- a print stylesheet that switches to a light palette, hides navigation/controls,
  expands all sections/details, avoids page breaks inside sections and prints
  metric cards on white.

`07_render.php` provides the NaaB Tech monogram SVG mark, inline SVG data-URI
favicon (`img-src 'self' data:`), UI SVG icon set, and page shells:

- **setup** — welcome, password + confirmation, show/hide, strength meter,
  one-time notice and deployment reminder;
- **login** — single password, show/hide, recovery disclosure;
- **dashboard** — top bar with NaaB brand mark, section navigation, snapshot hero,
  summary tiles, metric cards, search/filter tools, section accordions (Overview
  open by default, others collapsed until clicked/navigated/filtered), details;
- **settings** — general, security/access, diagnostics, account password and
  storage information cards;
- **storage error** — explains that secure storage is unavailable without
  revealing the exact private path;
- **print/view** — an expanded, script-free report layout.

`08_js.php` provides small progressive enhancements: clipboard copy with a
legacy fallback and timeout, collapsible section toggles and sidebar jump
auto-expansion, filtering across each diagnostic row's `data-search` text
(row label/value/description/source/details only — headings and metric
cards are not indexed), issues-only filtering (auto-expanding matching
sections, hiding row-less sections such as collector errors, and restoring
state when cleared), expand/collapse all sections and details, password
visibility toggles and a strength meter. **Copy visible report** copies
only the rows currently visible; per-value copy buttons exist on key/value
rows. Without JavaScript (`html:not(.has-js)`), all sections stay expanded
under plain headings (toggle buttons are a JS upgrade, never
dead-focusable), and password toggles/strength meters are hidden.

---

## 14. Security boundaries

| Boundary | Enforcement |
| --- | --- |
| Unauthenticated user | Only setup (before initialization) or login is rendered; no report is collected |
| Setup after initialization | Route rejected with 400; no overwrite |
| Corrupt state | Storage error page, setup not offered |
| Missing private storage | HTTP 500, no public fallback |
| IP allowlist | Checked before setup/login/report, after trusted-proxy resolution |
| CSRF | Every POST, constant-time comparison |
| Export | POST + session + CSRF; GET is 405 |
| Print | Session required |
| Settings/password | Session + CSRF; password change requires the current password |
| Other sessions after password change | `auth_version` mismatch clears them |
| Command execution | Off by default; allow-list + argument array + timeout + output bound |
| Output | Contextual escaping, CSP nonce, no inline handlers/styles |
| Private state | Outside web root, restrictive modes, no serving path |

The application never exposes `state.json`, the password hash, session IDs,
cookies, authorization headers or private keys.

---

## 15. Compatibility notes

The code targets PHP 7.4+ and avoids syntax newer than 7.4 (no `match`, enums,
readonly properties, constructor promotion, nullsafe operator, union types,
attributes, `str_contains`, `array_is_list`). Core APIs used are available in
7.3/7.4, including the array form of `session_set_cookie_params()`,
`JSON_INVALID_UTF8_SUBSTITUTE` (7.2), `password_get_info()` (5.5) and
`random_bytes()` (7.0). The only newer APIs are used behind
`function_exists` guards with fallbacks (`net_get_interfaces()` and
`fsync()`, both 8.1), and `mb_strtolower()` is additionally guarded for
builds compiled without mbstring (with a `strtolower()` fallback), so no
PHP 8-only function is required.

`mbstring`, `posix`, `curl`, `openssl`,
`sockets`, `opcache` and `intl` are optional; each degrades to unknown or a
fallback. `json` is required by the report/export design and is bundled in every
supported PHP build in practice.

## 16. Verification suite

Reproducible local checks included in the repository:

- `php build.php && php -l naab-syscheck.php`
- `php tools/check.php` — verifies report build, all labels, HTML pages, brand assets and default collapsed section state
- `php tests/report-regression.php` — verifies schema v2 invariants, units, lifecycle, redaction, path masking, UI layout and collector edge cases; also fails when the built file is stale relative to `src/`
- `php tests/storage-regression.php` — pinned storage creation/fail-closed behaviour, inside-web-root rejection, symlinked-container fallback to the alternate layout (target untouched), setup-resurrection refusal after layout switch, cross-process setup/verify, and the throttle reservation gate for parallel bursts
- `bash tools/cli-report-check.sh` — CLI `--storage` and `--report` validated against `tests/report-invariant.php`
- `bash tools/http-test.sh` — HTTP/security end-to-end suite against a local `php -S` instance
- `bash tools/fpm-storage-test.sh` — real PHP-FPM + Nginx storage behaviour in an Alpine chroot (Linux root only; manual via the `workflow_dispatch`-only CI job, not in the per-push matrix)

CI additionally rebuilds the single file and fails on any drift from the
committed copy (`git diff --exit-code`), runs the suite on PHP
7.4/8.1/8.2/8.3/8.4/8.5 on Ubuntu plus PHP 8.3 on Windows, and runs the HTTP
suite against an ephemeral local server on PHP 7.4 and 8.3; the regression
suite also pins the README size/SHA-256 to the built file.

Dependabot keeps the SHA-pinned actions current, except major updates of
the highest-trust actions (`actions/checkout`, `shivammathur/setup-php`,
`ossf/scorecard-action`), which are ignored in `.github/dependabot.yml` so
they can never be auto-merged; bump those manually after reviewing the
upstream release. Two auto-merge safeguards live outside the repository
and must be verified in GitHub settings: branch protection on `main`
requiring the CI/security checks before merge, and the `AUTO_MERGE_TOKEN`
secret being scoped to this repository with only the permissions the
reusable auto-merge workflow needs.

Recommended, not yet wired: a PHP SAST job (Semgrep `p/php` ruleset, or
PHPStan at level 0 over the built file) in `.github/workflows/security.yml`.
It was deliberately not added with an unverified action SHA or image
digest — every other action in this repository is SHA-pinned, and a wrong
pin breaks CI. Add it once a real pin can be verified, with findings
triaged before making it a required check.

AlmaLinux, Ubuntu LTS, Debian stable, LiteSpeed, IIS, Caddy, live
Docker/Podman/LXC/Kubernetes environments, production TLS certificates/CDN and
print-to-PDF rendering should be verified in their target deployment
environment when applicable.

Two final-gate fixes are reflected in this source: the PHP 8.6 nonce uses
`bin2hex(random_bytes(16))` (128 bits) instead of `base_convert()`, and private
settings (including `trusted_proxies`) are loaded before `NaabSession::start()`
so trusted reverse-proxy HTTPS is detected for the session cookie.

---

## 17. Known structural limits

- Storage depends on a writable, verifiably private home/parent directory. A
  hosting account that exposes none cannot run the authenticated tool; it fails
  closed by design.
- Windows ACLs are not inspected; only POSIX mode bits are enforced.
- The installation key is derived from the file path, so moving the PHP file
  creates a new installation (new password/settings) rather than silently
  reusing another site's state.
- The tool is single-administrator; there is no user table, MFA or audit trail.
- State is local to one server/account. There is no synchronization between
  multiple hosts.

See `KNOWN-LIMITATIONS.md` for diagnostic and deployment limits.
