# NaaB SysCheck — Final Release Test Report

Date: **2026-11-29** (final diagnostic-accuracy pass; original release 2026-11-28)  
Application version: **1.2.0**  
Production artifact: **`naab-syscheck.php`**  
Production size: **495,971 bytes**  
SHA-256: **`8b7289da70bfc1beec70d9c9ad031ab7beccefa0f9e8e18404f630324641af51`**

This report records commands that were actually executed. Source review is
called out separately; it is never presented as an execution result.

---

## 1. Result summary

The 1.0.0 build passed the complete 124-assertion HTTP suite on:

- Windows 11 / PHP 8.2.12, PHP built-in server;
- isolated Alpine Linux roots with PHP **7.4.33, 8.0.25, 8.1.27, 8.3.36,
  8.4.27, 8.5.12 and 8.6.0**, each through its PHP built-in server;
- Alpine PHP 8.4.27 through **Nginx 1.28.3 + PHP-FPM** over HTTP;
- the same Nginx/FPM stack over local **HTTPS** (8443), and through Nginx as a
  **TLS-terminating reverse proxy** (9443).

Each run finished `RESULT: 124 passed, 0 failed`. All reports contained the
17 mandatory sections, and the server logs contained no deprecation, warning,
notice, fatal error or PHP `E_ALL` output in the final runs.

A post-release field defect was then reported from a restricted PHP-FPM host and
is covered in §8b: private storage discovery now falls back to a validated
system temporary directory, and a dedicated real-FPM suite
(`tools/fpm-storage-test.sh`) passes **48/48**. The 124-assertion suite was
re-run on the final build after that change and still passes 124/124.

Two additional defects were found during this gate and fixed before the final
build:

1. **PHP 8.6 notice in nonce generation.** `base_convert()` on a 96-bit random
   value emitted “Input number is larger than PHP_INT_MAX”. Nonces now use
   `bin2hex(random_bytes(16))`.
2. **Persisted trusted proxies were applied too late.** The session started
   before private settings were merged, so a trusted reverse proxy was not
   recognised for the session cookie. Settings are now loaded before
   `NaabSession::start()`. The proxy test confirms the cookie becomes `Secure`
   only after the proxy is trusted.

---

## 2. Executed environment matrix

| Environment | PHP / SAPI | HTTP suite (1.0.0 unless noted) | CLI report |
| --- | --- | --- | --- |
| Windows 11 (build 26300) | PHP 8.2.12 ZTS, built-in server | **124/124** | 17 sections, **403** checks (full); **381** (`-n`) |
| Alpine 3.22.8 chroot | PHP 7.4.33, built-in server | **124/124** | 17 sections, **395** checks |
| Alpine chroot | PHP 8.0.25, built-in server | **124/124** | 17 sections, **395** checks |
| Alpine chroot | PHP 8.1.27, built-in server | **124/124** | 17 sections, **395** checks |
| Alpine chroot | PHP 8.3.36, built-in server | **124/124** | 17 sections, **395** checks |
| Alpine chroot | PHP 8.4.27, built-in server | **124/124** | 17 sections, **395** checks |
| Alpine chroot | PHP 8.5.12, built-in server | **124/124** | 17 sections, **399** checks |
| Alpine chroot | PHP 8.6.0 (compiled from the `php-8.6.0` tag), built-in server | **124/124** | 17 sections, **373** checks |
| Alpine 3.22.8 + Nginx 1.28.3 + PHP-FPM 8.4.27 | FastCGI over HTTP 8081 | **124/124** | 17 sections, **395** checks |
| Same Nginx/FPM stack, local TLS | FastCGI over HTTPS 8443 | **124/124** | 17 sections, **395** checks |
| Nginx TLS reverse proxy to FPM | HTTPS 9443 → HTTP 8081 | Separate setup/login/header test; **17 sections**, Secure cookie after trusting proxy | `trusted_proxies=127.0.0.1` persisted |

The Kali/WSL PHP 8.4.11 built-in, Apache `mod_php` and Nginx-reverse-proxy
runs passed 124/124 on the pre-final binaries. The final session-order change
was re-executed on Windows, all seven Alpine versions and Nginx/FPM. Apache
`mod_php` was not part of the final build re-run, so it is not claimed as a
final-build result.

### PHP 8.6 specifics

PHP 8.6.0 was built in an isolated Alpine root from the upstream
`php-8.6.0` tag. Its available modules were:

```
Core ctype date filter hash json lexbor pcre random Reflection session
SPL standard uri OPcache
```

There was no `mbstring`, `curl`, `posix` or `openssl` in that minimal build.
The application ran all collectors, rendered all 17 sections, exported valid
JSON and passed the complete HTTP suite, including authenticated export and
security assertions. The PHP 8.6 notice described above was found under the
`E_ALL` check and is fixed in this artifact.

### What was executed for every version

- `php -l` syntax checks of the production and development builds;
- full CLI collector execution (`--report`) in both languages;
- the HTTP setup/login/settings/export/security suite (124 assertions);
- `E_ALL` runtime checks with server-log inspection;
- JSON export parsing (17 sections, expected totals and structure);
- security regression checks in the same HTTP suite (CSRF, auth, allowlist,
  headers, spoofed forwarded headers, corrupt state and throttling).

---

## 3. Diagnostic count differences

The section count never changed. Every environment produced the same 17
sections in the same order:

```
overview, hardware, os, memory, storage, network, web, php_runtime,
php_extensions, php_config, software, database, cache, security,
permissions, datetime, advanced
```

The check totals differ because the report contains **optional,
environment-specific rows** inside those sections:

- **Windows — 403 vs Kali — 420.** Windows adds an upload-temp path row and
  Windows-only extension rows, while Linux adds swap, interface rows, POSIX
  environment/`ulimit` rows and different extension/opcache rows. The
  per-section labels and required collectors remain present on both.
- **Kali full — 420 vs minimal `-n` — 377.** The minimal run loses optional
  extension rows (about 22 fewer), POSIX environment/resource-limit rows
  (about 20 fewer) and one opcache row. Those collectors cannot read `posix`
  or execute shell probes when the extension and command are unavailable; this
  is the intended “Unknown/optional” path, not a missing mandatory section.
- **Alpine — 395–399; PHP 8.6 — 373.** Alpine package selections provide
  different extension sets from Kali, and the minimal PHP 8.6 build has fewer
  optional extensions. Alpine hosts also expose different network/storage
  rows. All 17 sections are still present.
- **Windows minimal — 381** and **Kali minimal — 377** follow the same rule:
  the available extensions and functions determine optional rows, not the
  presence of a collector.

No mandatory diagnostic collector was omitted in any environment. The totals
are not a compatibility score and should not be compared as if they were the
same measurement across operating systems.

---

## 4. Nginx + PHP-FPM verification

The test stack was installed entirely inside an isolated Alpine root:

- PHP **8.4.27-FPM**, pool listening on `127.0.0.1:9001`;
- Nginx **1.28.3**, FastCGI to that pool;
- HTTP on `127.0.0.1:8081`, direct HTTPS on `8443`, and a TLS-terminating
  reverse proxy on `9443` to the HTTP virtual host.

Executed through FastCGI:

| Check | Result |
| --- | --- |
| Full HTTP suite | **124/124** |
| Full HTTPS suite | **124/124** |
| First-run setup, login and session persistence | **Pass** |
| Settings and password-change persistence | **Pass** |
| Authenticated JSON export | **Pass** — valid JSON, 17 sections |
| SAPI identification | **Pass** — dashboard reports `PHP-FPM` / `fpm-fcgi` |
| Private storage created outside docroot | **Pass** |
| Directory / state file modes | **Pass** — `0700` directory, `0600` state file |
| Corrupt-state and throttling paths | **Pass** |
| FPM error log | No application warnings/errors; only the expected corrupt-state test notices |

`php naab-syscheck.php --storage` through this installation reported:

```
data directory: /root/.naab-syscheck/<key>
status: initialized
outside web root: yes
```

The state directory and `state.json` were both owned by the serving account and
were not reachable from the web root.

---

## 5. TLS / reverse-proxy verification

A self-signed certificate with `subjectAltName=IP:127.0.0.1` was used. Tests
used `CURL_CA_BUNDLE` to trust it; **no SSL verification was disabled in the
application**.

### Direct HTTPS (Nginx → FastCGI, port 8443)

Observed response headers included:

```
Set-Cookie: NAABSYSCHECK=...; path=/; secure; HttpOnly; SameSite=Lax
Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'self';
  frame-ancestors 'none'; img-src 'self' data:; font-src 'none';
  connect-src 'none'; object-src 'none'; style-src 'nonce-...';
  script-src 'nonce-...'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
```

The setup POST also returned a fresh session ID with the `Secure` attribute.
The authenticated dashboard loaded all 17 sections over HTTPS.

### TLS reverse proxy (port 9443)

The proxy forwarded `X-Forwarded-Proto: https` and
`X-Forwarded-For: 127.0.0.1`; FastCGI saw `REMOTE_ADDR=127.0.0.1`,
`HTTPS=off` and `SERVER_PORT=8081`.

- Before configuring `trusted_proxies`, the session cookie was correctly
  **not** `Secure` (the application did not trust the forwarded header).
- After saving `trusted_proxies=127.0.0.1`, the next login returned
  `Set-Cookie: NAABSYSCHECK=...; path=/; secure; HttpOnly; SameSite=Lax`.
- The dashboard still rendered 17 sections and the settings value persisted as
  `trusted_proxies=127.0.0.1`.

This confirms trusted-proxy HTTPS detection and the correct fail-closed
behavior for an untrusted forwarding peer.

---

## 6. Collector, translation and JSON checks

Windows final run:

```
[en] sections=17 checks=403 html=284856 bytes pages=4
[fa] sections=17 checks=403 html=309648 bytes pages=4
Missing translation keys (0):
Summary: good=90 warning=13 critical=2 info=160 unknown=138 total=403
JSON bytes: 72724
```

- All 17 sections were generated with live data.
- Zero referenced translation keys were missing in either language.
- Setup, login, dashboard, settings and storage-error pages rendered in both
  languages; Persian pages carried `dir="rtl"`.
- JSON export parsed and contained the expected app/version/schema, 17
  sections, summary, collector errors and limitations.
- No PHP warning or error text was present in a rendered page.
- The production file was still uninitialized after the test suite cleaned up.

The Alpine and FPM runs reported the same section set and valid JSON; their
totals differ only for the environmental rows described in §3.

---

## 7. Security regression result

The final 124-assertion suite exercises:

- first-run setup, password validation, login and logout;
- session fixation/rotation, authentication persistence and invalidation after
  password change;
- CSRF rejection on setup, login, logout, settings, password change, refresh
  and export;
- IP allowlist denial and trusted-proxy header spoofing;
- corrupt-state failure with no diagnostics or reset path;
- login throttling with `Retry-After`;
- authenticated export/print and JSON validity;
- production first-run and development/production separation.

Additional checks against the final artifact:

| Area | Result |
| --- | --- |
| No demo credentials | **Pass** — dev build is byte-identical to production |
| No debug endpoint | **Pass** — no development-only route |
| Session cookie | `HttpOnly`, `SameSite=Lax`, strict mode, `Secure` on HTTPS |
| CSP and security headers | Present on direct HTTPS and authenticated responses |
| Private state | Outside docroot; `0700`/`0600` on the FPM account |
| Password storage | Hash only; no plaintext/hash in HTML, JSON or state inspection output |
| Symlink storage candidate | Rejected in the earlier shared-hosting test; no link-target write |
| Command probes | Disabled by default; fixed binary/argument allowlist only |
| Single-file runtime | **Pass** — no external runtime dependency |

No authentication bypass, CSRF bypass, XSS, command injection, path traversal
or plaintext-password disclosure was found in the final inspection and tests.

---

## 8. Final browser layout review

Chromium browser measurements were repeated on the final build at **320, 375,
430, 768, 1024, 1366 and 1920 px**, in both English and Persian.

- **Dashboard:** all seven widths in both languages; `scrollWidth` equalled
  `clientWidth` at every measurement, so there was no horizontal overflow.
  The computed body background was `rgb(16, 20, 28)` (dark theme). Persian
  pages reported `direction: rtl`; English pages `ltr`.
- **Setup wizard, login and settings:** checked at 320 px and 1920 px in both
  languages; no horizontal overflow and the dark theme/RTL direction were
  correct.
- **Print stylesheet:** the single `@media print` block was inspected. It
  switches to a light print palette, hides the top bar, sidebar, toolbar,
  language switcher, footer and skip link, and applies `break-inside: avoid`
  to sections and hero content. A real print-to-PDF/paper render was **not**
  produced; page breaks should still be checked in the target browser before
  distributing printed output.
- No screenshot-based pixel review or print dialog interaction was performed.

---

## 8b. Private storage on restricted PHP-FPM hosts (post-release fix)

### Reported failure

A Linux host running **PHP 8.3.36 under `fpm-fcgi`, effective UID 48**, showed the
“Private storage is unavailable” page. Its environment: HOME and the account
home were `/usr/share/httpd` (not writable), document root `/var/www/html`,
temporary directory `/tmp` (writable, private directory creation succeeded with
`0700`), `open_basedir` unset.

### Root cause (from source inspection)

`NaabStore::candidateBases()` offered only `HOME`, `USERPROFILE`, the POSIX
passwd home, `dirname($documentRoot)` and `dirname(__DIR__)`. On that host every
one of those is root-owned and non-writable, so the loop exhausted and `init()`
returned `unavailable` — even though the PHP-FPM user could create a private
directory under `/tmp`. The temporary directory was never a candidate.

A second, latent defect was found while testing: ownership was verified only via
`posix_geteuid()`. Minimal PHP-FPM builds frequently ship without the `posix`
extension, in which case the check silently passed and the CLI reported
`get_current_user()` — the *script owner*, i.e. `root`, not the pool user.

### Fix

- Ordered candidates: `NAAB_SYSCHECK_DATA_DIR` constant → `HOME`/`USERPROFILE`
  → POSIX passwd home → parent of the document root → parent of the script →
  system temporary storage (`sys_get_temp_dir()`, `TMPDIR`/`TMP`/`TEMP`, `/tmp`,
  `/var/tmp`), the last marked `temporary`.
- Every candidate still passes the full validation (canonical path, symlink
  rejection before and after `mkdir`, outside the document root, `0700`,
  write probe, owner match). `/tmp` is never used directly; only the `0700`
  `.naab-syscheck` child is.
- New write probe: a random `0600` file is created and removed to prove write
  access and to read the process's real effective UID from its owner, so
  ownership is verified without the `posix` extension.
- Deterministic installation key unchanged: `sha256(__FILE__)`, so existing
  installations keep their directory and password.
- Settings shows the backend (`Persistent` / `Temporary`) and, only for the
  temporary backend, one informational note about OS cleanup. No route, form or
  credential handling changed; nothing new is exposed to visitors.
- `--storage` now prints execution context, effective user, document root,
  backend, path, mode and every candidate with its rejection reason, plus a note
  that the web server may run as a different user.

### Executed evidence — `tools/fpm-storage-test.sh`

Isolated Alpine chroot: **PHP 8.4.27-FPM + Nginx 1.28.3**, pool user `naabtest`
(uid 48) with `HOME=/usr/share/httpd` (root-owned, `0755`), document root
`/var/www/html`, `pm = static`, 4 workers, `E_ALL` logging.

| # | Scenario | Result |
| --- | --- | --- |
| 1 | Unwritable HOME, writable `/tmp` (reported case) | **Pass** — 200 setup page, one install dir under `/tmp/.naab-syscheck/`, `0700`, owned by uid 48, state `0600`, setup/login/dashboard/Settings OK, temporary notice shown |
| 2 | Logout + login with the stored password | **Pass** |
| 3 | Same path across requests and 4 workers | **Pass** — exactly one directory |
| 4 | 8 parallel first requests, 4 parallel settings writes | **Pass** — one directory, state remains valid JSON |
| 5 | CLI context under uid 48 | **Pass** — `CLI (cli)`, uid 48, temporary backend, identical path to web, rejected home listed as `not_writable` |
| 6 | Writable private HOME | **Pass** — persistent home chosen over `/tmp`, `Persistent` shown, no temp notice |
| 7 | `/tmp/.naab-syscheck` symlinked to the public root | **Pass** — symlink never followed or replaced, storage moves to the other private temp candidate, document root untouched |
| 7b | All acceptable candidates unavailable | **Pass** — 500, `Private storage is unavailable`, no setup form, no diagnostics, nothing written to the document root |
| 8 | PHP error log | **Pass** — no warnings or notices |

`48 passed, 0 failed`. Windows PHP 8.2.12 re-ran the 124-assertion suite on the
same build: **124/124**.

**Existing installations are unaffected.** The candidate order only gained
entries after the previous ones, and the install key is still
`sha256(__FILE__)`, so a state directory created by the previous build is
resolved by the identical path and read normally. The repeat Windows run stores
its state under the account home (the old location) and passed 124/124 on the
new build, which exercises that path end to end.

---

## 8c. Production report accuracy audit (2026-11-29)

Two real exports from AlmaLinux 9.8 / Apache / PHP-FPM 8.3.36 were supplied as
fixtures (`tests/fixtures/naab-syscheck-20261128-110715.json` and
`…-112448.json`). Source inspection was performed before changing anything.

### What the fixtures actually contained

The extension table had **63 rows**, PHP Configuration **41 rows**, Software
**36 rows**, Database **15 rows** and Permissions **7 rows**. The catalogues were
not missing. The defect was the report schema: every table group serialized its
data in `rows` while also emitting an empty `items` array. Consumers and
reviewers reading `items` therefore saw “empty” sections, and the same
diagnostic had two possible representations.

The 456-vs-294 discrepancy is explained by that same split: 294 key/value items
plus 162 table entries equals 456. There were no hidden checks. The summary
counted both containers, while an items-only recount saw only 294. The failure
was the inconsistent model, not fabricated totals.

### Confirmed defects fixed

| # | Confirmed defect | Fix |
| --- | --- | --- |
| 1 | Table groups had empty `items` and a parallel `rows` list | One canonical `items` list; table groups add `columns` and `cells`. Summary and renderer read the same list. |
| 2 | CPU model `Unknown` while vendor/frequency worked | `naab_safe_version()` rejected `@` and parentheses in model names; free-form text now uses a control-character-only sanitiser |
| 3 | `PHP Integer Size = 8-bit` | Displays `8 bytes (64-bit)` from `PHP_INT_SIZE` and `× 8` |
| 4 | `error_reporting = 22517` | Bitmask formatter produces `E_ALL & ~E_NOTICE & ~E_DEPRECATED`; raw value kept in Details |
| 5 | Interfaces `ens192`/`lo` had null values | `net_get_interfaces()` supplies addresses; loopback marked; name-only rows explain why |
| 6 | Exported CSP contained the live nonce | Collector keeps the policy but emits `'nonce-<redacted>'`; delivered header unchanged |
| 7 | `upload_tmp = Unknown` while `/tmp` was known | Distinguishes explicit directive from the PHP default and checks writability |
| 8 | `/usr/sbin/php-fpm` labelled as the PHP binary | Role-specific labels: PHP-FPM executable, Apache module, CGI, CLI; CLI found separately without execution |
| 9 | `php.cpu_time` implied request duration | Labelled cumulative worker CPU time from `getrusage()` |
| 10 | `open_basedir = None` shown as Unknown | Explicit `Not configured` informational state with explanation |
| 11 | Writable script/app directory/doc root marked Good | Permission rows carry the effective process user, and writable sensitive paths become Warning with a risk explanation; nothing is changed automatically |
| 12 | `SERVER_NAME` presented as the server hostname | Separate OS hostname, Request Host (`HTTP_HOST`), `SERVER_NAME` and server IP, each with its source |
| 13 | Identical capacities looked like separate disks | Same mount point/device is detected from `/proc/mounts`, shown per path and explained |
| 14 | `overview.environment = No indicators detected` despite a VM | Container and virtualization labels are separate; container text is `No container indicators detected` |
| 15 | Enabling probes silently changed Good counts with no visible detail | Every software item has an explicit state and probe reason; only a version actually read by an executed probe is Good |
| 16 | PHP Configuration only evaluated 41 directives | 51 relevant directives in six groups, including all requested limits, runtime, file/URL, session, OPcache and other settings; absent directives are `Not supported` |
| 17 | Database drivers did not distinguish extension, PDO driver and service | Five columns: extension loaded, PDO driver available, client version, service status (never checked) |
| 18 | `/proc/self/attr/current` value `kernel` was called a security label | Relabelled process security attribute with its exact source; SELinux and AppArmor stay independent |
| 19 | Path visibility could be enabled with no explicit warning | Settings explains exactly what becomes visible and shows a warning; report `privacy` block records the state |

### Not reproduced / not changed

- **Missing extension or configuration data.** Nothing had to be re-collected;
  the data was already present in `rows`.
- **Additional hidden Good checks.** The 456 total is fully accounted for by 294
  items + 162 table entries. No extra diagnostics existed behind the summary.
- **`probe_capability = Available` claiming a probe ran.** It never claimed that;
  the UI simply did not render the 36 probe rows. The new states make the
  distinction explicit.
- **`/etc/passwd` readability.** Kept informational; `/etc/shadow` remains the
  separate warning check.
- **A virtual machine being called a container.** Fixed by vocabulary, not by
  changing detection evidence.

### Executed regression evidence

| Check | Environment | Result |
| --- | --- | --- |
| `tests/report-regression.php` | Windows 11 / PHP 8.2.12 | **216/216** |
| `tests/report-regression.php` | Kali Linux WSL2 / PHP 8.4.11 | **235/235** |
| `tools/http-test.sh` (including new export checks) | Windows 11 / PHP 8.2.12 built-in server | **128/128** |
| `tools/cli-report-check.sh` + `tests/report-invariant.php` | Kali Linux / PHP 8.4.11, real private storage | **Pass** — invariant yes, summary matches serialized items, no empty sections |
| `tools/check.php` E_ALL, EN + FA | Windows PHP 8.2.12 | 17 sections, **0 missing keys**, **0 leftover keys** |
| `php -l` production and dev builds | PHP 8.2.12 / 8.4.11 | **Pass** |
| Build parity and credential scan | — | Identical builds; **0** `demo` matches |

The fixtures are asserted directly: both 456-entry summaries reconstruct from
the serialized entries, all ten extension categories contain their rows, PHP
Configuration is non-empty, and the original exports are confirmed to expose the
CSP nonce while the 1.1.0 collector redacts it. The freshly built report's
summary is reconstructed from items after JSON round-trip, so the check runs on
the serialized form.

---

## 8d. Final production accuracy pass (1.2.0)

The primary regression fixture for this pass is
`tests/fixtures/naab-syscheck-20261129-094158.json` from AlmaLinux 9.8 /
Apache / PHP-FPM 8.3.36: **479** serialized items across 17 sections.

### Confirmed defects and corrections

| # | Confirmed defect in the report | Root cause | Correction |
| --- | --- | --- | --- |
| 1 | `session.gc_maxlifetime = 21600 (21.1 KB)` | Generic “number > 1024 → bytes” formatter applied to every directive | Directive-aware unit registry; seconds and a readable duration are shown, and the raw value is retained |
| 2 | `opcache.max_accelerated_files = 20000 (19.5 KB)` | Same formatter | Count formatting (`20,000 entries`); never converted to size |
| 3 | `opcache.memory_consumption = 256` → Warning against `64M+` | Compared a megabyte value with a byte threshold | MB unit and a 64 MB threshold; 256 MB is Good |
| 4 | `opcache.interned_strings_buffer` displayed without its unit | Missing unit metadata | 16 MB, 8 MB minimum |
| 5 | ionCube Loader present as `15.5.0` **and** as the ionCube PHP Loader `Unknown / Not Available` | Two API names and no alias identity | Canonical module identity merges justified aliases, keeps every detected name, and reports a loaded module without a version as Loaded — Version unavailable |
| 6 | `MySQL 15.1` presented as the product version | First numeric token of `mysql Ver 15.1 Distrib 10.x-MariaDB` | `Distrib` parser; client protocol version kept separately; database server version explicitly Not tested |
| 7 | Apache version from `SERVER_SOFTWARE` but probe reason “command completed” | Metadata and command provenance merged | Separate metadata, executable, execution and extraction fields; a failed probe keeps its timeout/exit reason |
| 8 | `web.h_*` IDs repeated in Web and Security with contradictory statuses | Independent recalculation | One primary measurement; Security emits `reference` views with `counted:false` and the same status |
| 9 | Summary could not distinguish checks from repeated views | Only one counter existed | Added `unique_checks`, `unique_findings`, `emitted_total` and `referenced_items`; status totals count primary items only |
| 10 | Report still declared `naab-syscheck.report/1` after removing `rows` | Schema not versioned with the breaking shape change | Schema **2** with numeric `schema_version`; migration documented in README and technical documentation |
| 11 | `display_errors = Not configured` while Security showed `Off` | Empty boolean treated as missing | Empty boolean has an effective Off value; effective value, non-empty configured value and runtime override are separate fields |
| 12 | `display_startup_errors`, `expose_php`, `allow_url_include`, `disable_functions` disagreed across sections | Independent display logic | One canonical INI assessment consumed by both sections; `disable_functions` shows None rather than Not configured |
| 13 | `short_open_tag On`, `html_errors On` (with display off), `default_socket_timeout 600` produced warnings | Universal preference thresholds | Compatibility preference → Info; html_errors contextual → Info when errors are not displayed; socket timeout workload-dependent → Info |
| 14 | `session.cookie_secure` Warning on direct HTTP in one section and Info in another | Context rule applied only in Security | Shared context rule: Info on HTTP with HTTPS prerequisite, Warning only when HTTPS is active and Secure is off |
| 15 | Time sync `Unknown` because only the systemd marker was read, while Chrony was available | Single-provider detection | Provider-aware Chrony (`chronyc tracking` when permitted) and systemd-timesyncd; absence of a marker is not unsynchronized |
| 16 | `process_label = kernel` risked being read as SELinux | Raw attribute not classified | Raw, unclassified security context; SELinux and AppArmor remain independent and Unknown without evidence |
| 17 | Lifecycle data said PHP 8.3 was fully supported and Python/Node were Good | Detection success treated as support | Embedded offline registry; PHP 8.3 security-only, Python 3.9 and Node 16 upstream EOL, with source, date and vendor-scope disclaimer |
| 18 | Paths could appear in INI `raw`/search or software search while masking was on | Masking only applied to display values | Path values, raw values, search strings and nested constants are masked; a serialized test asserts no obvious absolute path |

### Severity decisions

- OPcache 256 MB is **Good**; `enable_cli` and `revalidate_freq` are informational.
- Python 3.9 and Node 16 are **Warning** because upstream support ended.
- PHP 8.3 is **Information**: security-only, not EOL and not full support.
- A missing executable is **Not detected / Information**, not Unknown.
- A timeout or non-zero exit is **Detected / version unavailable**, with its reason preserved.
- `open_basedir` unset and a long socket timeout are informational, not vulnerabilities.
- A writable script, script directory or document root remains a **Warning** in Permissions, referenced from Security.

### Executed evidence

| Check | Environment | Result |
| --- | --- | --- |
| `tests/report-regression.php` | Windows 11 / PHP 8.2.12 | **310/310** |
| `tests/report-regression.php` | Kali Linux WSL2 / PHP 8.4.11 | **310/310** |
| `tools/http-test.sh` | Windows 11 / PHP 8.2.12 built-in server | **128/128** |
| `tools/cli-report-check.sh` + serialized invariant | Kali Linux / PHP 8.4.11 | **Pass** — schema 2, 17 sections, 422 unique checks, 22 references, no duplicate IDs, no reference mismatch, no empty section |
| `tools/check.php` EN + FA | Windows PHP 8.2.12 | 17 sections, **0 missing keys**, **0 leftover keys**, **405** rendered checks |
| `php -l`, build parity, demo scan | — | Pass; identical builds; **0** demo matches |

The suite covers the four corrected OPcache/session values, every unit category,
status/availability distinctions, Zend alias identity, the MySQL/MariaDB banner,
systemd banner parsing, all three lifecycle classifications, chrony parsing,
canonical references, unique counters, path masking and both languages.

---

## 9. Build and release checks

| Check | Result |
| --- | --- |
| `php build.php --dev` | **Pass** — production **495,971 bytes** |
| Production / development binary parity | **Pass** — identical; no embedded credentials |
| `php -l naab-syscheck.php` | **Pass** |
| `php -l dev/naab-syscheck-dev.php` | **Pass** |
| Final HTTP suite (Windows, 1.2.0) | **128/128** |
| Earlier HTTP suites (all listed PHP versions / Nginx-FPM, 1.0.0) | **124/124 each** |
| `tests/report-regression.php` (1.2.0) | **310/310** Windows, **310/310** Linux |
| `tools/cli-report-check.sh` (1.2.0) | **Pass** — schema 2, 422 checks, 0 duplicates, 0 reference errors |
| Post-fix PHP-FPM storage suite (`tools/fpm-storage-test.sh`, 1.0.0) | **48/48** |
| Final SHA-256 | **`8b7289da70bfc1beec70d9c9ad031ab7beccefa0f9e8e18404f630324641af51`** |
| Project runtime state after tests | **Uninitialized** |

---

## 10. Not tested / remaining limitations

The 1.2.0 accuracy build was executed only on Windows PHP 8.2.12 and Linux PHP
8.4.11. The PHP 7.4–8.6, Nginx/FPM, HTTPS and reverse-proxy rows in §2 are
1.0.0 results and were **not** re-run after the report-model or schema change; no
compatibility regression is claimed for them beyond the shared source and the
PHP 7.4-compatible syntax used. The following are **not** claimed as executed:

- **The 1.0.0 environment matrix on the 1.2.0 binary** (PHP 7.4/8.0/8.1/8.3/8.5/8.6,
  Nginx + PHP-FPM, local HTTPS, Apache `mod_php`).
- **AlmaLinux 9.8 itself.** The production reports were used as fixtures, but no
  AlmaLinux host was available to regenerate them with 1.2.0.
- **A real production OPcache/Chrony/ionCube stack.** Values are covered by
  unit tests and the production fixture, not by re-running on that host.
- **PHP 7.4 execution of the 1.2.0 source.** The code remains 7.4-compatible by
  syntax and API review, but 7.4 was not available for this pass.
- **Docker, Podman, LXC/Kubernetes and a real container cgroup.** No Docker
  or Podman runtime was available. A Podman installation attempt was blocked
  by the Kali snapshot package URLs returning 404/403 for `podman`, `crun`,
  `conmon` and container tooling. Container detection and cgroup-limit
  collectors were therefore source-reviewed only; no container memory/CPU
  quota or host-vs-container value was validated in this gate.
- **A real public TLS certificate, CDN, HSTS deployment or production reverse
  proxy.** TLS tests used a local self-signed certificate and local Nginx.
- **AlmaLinux, Ubuntu LTS and Debian stable as separate hosts.** Alpine and
  Kali/WSL were used; they do not establish distribution-specific behavior.
- **LiteSpeed, IIS and Caddy.**
- **Apache `mod_php` on the final binary.** It passed 124/124 before the final
  session-order change; the final build was executed on built-in servers,
  Nginx/FPM HTTP, Nginx/FPM HTTPS, the reverse proxy and Nginx/PHP-FPM 8.4.
- **A PHP-FPM pool with `open_basedir` set**, with `proc_open` disabled or with
automatic `/tmp` cleanup actually firing. The temporary-storage path was
executed on a real FPM pool; cleanup was simulated by deleting the directory,
not by waiting for an OS cleaner.
- **Other SAPIs for the storage fallback.** PHP-FPM was executed; Apache
  `mod_php` and shared hosting with a separate service account were not re-run
  after this change.
- **A real shared-hosting account** with `open_basedir`, disabled `proc_open`,
  missing extensions, or restrictive quotas beyond the isolated Alpine/minimal
  builds.
- **Print-to-PDF/paper output**, Safari/Firefox, screen readers, and full
  keyboard-only traversal.
- **Multiple administrators, distributed brute force, and a waited-out 300 s
  idle expiry.** The scripted session invalidation and throttle paths passed.
- **PHP 7.4 minimal `-n` JSON export.** PHP 7.4 full execution passed; under
  `-n` the build lacked the JSON extension needed by the report and could not
  emit valid JSON. This is an environment limitation, not a production
  requirement (JSON is present in standard PHP packages).

---

## 11. Verdict

The final accuracy pass described in §8d was executed on the 1.2.0 build. The
report-consistency suite passed **310/310** on Windows PHP 8.2.12 and
**310/310** on Linux PHP 8.4.11, the HTTP suite passed **128/128** on Windows
PHP 8.2.12, and the real CLI export passed the independent schema-2 invariant
check on Linux (422 unique checks, no duplicate IDs, no reference mismatch).
Earlier PHP-version results in §2 apply to the 1.0.0 build; they were not
re-executed for 1.2.0.

The release is ready **within the executed envelope**:

- single-file production artifact, English default, Persian RTL, dark theme;
- automatic first-run password setup and private runtime storage;
- 17 sections and valid JSON in every tested runtime;
- 128/128 HTTP assertions on Windows PHP 8.2 for 1.2.0, plus the earlier
  124/124 matrix on 1.0.0 (all seven PHP versions and Nginx + PHP-FPM);
- 310/310 report-consistency assertions on both Windows PHP 8.2 and Linux PHP
  8.4, including all three production fixtures and the schema-2 contract;
- trusted-proxy HTTPS detection fixed and verified;
- no demo credentials, debug endpoint or external runtime dependency.

Container/cgroup execution, public-certificate production TLS and the
distribution/webserver combinations listed in §10 remain unverified and must
be validated on the target hosting stack before making broader compatibility
claims.

Final artifact: **495,971 bytes**  
SHA-256: **`8b7289da70bfc1beec70d9c9ad031ab7beccefa0f9e8e18404f630324641af51`**
