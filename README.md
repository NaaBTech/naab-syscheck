<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/naab-syscheck-logo-dark.svg">
    <img src="assets/brand/naab-syscheck-logo-light.svg" alt="NaaB SysCheck" width="520">
  </picture>
</p>

[![CI](https://github.com/NaaBTech/naab-syscheck/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NaaBTech/naab-syscheck/actions/workflows/ci.yml)
[![Security](https://github.com/NaaBTech/naab-syscheck/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/NaaBTech/naab-syscheck/actions/workflows/security.yml)
[![Documentation lint](https://github.com/NaaBTech/naab-syscheck/actions/workflows/docs-lint.yml/badge.svg?branch=main)](https://github.com/NaaBTech/naab-syscheck/actions/workflows/docs-lint.yml)
[![Version](https://img.shields.io/badge/version-1.2.3-informational.svg)](naab-syscheck.php)
[![PHP](https://img.shields.io/badge/PHP-7.4%2B-777bb4.svg)](naab-syscheck.php)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL_3.0-blue.svg)](LICENSE)

**Professional server and hosting diagnostics in a single PHP file.**

NaaB SysCheck is a standalone infrastructure dashboard for system administrators,
hosting customers, developers and support teams. Upload one PHP file, open it in
a browser, create a password, and get an authenticated, structured report about
the machine your PHP code is actually running on.

> **Status: Beta — v1.2.3.** **Start here:** [Installation](#3-installation--upload-open-create-a-password)
> (upload one file, open it, create a password; delete it when you are done).

- Version: **1.2.3**
- Production file: **`naab-syscheck.php`** (the only file you upload)
- Release size: **675,198 bytes**
- SHA-256: **`47fc31ea2a5730c642041ae62ee3ee8d8b7005206075e720e34c5d3d42d5e5fc`**
- License: [AGPL-3.0-or-later](LICENSE)
- Interface: **English, dark theme** (embedded NaaB monogram mark & SVG data-URI favicon)

It is not a `phpinfo()` page with a new coat of paint. Every value is collected
independently, labelled with its source where useful, and reported honestly —
including as **Unknown** when the environment does not expose it. Host hardware,
container limits and PHP limits are kept separate. No value is invented.

---

## 1. What it does

The dashboard has 17 diagnostic sections:

1. **Overview** — key metrics, status totals, environment type, snapshot time
2. **Hardware** — CPU model/vendor/cores/frequency/flags/load, cgroup CPU quota,
   GPU/board/BIOS when readable, virtualization indicators
3. **Operating system** — distribution, kernel, architecture, hostname, uptime,
   boot time, container indicators (Docker, Podman, LXC, Kubernetes)
4. **Memory** — host `/proc/meminfo`, cgroup v1/v2 limits and usage, swap, PHP
   memory usage versus PHP's own limit
5. **Storage** — capacity/free/usage for the application, document root, temp,
   upload and session paths; read/write status; filesystem type
6. **Network** — server address, hostname, port, protocol, scheme, HTTPS, client
   IP (trusted-proxy aware), interfaces, DNS resolvers, cURL/OpenSSL/sockets
7. **Web server** — Apache, Nginx, LiteSpeed, IIS and Caddy detection, SAPI,
   protocol, Apache MPM, modules, response security headers
8. **PHP runtime** — version lifecycle status, SAPI, Zend, architecture, INI
   files, limits, flags, process details
9. **PHP extensions** — every canonical module with version, type, function
   count and dynamic category grouping; aliases merge once and linked-library
   versions stay separate
10. **PHP configuration** — 54 directives with current/master values and
    directive-aware units (bytes, MB, seconds, counts, percentages, bitmasks);
    most directives also carry a plain-language description
11. **Software & services** — allow-listed binary detection with optional
    read-only version probes (disabled by default), banner parsing and upstream
    lifecycle status
12. **Database drivers** — installed PHP database capabilities and client
    library versions; **no database connection is made**
13. **Cache & performance** — OPcache status/hit rate/memory, APCu, realpath cache
14. **Security** — PHP security directives, response headers, SELinux/AppArmor
    evidence, container isolation signals, root execution warning
15. **Permissions** — read/write/execute, owner, group and mode for relevant
    paths (read-only checks; no files are created)
16. **Date & time** — server/UTC time, PHP and OS timezone, provider-aware
    Chrony/systemd-timesyncd synchronization state
17. **Advanced** — extra INI files, allow-listed environment/server variables,
    process resource limits, selected PHP constants

The dashboard provides:

- a professional dark interface from 320 px to 1920 px with the NaaB Tech monogram mark and inline SVG favicon;
- collapsible diagnostic sections (Overview open by default; remaining sections expand on click, sidebar jump, search filter, or via **Expand all sections**);
- search over diagnostic rows (their labels, values, descriptions, sources
  and detail rows); section headings and metric cards are not searched;
- an “Only items needing attention” filter (warnings + critical);
- per-section and total status counts, plus distinct unique checks and
  actionable findings — never a made-up health percentage;
- expandable details, a copy button on each key/value row's value, and
  **Copy visible report** for a plain-text copy of the rows currently
  visible (collapsed/filtered-out rows are not included);
- authenticated JSON export and an expanded, script-free print layout;
- keyboard access (`/` focuses search), skip link and visible focus states.

---

## 2. Supported environments

NaaB SysCheck is designed to degrade gracefully on:

- shared hosting, VPS, dedicated servers and virtual machines;
- Linux and Windows;
- Docker, Podman, LXC and Kubernetes containers;
- PHP-FPM, FastCGI, Apache `mod_php`, LiteSpeed, Nginx and the PHP built-in
  server.

Restricted hosting — disabled functions, `open_basedir`, no `/proc`, no shell —
is handled per collector. One failed probe never breaks the dashboard.

**PHP requirement:** PHP **7.4 or newer**. There are no required extensions
beyond a standard PHP build. Sessions are required; if they cannot start, the
application refuses access rather than running unauthenticated.

No Composer, database, external service, CDN, external font or internet access
is used at runtime. See `KNOWN-LIMITATIONS.md` for collector-level and platform
constraints.

---

## 3. Installation — upload, open, create a password

1. Upload **`naab-syscheck.php`** anywhere under your web root, for example
   `https://example.com/naab-syscheck.php`.
2. Open that URL in a browser.
3. On first visit the application detects that it is not initialized and shows
   the setup screen.
4. Create a password (at least **12 characters**; long passphrases are welcome)
   and confirm it. The strength indicator is guidance only.
5. Select **Complete setup**. You are signed in and taken to the dashboard.

That is the whole installation. You do **not** need to:

- generate or paste a password hash;
- create a secret key or edit PHP configuration;
- run a command-line installer or Composer;
- create a database or upload a configuration file.

The password is hashed with `password_hash(..., PASSWORD_DEFAULT)` and written to
private runtime storage. Internal session/installation secrets are generated
automatically with `random_bytes()`. The hash and those secrets are never shown
in HTML, JavaScript, URLs or logs. (On PHP 7.4–8.3 `PASSWORD_DEFAULT` is
bcrypt, which considers at most the first 72 bytes of the password; beyond
that, extra characters add no strength — a long passphrase is still fine.)

### First-run security

There is no existing administrator credential during setup, so the setup screen
is available to whoever can reach the file first. **Complete setup immediately
after uploading.** If the file is on a public server and setup cannot be
completed at once, temporarily restrict access to it at the web-server or
hosting-panel level, then remove the restriction afterwards. The setup screen
shows this reminder as well.

After initialization the setup route is permanently disabled; repeated setup
attempts are rejected. Setup submissions are CSRF-protected, serialized with a
lock, and rate-limited.

---

## 4. Private runtime storage

Authentication must survive browser restarts, so the application keeps a small
state file in a private directory that it creates automatically.

Preferred location:

```text
/home/<account>/.naab-syscheck/<install-key>/
├── state.json        (0600 where POSIX modes apply)
├── .lock
├── setup.lock
└── .throttle-*       (created by failed login/setup attempts; removed on success)
```

`<install-key>` is derived from the canonical path of the uploaded PHP file, so
two copies of NaaB SysCheck on the same hosting account keep separate passwords
and settings. If another local user has squatted the shared `.naab-syscheck`
name inside a world-writable temp base, a key-suffixed sibling container
(`.naab-syscheck-<install-key>`) is used for that backend instead of failing.
(Canonicalisation resolves symlinks and, on Windows, letter
case: if a file was previously reached through a differently-cased or
symlinked path, upgrading may show the setup screen once under the resolved
key — create the password again there; the old directory can then be deleted.)

The storage resolver tries candidates in order, and uses the first one that
passes every check:

1. a directory pinned with the optional `NAAB_SYSCHECK_DATA_DIR` constant
   (advanced setups only; created when missing, and a pin that cannot be
   prepared fails closed instead of silently using another location);
2. `HOME` / `USERPROFILE`;
3. the POSIX home directory of the effective user, when `posix` is available;
4. the parent of the document root;
5. the parent of the application directory;
6. the system temporary directory (`sys_get_temp_dir()`, `TMPDIR`, `/tmp`,
   `/var/tmp`) — **last resort, marked temporary**.

For each candidate it:

- resolves the real path and rejects symlinks, for both the container directory
  and the installation directory;
- rejects any location inside the document root;
- creates the directory with mode `0700` where POSIX modes apply;
- verifies the mode is not more permissive than `0700`;
- verifies the PHP process can actually write there — with a write probe
  whose owner also establishes the process's effective UID when POSIX
  cannot identify it (so the check does not depend on the `posix` extension);
- verifies the directory owner is that same effective user;
- writes state atomically through a temporary file and `rename()`, with a
  fallback for Windows, under `flock()` locking;
- re-checks under the lock during setup so two concurrent first requests cannot
  both initialize the installation.

`/tmp` being world-writable with the sticky bit (`1777`) is not a problem: only
the application-specific `.naab-syscheck` directories are created there, with
`0700`. NaaB SysCheck never writes into a shared directory directly.

**Persistent versus temporary storage.** Many PHP-FPM and shared-hosting setups
run the site under a dedicated service account (for example `apache`/`httpd`)
whose home directory (`/usr/share/httpd`) is not writable. In that case the
application keeps working from a private directory under the system temporary
directory and labels the backend as temporary on the Settings page, with a short
notice explaining that OS cleanup, host maintenance or a reboot may remove it
and ask for a new password. Nothing needs to be configured. No warning is shown
on the dashboard or the login page.

`state.json` contains the version, installation ID, timestamps, password hash,
authentication version and settings. It is never placed in a public directory
and is never served by the application.

**If no verifiably private writable location exists, the application fails
closed.** It shows a storage error page with instructions instead of falling
back to a public directory. See §14 for the usual causes. In a web SAPI the
application also fails closed when the server provides no `DOCUMENT_ROOT`,
because it cannot then prove that a candidate is outside the web root; the
script directory is never guessed to be the document root.

The CLI and the web server are different execution contexts: `php
naab-syscheck.php --storage` runs as *your* shell user, while the site runs as
the PHP-FPM/Apache pool user. The command therefore prints the execution
context, the effective user and every candidate it tried with the rejection
reason, and never claims to describe the web server's view. Use the Settings
page (authenticated) to see what the web process actually selected.

You never need to create this directory or edit its contents. It is a runtime
artifact, separate from the single PHP file you upload.

---

## 5. Signing in

After setup, every visit shows a login screen with the product name, one
password field, show/hide, and a sign-in button. There is no username: this is a
single-administrator utility.

Sessions use HttpOnly, SameSite=Lax cookies, `Secure` when HTTPS is detected,
strict mode, ID regeneration on login, a User-Agent binding and an idle timeout.
CSRF tokens protect sign-in, settings, password changes, refresh and export.
Failed logins are throttled with increasing delays and a temporary lockout.

### Forgot the password

There is deliberately **no reset endpoint and no authentication bypass**. To
recover, use your hosting control panel's file manager (or shell) and remove the
private data directory:

```text
/home/<account>/.naab-syscheck/
```

The same directory may be under the system temporary directory instead of your
home directory, for example `/tmp/.naab-syscheck/`; the authenticated Settings
page always shows the exact path in use (and which backend it is).

Then reload the PHP file. NaaB SysCheck will run first-time setup again. This
resets the local password **and saved settings**; it does not touch any other
server file. The login screen and the storage error page repeat these
instructions.

---

## 6. Settings

Open **Settings** from the top bar after signing in. Most users never need to
change anything here.

| Setting | Default | What it does |
| --- | --- | --- |
| Idle session timeout | 1800 s | Sign out after this many seconds without activity (300–86400). |
| Software version probes | Off | Runs a small fixed allow-list of read-only version commands. No shell string, no user input. |
| IP allowlist | Empty | IPv4/IPv6 addresses or CIDR ranges allowed to sign in. Empty allows any client to reach the login form; authentication still applies. |
| Trusted proxies | Empty | Proxies whose `X-Forwarded-For` / `X-Forwarded-Proto` headers may be trusted. Empty trusts none. |
| Show full filesystem paths | Off | When off, sensitive path components are masked in the report. |

Settings are stored in the private state file and survive restarts and updates
of the PHP file at the same path. Each field has a short explanation in the
interface. Security-sensitive changes — enabling version probes or full-path
display, or changing the IP allowlist or trusted proxies — additionally
require re-entering the current password (throttled like login), and a save
that would lock out your current IP address is refused.

The IP list understands single addresses and CIDR, for example:

```text
203.0.113.7
198.51.100.0/24
2001:db8::/32
```

The client IP is resolved only after trusted-proxy processing. If you use
Cloudflare or a reverse proxy, configure that proxy as trusted, otherwise the
allowlist sees the proxy address. Do not trust public CDN ranges unless you
understand that clients behind them can influence forwarded headers.

Command probes are **off by default**. When enabled, NaaB SysCheck may run a
fixed set of read-only version commands (PHP CLI, Git, Node, npm, cURL, database
clients, container tools, utilities) using an argument array with a short
timeout and bounded output. It never accepts request input as a command, never
scans the filesystem for executables, and never changes server state.

---

## 7. Using the dashboard

1. Choose a section from the left navigation (desktop) or the chip bar (mobile)
   to jump directly to and expand it, or click any section header to toggle it.
2. Read the status tiles: **Good**, **Warning**, **Critical**, **Unknown**,
   **Total**. “Unknown” means “not readable in this environment”, not “disabled”
   and not zero.
3. Use **Search** to filter diagnostic rows by label, value, description,
   source or detail text (matching sections open automatically while
   filtering; headings and metric cards are not searched).
4. Enable **Only items needing attention** to see warnings and criticals.
5. Toggle sections with **Expand all sections / Collapse all sections**, or
   expand individual row **Details** with **Expand all details / Collapse all**.
6. **Copy** an individual key/value value with its copy button, or
   **Copy visible report** for a plain-text snapshot of the rows currently
   visible (expand sections / clear filters first for a complete copy, or
   use **Export JSON** / **Print report** for the full report).
7. **Refresh system information** collects a fresh snapshot.
8. **Export JSON** downloads the authenticated report; **Export shareable
   JSON (redacted)** downloads the same checks with hostname, server/client
   IPs and identifying filesystem paths removed (safe to attach to a support
   ticket, even when full paths are enabled); **Print report** opens a
   clean, expanded, script-free print layout.
9. **Log out** ends the session.

Every dashboard states that the values describe the environment at request time.
This is a diagnostic snapshot, not continuous monitoring.

---

## 8. JSON export

Export is a `POST` request that requires a signed-in session **and** a valid CSRF
token. It is served as `application/json` with an attachment filename. Reports
are generated in memory and are never stored on the server.

Top-level structure (`schema: "naab-syscheck.report/2"`; example values are illustrative):

```jsonc
{
  "app": "NaaB SysCheck",
  "app_version": "1.2.3",
  "schema": "naab-syscheck.report/2",
  "schema_version": 2,
  "generated_at": 1795940466,
  "generated_iso": "2026-11-29T08:21:06Z",
  "language": "en",
  "environment": { "hostname": "server1", "container": null },
  "summary": { "good": 80, "warning": 6, "critical": 0,
               "unknown": 50, "info": 280, "total": 416,
               "unique_checks": 416, "unique_findings": 6,
               "emitted_total": 438, "referenced_items": 22 },
  "limitations": ["snapshot_not_monitoring", "php_response_headers_only",
                  "shell_visibility_limits", "container_host_limits"],
  "collector_errors": [],
  "sections": [
    {
      "id": "php_runtime",
      "label": "section.php_runtime",
      "icon": "code",
      "notes": ["note.php_runtime"],
      "groups": [
        {
          "label": "group.php_core",
          "note": null,
          "items": [
            {
              "id": "php.version",
              "label": "php.version",
              "value": "8.2.12",
              "status": "warning",
              "availability": "available",
              "desc": "php_eol_soon",
              "source": null,
              "rec": "rec.php_eol|2026-12-31",
              "details": [],
              "available": true,
              "progress": null,
              "cells": null,
              "raw": null,
              "unit": null,
              "version_kind": null,
              "reference": null,
              "counted": true
            }
          ]
        }
      ]
    }
  ]
}
```

- `status` is one of `good`, `warning`, `critical`, `info`, `unknown`.
- `desc`, `note` and `rec` are stable translation keys. `label` is a
  translation key as well, except for dynamic entities (extension names,
  interface names, INI directive names, database-driver names and
  environment/server variable names), where it is the literal display name.
- `availability` is one of `available`, `unknown`, `not_available`,
  `not_configured`, `not_supported`, `not_detected`, `detected`, `disabled`,
  `restricted`, `not_observable`, `installed`, `not_installed` and
  `name_only` (an interface whose name is readable but whose addresses are
  not). Additive, undocumented-in-the-example fields: INI groups carry
  `"type": "ini"`, and the Overview section alone carries a `metrics` array.
- Table groups carry `columns` (translation keys) and the **same `items` array**;
  each item adds `cells` for its row. There is no second, parallel row list.
- `summary` counts each primary item exactly once. Secondary views (`reference`)
  are serialized with `"counted": false`, so the same header, HTTPS result or
  writable-path finding is never counted twice. `unique_checks` is the number of
  distinct primary IDs and `unique_findings` the number of distinct
  warning/critical checks. `emitted_total = total + referenced_items`.
- `raw` preserves the unformatted directive/version value where applicable;
  `unit` names the directive unit (`bytes`, `megabytes`, `seconds`, `count`,
  `percent`, `bitmask`); `version_kind` separates `php_extension` versions from
  `linked_library` and `api_identifier` values.

### Schema 1 → 2 migration

Report schema **2** is intentionally a breaking revision. In schema 1, table
groups exported data in a parallel `rows` array while also emitting an empty
`items` array, and security repeated findings under the same IDs as other
sections. Schema 2 removes `rows` entirely: every diagnostic, including table
rows, is an `items[]` entry with optional `cells`. Consumers that read `rows`
from schema 1 must read `items` and `cells` instead. The new `reference`,
`counted`, `raw`, `unit` and `version_kind` fields are additive. The schema
identifier and numeric `schema_version` change together, so a consumer can
reject or adapt to the new shape rather than silently misreading it.

- The same redaction and path-masking rules as the dashboard apply. The report
  includes a `privacy` block stating whether sensitive paths were included and
  that CSP nonces are redacted. Passwords, hashes, session tokens, cookies,
  authorization headers and secret-like values are not exported.

---

## 9. Security design

- Fails closed if private storage cannot be established or the state is corrupt.
- `password_hash()` / `password_verify()`; no plain-text password is ever stored.
- Setup route disabled permanently after initialization; concurrent setup is
  serialized under a lock.
- CSRF tokens on every state-changing request; state changes are `POST` only.
- Login and setup throttling with increasing (capped) delays, temporary
  lockout and `Retry-After`. Attempts are counted before verification, and
  a burst member beyond the budget is refused without verification, so
  parallel requests cannot exceed the attempt budget.
- Hardened sessions: strict mode, cookies only, HttpOnly, SameSite=Lax, Secure on
  HTTPS, ID regeneration, User-Agent binding, idle timeout.
- Changing the password invalidates sessions issued under the old password via
  an authentication version stored in the state file.
- Nonce-based CSP plus `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`,
  `Permissions-Policy`, COOP/CORP, `no-store` and `noindex` on private pages.
- IP allowlist with CIDR; forwarded headers trusted only from configured proxies.
- Central redaction and path masking; full environment dumps are never shown.
- No unrestricted command execution. Probes are disabled by default, use a fixed
  executable allowlist, an argument array, short timeouts and bounded output.
- The application is read-only with respect to the server. The only writes are
  its own private authentication/settings state and throttle files.

On HTTPS responses NaaB SysCheck sends a host-scoped
`Strict-Transport-Security: max-age=31536000` header (no `includeSubDomains`,
no preload), so siblings on subdomains keep their own policy. Stricter
domain-wide HSTS should still be configured at the web server or CDN.

---

## 10. Shared hosting limitations

Expect **Unknown** or **Restricted** for some values on shared hosting:

- `/proc`, `/sys`, DMI and cgroup files are often unreadable, so host CPU/RAM
  may not be visible. The tool does not guess.
- `disk_total_space()` reports the filesystem, which may be shared or larger than
  your account quota. PHP does not expose the account quota.
- `proc_open` may be disabled; software version probes then stay unavailable.
- `open_basedir` may block temp, session or INI paths.
- Owner/group information may be unavailable or generic.
- Response headers reflect PHP's response only, not the front proxy or CDN.

These limitations are shown per item, not as a broken page.

---

## 11. Docker and container limitations

- A container sees the **host kernel**; `/etc/os-release` describes the image,
  not necessarily the host distribution.
- Host RAM/CPU may be unreadable. cgroup limits are reported separately and are
  never labelled as physical memory.
- cgroup v1 and v2 are supported, but orchestrators may expose partial data.
- Container detection uses multiple indicators (`/.dockerenv`,
  `/run/.containerenv`, cgroup entries, environment). A custom runtime may not
  be recognised.
- GPU, motherboard, BIOS and hypervisor details generally require host access.
- “Uptime” is the kernel/namespace uptime that is exposed, not necessarily the
  host uptime.

---

## 12. Security recommendations

- Serve the tool over **HTTPS** only.
- Complete first-time setup immediately after upload.
- Use a long, unique password (a passphrase of 16+ characters is excellent).
- Restrict access with the IP allowlist where practical.
- Keep software probes **off** unless you need versions and trust the host.
- Keep full path display **off** when sharing screenshots or reports.
- Review **Critical** findings (for example `display_errors` on,
  `allow_url_include` on, PHP end-of-life, running as root) and fix them on the
  server.
- Treat exported JSON and printed reports as sensitive infrastructure data.
- Do not place the file in a public backup or source-control folder.
- Delete the tool when you are done (§13).

NaaB SysCheck never changes server configuration, installs packages, restarts
services, connects to databases or modifies system files.

---

## 13. Removing the tool

1. Export or print anything you need; store it securely.
2. Delete `naab-syscheck.php` from the server.
3. Delete the private `.naab-syscheck` directory to remove the password hash,
   settings and throttle files. **This is required if you want the stored
   password to be gone**; the PHP file alone does not contain it. Its exact
   location is shown on the Settings page; it is in your home directory or, on
   restricted hosts, under the system temporary directory.
4. Remove local exports if they are no longer needed.

If you only delete the PHP file, the small state directory remains outside the
web root until you remove it.

---

## 14. Troubleshooting

| Symptom | Cause / resolution |
| --- | --- |
| Setup screen does not appear | The file has already been initialized. Sign in, or delete the `.naab-syscheck` directory to start over. |
| “Private storage is unavailable” page | No acceptable private location was found: the account home, the parent directories and the system temp directory were all unwritable, inside the web root, or symlinked — or the web server provided no `DOCUMENT_ROOT`, so outside-the-web-root could not be proven. Check that `/tmp` is writable by the PHP user (`open_basedir` may block it) and that no `.naab-syscheck` entry is a symlink. Run `php naab-syscheck.php --storage` in the same context for the rejection reasons. |
| Asked to create a password again after a reboot or cleanup | The installation is using the temporary backend and the OS removed its directory. Create the password again, or make the account home writable to get persistent storage. See §4. |
| Page says the state is corrupt | `state.json` is unreadable or invalid. Remove the installation's private directory and run setup again. |
| `403` “Access from this IP address is not allowed” | Your client IP is not in the allowlist. Remember trusted-proxy resolution. |
| `429` on login or setup | Too many failed attempts. Wait for the displayed delay (`Retry-After`) and try again. The throttle files are in the private state directory. |
| Correct password rejected | Check keyboard layout/caps lock. If the password is genuinely lost, use the recovery procedure in §5. |
| Setup rejects the password | It must be at least 12 characters and both fields must match. |
| “A secure session could not be started” | PHP sessions are disabled/misconfigured or output was sent before the file. Check `session.save_path`, `session.auto_start`, and that no byte-order mark or whitespace precedes `<?php`. |
| Values show “Unknown” | The environment does not expose them. See §10 and §11. |
| Paths show `•••` | Enable “Show full filesystem paths” in Settings if you explicitly need them. |
| No software versions | Probes are off by default, or `proc_open` is disabled. |
| JSON export returns 401/403 | Session expired or the CSRF token is stale. Reload the dashboard and retry. |
| Parse error / blank page | PHP is older than 7.4, or the file was edited. Run `php -l naab-syscheck.php`. |

---

## 15. Development

Development sources live in `src/`; `build.php` concatenates them into the
single production file.

```bash
php build.php                    # build naab-syscheck.php
php -l naab-syscheck.php         # syntax check
php tools/check.php              # collectors, labels and rendered pages
php tests/report-regression.php  # JSON consistency, accuracy & UI regression suite
php tests/storage-regression.php # storage resolver, pinned dirs, throttle gate
bash tools/cli-report-check.sh   # real CLI report through private storage + invariant check
bash tools/http-test.sh          # HTTP/security suite (requires: php -S 127.0.0.1:8099 -t .)
```

Always run `php build.php` before the test suites: they exercise the built
single file, and the regression suite fails if the built file is stale
relative to `src/`. On stock Windows, `bash` is the WSL stub — use Git Bash
(or WSL with a distro installed) for the `.sh` suites.

`naab-syscheck.php` contains no demo password or debug endpoint. The HTTP suite
tests a temporary isolated copy over HTTP with an ephemeral passphrase and cleans
up on exit.

Useful CLI helpers (no server required):

```bash
php naab-syscheck.php --storage     # storage path/status for this CLI context
php naab-syscheck.php --report      # print the JSON report to stdout
php naab-syscheck.php --report-shareable  # redacted shareable JSON report
php naab-syscheck.php --diff OLD.json NEW.json  # compare two exported reports
```

These CLI helpers do not authenticate and do not modify the server; run them
only from a trusted local shell. On a production web server, prefer the
authenticated dashboard export.

See `TECHNICAL-DOCUMENTATION.md` and `KNOWN-LIMITATIONS.md` for architecture and
environment limitations.

---

## About NaaB Tech

Built by **NaaB Tech**:

- Website: <https://naabtech.ir>
- GitHub: <https://github.com/NaaBTech>
- General contact: `info@naabtech.ir`
- Security contact: `security@naabtech.ir`

## Scope

NaaB SysCheck is an **environment inspection and troubleshooting tool**. It is
not a monitoring system and does not replace Zabbix, Prometheus, Netdata or
uptime checks. It performs no background processing, scheduling, port scanning
or external requests.

## More from NaaB Tech

- [NaaB Tools](https://naabtools.ir) — browser-based everyday and developer tools.
- [NaaB Gate](https://github.com/NaaBTech/naab-gate) — lightweight web request firewall for Apache and Nginx.
- [NaaB Security Checklist](https://github.com/NaaBTech/naab-security-checklist) — verifiable security checklists with testable controls.
- [NaaB Smurf](https://github.com/NaaBTech/naab-smurf) — explainable Dota 2 draft workbench.

## Governance

This repository inherits organization-wide community health defaults from [NaaBTech/.github](https://github.com/NaaBTech/.github):

- [Code of Conduct](https://github.com/NaaBTech/.github/blob/main/CODE_OF_CONDUCT.md)
- [Contributing Guidelines](https://github.com/NaaBTech/.github/blob/main/CONTRIBUTING.md)
- [Security Policy](https://github.com/NaaBTech/.github/blob/main/SECURITY.md)
- [Support](https://github.com/NaaBTech/.github/blob/main/SUPPORT.md)

---

## License

Brand and logo files under `assets/brand/` are reserved NaaB Tech brand marks (unmodified display only, per organization [`TRADEMARK.md`](https://github.com/NaaBTech/.github/blob/main/TRADEMARK.md)); they are not licensed under AGPL-3.0.

[AGPL-3.0-or-later](LICENSE). Part of [NaaB Tech](https://github.com/NaaBTech).
