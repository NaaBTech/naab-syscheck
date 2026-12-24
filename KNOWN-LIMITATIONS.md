# NaaB SysCheck — Known Limitations

NaaB SysCheck reports what PHP can actually read and verify in the current
environment. Where a value is not reliably obtainable, it shows **Unknown**
instead of guessing. That is a deliberate accuracy decision, not an omission.

This file separates diagnostic limits from deployment/authentication limits and
states exactly what was not tested.

---

## 1. Host versus container visibility

- Inside Docker, Podman, LXC or Kubernetes, host RAM, host CPU model, physical
  core topology and host load may be inaccessible. cgroup limits are reported
  separately and are never presented as physical hardware.
- Shared hosting often exposes only the account's filesystem and process view;
  `/proc` and `/sys` may be restricted or filtered.
- `disk_total_space()` describes the filesystem, which may be shared or larger
  than the hosting quota. PHP does not expose the account quota.
- cgroup v1 and v2 are supported, but some orchestrators hide limits, expose
  partial files, or use cgroup namespaces where `/proc/1/cgroup` is
  uninformative.
- CPU counts are labeled **visible CPU cores / visible logical CPUs**, meaning
  the processors PHP can see. They are not a cgroup CPU quota; quota fields are
  reported separately when a readable cgroup source exists.
- Container detection is indicator-based. A custom runtime may be reported as
  “No indicators detected”.

## 2. Windows

On Windows (the platform used for testing):

- Uptime, boot time, load average and physical core topology are not available
  through portable PHP APIs and are reported as unknown.
- Host memory requires WMI/PowerShell, which is not executed in the default
  configuration; no value is fabricated.
- `/proc`, `/sys`, cgroup, SELinux, AppArmor and DMI sources do not exist.
- Owner/group names and Unix permission modes are reported as Unknown on
  Windows (PHP would otherwise fabricate `UID 0`/`0666`); Windows ACLs are not
  reported.
- GPU, motherboard and BIOS details are not read.
- Private storage uses the Windows user profile. POSIX mode/owner checks are
  skipped because ACLs are not represented by mode bits; the outside-web-root
  and symlink checks still apply.

On Linux, many hardware details still require root or dedicated tools.

## 3. Web server and headers

- `headers_list()` exposes only headers known to the current PHP response. Final
  headers added by Apache/Nginx, a reverse proxy or a CDN are invisible. A
  missing security header here is **not** proof that the site lacks it.
- HTTPS detection relies on `HTTPS`, port 443, or `X-Forwarded-Proto` from a
  configured trusted proxy. TLS terminated elsewhere without configuration may
  be reported as HTTP.
- Apache MPM is inferred from module filenames on common layouts; other setups
  report it as unknown.
- Server software/type detection uses `SERVER_SOFTWARE` and SAPI; behind an
  opaque proxy it may show “Other”.
- No HTTP request is made to the tool's own URL (by design), so public redirects,
  CDN behavior and certificate state are not inspected.

## 4. Software and services

- With software probes off (default), no process is executed. Binaries are
  detected only at fixed, allow-listed paths and each row says that version
  probing is disabled. Such a row is never reported as Good.
- If probes are enabled but `proc_open` is missing or listed in
  `disable_functions`, every row states “execution unavailable” and the policy
  group explains why. A probe that timed out or failed also shows its reason.
- The current web server is recognised from `SERVER_SOFTWARE` even when its
  binary or a version command is unavailable; that row is marked as request
  metadata and is not counted as a successful command probe.
- A binary being present does not mean its service is installed correctly,
  running or reachable. Service state is intentionally not checked.
- Binaries in non-standard locations are not found (no filesystem scan).
- MySQL/MariaDB/PostgreSQL/Redis/Memcached versions are not queried from the
  service; no database or cache connection is made. For the MySQL client, the
  `Distrib` version is reported and the `Ver 15.1` client/protocol version is
  kept separately; this is never presented as the server version.
- Support lifecycle is upstream-only and comes from a small embedded registry
  (PHP, Python, Node.js) with a verification date. Distribution/vendor backports
  are not inferred. If the registry is more than a year old, lifecycle is
  reported as Unknown rather than as a stale verdict.
- On shared hosting, many executables are outside `open_basedir` or unreadable.

## 5. PHP configuration and extensions

- 54 relevant directives are shown in six groups (resource limits, runtime,
  files/URLs, sessions, OPcache/performance, other). The full INI set is not
  dumped. Formatting is directive-aware: bytes, MB, seconds, counts and
  percentages are never interchanged.
- A directive absent from this PHP build is listed as **Not supported**, not
  silently omitted and not reported as a failure of the server.
- Values may be overridden per-directory or per-FPM pool. “Master” is the global
  value, “Current” is the effective value for this request; per-pool differences
  are not visible. The application itself sets session hardening values for the
  current request; the local/master columns and the runtime-override field make
  that visible rather than presenting it as permanent server configuration.
- PHP does not expose whether a non-empty value came from an INI file or a
  default. The report therefore shows the effective value, a “non-empty value
  reported” flag, and runtime-override status; it does not claim proof of an
  explicit file entry. An empty boolean directive is shown with its effective
  Off value rather than “Unknown”.
- `ini_get_all()` may be disabled; the tool then falls back to `ini_get()` for the
  known list.
- Every canonical loaded module is listed once, including Zend extensions and
  unclassified names. Justified aliases (for example “the ionCube PHP Loader”
  and “ionCube Loader”) merge into one module while all detected names are kept
  as evidence. A loaded module whose version is not exposed is **Loaded —
  Version unavailable**, never Not Available.
- `total` is the canonical module count and always equals PHP modules + Zend
  modules. Raw `get_loaded_extensions()` and `get_loaded_extensions(true)` counts
  are shown separately in details; a Zend module can appear in both lists and is
  counted once.
- Extension versions come from `phpversion()`. Linked library versions (OpenSSL,
  ICU, libxml, libzip, Sodium) and PDO driver identifiers are shown in a separate
  metadata group and labelled `linked_library` / `api_identifier`; they are not
  appended to the extension version.
- OPcache statistics are per-process/pool and change with traffic; the cached
  script list is deliberately not shown.
- APCu exposes only enabled state and version, not cache contents.
- `memory_get_usage()` reflects the current request, not the whole PHP pool.
- PHP lifecycle status comes from a date-stamped internal table
  (`as_of 2026-12-10`). Versions newer than the table or unusual builds are marked
  unknown, and the table must be maintained: with the shipped snapshot all
  lifecycle verdicts degrade to Unknown from 2027-12-11 until it is refreshed.

## 6. Permissions

- Checks are read-only. No test file is created. A writable result is inferred
  from `is_writable()` and existing mode bits, not from an actual write.
- `is_writable()` can return true for root or with ACLs unlike the effective
  runtime user.
- Owner/group names require `posix`; otherwise numeric IDs are shown, and the
  effective process identity is reported as unavailable rather than guessed from
  `get_current_user()`.
- A writable script, script directory or document root is reported as a Warning
  with an explanation. Whether that is exploitable still depends on the web
  server, PHP-FPM pool and deployment; the tool never changes permissions.
- Full permission strings on Windows are not equivalent to Unix modes.

## 7. Security diagnostics

- SELinux/AppArmor status is inferred only from readable kernel interfaces.
  Absence of evidence does not mean absence of protection.
- `/proc/self/attr/current` may contain values such as `kernel` that are not an
  SELinux or AppArmor context. It is reported as a generic process security
  attribute with its source, never relabelled as SELinux.
- An unset `open_basedir` is reported as **Not configured** (informational), not
  Unknown and not a universal vulnerability. It is a defence-in-depth control.
- An HSTS header absent from `headers_list()` is reported as not observable, not
  as a missing header: the web server, reverse proxy or CDN may add it later.
- Firewalls, WAFs, fail2ban, audit daemons and IDS/IPS are not inspected.
- The tool does not test for known CVEs, weak TLS ciphers or certificate expiry.
- Response-header checks reflect the PHP response only (see §3).
- Recommendations are general best practice, not an audit. Changing settings is
  out of scope; the application is read-only with respect to the server.

## 8. Network

- No port scanning, network discovery, external DNS lookups, or external requests
  are performed.
- Interface names and addresses come from `net_get_interfaces()` when PHP
  exposes it, with `/sys/class/net` as a name/state fallback. If only the name is
  readable, the row says so; addresses are never invented. No interface is
  probed or configured.
- Resolver addresses come from `/etc/resolv.conf`; systemd-resolved or
  NetworkManager state is not queried.
- IPv4/IPv6 availability reflects the current request address, not full dual-stack
  connectivity.

## 9. Time

- Clock accuracy cannot be verified without contacting a time source, which the
  tool deliberately does not do. Synchronization indicators are hints, not proof.
- Chrony is queried with `chronyc tracking` only when command probes are enabled,
  using the fixed binary path and a short timeout. Without permission to query
  it, the row says installed/not queried and synchronization stays Unknown; a
  missing systemd-timesyncd marker is not interpreted as unsynchronized time.
- The systemd-timesyncd marker is used only when timesyncd is configured or the
  marker exists. Provider, reason and raw tracking output are kept in details.
- OS timezone detection relies on `/etc/timezone` or the `/etc/localtime` symlink.

## 10. Environment information

- Environment and `$_SERVER` output is allow-listed and redacted; the full
  environment is intentionally not exported.
- Values matching secret-like names are replaced with a redaction marker; a secret
  stored under an innocuous variable name could still be shown if it is in the
  allow-list.
- Full paths are masked unless “Show full filesystem paths” is enabled in
  Settings; the Settings page warns what becomes visible and the report's
  `privacy` block records the choice.
- CSP nonces are replaced with `'nonce-<redacted>'` in exported diagnostics. This
  does not change the real response header.
- Request query strings are exported empty, and cookie/authorization values are
  never collected, regardless of the path-visibility setting.

## 10.1 Export schema and duplicate views

- Schema **2** is a breaking revision of schema 1: table data moved from `rows`
  into `items[].cells`, and `rows` is no longer emitted. Consumers must handle
  `schema`/`schema_version` and adapt or reject the old shape.
- Repeated section views use `reference` + `counted:false`. `total` counts unique
  primary checks; `emitted_total` includes references. A dashboard total is not
  the number of independent problems — use `unique_findings` for that.
- Lifecycle data is a dated snapshot, not a live advisory feed. Vendor security
  backports, distribution EOL policies and third-party support are outside it.

## 11. Authentication and private storage

- NaaB SysCheck is single-administrator. There is no user table, MFA, account
  recovery email or audit log.
- Authentication requires a writable, verifiably private directory outside the
  web root. If the home directory is not writable (typical for PHP-FPM pools
  running as a dedicated service account), the application falls back to its own
  `0700` directory under the system temporary directory. If no acceptable
  location exists at all, it **fails closed** with an explanation; it never falls
  back to public storage. State locking relies on `flock()`; on NFS mounts
  without byte-range locking, mutual exclusion degrades to possible
  lost-update races (reads still never observe a torn file, because writes
  are atomic renames outside the Windows in-place fallback).
- **Temporary-backend limits.** A directory under `/tmp` is not durable: OS
  cleanup (`systemd-tmpfiles`, tmpreaper, container restarts, host maintenance)
  can delete it, after which the setup page appears again and a new password must
  be created. The Settings page labels this backend as temporary and shows the
  real path. Make the account home writable if the password must survive across
  reboots and cleanup policies.
- **Storage resolution is per execution context.** `php naab-syscheck.php
  --storage` runs as the shell user and may resolve a different directory than
  the web server. Only the authenticated Settings page reports the web process's
  storage. The CLI output now states this explicitly.
- On hosts where the `posix` extension is missing, the effective user name is
  unknown; the application relies on a write probe (owner of a file it created)
  for the UID and ownership check instead.
- The installation key is derived from the canonical path of the PHP file. Moving
  or renaming the file creates a new installation with a new password and default
  settings; it does not silently reuse another path's state.
- Two copies of the file at different paths on the same account keep independent
  passwords/settings.
- On Windows, only the location, writability and symlink checks are enforceable;
  ACLs are not inspected. Keep the profile directory private at the OS level.
- Recovery is deletion of the private `.naab-syscheck` directory. That resets the
  password **and saved settings**; there is no reset endpoint.
- Login, setup and password-change throttling are keyed to installation and
  normalised client address (IPv6 by `/64`), with an additional install-wide
  bucket at a higher threshold so rotating addresses cannot reset the budget
  indefinitely. Attempts are counted before password verification and a
  parallel burst beyond the budget is refused without verification, so
  concurrency cannot multiply the guess budget. A distributed attacker who
  can delete throttle files, or who deliberately trips the install-wide
  bucket to delay the administrator, is outside the scope of a single-file
  tool.
- The first person who can reach an uninitialized file can complete setup. Upload
  and initialize immediately, or temporarily restrict the file at the web-server
  level.
- If PHP sessions cannot start, the tool refuses access rather than degrading.
- On HTTPS the tool emits a host-scoped `Strict-Transport-Security` header
  (`max-age=31536000`, no `includeSubDomains`/preload); stricter domain-wide
  HSTS is configured at the web server or CDN. Note this makes the host
  HTTPS-only for returning browsers for a year.
- Reports are snapshots, not monitoring. There is no history, alerting or
  scheduling.
- Exported JSON and printed reports contain sensitive infrastructure details;
  protect them.

## 12. Browser and print limits

- The interface is fully usable without JavaScript for reading; copy, search,
  issues-only filter and expand/collapse are enhancements. Without
  JavaScript, sections stay expanded under plain headings (no toggle
  buttons) and password show/hide toggles and strength meters are hidden.
- Search matches diagnostic rows only (label, value, description, source
  and detail text); section headings and metric cards are not searched.
  **Copy visible report** copies only currently visible rows, and
  per-value copy buttons exist on key/value rows only — use JSON export
  or the print view for a complete report.
- Clipboard writes use the async Clipboard API with an `execCommand` fallback and
  a timeout. Some browsers deny clipboard access in background tabs or without a
  user gesture; the button then reports failure instead of falsely claiming
  success. Clipboard **read** permission is not requested.
- The print stylesheet was inspected but no print-to-PDF/paper output was
  rendered in the test environment. Check page breaks and colors in your target
  browser before distributing printed reports.
- Only Chromium was used. Safari, Firefox, screen readers and full keyboard-only
  traversal were not tested.

## 13. Verification scope

The repository ships automated checks (`tools/check.php`,
`tests/report-regression.php`, `tests/storage-regression.php`,
`tools/cli-report-check.sh`, `tools/http-test.sh`, and
`tools/fpm-storage-test.sh`) covering schema v2 invariants, collector
fallbacks, path masking, CSP/session/CSRF/rate-limit security controls, the
private-storage resolver (pinned directories, symlink and inside-web-root
rejection), and the collapsible dark UI. Environments not directly executed
locally (e.g., LiteSpeed, IIS, Caddy, live orchestrator cgroups, production
CDN headers, Safari/Firefox, and paper/PDF print output) remain
code-reviewed rather than locally executed.
