/**
 * ============================================================================
 *  NaaB SysCheck v1.2.3
 *  Professional Server & Hosting Environment Diagnostics
 * ============================================================================
 *
 *  A standalone, single-file server diagnostics dashboard. Upload this file to
 *  any PHP-capable host, open it in a browser, and create your password on the
 *  first-run setup screen. No composer, database, CDN, external font, external
 *  API or network access is required.
 *
 *  MINIMUM PHP: 7.4 (works on 8.x incl. 8.4/8.5/8.6)
 *
 *  ---------------------------------------------------------------------------
 *  QUICK START
 *  ---------------------------------------------------------------------------
 *  1. Upload  naab-syscheck.php  anywhere under your web root.
 *  2. Open  https://example.com/naab-syscheck.php
 *  3. Create a password (12+ characters). It is hashed automatically.
 *  4. Start using the dashboard.
 *
 *  The application automatically creates a private data directory OUTSIDE the
 *  document root (normally ~/.naab-syscheck/) for the password hash and
 *  settings. It never stores credentials in a public folder. If no private
 *  writable location is available, it fails closed and explains what to fix.
 *
 *  There is no password hash, API key or secret to edit in this file.
 *
 *  ---------------------------------------------------------------------------
 *  DEFAULTS (change them in Settings, not here)
 *  ---------------------------------------------------------------------------
 *  allowed_ips           array    Optional IPv4/IPv6 addresses or CIDR ranges.
 *  trusted_proxies       array    Proxies whose X-Forwarded-* headers are trusted.
 *  command_probes        bool     Allow allow-listed read-only version probes.
 *  show_sensitive_paths  bool     Show full filesystem paths in reports.
 *  session_idle_timeout  int      Seconds before an idle session is dropped.
 *  login_max_attempts    int      Failed logins before temporary lockout.
 *                                 (file-level only; not a Settings field)
 *  login_lockout_seconds int      Lockout duration in seconds.
 *                                 (file-level only; not a Settings field)
 *
 *  ---------------------------------------------------------------------------
 *  CLI (local maintenance only)
 *  ---------------------------------------------------------------------------
 *  php naab-syscheck.php --report    Print a diagnostic JSON report
 *  php naab-syscheck.php --report-shareable  Redacted shareable JSON report
 *  php naab-syscheck.php --diff OLD.json NEW.json  Compare two reports
 *  php naab-syscheck.php --storage   Show the private data directory and status
 *
 *  ---------------------------------------------------------------------------
 *  SECURITY NOTES
 *  ---------------------------------------------------------------------------
 *  - Authentication fails closed; no diagnostics are exposed before setup.
 *  - Passwords use password_hash(); hashes and settings live in private state.
 *  - Sessions use strict mode, HttpOnly, SameSite=Lax and Secure on HTTPS.
 *  - All state-changing actions require a CSRF token (POST only).
 *  - Login attempts are throttled per client with back-off and lockout.
 *  - Sensitive values (credentials, tokens, keys) are redacted centrally.
 *  - This tool is for point-in-time inspection, NOT continuous monitoring.
 *
 *  Copyright (C) 2026 NaaB Tech <https://naabtech.ir>
 *  LICENSE: AGPL-3.0-or-later (GNU Affero General Public License v3.0).
 *  When redistributing this single file, accompany it with the LICENSE text.
 * ============================================================================
 */
