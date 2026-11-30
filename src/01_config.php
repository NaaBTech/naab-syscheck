/* ============================================================================
 *  DEFAULTS
 *
 *  The application is configured automatically on first visit. These values
 *  are only defaults; after setup, administrators can change them in Settings.
 *  There is deliberately NO password hash or secret in this file: the password
 *  hash is created and stored in private runtime storage.
 * ==========================================================================*/

$NAAB_SYSCHECK_CONFIG = [
    // Default interface language for visitors who have not chosen one.
    // 'en' = English (LTR), 'fa' = Persian (RTL).
    'language'             => 'en',

    // Optional defaults for Settings (the UI is the normal way to change these).
    // IPv4/IPv6 addresses or CIDR ranges; empty = any client may reach login.
    'allowed_ips'          => [],

    // Reverse proxies whose X-Forwarded-* headers may be trusted.
    'trusted_proxies'      => [],

    // Read-only, allow-listed version probes. Disabled by default.
    'command_probes'       => false,

    // Show full filesystem paths instead of masking them.
    'show_sensitive_paths' => false,

    // Idle session timeout (seconds).
    'session_idle_timeout' => 1800,

    // Authentication rate limiting.
    'login_max_attempts'    => 5,
    'login_lockout_seconds' => 300,
];
