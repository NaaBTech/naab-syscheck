<?php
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

/* ============================================================================
 *  DEFAULTS
 *
 *  The application is configured automatically on first visit. These values
 *  are only defaults; after setup, administrators can change them in Settings.
 *  There is deliberately NO password hash or secret in this file: the password
 *  hash is created and stored in private runtime storage.
 * ==========================================================================*/

$NAAB_SYSCHECK_CONFIG = [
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

/* ============================================================================
 *  CORE: configuration helpers, formatting, filesystem, safety utilities
 * ==========================================================================*/

if (!defined('NAAB_SYSCHECK_VERSION')) {
    define('NAAB_SYSCHECK_VERSION', '1.2.3');
}

/** Diagnostic states. */
final class NStatus
{
    const GOOD     = 'good';
    const WARNING  = 'warning';
    const CRITICAL = 'critical';
    const INFO     = 'info';
    const UNKNOWN  = 'unknown';

    public static function all()
    {
        return [self::GOOD, self::WARNING, self::CRITICAL, self::INFO, self::UNKNOWN];
    }

    public static function label($status)
    {
        return naab_t('status.' . $status);
    }
}

/** Load and normalise configuration. */
function naab_config_load(array $raw)
{
    $defaults = [
        'allowed_ips'           => [],
        'trusted_proxies'       => [],
        'command_probes'        => false,
        'show_sensitive_paths'  => false,
        'session_idle_timeout'  => 1800,
        'login_max_attempts'    => 5,
        'login_lockout_seconds' => 300,
    ];

    $config = array_merge($defaults, $raw);

    // Fail closed on malformed types: a string allowlist must not silently
    // become "allow everyone", and the string 'false' must not enable probes.
    if (is_string($config['allowed_ips']) && trim($config['allowed_ips']) !== '') {
        list($parsedIps, $badIps) = naab_parse_ip_list($config['allowed_ips']);
        // Any invalid entry poisons the whole list: keeping the valid
        // remainder would silently widen/narrow the intended allowlist.
        $config['allowed_ips'] = ($parsedIps !== [] && $badIps === []) ? $parsedIps : ['invalid-config'];
    } elseif (!is_array($config['allowed_ips'])) {
        $config['allowed_ips'] = empty($config['allowed_ips']) ? [] : ['invalid-config'];
    } else {
        $config['allowed_ips'] = array_values($config['allowed_ips']);
        foreach ($config['allowed_ips'] as $allowedEntry) {
            if (!is_string($allowedEntry)) {
                $config['allowed_ips'] = ['invalid-config'];
                break;
            }
            list($oneParsed, $oneBad) = naab_parse_ip_list($allowedEntry);
            if ($oneBad !== [] || count($oneParsed) !== 1) {
                $config['allowed_ips'] = ['invalid-config'];
                break;
            }
        }
    }
    // Trust-all proxy ranges are stripped here so no configuration source
    // (file defaults or persisted settings) can re-enable header spoofing.
    $config['trusted_proxies']      = naab_sanitize_trusted_proxies(is_array($config['trusted_proxies']) ? array_values($config['trusted_proxies']) : []);
    $config['command_probes']       = is_bool($config['command_probes']) ? $config['command_probes'] : naab_ini_bool($config['command_probes']) === true;
    $config['show_sensitive_paths'] = is_bool($config['show_sensitive_paths']) ? $config['show_sensitive_paths'] : naab_ini_bool($config['show_sensitive_paths']) === true;
    // Non-scalar values (array/object from a malformed config) must fall
    // back to defaults, never raise a cast warning/Error.
    $config['session_idle_timeout'] = max(60, min(86400, is_scalar($config['session_idle_timeout']) ? (int) $config['session_idle_timeout'] : $defaults['session_idle_timeout']));
    $config['login_max_attempts']   = max(3, min(20, is_scalar($config['login_max_attempts']) ? (int) $config['login_max_attempts'] : $defaults['login_max_attempts']));
    $config['login_lockout_seconds'] = max(30, min(86400, is_scalar($config['login_lockout_seconds']) ? (int) $config['login_lockout_seconds'] : $defaults['login_lockout_seconds']));

    return $config;
}

function naab_config($key, $default = null)
{
    return array_key_exists($key, $GLOBALS['NAAB_CONFIG']) ? $GLOBALS['NAAB_CONFIG'][$key] : $default;
}

/** Merge persisted settings (from private storage) over file defaults. */
function naab_config_with_settings(array $raw, array $settings)
{
    $allowed = ['allowed_ips', 'trusted_proxies', 'command_probes', 'show_sensitive_paths', 'session_idle_timeout'];
    foreach ($allowed as $key) {
        if (array_key_exists($key, $settings)) {
            $raw[$key] = $settings[$key];
        }
    }
    return naab_config_load($raw);
}

/** String POST value without array-to-string warnings on crafted input. */
function naab_input_string(array $input, $key)
{
    return isset($input[$key]) && is_string($input[$key]) ? $input[$key] : '';
}

/** Validate and normalise settings submitted from the Settings page. */
function naab_settings_from_post(array $input, array $base)
{
    $settings = $base;
    unset($settings['language']);
    $timeoutRaw = naab_input_string($input, 'session_idle_timeout');
    $timeout = $timeoutRaw !== '' && ctype_digit(trim($timeoutRaw)) ? (int) $timeoutRaw : (int) $base['session_idle_timeout'];
    $settings['session_idle_timeout'] = max(300, min(86400, $timeout));
    $settings['command_probes'] = !empty($input['command_probes']);
    $settings['show_sensitive_paths'] = !empty($input['show_sensitive_paths']);

    list($ips, $badIps) = naab_parse_ip_list(naab_input_string($input, 'allowed_ips'));
    list($proxies, $badProxies) = naab_parse_ip_list(naab_input_string($input, 'trusted_proxies'));
    // Trusting every possible source address as a proxy would let any client
    // spoof X-Forwarded-* headers, defeating the allowlist and throttling.
    $keptProxies = [];
    foreach ($proxies as $proxy) {
        if (naab_is_trust_all_cidr($proxy)) {
            $badProxies[] = naab_truncate($proxy, 60);
            continue;
        }
        $keptProxies[] = $proxy;
    }
    if (naab_ip_list_covers_family($keptProxies)) {
        // Individually harmless ranges (e.g. 0.0.0.0/1 + 128.0.0.0/1) can
        // union to the whole address family: same spoofing hole as /0.
        $badProxies = array_merge($badProxies, array_map(function ($proxy) {
            return naab_truncate($proxy, 60);
        }, $keptProxies));
        $keptProxies = [];
    }
    $settings['allowed_ips'] = $ips;
    $settings['trusted_proxies'] = $keptProxies;

    return [$settings, array_merge($badIps, $badProxies)];
}

/** Parse newline/comma separated IPs and CIDR ranges (bounded). */
function naab_parse_ip_list($text)
{
    $valid = [];
    $invalid = [];
    // Bound input so a crafted huge list cannot bloat the 64 KiB state file.
    $text = substr((string) $text, 0, 20000);
    $parts = preg_split('/[\s,]+/', trim($text));
    foreach ((array) $parts as $part) {
        $part = trim($part);
        if ($part === '') {
            continue;
        }
        $check = strpos($part, '/') !== false ? explode('/', $part, 2)[0] : $part;
        if (!naab_valid_ip($check)) {
            if (count($invalid) < 20) {
                $invalid[] = naab_truncate($part, 60);
            }
            continue;
        }
        if (strpos($part, '/') !== false) {
            $bitsRaw = explode('/', $part, 2)[1];
            if (!ctype_digit($bitsRaw)) {
                if (count($invalid) < 20) {
                    $invalid[] = naab_truncate($part, 60);
                }
                continue;
            }
            $bits = (int) $bitsRaw;
            $max = strpos($check, ':') !== false ? 128 : 32;
            if ($bits < 0 || $bits > $max) {
                if (count($invalid) < 20) {
                    $invalid[] = naab_truncate($part, 60);
                }
                continue;
            }
        }
        if (count($valid) >= 200) {
            if (count($invalid) < 20) {
                $invalid[] = naab_truncate($part, 60);
            }
            continue;
        }
        if (!in_array($part, $valid, true)) {
            $valid[] = $part;
        }
    }
    return [$valid, $invalid];
}

/* ---------------------------------------------------------------------------
 * Output escaping / small formatting helpers
 * -------------------------------------------------------------------------*/

function naab_e($value)
{
    return htmlspecialchars((string) $value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function naab_t($key, $fallback = null)
{
    static $cache = [];
    $cacheKey = $key . "\0" . (is_string($fallback) ? $fallback : '');
    if (isset($cache[$cacheKey])) {
        return $cache[$cacheKey];
    }
    $dict = naab_dictionary();
    if (isset($dict[$key]) && is_string($dict[$key])) {
        $out = $dict[$key];
    } elseif ($fallback !== null) {
        $out = $fallback;
    } else {
        $short = $key;
        if (strpos($short, '.') !== false) {
            $bits = explode('.', $short);
            $short = end($bits);
        }
        $out = ucwords(str_replace(['_', '-'], ' ', $short));
    }
    $cache[$cacheKey] = $out;
    return $out;
}

/**
 * Character length of a password. Counts Unicode code points when possible
 * so the minimum-length policy cannot be met with a few multi-byte glyphs
 * on builds without mbstring.
 */
function naab_text_length($text)
{
    if (!is_string($text)) {
        return 0;
    }
    if (function_exists('mb_strlen')) {
        return (int) mb_strlen($text, 'UTF-8');
    }
    $count = preg_match_all('/./us', $text);
    return $count === false ? strlen($text) : (int) $count;
}

function naab_ini_bool($value)
{
    if (is_bool($value)) {
        return $value;
    }
    if ($value === null) {
        return null;
    }
    if (!is_scalar($value)) {
        // Array/object config values are never "on"; casting them would
        // raise warnings (object) or fabricate true (non-empty array).
        return false;
    }
    $v = strtolower(trim((string) $value));
    if (in_array($v, ['1', 'on', 'yes', 'true'], true)) {
        return true;
    }
    if (in_array($v, ['0', 'off', 'no', 'false', 'none', ''], true)) {
        return false;
    }
    // Numeric levels such as zlib.output_compression=5 are definitely on.
    if (is_numeric($v)) {
        return (float) $v != 0.0;
    }
    return null;
}

/** Parse a PHP ini size string into bytes. Returns null when unparseable. */
function naab_parse_bytes($value)
{
    if (is_int($value) || is_float($value)) {
        return (int) $value;
    }
    if ($value === null) {
        return null;
    }
    $v = trim((string) $value);
    if ($v === '') {
        return null;
    }
    if ($v === '-1') {
        return -1;
    }
    if (!preg_match('/^([+-]?\d+(?:\.\d+)?)\s*([KMGTP]?)B?$/i', $v, $m)) {
        return null;
    }
    $number = (float) $m[1];
    if ($number < 0) {
        // Only exactly "-1" (handled above) is special; other negatives
        // are not a meaningful size and must not pose as "-1 = unlimited".
        return null;
    }
    $unit   = strtoupper($m[2]);
    $map    = ['' => 1, 'K' => 1024, 'M' => 1048576, 'G' => 1073741824, 'T' => 1099511627776, 'P' => 1125899906842624];
    $bytes  = $number * $map[$unit];
    if ($bytes > (float) PHP_INT_MAX) {
        // Refuse rather than let the float-to-int cast wrap to a wrong size.
        return null;
    }
    return (int) round($bytes);
}

/** Human readable byte size using binary steps, e.g. "3.5 GB". */
/** Mask a value only when it looks like a filesystem path. */
function naab_maybe_mask_path($value)
{
    if (!is_string($value) || $value === '') {
        return $value;
    }
    if (strpos($value, '/') !== false || strpos($value, '\\') !== false) {
        return naab_mask_path($value);
    }
    return $value;
}

function naab_fmt_bytes($bytes, $decimals = 2)
{
    if ($bytes === null || $bytes === '' || !is_numeric($bytes)) {
        return null;
    }
    $value = (float) $bytes;
    if ($value < 0) {
        return null;
    }
    $units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
    $index = 0;
    while ($value >= 1024 && $index < count($units) - 1) {
        $value /= 1024;
        $index++;
    }
    if ($index === 0) {
        return number_format($value, 0, '.', '') . ' ' . $units[$index];
    }
    $places = $value < 10 ? $decimals : 1;
    if (floor($value) == $value) {
        $places = 0;
    }
    return number_format($value, $places, '.', '') . ' ' . $units[$index];
}

function naab_fmt_bool($value)
{
    if ($value === null) {
        return null;
    }
    return $value ? naab_t('ui.on') : naab_t('ui.off');
}

/** Format seconds as a translated duration. */
function naab_fmt_duration($seconds)
{
    if (!is_numeric($seconds) || $seconds < 0) {
        return null;
    }
    $seconds = (int) $seconds;
    if ($seconds < 60) {
        return $seconds . ' ' . naab_t('unit.second_short');
    }
    $days    = intdiv($seconds, 86400);
    $hours   = intdiv($seconds % 86400, 3600);
    $minutes = intdiv($seconds % 3600, 60);
    $parts   = [];
    if ($days > 0) {
        $parts[] = $days . ' ' . naab_t('unit.day');
    }
    if ($hours > 0) {
        $parts[] = $hours . ' ' . naab_t('unit.hour');
    }
    if ($minutes > 0) {
        $parts[] = $minutes . ' ' . naab_t('unit.minute');
    }
    return implode(' ', $parts);
}

function naab_fmt_datetime($timestamp, $timezone = null)
{
    if (!is_numeric($timestamp) || (int) $timestamp <= 0) {
        return null;
    }
    $format = 'Y-m-d H:i:s';
    if ($timezone instanceof DateTimeZone) {
        $date = new DateTime('@' . (int) $timestamp);
        $date->setTimezone($timezone);
        return $date->format($format);
    }
    return date($format, (int) $timestamp);
}

function naab_fmt_iso($timestamp)
{
    if (!is_numeric($timestamp) || (int) $timestamp <= 0) {
        return null;
    }
    return gmdate('Y-m-d\TH:i:s\Z', (int) $timestamp);
}

function naab_safe_version($value)
{
    if ($value === null || $value === false || $value === '') {
        return null;
    }
    $value = trim((string) $value);
    if ($value === '' || strlen($value) > 160) {
        return null;
    }
    if (!preg_match('/^[0-9A-Za-z.\-_+~()\/ ]+$/', $value)) {
        return null;
    }
    return $value;
}

function naab_lower($value)
{
    $value = (string) $value;
    return function_exists('mb_strtolower') ? mb_strtolower($value, 'UTF-8') : strtolower($value);
}

function naab_truncate($value, $max = 400)
{
    if ($value === null) {
        return null;
    }
    $value = (string) $value;
    if (function_exists('mb_strlen') && function_exists('mb_substr')) {
        return mb_strlen($value, 'UTF-8') > $max ? mb_substr($value, 0, $max, 'UTF-8') . '…' : $value;
    }
    return strlen($value) > $max ? substr($value, 0, $max) . '…' : $value;
}

/* ---------------------------------------------------------------------------
 * Sensitive data handling
 * -------------------------------------------------------------------------*/

function naab_is_sensitive_name($name)
{
    $n = strtolower((string) $name);
    foreach (['pass', 'secret', 'token', 'apikey', 'api_key', 'private', 'credential', 'cookie', 'auth', 'salt', 'dsn', 'pwd', 'bearer', 'jwt', 'session', 'signature', 'csrf'] as $needle) {
        if (strpos($n, $needle) !== false) {
            return true;
        }
    }
    if (preg_match('/(^|[._-])(key|keys)($|[._-])/', $n)) {
        return true;
    }
    return false;
}

function naab_redact_value($name, $value)
{
    if (naab_is_sensitive_name($name)) {
        return naab_t('ui.redacted');
    }
    return $value;
}

/** Mask a filesystem path unless explicitly allowed in configuration. */
function naab_mask_path($path)
{
    if ($path === null || $path === '') {
        return null;
    }
    if (naab_config('show_sensitive_paths', false)) {
        return $path;
    }
    return naab_t('ui.hidden_path');
}

/**
 * Sanitise free-form hardware/DMI text (CPU model names contain '@', commas
 * and parentheses that the strict version allowlist rejects).
 */
function naab_safe_text($value, $max = 200)
{
    if ($value === null || $value === false) {
        return null;
    }
    $value = (string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', (string) $value);
    $value = trim((string) preg_replace('/\s+/', ' ', $value));
    if ($value === '') {
        return null;
    }
    return naab_truncate($value, $max);
}

/**
 * Effective runtime error_reporting mask. ini_get('error_reporting') can be
 * an empty string when no ini entry exists, although PHP still applies its
 * compiled default; error_reporting() is the ground truth for "current".
 * Returns null when the function is unavailable (disabled).
 */
function naab_error_reporting_runtime()
{
    if (!function_exists('error_reporting')) {
        return null;
    }
    // No @ here: under @, error_reporting() returns 4437 (fatal-error bits)
    // instead of the real mask on PHP 8. The call itself cannot warn.
    $value = error_reporting();
    return is_int($value) ? $value : null;
}

/**
 * Render an error_reporting() bitmask as named E_* constants.
 * Always derived from the actual mask and the constants of this PHP build.
 */
function naab_error_reporting_text($value)
{
    if ($value === null) {
        return null;
    }
    if (is_string($value) && (trim($value) === '' || !is_numeric(trim($value)))) {
        // ini_get() returns '' when no entry exists although PHP applies a
        // compiled default: that is unknown here, never a fabricated "None".
        return null;
    }
    $mask = (int) $value;
    $bits = [];
    foreach ([
        'E_ERROR', 'E_WARNING', 'E_PARSE', 'E_NOTICE',
        'E_CORE_ERROR', 'E_CORE_WARNING', 'E_COMPILE_ERROR', 'E_COMPILE_WARNING',
        'E_USER_ERROR', 'E_USER_WARNING', 'E_USER_NOTICE', 'E_STRICT',
        'E_RECOVERABLE_ERROR', 'E_DEPRECATED', 'E_USER_DEPRECATED',
    ] as $name) {
        // E_STRICT is deprecated as of PHP 8.4; reading the constant warns.
        // Its bit value (2048) is part of the stable error-level ABI and is
        // still included in E_ALL, so supply it without reading the constant.
        if ($name === 'E_STRICT' && defined('PHP_VERSION_ID') && PHP_VERSION_ID >= 80400) {
            $bits[$name] = 2048;
            continue;
        }
        if (defined($name)) {
            $bits[$name] = (int) constant($name);
        }
    }
    if ($mask === 0) {
        return naab_t('ui.none');
    }
    if ($mask === -1) {
        // Only exactly -1 enables every level, present and future.
        return 'E_ALL';
    }
    if ($mask < 0) {
        // Other negative masks clear individual bits in two's complement;
        // report the number instead of claiming E_ALL.
        return (string) $mask;
    }
    if (defined('E_ALL')) {
        $all = (int) E_ALL;
        if ($mask === $all) {
            return 'E_ALL';
        }
        if (($mask & ~$all) === 0) {
            $missing = $all & ~$mask;
            $covered = 0;
            $setBits = 0;
            $missingBits = 0;
            $parts = ['E_ALL'];
            foreach ($bits as $name => $bit) {
                if ($name === 'E_ALL' || $bit <= 0) {
                    continue;
                }
                if (($mask & $bit) === $bit) {
                    $setBits++;
                }
                if (($missing & $bit) === $bit) {
                    $parts[] = '~' . $name;
                    $covered |= $bit;
                    $missingBits++;
                }
            }
            // Only use the compact E_ALL form when the mask is mostly complete;
            // small explicit masks read better as a list.
            if ($covered === $missing && $setBits >= 4 && $missingBits <= $setBits) {
                return implode(' & ', $parts);
            }
        }
    }
    $set = [];
    foreach ($bits as $name => $bit) {
        if ($bit > 0 && ($mask & $bit) === $bit) {
            $set[] = $name;
        }
    }
    return $set ? implode(' | ', $set) : (string) $mask;
}

/**
 * Classify the HTTPS state without trusting forwarded headers from unknown
 * proxies. Returns https (bool) and a source key for the report.
 */
function naab_https_context()
{
    if (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') {
        return ['https' => true, 'source' => 'direct'];
    }
    if (isset($_SERVER['SERVER_PORT']) && (int) $_SERVER['SERVER_PORT'] === 443) {
        return ['https' => true, 'source' => 'direct'];
    }
    $remote = isset($_SERVER['REMOTE_ADDR']) ? (string) $_SERVER['REMOTE_ADDR'] : '';
    $forwarded = !empty($_SERVER['HTTP_X_FORWARDED_PROTO']) || !empty($_SERVER['HTTP_X_FORWARDED_SSL']);
    if ($forwarded && $remote !== '' && naab_trusted_proxy($remote)) {
        if (!empty($_SERVER['HTTP_X_FORWARDED_PROTO'])) {
            // Rightmost value = nearest trusted proxy. The leftmost entry is
            // client-supplied whenever the proxy appends instead of
            // overwriting, and must not strip Secure/HSTS.
            $parts = explode(',', (string) $_SERVER['HTTP_X_FORWARDED_PROTO']);
            $proto = strtolower(trim((string) end($parts)));
            return ['https' => $proto === 'https', 'source' => 'trusted_proxy'];
        }
        $sslParts = explode(',', (string) $_SERVER['HTTP_X_FORWARDED_SSL']);
        return ['https' => strtolower(trim((string) end($sslParts))) === 'on', 'source' => 'trusted_proxy'];
    }
    if ($forwarded) {
        return ['https' => false, 'source' => 'untrusted_forwarded_ignored'];
    }
    return ['https' => false, 'source' => 'none'];
}

/** Keep the CSP shape but never export the per-request nonce value. */
function naab_redact_csp_header($value)
{
    $value = (string) $value;
    $value = (string) preg_replace("/'nonce-[^']*'/i", "'nonce-<redacted>'", $value);
    return (string) preg_replace('/nonce-[^\s;\'"]+/i', 'nonce-<redacted>', $value);
}

/** Resolve the mount point, device and filesystem type for a path. */
function naab_mount_info($path)
{
    $out = ['mount' => null, 'device' => null, 'fs' => null];
    if (!is_string($path) || $path === '' || DIRECTORY_SEPARATOR === '\\') {
        return $out;
    }
    // Parse /proc/mounts once per request; storage/permissions/overview
    // ask for many paths and re-reading/re-splitting it each time is waste.
    static $mountLines = null;
    if ($mountLines === null) {
        $mounts = naab_read_file('/proc/mounts', 524288);
        $mountLines = $mounts === null ? [] : preg_split('/\r?\n/', $mounts);
    }
    if ($mountLines === []) {
        return $out;
    }
    $real = function_exists('realpath') ? @realpath($path) : false;
    if ($real === false) {
        $real = $path;
    }
    $bestLen = -1;
    foreach ($mountLines as $line) {
        $parts = preg_split('/\s+/', trim($line));
        if (count($parts) < 3) {
            continue;
        }
        // /proc/mounts octal-escapes space/tab/newline/backslash; strtr()
        // decodes in one simultaneous pass so "\134040" stays a backslash
        // followed by literal "040" instead of becoming a space.
        $mountPoint = strtr($parts[1], ['\\040' => ' ', '\\011' => "\t", '\\012' => "\n", '\\134' => '\\']);
        if ($mountPoint === '') {
            continue;
        }
        $prefix = rtrim($mountPoint, '/') . '/';
        if ($real === $mountPoint || strpos($real . '/', $prefix) === 0) {
            // ">=" keeps the last bind mount shadowing this mountpoint.
            if (strlen($mountPoint) >= $bestLen) {
                $bestLen = strlen($mountPoint);
                $out['mount'] = $mountPoint;
                $out['device'] = strtr($parts[0], ['\\040' => ' ', '\\011' => "\t", '\\012' => "\n", '\\134' => '\\']);
                $out['fs'] = naab_safe_version($parts[2]);
            }
        }
    }
    return $out;
}

/** Safe ini_get() wrapper when ini_get is disabled in PHP configuration. */
function naab_safe_ini_get($name)
{
    if (!function_exists('ini_get')) {
        return false;
    }
    return @ini_get($name);
}

/** Effective PHP upload temporary directory (explicit or default). */
function naab_upload_tmp_info()
{
    $configured = naab_safe_ini_get('upload_tmp_dir');
    $explicit = is_string($configured) && trim($configured) !== '';
    $path = $explicit ? trim($configured) : (function_exists('sys_get_temp_dir') ? @sys_get_temp_dir() : null);
    return [
        'explicit' => $explicit,
        'path' => $path !== null && $path !== '' ? $path : null,
        'writable' => $path !== null && $path !== '' ? naab_fs_is_writable_tri($path) : null,
    ];
}

/** Effective local filesystem session.save_path, or null for non-file handlers. */
function naab_session_save_path()
{
    $handler = strtolower(trim((string) naab_safe_ini_get('session.save_handler')));
    if ($handler !== '' && $handler !== 'files') {
        return null;
    }
    $path = naab_safe_ini_get('session.save_path');
    if (!is_string($path) || trim($path) === '') {
        return null;
    }
    $path = trim($path);
    if (strpos($path, ';') !== false) {
        $parts = explode(';', $path);
        $path = trim((string) end($parts));
    }
    if ($path === '' || preg_match('#^[a-z][a-z0-9+.-]*://#i', $path)) {
        return null;
    }
    return $path;
}

/** Effective execution user [name, euid, source] via POSIX when observable. */
function naab_process_user()
{
    if (!function_exists('posix_geteuid')) {
        return [null, null, 'posix extension unavailable'];
    }
    $euid = @posix_geteuid();
    if ($euid === false || $euid === null) {
        return [null, null, 'posix_geteuid() failed'];
    }
    $name = 'UID ' . (int) $euid;
    if (function_exists('posix_getpwuid')) {
        $pw = @posix_getpwuid($euid);
        if (is_array($pw) && isset($pw['name']) && $pw['name'] !== '') {
            $name = (string) $pw['name'];
        }
    }
    return [$name, (int) $euid, 'posix_geteuid()'];
}

/** Safe getenv() wrapper when getenv is disabled in PHP configuration. */
function naab_getenv($name)
{
    if (!function_exists('getenv')) {
        return false;
    }
    return @getenv($name);
}

/** headers_sent() that survives disable_functions (returns false if unknown). */
function naab_headers_sent()
{
    return function_exists('headers_sent') ? (bool) @headers_sent() : false;
}

/** ini_set() that survives disable_functions. */
function naab_ini_set_safe($name, $value)
{
    if (!function_exists('ini_set')) {
        return false;
    }
    return @ini_set($name, $value);
}

/** error_log() that survives disable_functions. */
function naab_log_error($message)
{
    if (function_exists('error_log')) {
        @error_log($message);
    }
}

/** Binary form of an IP via inet_pton(), or false when unavailable/invalid. */
function naab_ip_bin($ip)
{
    if (!is_string($ip) || !function_exists('inet_pton')) {
        return false;
    }
    $bin = @inet_pton($ip);
    return $bin === false ? false : $bin;
}

/** extension_loaded() that survives disable_functions. */
function naab_extension_loaded($name)
{
    return function_exists('extension_loaded') ? (bool) @extension_loaded($name) : false;
}

/**
 * Tri-state variant: null when extension_loaded() itself is disabled, so
 * "cannot observe" is never reported as a definite "not loaded". The bool
 * helper above stays for auth/storage paths that must fail closed.
 */
function naab_extension_loaded_tri($name)
{
    return function_exists('extension_loaded') ? (bool) @extension_loaded($name) : null;
}

/** Validate an IP literal without requiring filter_var(). */
function naab_valid_ip($ip)
{
    if (!is_string($ip) || $ip === '') {
        return false;
    }
    if (function_exists('filter_var')) {
        return @filter_var($ip, FILTER_VALIDATE_IP) !== false;
    }
    return naab_ip_bin($ip) !== false;
}

/**
 * Dotted IPv4 form of an IPv4-mapped IPv6 literal (::ffff:a.b.c.d), or null
 * when the value is not a mapped address. Dual-stack servers often report
 * REMOTE_ADDR in mapped form while allowlists are written in IPv4 form.
 */
function naab_unmap_ipv4($ip)
{
    $bin = naab_ip_bin($ip);
    if ($bin === false || strlen($bin) !== 16) {
        return null;
    }
    if (substr($bin, 0, 12) !== "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff") {
        return null;
    }
    return ord($bin[12]) . '.' . ord($bin[13]) . '.' . ord($bin[14]) . '.' . ord($bin[15]);
}

/** Session cookie path scoped to the script directory when safely derivable. */
function naab_session_cookie_path()
{
    $script = isset($_SERVER['SCRIPT_NAME']) && is_string($_SERVER['SCRIPT_NAME'])
        ? str_replace('\\', '/', $_SERVER['SCRIPT_NAME']) : '';
    $dir = $script !== '' ? dirname($script) : '';
    if ($dir === '' || $dir === '.' || !preg_match('#^/[A-Za-z0-9._~%/-]*$#', $dir)) {
        return '/';
    }
    return substr($dir, -1) === '/' ? $dir : $dir . '/';
}

/** True when a session is active, tolerating a disabled session_status(). */
function naab_session_is_active()
{
    return function_exists('session_status') && @session_status() === PHP_SESSION_ACTIVE;
}

/**
 * Regenerate the session ID. Returns false (rather than silently continuing
 * on the pre-authentication ID) when regeneration is unavailable or fails.
 */
function naab_session_regenerate()
{
    if (!function_exists('session_regenerate_id')) {
        return false;
    }
    try {
        return (bool) @session_regenerate_id(true);
    } catch (Throwable $e) {
        return false;
    }
}

/* ---------------------------------------------------------------------------
 * Filesystem (read-only, bounded) helpers
 * -------------------------------------------------------------------------*/

/* Disable-function-proof filesystem predicates. A function listed in
 * disable_functions makes function_exists() return false, and calling it
 * on PHP 8 throws an Error that @ cannot suppress, so every probe goes
 * through these guards and degrades to false instead of killing a collector. */
function naab_fs_is_file($path)
{
    return is_string($path) && $path !== '' && function_exists('is_file') && (bool) @is_file($path);
}

function naab_fs_is_dir($path)
{
    return is_string($path) && $path !== '' && function_exists('is_dir') && (bool) @is_dir($path);
}

function naab_fs_is_readable($path)
{
    return is_string($path) && $path !== '' && function_exists('is_readable') && (bool) @is_readable($path);
}

function naab_fs_is_writable($path)
{
    return is_string($path) && $path !== '' && function_exists('is_writable') && (bool) @is_writable($path);
}

function naab_fs_is_executable($path)
{
    return is_string($path) && $path !== '' && function_exists('is_executable') && (bool) @is_executable($path);
}

function naab_fs_file_exists($path)
{
    return is_string($path) && $path !== '' && function_exists('file_exists') && (bool) @file_exists($path);
}

/*
 * Tri-state filesystem predicates for status-bearing report facts: null
 * when the underlying function is disabled (unobservable), bool otherwise.
 * Collectors/builders map null to Unknown/restricted instead of asserting
 * a definite false fact. Auth/storage keep using the bool helpers above.
 */
function naab_fs_is_file_tri($path)
{
    if (!is_string($path) || $path === '' || !function_exists('is_file')) {
        return null;
    }
    return (bool) @is_file($path);
}

function naab_fs_is_dir_tri($path)
{
    if (!is_string($path) || $path === '' || !function_exists('is_dir')) {
        return null;
    }
    return (bool) @is_dir($path);
}

function naab_fs_is_readable_tri($path)
{
    if (!is_string($path) || $path === '' || !function_exists('is_readable')) {
        return null;
    }
    return (bool) @is_readable($path);
}

function naab_fs_is_writable_tri($path)
{
    if (!is_string($path) || $path === '' || !function_exists('is_writable')) {
        return null;
    }
    return (bool) @is_writable($path);
}

function naab_fs_is_executable_tri($path)
{
    if (!is_string($path) || $path === '' || !function_exists('is_executable')) {
        return null;
    }
    return (bool) @is_executable($path);
}

function naab_fs_file_exists_tri($path)
{
    if (!is_string($path) || $path === '' || !function_exists('file_exists')) {
        return null;
    }
    return (bool) @file_exists($path);
}

function naab_fs_realpath($path)
{
    if (!is_string($path) || $path === '' || !function_exists('realpath')) {
        return false;
    }
    return @realpath($path);
}

function naab_read_file($path, $maxBytes = 65536)
{
    if (!naab_fs_is_file($path) || !naab_fs_is_readable($path)) {
        return null;
    }
    $size = function_exists('filesize') ? @filesize($path) : false;
    if ($size !== false && $size > $maxBytes * 8) {
        return null; // refuse unexpectedly large pseudo/regular files
    }
    if (!function_exists('file_get_contents')) {
        return null;
    }
    $data = @file_get_contents($path, false, null, 0, $maxBytes);
    if ($data === false) {
        return null;
    }
    return $data;
}

function naab_list_dir($path, $max = 200)
{
    if (!naab_fs_is_dir($path) || !naab_fs_is_readable($path)) {
        return null;
    }
    if (!function_exists('scandir')) {
        return null;
    }
    $entries = @scandir($path);
    if (!is_array($entries)) {
        return null;
    }
    $out = [];
    foreach ($entries as $entry) {
        if ($entry === '.' || $entry === '..') {
            continue;
        }
        $out[] = $entry;
        if (count($out) >= $max) {
            break;
        }
    }
    return $out;
}

function naab_file_owner_group($path)
{
    // PHP reports owner/group as 0 on Windows; presenting "UID 0"/"GID 0"
    // would fabricate Unix identities. ACLs are not exposed by PHP APIs.
    if (DIRECTORY_SEPARATOR === '\\') {
        return [null, null];
    }
    if (!function_exists('fileowner') || !function_exists('filegroup') || !function_exists('file_exists') || !@file_exists($path)) {
        return [null, null];
    }
    $owner = @fileowner($path);
    $group = @filegroup($path);
    $ownerName = null;
    $groupName = null;
    if ($owner !== false) {
        if (function_exists('posix_getpwuid')) {
            $pw = @posix_getpwuid($owner);
            if (is_array($pw) && isset($pw['name'])) {
                $ownerName = $pw['name'];
            }
        }
        if ($ownerName === null) {
            $ownerName = 'UID ' . $owner;
        }
    }
    if ($group !== false) {
        if (function_exists('posix_getgrgid')) {
            $gr = @posix_getgrgid($group);
            if (is_array($gr) && isset($gr['name'])) {
                $groupName = $gr['name'];
            }
        }
        if ($groupName === null) {
            $groupName = 'GID ' . $group;
        }
    }
    return [$ownerName, $groupName];
}

function naab_file_mode($path)
{
    // Windows fileperms() only reflects the read-only attribute (typically
    // 0666/0444), which is not a Unix mode. Report unknown instead.
    if (DIRECTORY_SEPARATOR === '\\' || !is_string($path) || $path === '') {
        return null;
    }
    if (!function_exists('file_exists') || !function_exists('fileperms') || !@file_exists($path)) {
        return null;
    }
    $perms = @fileperms($path);
    if ($perms === false) {
        return null;
    }
    return substr(sprintf('%o', $perms), -4);
}

/* ---------------------------------------------------------------------------
 * Request / client helpers
 * -------------------------------------------------------------------------*/

/**
 * True when a CIDR entry trusts every source address: a zero prefix in any
 * spelling ("0", "00", "000") for either family, or the IPv4-mapped IPv6
 * form ("::ffff:0.0.0.0/96") which naab_ip_in_cidr() reduces to IPv4 /0.
 * Detected by parsed prefix value, never by string suffix.
 */
function naab_is_trust_all_cidr($entry)
{
    if (!is_string($entry) || strpos($entry, '/') === false) {
        return false;
    }
    list($subnet, $bitsRaw) = explode('/', $entry, 2);
    $subnet = trim($subnet);
    $bitsRaw = trim($bitsRaw);
    if ($bitsRaw === '' || !ctype_digit($bitsRaw)) {
        return false;
    }
    $bits = (int) $bitsRaw;
    if ($bits === 0) {
        return true;
    }
    return $bits === 96 && naab_unmap_ipv4($subnet) !== null;
}

/** Drop trust-all ranges (and non-string entries) from a proxy list. */
function naab_sanitize_trusted_proxies(array $list)
{
    $out = [];
    foreach ($list as $entry) {
        if (is_string($entry) && trim($entry) !== '' && !naab_is_trust_all_cidr($entry)) {
            $out[] = $entry;
        }
    }
    // A set of ranges whose union covers a whole family (0.0.0.0/1 +
    // 128.0.0.0/1, ::/1 + 8000::/1, or any finer tiling) is trust-all by
    // instalments: drop the whole list rather than honour any of it.
    if (naab_ip_list_covers_family($out)) {
        return [];
    }
    return $out;
}

/** Increment a binary string by one; null on overflow past all-ones. */
function naab_bin_increment($bin)
{
    for ($i = strlen($bin) - 1; $i >= 0; $i--) {
        $byte = ord($bin[$i]);
        if ($byte < 255) {
            $bin[$i] = chr($byte + 1);
            return $bin;
        }
        $bin[$i] = "\x00";
    }
    return null;
}

/**
 * True when the union of the given IP/CIDR entries covers every address
 * of the IPv4 family or every address of the IPv6 family. General
 * interval-union check per family (IPv4-mapped IPv6 entries with a
 * prefix >= 96 count toward IPv4, matching naab_ip_in_cidr()).
 */
function naab_ip_list_covers_family(array $list)
{
    $intervals = [4 => [], 16 => []];
    foreach ($list as $entry) {
        if (!is_string($entry) || trim($entry) === '') {
            continue;
        }
        $entry = trim($entry);
        $subnet = $entry;
        $bits = null;
        if (strpos($entry, '/') !== false) {
            list($subnet, $bitsRaw) = explode('/', $entry, 2);
            $subnet = trim($subnet);
            $bitsRaw = trim($bitsRaw);
            if ($bitsRaw === '' || !ctype_digit($bitsRaw)) {
                continue;
            }
            $bits = (int) $bitsRaw;
        }
        $mapped = naab_unmap_ipv4($subnet);
        if ($mapped !== null && ($bits === null || $bits >= 96)) {
            $subnet = $mapped;
            $bits = $bits === null ? 32 : $bits - 96;
        }
        $bin = naab_ip_bin($subnet);
        if ($bin === false) {
            continue;
        }
        $len = strlen($bin);
        if ($bits === null) {
            $bits = $len * 8;
        }
        if ($bits < 0 || $bits > $len * 8) {
            continue;
        }
        $start = '';
        $end = '';
        for ($i = 0; $i < $len; $i++) {
            $byteBits = max(0, min(8, $bits - $i * 8));
            $mask = $byteBits === 0 ? 0 : (0xFF << (8 - $byteBits)) & 0xFF;
            $start .= chr(ord($bin[$i]) & $mask);
            $end .= chr((ord($bin[$i]) & $mask) | (~$mask & 0xFF));
        }
        $intervals[$len][] = [$start, $end];
    }
    foreach ($intervals as $len => $set) {
        if ($set === []) {
            continue;
        }
        usort($set, function ($a, $b) {
            $cmp = strcmp($a[0], $b[0]);
            return $cmp !== 0 ? $cmp : strcmp($a[1], $b[1]);
        });
        $curStart = $set[0][0];
        $curEnd = $set[0][1];
        $covered = true;
        foreach (array_slice($set, 1) as $interval) {
            $nextAfterEnd = naab_bin_increment($curEnd);
            if ($nextAfterEnd === null || strcmp($interval[0], $nextAfterEnd) <= 0) {
                if (strcmp($interval[1], $curEnd) > 0) {
                    $curEnd = $interval[1];
                }
            } else {
                $covered = false;
                break;
            }
        }
        if ($covered
            && $curStart === str_repeat("\x00", $len)
            && $curEnd === str_repeat("\xff", $len)) {
            return true;
        }
    }
    return false;
}

function naab_trusted_proxy($ip)
{
    $list = naab_sanitize_trusted_proxies((array) naab_config('trusted_proxies', []));
    return $list && naab_ip_in_list($ip, $list);
}

function naab_is_https()
{
    $context = naab_https_context();
    return !empty($context['https']);
}

function naab_ip_in_cidr($ip, $cidr)
{
    // Treat IPv4-mapped IPv6 forms as their IPv4 address when either side
    // uses the IPv4 representation (dual-stack REMOTE_ADDR vs IPv4 lists).
    $ipMapped = naab_unmap_ipv4($ip);
    if (strpos($cidr, '/') === false) {
        if ($ip === $cidr) {
            return true;
        }
        $netMapped = naab_unmap_ipv4($cidr);
        if ($ipMapped !== null && $ipMapped === $cidr) {
            return true;
        }
        if ($netMapped !== null && $ip === $netMapped) {
            return true;
        }
        if ($ipMapped !== null && $netMapped !== null && $ipMapped === $netMapped) {
            return true;
        }
        $ipBin  = naab_ip_bin($ip);
        $netBin = naab_ip_bin($cidr);
        return $ipBin !== false && $netBin !== false && $ipBin === $netBin;
    }
    list($subnet, $bitsRaw) = explode('/', $cidr, 2);
    if (!ctype_digit($bitsRaw)) {
        return false;
    }
    $bits = (int) $bitsRaw;
    $netMapped = naab_unmap_ipv4($subnet);
    if ($netMapped !== null && $bits >= 96) {
        $subnet = $netMapped;
        $bits -= 96;
    }
    if ($ipMapped !== null) {
        $ip = $ipMapped;
    }
    $ipBin  = naab_ip_bin($ip);
    $netBin = naab_ip_bin($subnet);
    if ($ipBin === false || $netBin === false || strlen($ipBin) !== strlen($netBin)) {
        return false;
    }
    $maxBits = strlen($ipBin) * 8;
    if ($bits < 0 || $bits > $maxBits) {
        return false;
    }
    $fullBytes = intdiv($bits, 8);
    $remainder = $bits % 8;
    if ($fullBytes > 0 && strncmp($ipBin, $netBin, $fullBytes) !== 0) {
        return false;
    }
    if ($remainder > 0) {
        $mask = 0xFF << (8 - $remainder);
        if ((ord($ipBin[$fullBytes]) & $mask) !== (ord($netBin[$fullBytes]) & $mask)) {
            return false;
        }
    }
    return true;
}

function naab_ip_in_list($ip, array $list)
{
    if (!is_string($ip) || $ip === '') {
        return false;
    }
    foreach ($list as $entry) {
        if (!is_string($entry)) {
            continue;
        }
        $entry = trim($entry);
        if ($entry === '') {
            continue;
        }
        if (naab_ip_in_cidr($ip, $entry)) {
            return true;
        }
    }
    return false;
}

/** Resolve the effective client IP, trusting forwarding headers only from configured proxies. */
function naab_client_ip()
{
    return naab_client_ip_from_list((array) naab_config('trusted_proxies', []));
}

/**
 * Client-IP resolution against an explicit proxy list (used to simulate a
 * proposed Settings save before persisting it). Returns '' when the chain
 * cannot be resolved to a trustworthy client address instead of falling
 * back to a proxy address, which would corrupt the allowlist and throttle.
 */
function naab_client_ip_from_list(array $proxies)
{
    // Consumption-side enforcement: a trust-all range must never take
    // effect even if it reached the configuration by another path.
    $proxies = naab_sanitize_trusted_proxies($proxies);
    $remote = isset($_SERVER['REMOTE_ADDR']) ? trim((string) $_SERVER['REMOTE_ADDR']) : '';
    if ($remote === '' || !naab_valid_ip($remote)) {
        return '';
    }
    if (!naab_ip_in_list($remote, $proxies) || empty($_SERVER['HTTP_X_FORWARDED_FOR']) || !is_string($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        return $remote;
    }
    // Walk right-to-left once through the X-Forwarded-For chain while each hop
    // is a trusted proxy, stopping at the first untrusted client address.
    $parts = array_map('trim', explode(',', (string) $_SERVER['HTTP_X_FORWARDED_FOR']));
    $guard = 0;
    while ($parts) {
        if ($guard >= 10) {
            // Still walking trusted hops after 10 entries: unresolvable.
            return '';
        }
        $guard++;
        $candidate = array_pop($parts);
        if ($candidate === '' || !naab_valid_ip($candidate)) {
            return '';
        }
        $remote = $candidate;
        if (!naab_ip_in_list($remote, $proxies)) {
            return $remote;
        }
    }
    // The chain contained only trusted proxies; no client address was given.
    return '';
}

/**
 * Normalise a client IP for login throttling so address rotation inside one
 * customer allocation cannot reset the failure budget: IPv4 stays /32,
 * IPv4-mapped IPv6 becomes its IPv4 form, and IPv6 collapses to its /64.
 */
function naab_throttle_ip_key($ip)
{
    if (!is_string($ip) || $ip === '') {
        return '';
    }
    $mapped = naab_unmap_ipv4($ip);
    if ($mapped !== null) {
        return $mapped;
    }
    $bin = naab_ip_bin($ip);
    if ($bin !== false && strlen($bin) === 16) {
        return bin2hex(substr($bin, 0, 8)) . '/64';
    }
    if ($bin !== false && strlen($bin) === 4) {
        return $ip;
    }
    if (strpos($ip, ':') !== false) {
        // Fallback expansion for builds without inet_pton(): expand "::"
        // compression and any embedded IPv4 tail so equivalent addresses
        // in one /64 still share a key.
        $v6 = $ip;
        if (strpos($v6, '.') !== false) {
            $pos = strrpos($v6, ':');
            $octets = $pos !== false ? explode('.', substr($v6, $pos + 1)) : [];
            if (count($octets) === 4) {
                $hi = dechex(((int) $octets[0] << 8) | (int) $octets[1]);
                $lo = dechex(((int) $octets[2] << 8) | (int) $octets[3]);
                $v6 = substr($v6, 0, $pos + 1) . $hi . ':' . $lo;
            }
        }
        if (strpos($v6, '::') !== false) {
            list($left, $right) = explode('::', $v6, 2);
            $lg = $left === '' ? [] : explode(':', $left);
            $rg = $right === '' ? [] : explode(':', $right);
            $groups = array_merge($lg, array_fill(0, max(0, 8 - count($lg) - count($rg)), '0'), $rg);
        } else {
            $groups = explode(':', $v6);
        }
        $groups = array_map(function ($g) {
            $g = ltrim(strtolower($g), '0');
            return $g === '' ? '0' : $g;
        }, $groups);
        while (count($groups) < 8) {
            $groups[] = '0';
        }
        return implode(':', array_slice($groups, 0, 4)) . '/64';
    }
    return $ip;
}

function naab_server($key, $default = null)
{
    return isset($_SERVER[$key]) ? $_SERVER[$key] : $default;
}

function naab_post($key)
{
    return isset($_POST[$key]) && is_string($_POST[$key]) ? $_POST[$key] : null;
}

function naab_get($key)
{
    return isset($_GET[$key]) && is_string($_GET[$key]) ? $_GET[$key] : null;
}

/* ---------------------------------------------------------------------------
 * Sessions, CSRF, security headers
 * -------------------------------------------------------------------------*/

final class NaabSession
{
    public static $error = '';

    public static function start(array $config)
    {
        // Per-install cookie name: two copies in the SAME directory would
        // otherwise share one session cookie (auth_version still prevents
        // cross-install authentication, but sessions would clobber each
        // other and log users out of both). Derived from the canonical
        // install key; pre-upgrade cookies are ignored (one re-login).
        $name = 'NAAB' . substr(NaabStore::installKey(), 0, 10);
        $hadSessionCookie = isset($_COOKIE[$name]) && is_string($_COOKIE[$name]);
        if (naab_session_is_active()) {
            // A session started elsewhere (session.auto_start, a host app)
            // may carry insecure cookie flags that regeneration would keep
            // reissuing. Validate against the required profile and restart
            // hardened on any mismatch instead of inheriting it.
            $params = function_exists('session_get_cookie_params') ? @session_get_cookie_params() : null;
            $secureWanted = naab_is_https();
            // A pre-active (host-started) session must match the full
            // profile: a Domain attribute would share the cookie with
            // sibling subdomains, a non-zero lifetime makes it persistent,
            // and trans_sid / non-strict / non-cookie modes reopen fixation.
            // Unreadable ini (ini_get disabled) cannot prove the profile,
            // so the foreign session is discarded and restarted hardened.
            $iniProfileOk = function_exists('ini_get')
                && naab_ini_bool(naab_safe_ini_get('session.use_only_cookies')) === true
                && naab_ini_bool(naab_safe_ini_get('session.use_trans_sid')) === false
                && naab_ini_bool(naab_safe_ini_get('session.use_strict_mode')) === true;
            $profileOk = is_array($params)
                && function_exists('session_name') && @session_name() === $name
                && !empty($params['httponly'])
                && isset($params['samesite']) && strcasecmp((string) $params['samesite'], 'Lax') === 0
                && (!empty($params['secure']) === $secureWanted)
                && isset($params['path']) && (string) $params['path'] === naab_session_cookie_path()
                && isset($params['domain']) && (string) $params['domain'] === ''
                && isset($params['lifetime']) && (int) $params['lifetime'] === 0
                && $iniProfileOk;
            if (!$profileOk) {
                $_SESSION = [];
                if (function_exists('session_destroy')) {
                    @session_destroy();
                }
                if (function_exists('session_id')) {
                    @session_id('');
                }
            }
        }
        if (!naab_session_is_active()) {
            if (!function_exists('session_start')) {
                self::$error = 'session_extension_unavailable';
                return false;
            }
            if (naab_headers_sent()) {
                self::$error = 'headers_already_sent';
                return false;
            }

            $secure = naab_is_https();
            if (preg_match('/^[A-Za-z0-9]{1,32}$/', $name) && function_exists('session_name')) {
                @session_name($name);
            }
            $params = [
                'lifetime' => 0,
                'path'     => naab_session_cookie_path(),
                'domain'   => '',
                'secure'   => $secure,
                'httponly' => true,
                'samesite' => 'Lax',
            ];
            if (function_exists('session_set_cookie_params')) {
                // Array form exists since PHP 7.3; the supported floor is 7.4.
                @session_set_cookie_params($params);
            }

            naab_ini_set_safe('session.use_strict_mode', '1');
            naab_ini_set_safe('session.use_only_cookies', '1');
            naab_ini_set_safe('session.use_trans_sid', '0');
            naab_ini_set_safe('session.cookie_httponly', '1');
            naab_ini_set_safe('session.cookie_secure', $secure ? '1' : '0');
            naab_ini_set_safe('session.cookie_samesite', 'Lax');
            // When session_set_cookie_params() is disabled the fresh start
            // would otherwise inherit ini cookie_domain/lifetime/path.
            naab_ini_set_safe('session.cookie_domain', '');
            naab_ini_set_safe('session.cookie_path', naab_session_cookie_path());
            naab_ini_set_safe('session.cookie_lifetime', '0');
            // Host GC must not delete sessions before the app idle timeout
            // (PHP default gc_maxlifetime 1440 < default idle 1800).
            $gcLifetime = max(1440, (int) (isset($config['session_idle_timeout']) ? $config['session_idle_timeout'] : 1800));
            naab_ini_set_safe('session.gc_maxlifetime', (string) $gcLifetime);
            // The same hardening is also passed as session_start() options,
            // which still apply when ini_set() itself is disabled.
            $sessionOptions = [
                'use_strict_mode'    => 1,
                'use_only_cookies'   => 1,
                'use_trans_sid'      => 0,
                'cookie_httponly'    => 1,
                'cookie_secure'      => $secure ? 1 : 0,
                'cookie_samesite'    => 'Lax',
                'cookie_domain'      => '',
                'cookie_path'        => naab_session_cookie_path(),
                'cookie_lifetime'    => 0,
                'gc_maxlifetime'     => max(1440, (int) (isset($config['session_idle_timeout']) ? $config['session_idle_timeout'] : 1800)),
            ];
            // PHP 8.4 deprecated changing these settings and now defaults to a
            // 32-character hexadecimal session ID. Keep the longer ID only where
            // it is still supported without deprecation.
            if (PHP_VERSION_ID < 80400) {
                naab_ini_set_safe('session.sid_length', '48');
                naab_ini_set_safe('session.sid_bits_per_character', '6');
            }

            if (!@session_start($sessionOptions)) {
                self::$error = 'session_start_failed';
                return false;
            }
        }

        // Re-read the effective profile after any start (fresh or kept):
        // disabled session_name()/session_set_cookie_params() or a host
        // ini override must not silently widen the cookie. Fail closed.
        // The ini trio is only checked when ini_get() can observe it; the
        // session_start() options above set it even when ini_set() cannot.
        $effectiveParams = function_exists('session_get_cookie_params') ? @session_get_cookie_params() : null;
        $effectiveOk = is_array($effectiveParams)
            && function_exists('session_name') && @session_name() === $name
            && !empty($effectiveParams['httponly'])
            && isset($effectiveParams['samesite']) && strcasecmp((string) $effectiveParams['samesite'], 'Lax') === 0
            && (!empty($effectiveParams['secure']) === naab_is_https())
            && isset($effectiveParams['path']) && (string) $effectiveParams['path'] === naab_session_cookie_path()
            && isset($effectiveParams['domain']) && (string) $effectiveParams['domain'] === ''
            && isset($effectiveParams['lifetime']) && (int) $effectiveParams['lifetime'] === 0;
        if ($effectiveOk && function_exists('ini_get')) {
            $effectiveOk = naab_ini_bool(naab_safe_ini_get('session.use_only_cookies')) === true
                && naab_ini_bool(naab_safe_ini_get('session.use_trans_sid')) === false
                && naab_ini_bool(naab_safe_ini_get('session.use_strict_mode')) === true;
        }
        if (!$effectiveOk) {
            $_SESSION = [];
            if (function_exists('session_destroy')) {
                @session_destroy();
            }
            self::$error = 'session_start_failed';
            return false;
        }

        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? substr((string) $_SERVER['HTTP_USER_AGENT'], 0, 255) : '';
        $uaHash = hash('sha256', $ua);
        // Capture newness BEFORE backfilling naab_created; testing isset()
        // after the backfill made the rotation branch below dead code.
        $isNewSession = !isset($_SESSION['naab_ua'])
            && (!isset($_SESSION['naab_created']) || (int) $_SESSION['naab_created'] <= 0);
        if (!isset($_SESSION['naab_created']) || (int) $_SESSION['naab_created'] <= 0) {
            $_SESSION['naab_created'] = time();
        }
        if (!isset($_SESSION['naab_ua'])) {
            $_SESSION['naab_ua'] = $uaHash;
            if ($isNewSession) {
                // A brand-new session already has a fresh ID. Only rotate an
                // ID supplied by the client, which is the fixation case.
                if ($hadSessionCookie && !naab_session_regenerate()) {
                    // Never continue on a client-supplied ID we could not rotate.
                    $_SESSION = [];
                    self::$error = 'session_regeneration_failed';
                    return false;
                }
            }
        } elseif (!hash_equals((string) $_SESSION['naab_ua'], $uaHash)) {
            // Bind the session to the client's user agent. A mismatch means an
            // unexpected client: drop privileges rather than continue.
            $_SESSION = [];
            if (!naab_session_regenerate()) {
                self::$error = 'session_regeneration_failed';
                return false;
            }
            $_SESSION['naab_ua'] = $uaHash;
            $_SESSION['naab_created'] = time();
        }

        return true;
    }
}

function naab_csrf_token()
{
    if (empty($_SESSION['naab_csrf']) || !is_string($_SESSION['naab_csrf'])) {
        $_SESSION['naab_csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['naab_csrf'];
}

function naab_csrf_valid($token)
{
    return is_string($token)
        && isset($_SESSION['naab_csrf'])
        && is_string($_SESSION['naab_csrf'])
        && $token !== ''
        && hash_equals($_SESSION['naab_csrf'], $token);
}

function naab_csrf_rotate()
{
    $_SESSION['naab_csrf'] = bin2hex(random_bytes(32));
    return $_SESSION['naab_csrf'];
}

/** Send the host-scoped HSTS header once (no includeSubDomains/preload). */
function naab_send_hsts_header()
{
    static $sent = false;
    if ($sent || naab_headers_sent() || !function_exists('header')) {
        return;
    }
    $sent = true;
    header('Strict-Transport-Security: max-age=31536000');
}

function naab_send_security_headers($nonce, $isHttps = null)
{
    if (naab_headers_sent() || !function_exists('header')) {
        return;
    }
    if ($isHttps) {
        naab_send_hsts_header();
    }
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('Permissions-Policy: geolocation=(), microphone=(), camera=(), usb=()');
    header('Cross-Origin-Opener-Policy: same-origin');
    header('Cross-Origin-Resource-Policy: same-origin');
    header('X-Robots-Tag: noindex, nofollow, noarchive');
    header('Cache-Control: no-store, no-cache, must-revalidate, private, max-age=0');
    header('Pragma: no-cache');
    header('Expires: 0');
    $csp = "default-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
        . "img-src 'self' data:; font-src 'none'; connect-src 'none'; object-src 'none'; "
        . "style-src 'nonce-" . $nonce . "'; script-src 'nonce-" . $nonce . "'";
    header('Content-Security-Policy: ' . $csp);
}

function naab_nonce()
{
    // A hex nonce is valid in CSP source lists. Avoid base_convert() here:
    // PHP 8.6 warns when a 24-hex-digit value exceeds PHP_INT_MAX.
    return bin2hex(random_bytes(16));
}

/* ---------------------------------------------------------------------------
 * Login throttling (file-backed with session fallback)
 * -------------------------------------------------------------------------*/

final class NaabThrottle
{
    private $buckets = [];
    private $dir = null;
    private $maxAttempts;
    private $lockoutSeconds;
    /** Set by bump(): the just-reserved attempt exceeded a bucket budget. */
    private $reserveExceeded = false;
    private $lockDegraded = false;
    /** True when this instance's reservation incremented the global bucket. */
    private $reservedGlobal = false;
    /** Identity (seed + client key) the session mirror belongs to. */
    private $sessionKey = '';

    public function __construct($seed, $maxAttempts = 5, $lockoutSeconds = 300)
    {
        $this->maxAttempts = max(1, (int) $maxAttempts);
        $this->lockoutSeconds = (int) $lockoutSeconds;
        $ipKey = naab_throttle_ip_key(naab_client_ip());
        // Session counters are only meaningful for the exact throttle
        // identity (seed + normalised client) that produced them. Without
        // this binding, one IP's failures would poison another IP's bucket
        // through a shared browser session (dock/VPN/address rotation).
        $this->sessionKey = hash('sha256', $seed . '|' . ($ipKey !== '' ? $ipKey : '__global__'));
        $this->dir = NaabStore::dir();
        if (!$this->dir) {
            return;
        }
        if ($ipKey !== '') {
            $this->buckets[] = [
                'file'      => $this->bucketFile($seed . '|' . $ipKey),
                'threshold' => $this->maxAttempts,
                'primary'   => true,
                'global'    => false,
            ];
        }
        // Install-wide bucket with a higher threshold: address rotation
        // (e.g. across IPv6 prefixes) cannot reset the failure budget,
        // while a single hostile source cannot lock out the administrator
        // at the ordinary per-address threshold.
        $this->buckets[] = [
            'file'      => $this->bucketFile($seed . '|__global__'),
            'threshold' => max(40, $this->maxAttempts * 8),
            'primary'   => $ipKey === '',
            'global'    => true,
        ];
    }

    private function bucketFile($material)
    {
        $key = hash('sha256', $material);
        return rtrim($this->dir, '/\\') . DIRECTORY_SEPARATOR . '.throttle-' . substr($key, 0, 32) . '.json';
    }

    public function remainingLockSeconds()
    {
        $until = $this->sessionUntil();
        foreach ($this->buckets as $bucket) {
            // Persist the clamped ceiling: a planted far-future until that
            // is only clamped on read would re-clamp to now+86400 on every
            // read and the lockout would never expire.
            $this->clampBucketUntilLocked($bucket['file']);
            $state = $this->readBucket($bucket['file']);
            $until = max($until, (int) $state['until']);
        }
        $left = $until - time();
        return $left > 0 ? $left : 0;
    }

    /** Rewrite a far-future bucket until at the 24h ceiling, under lock. */
    private function clampBucketUntilLocked($file)
    {
        if (!is_string($file) || $file === '' || (function_exists('is_link') && @is_link($file))) {
            return;
        }
        if (!function_exists('is_file') || !@is_file($file)) {
            return;
        }
        $ceiling = time() + 86400;
        $raw = function_exists('file_get_contents') ? @file_get_contents($file, false, null, 0, 2048) : false;
        $decoded = is_string($raw) && function_exists('json_decode') ? @json_decode($raw, true) : null;
        if (!is_array($decoded) || !isset($decoded['until']) || (int) $decoded['until'] <= $ceiling) {
            return;
        }
        if (!function_exists('fopen') || !function_exists('flock')) {
            return;
        }
        try {
            $fp = @fopen($file, 'c+');
            if (!is_resource($fp) || !@flock($fp, LOCK_EX)) {
                if (is_resource($fp) && function_exists('fclose')) {
                    @fclose($fp);
                }
                return;
            }
            $locked = $this->readBucket($file, $fp);
            $locked['until'] = min((int) $locked['until'], time() + 86400);
            $this->writeBucket($file, $locked, $fp);
            @flock($fp, LOCK_UN);
            if (function_exists('fclose')) {
                @fclose($fp);
            }
        } catch (Throwable $e) {
            // Read-side clamping still bounds this request.
        }
    }

    /** Count a failure (with the small increasing delay) and return primary fails. */
    public function registerFailure()
    {
        $fails = $this->bump();
        $this->penaltyDelay($fails);
        return $fails;
    }

    /**
     * Atomically count an attempt BEFORE password verification, so parallel
     * requests cannot all pass the lock check before any failure lands.
     * Cleared on success, kept on failure (do not also registerFailure()).
     * Callers must check reserveAttemptExhausted() afterwards and refuse
     * verification (429) when it is true: counting alone does not bound
     * the number of guesses a parallel burst can verify.
     */
    public function reserveAttempt()
    {
        return $this->bump();
    }

    /**
     * True when the most recent reservation was counted against a bucket
     * that was already locked (a parallel burst whose members all passed
     * the pre-check together). The attempt that exactly reaches the
     * threshold is the last allowed verification; the first attempt after
     * a lockout expires is verified again (one free try per window), even
     * though it increments the counter past the threshold.
     */
    public function reserveAttemptExhausted()
    {
        return (bool) $this->reserveExceeded;
    }

    /** Small increasing delay to slow automated guessing. */
    public function penaltyDelay($fails)
    {
        $delayMs = min(200 * max(1, (int) $fails), 1500);
        if (function_exists('usleep')) {
            @usleep($delayMs * 1000);
        }
    }

    public function clear()
    {
        $_SESSION['naab_fails'] = 0;
        $_SESSION['naab_until'] = 0;
        $_SESSION['naab_fails_last'] = 0;
        $_SESSION['naab_fails_key'] = $this->sessionKey;
        foreach ($this->buckets as $bucket) {
            if (empty($bucket['primary'])) {
                // The install-wide bucket must survive a routine successful
                // login: clearing it would re-arm the distributed-guessing
                // budget that address rotation is supposed to remain bounded
                // by. It decays on its own via the normal decay window.
                // But this attempt's own reservation is not a failure:
                // refund exactly that one count, or 40 successful logins /
                // settings saves would lock the administrator out. Prior
                // failures recorded by anyone stay counted.
                if ($this->reservedGlobal && !empty($bucket['global'])) {
                    $this->decrementBucketLocked($bucket);
                }
                continue;
            }
            // Reset under the bucket lock instead of unlinking: a concurrent
            // bump() holding an open handle to an unlinked inode would
            // otherwise write its increment into a file nobody reads again.
            $this->resetBucketLocked($bucket['file']);
        }
        $this->reserveExceeded = false;
        $this->reservedGlobal = false;
    }

    /** Refund one reservation from a bucket while holding its lock. */
    private function decrementBucketLocked(array $bucket)
    {
        $file = $bucket['file'];
        if (function_exists('is_link') && @is_link($file)) {
            return;
        }
        try {
            if (function_exists('fopen') && function_exists('flock')) {
                $fp = @fopen($file, 'c+');
                if (is_resource($fp)) {
                    if (@flock($fp, LOCK_EX)) {
                        $state = $this->readBucket($file, $fp);
                        $state['fails'] = max(0, (int) $state['fails'] - 1);
                        if ($state['fails'] < (int) $bucket['threshold']) {
                            $state['until'] = 0;
                        }
                        $this->writeBucket($file, $state, $fp);
                        @flock($fp, LOCK_UN);
                        if (function_exists('fclose')) {
                            @fclose($fp);
                        }
                        return;
                    }
                    if (function_exists('fclose')) {
                        @fclose($fp);
                    }
                }
            }
        } catch (Throwable $e) {
            // Fall through to the locked rewrite below.
        }
        $state = $this->readBucket($file);
        $state['fails'] = max(0, (int) $state['fails'] - 1);
        if ($state['fails'] < (int) $bucket['threshold']) {
            $state['until'] = 0;
        }
        $this->writeBucket($file, $state, null);
    }

    /** Zero one bucket file while holding its lock (race-free reset). */
    private function resetBucketLocked($file)
    {
        if (function_exists('is_link') && @is_link($file)) {
            return; // never follow a planted symlink out of the state dir
        }
        $zero = '{"fails":0,"until":0,"last":0}';
        try {
            if (function_exists('fopen') && function_exists('flock')) {
                $fp = @fopen($file, 'c+');
                if (is_resource($fp)) {
                    if (@flock($fp, LOCK_EX)) {
                        if (function_exists('rewind')) {
                            @rewind($fp);
                        }
                        if (function_exists('ftruncate')) {
                            @ftruncate($fp, 0);
                        }
                        if (function_exists('fwrite')) {
                            @fwrite($fp, $zero);
                        }
                        if (function_exists('fflush')) {
                            @fflush($fp);
                        }
                        @flock($fp, LOCK_UN);
                        if (function_exists('fclose')) {
                            @fclose($fp);
                        }
                        return;
                    }
                    if (function_exists('fclose')) {
                        @fclose($fp);
                    }
                }
            }
        } catch (Throwable $e) {
            // Fall through to the locked rewrite below.
        }
        if (function_exists('file_put_contents')) {
            @file_put_contents($file, $zero, LOCK_EX);
        }
        if (function_exists('chmod')) {
            @chmod($file, 0600);
        }
    }

    private function bump()
    {
        $now = time();
        $decayWindow = max($this->lockoutSeconds * 2, 3600);
        $primaryFails = 0;
        $this->reserveExceeded = false;
        $this->lockDegraded = false;

        if (!$this->buckets) {
            // Session-only fallback (storage momentarily unavailable).
            $state = $this->sessionState();
            if ($state['last'] > 0 && ($now - $state['last']) > $decayWindow && $state['until'] <= $now) {
                $state = ['fails' => 0, 'until' => 0, 'last' => 0];
            }
            if ($state['until'] > $now) {
                // Already locked (parallel burst): count nothing further,
                // so the lockout end cannot be extended by extra attempts.
                $this->reserveExceeded = true;
            } else {
                $state['fails']++;
                $state['last'] = $now;
                if ($state['fails'] >= $this->maxAttempts) {
                    $state['until'] = $now + min($this->lockoutSeconds * (1 + ($state['fails'] - $this->maxAttempts)), 86400);
                }
                // NOTE: fails > threshold alone is NOT exhaustion. After a
                // lockout expires, the first new attempt increments past the
                // threshold and must still be verified (one free try per
                // lockout window); only an attempt counted while already
                // locked (a parallel burst) is refused unverified.
            }
            $this->syncSession($state);
            return (int) $state['fails'];
        }

        // Peek both buckets first: an attempt refused because one bucket
        // was already locked must not be counted against the other bucket
        // either (a 12-request burst from one IP previously added 12 to
        // the install-wide bucket although only 5 were ever verified).
        $peeked = [];
        $anyLocked = false;
        foreach ($this->buckets as $idx => $bucket) {
            $peekState = $this->readBucket($bucket['file']);
            if (!empty($bucket['primary'])) {
                $peekSession = $this->sessionState();
                $peekState['fails'] = max($peekState['fails'], $peekSession['fails']);
                $peekState['until'] = max($peekState['until'], $peekSession['until']);
                $peekState['last'] = max($peekState['last'], $peekSession['last']);
            }
            if ($peekState['last'] > 0 && ($now - $peekState['last']) > $decayWindow && $peekState['until'] <= $now) {
                $peekState = ['fails' => 0, 'until' => 0, 'last' => 0];
            }
            $peeked[$idx] = $peekState;
            if ((int) $peekState['until'] > $now) {
                $anyLocked = true;
            }
        }
        foreach ($this->buckets as $idx => $bucket) {
            if ($anyLocked && (int) $peeked[$idx]['until'] <= $now) {
                // Refused by the other bucket's lock: count nothing here.
                $this->reserveExceeded = true;
                if (!empty($bucket['primary'])) {
                    $primaryFails = (int) $peeked[$idx]['fails'];
                    $this->syncSession($peeked[$idx]);
                }
                continue;
            }
            $state = $this->bumpBucket($bucket, $now, $decayWindow);
            $bucketLocked = !empty($state['_locked']);
            if (!empty($bucket['global']) && !empty($state['_incremented'])) {
                $this->reservedGlobal = true;
            }
            unset($state['_locked'], $state['_incremented']);
            // Exhaustion is set inside bumpBucket() only when the bucket was
            // already locked at bump time (parallel burst). A post-expiry
            // attempt that increments past the threshold is verified.
            if (!empty($bucket['primary'])) {
                $primaryFails = (int) $state['fails'];
                $this->syncSession($state);
                if (!$bucketLocked) {
                    // The file count may be lost under contention; the synced
                    // session counter above remains authoritative for it.
                    $this->lockDegraded = true;
                }
            } elseif (!$bucketLocked) {
                // Degraded non-primary bucket: keep the strictest known
                // count in the session mirror instead of losing it silently.
                $session = $this->sessionState();
                $this->syncSession([
                    'fails' => max($session['fails'], (int) $state['fails']),
                    'until' => max($session['until'], (int) $state['until']),
                    'last'  => max($session['last'], (int) $state['last']),
                ]);
                $this->lockDegraded = true;
            }
        }
        $this->pruneExpired($now, $decayWindow);
        return $primaryFails;
    }

    private function bumpBucket(array $bucket, $now, $decayWindow)
    {
        $file = $bucket['file'];
        $fp = null;
        $locked = false;
        try {
            if (function_exists('fopen') && !(function_exists('is_link') && @is_link($file))) {
                $fp = @fopen($file, 'c+');
            }
            if (is_resource($fp)) {
                if (function_exists('chmod')) {
                    @chmod($file, 0600);
                }
                if (function_exists('flock')) {
                    $locked = (bool) @flock($fp, LOCK_EX);
                }
            }
        } catch (Throwable $e) {
            $fp = null;
            $locked = false;
        }
        if (!$locked) {
            // Fail closed: without the bucket lock the durable count cannot
            // be trusted (a session-only counter is client-rotatable), so
            // this attempt must be refused without verification instead of
            // being verified against a counter an attacker can reset by
            // dropping their session cookie.
            $this->reserveExceeded = true;
            $this->lockDegraded = true;
        }
        $state = $this->readBucket($file, is_resource($fp) ? $fp : null);
        if (!empty($bucket['primary'])) {
            $session = $this->sessionState();
            $state['fails'] = max($state['fails'], $session['fails']);
            $state['until'] = max($state['until'], $session['until']);
            $state['last'] = max($state['last'], $session['last']);
        }
        if ($state['last'] > 0 && ($now - $state['last']) > $decayWindow && $state['until'] <= $now) {
            $state = ['fails' => 0, 'until' => 0, 'last' => 0];
        }
        $threshold = (int) $bucket['threshold'];
        $incremented = false;
        if ((int) $state['until'] > $now) {
            // Already locked when this attempt was counted (a parallel burst
            // that passed the pre-check together): do not verify it, and do
            // not extend the lockout by counting it.
            $this->reserveExceeded = true;
        } else {
            $state['fails']++;
            $incremented = true;
            $state['last'] = $now;
            if ($state['fails'] >= $threshold) {
                // The install-wide bucket never escalates: one poke per
                // window must not sustain a growing (up to 24 h) lockout
                // against the administrator. Per-address buckets escalate.
                $duration = !empty($bucket['global'])
                    ? $this->lockoutSeconds
                    : min($this->lockoutSeconds * (1 + ($state['fails'] - $threshold)), 86400);
                $state['until'] = $now + $duration;
            }
            // fails > threshold here means the lockout already expired and
            // this is the first attempt of a new window: still verified.
            // Only the wasLocked branch above marks exhaustion.
        }
        // Only a locked handle may be truncate-written; an unlocked handle
        // would race the legitimate holder. Without any handle, the locked
        // rewrite in writeBucket() is the last resort.
        $this->writeBucket($file, $state, ($locked && is_resource($fp)) ? $fp : (!is_resource($fp) ? null : false));
        if (is_resource($fp)) {
            if ($locked && function_exists('flock')) {
                @flock($fp, LOCK_UN);
            }
            if (function_exists('fclose')) {
                @fclose($fp);
            }
        }
        $state['_locked'] = $locked;
        $state['_incremented'] = $incremented;
        return $state;
    }

    private function readBucket($file, $fp = null)
    {
        $state = ['fails' => 0, 'until' => 0, 'last' => 0];
        if (!is_resource($fp) && $file && function_exists('is_link') && @is_link($file)) {
            return $state; // never follow a planted symlink
        }
        $raw = false;
        try {
            if (is_resource($fp)) {
                if (function_exists('rewind')) {
                    @rewind($fp);
                }
                $raw = function_exists('fread') ? @fread($fp, 2048) : false;
            } elseif ($file && function_exists('is_file') && function_exists('file_get_contents') && @is_file($file)) {
                $raw = @file_get_contents($file, false, null, 0, 2048);
            }
        } catch (Throwable $e) {
            return $state;
        }
        if (is_string($raw) && $raw !== '' && function_exists('json_decode')) {
            $decoded = @json_decode($raw, true);
            if (is_array($decoded)) {
                // Clamp planted/corrupt values: negative fails would grant
                // extra guesses, a far-future until would lock forever.
                $state['fails'] = isset($decoded['fails']) ? max(0, min(100000, (int) $decoded['fails'])) : 0;
                $state['until'] = isset($decoded['until']) ? max(0, min(time() + 86400, (int) $decoded['until'])) : 0;
                $state['last'] = isset($decoded['last']) ? max(0, min(time() + 300, (int) $decoded['last'])) : 0;
            }
        }
        return $state;
    }

    private function writeBucket($file, array $state, $fp = null)
    {
        if (!function_exists('json_encode')) {
            return;
        }
        if (!is_resource($fp) && function_exists('is_link') && @is_link($file)) {
            return; // never follow a planted symlink
        }
        $json = @json_encode([
            'fails' => (int) $state['fails'],
            'until' => (int) $state['until'],
            'last'  => isset($state['last']) ? (int) $state['last'] : time(),
        ]);
        if (!is_string($json)) {
            return;
        }
        if ($fp === false) {
            // Unlocked handle: writing would race the lock holder. The
            // session mirror (see bump()) carries this count instead.
            return;
        }
        try {
            if (is_resource($fp)) {
                if (function_exists('rewind')) {
                    @rewind($fp);
                }
                if (function_exists('ftruncate')) {
                    @ftruncate($fp, 0);
                }
                if (function_exists('fwrite')) {
                    @fwrite($fp, $json);
                }
                if (function_exists('fflush')) {
                    @fflush($fp);
                }
                return;
            }
            if (function_exists('file_put_contents')) {
                @file_put_contents($file, $json, LOCK_EX);
            }
            if (function_exists('chmod')) {
                @chmod($file, 0600);
            }
        } catch (Throwable $e) {
            // Session counters remain as fallback.
        }
    }

    private function sessionState()
    {
        $storedKey = isset($_SESSION['naab_fails_key']) && is_string($_SESSION['naab_fails_key']) ? $_SESSION['naab_fails_key'] : '';
        if ($storedKey === '' || $this->sessionKey === '' || !hash_equals($this->sessionKey, $storedKey)) {
            // Counters from a different seed/client must never leak into
            // this throttle instance (cross-IP/session poisoning).
            return ['fails' => 0, 'until' => 0, 'last' => 0];
        }
        // Clamp planted/corrupt mirror values exactly like bucket files,
        // and write the clamped ceiling back: re-clamping a far-future
        // until to now+86400 on every read would never let it expire.
        $state = [
            'fails' => isset($_SESSION['naab_fails']) ? max(0, min(100000, (int) $_SESSION['naab_fails'])) : 0,
            'until' => isset($_SESSION['naab_until']) ? max(0, min(time() + 86400, (int) $_SESSION['naab_until'])) : 0,
            'last'  => isset($_SESSION['naab_fails_last']) ? max(0, min(time() + 300, (int) $_SESSION['naab_fails_last'])) : 0,
        ];
        if ((isset($_SESSION['naab_until']) && (int) $_SESSION['naab_until'] !== $state['until'])
            || (isset($_SESSION['naab_fails']) && (int) $_SESSION['naab_fails'] !== $state['fails'])
            || (isset($_SESSION['naab_fails_last']) && (int) $_SESSION['naab_fails_last'] !== $state['last'])) {
            $_SESSION['naab_fails'] = $state['fails'];
            $_SESSION['naab_until'] = $state['until'];
            $_SESSION['naab_fails_last'] = $state['last'];
        }
        return $state;
    }

    private function sessionUntil()
    {
        return (int) $this->sessionState()['until'];
    }

    private function syncSession(array $state)
    {
        $_SESSION['naab_fails'] = (int) $state['fails'];
        $_SESSION['naab_until'] = (int) $state['until'];
        $_SESSION['naab_fails_last'] = (int) $state['last'];
        $_SESSION['naab_fails_key'] = $this->sessionKey;
    }

    /**
     * Drop expired per-address counters so they cannot accumulate forever.
     * mtime is only a cheap pre-filter: the authoritative check (`until`)
     * is re-read under the bucket lock, so a still-locked bucket whose
     * lockout was escalated past the decay window is never unlocked early.
     * Already-zero expired files are unlinked while holding the lock (and
     * do not consume the scan budget); expired non-zero files are reset to
     * zero under the lock so their mtime refreshes the decay window.
     */
    private function pruneExpired($now, $decayWindow)
    {
        if (!$this->dir || !function_exists('scandir') || !function_exists('filemtime')) {
            return;
        }
        try {
            $entries = @scandir($this->dir);
        } catch (Throwable $e) {
            return;
        }
        if (!is_array($entries)) {
            return;
        }
        $kept = 0;
        foreach ($entries as $entry) {
            if (strpos($entry, '.throttle-') !== 0 || substr($entry, -5) !== '.json') {
                continue;
            }
            $path = rtrim($this->dir, '/\\') . DIRECTORY_SEPARATOR . $entry;
            if (function_exists('is_link') && @is_link($path)) {
                continue;
            }
            $mtime = @filemtime($path);
            if ($mtime === false || $mtime >= $now - $decayWindow) {
                continue;
            }
            if ($this->pruneBucketLocked($path, $now) === 'kept' && ++$kept > 500) {
                break;
            }
        }
    }

    /** Prune one stale bucket under its lock. Returns kept|reset|deleted|skip. */
    private function pruneBucketLocked($path, $now)
    {
        if (!function_exists('fopen') || !function_exists('flock')) {
            return 'skip';
        }
        $fp = null;
        try {
            $fp = @fopen($path, 'c+');
            if (!is_resource($fp) || !@flock($fp, LOCK_EX)) {
                if (is_resource($fp) && function_exists('fclose')) {
                    @fclose($fp);
                }
                return 'skip';
            }
            if (function_exists('fstat') && function_exists('stat')) {
                $fst = @fstat($fp);
                $pst = @stat($path);
                if (is_array($fst) && is_array($pst) && !empty($fst['ino']) && !empty($pst['ino'])
                    && ($fst['ino'] !== $pst['ino'] || (isset($fst['dev'], $pst['dev']) && $fst['dev'] !== $pst['dev']))) {
                    @flock($fp, LOCK_UN);
                    @fclose($fp);
                    return 'skip'; // path was replaced after open; not ours to prune
                }
            }
            if (function_exists('rewind')) {
                @rewind($fp);
            }
            $raw = function_exists('fread') ? @fread($fp, 2048) : false;
            $state = ['fails' => 0, 'until' => 0, 'last' => 0];
            if (is_string($raw) && $raw !== '' && function_exists('json_decode')) {
                $decoded = @json_decode($raw, true);
                if (is_array($decoded)) {
                    $state['fails'] = isset($decoded['fails']) ? (int) $decoded['fails'] : 0;
                    $state['until'] = isset($decoded['until']) ? (int) $decoded['until'] : 0;
                }
            }
            if ((int) $state['until'] > $now) {
                if ((int) $state['until'] > $now + 86400) {
                    // Persist the ceiling so the lockout can actually expire
                    // instead of being re-clamped forward on every read.
                    $state['until'] = $now + 86400;
                    $this->writeBucket($path, $state, $fp);
                }
                @flock($fp, LOCK_UN);
                @fclose($fp);
                return 'kept'; // still locked (escalated lockout): leave it alone
            }
            if ((int) $state['fails'] === 0) {
                if (function_exists('unlink')) {
                    @unlink($path);
                }
                @flock($fp, LOCK_UN);
                @fclose($fp);
                return 'deleted';
            }
            if (function_exists('rewind')) {
                @rewind($fp);
            }
            if (function_exists('ftruncate')) {
                @ftruncate($fp, 0);
            }
            if (function_exists('fwrite')) {
                @fwrite($fp, '{"fails":0,"until":0,"last":0}');
            }
            if (function_exists('fflush')) {
                @fflush($fp);
            }
            @flock($fp, LOCK_UN);
            @fclose($fp);
            return 'reset';
        } catch (Throwable $e) {
            if (is_resource($fp)) {
                if (function_exists('flock')) {
                    @flock($fp, LOCK_UN);
                }
                if (function_exists('fclose')) {
                    @fclose($fp);
                }
            }
            return 'skip';
        }
    }
}
/* ---------------------------------------------------------------------------
 * Authentication
 * -------------------------------------------------------------------------*/

final class NaabAuth
{
    public static function isAuthenticated()
    {
        if (empty($_SESSION['naab_auth'])) {
            return false;
        }
        // A password change bumps the state version and signs out other sessions.
        $version = isset($_SESSION['naab_auth_version']) ? (string) $_SESSION['naab_auth_version'] : '';
        if ($version === '' || !hash_equals((string) NaabStore::authVersion(), $version)) {
            $ua = isset($_SERVER['HTTP_USER_AGENT']) ? substr((string) $_SERVER['HTTP_USER_AGENT'], 0, 255) : '';
            $_SESSION = ['naab_ua' => hash('sha256', $ua), 'naab_created' => time()];
            if (naab_session_is_active()) {
                naab_session_regenerate();
            }
            naab_csrf_rotate();
            return false;
        }
        // Absolute lifetime cap: activity extends the idle window but must
        // never keep a stolen session cookie alive indefinitely.
        $created = isset($_SESSION['naab_created']) ? (int) $_SESSION['naab_created'] : 0;
        if ($created > 0 && (time() - $created) > 86400) {
            $ua = isset($_SERVER['HTTP_USER_AGENT']) ? substr((string) $_SERVER['HTTP_USER_AGENT'], 0, 255) : '';
            $_SESSION = ['naab_ua' => hash('sha256', $ua), 'naab_created' => time()];
            if (naab_session_is_active()) {
                naab_session_regenerate();
            }
            naab_csrf_rotate();
            return false;
        }
        $timeout = (int) naab_config('session_idle_timeout', 1800);
        $last = isset($_SESSION['naab_last']) ? (int) $_SESSION['naab_last'] : 0;
        if ($last <= 0 || (time() - $last) > $timeout) {
            // Keep a valid session so the login form's CSRF token survives.
            $ua = isset($_SERVER['HTTP_USER_AGENT']) ? substr((string) $_SERVER['HTTP_USER_AGENT'], 0, 255) : '';
            $_SESSION = ['naab_ua' => hash('sha256', $ua), 'naab_created' => time()];
            if (naab_session_is_active()) {
                naab_session_regenerate();
            }
            naab_csrf_rotate();
            return false;
        }
        $_SESSION['naab_last'] = time();
        return true;
    }

    public static function login($password)
    {
        if (!is_string($password) || $password === '' || strlen($password) > 4096) {
            return false;
        }
        $hash = NaabStore::passwordHash();
        if (!is_string($hash) || !password_verify($password, $hash)) {
            return false;
        }
        // Transparently upgrade the stored hash if PHP's default changed.
        if (password_needs_rehash($hash, PASSWORD_DEFAULT)) {
            $newHash = password_hash($password, PASSWORD_DEFAULT);
            if (is_string($newHash)) {
                // If another request changed the password meanwhile, keep its hash.
                NaabStore::savePasswordHash($newHash, false, $hash);
            }
        }
        if (!naab_session_regenerate()) {
            // Continuing on the pre-login ID would defeat fixation protection.
            $_SESSION = [];
            return false;
        }
        $_SESSION['naab_auth'] = true;
        $_SESSION['naab_auth_version'] = NaabStore::authVersion();
        $_SESSION['naab_created'] = time();
        $_SESSION['naab_last'] = time();
        $_SESSION['naab_fails'] = 0;
        naab_csrf_rotate();
        return true;
    }

    /** Change the administrator password after verifying the current one. */
    public static function changePassword($current, $new)
    {
        return self::changePasswordDetailed($current, $new) === 'ok';
    }

    /**
     * As changePassword(), but distinguishes outcomes. In particular
     * 'saved_session_failed' means the new password IS in effect (other
     * sessions are already signed out) and only the session upgrade failed,
     * so the caller must not report it as a wrong current password.
     */
    public static function changePasswordDetailed($current, $new)
    {
        if (!is_string($current) || !is_string($new) || $new === '' || strlen($current) > 4096 || strlen($new) > 4096) {
            return 'invalid';
        }
        $hash = NaabStore::passwordHash();
        if (!is_string($hash) || !password_verify($current, $hash)) {
            return 'wrong_current';
        }
        $newHash = password_hash($new, PASSWORD_DEFAULT);
        if (!is_string($newHash) || !NaabStore::savePasswordHash($newHash, true, $hash)) {
            return 'save_failed';
        }
        if (!naab_session_regenerate()) {
            $_SESSION = [];
            return 'saved_session_failed';
        }
        $_SESSION['naab_auth'] = true;
        $_SESSION['naab_auth_version'] = NaabStore::authVersion();
        $_SESSION['naab_created'] = time();
        $_SESSION['naab_last'] = time();
        naab_csrf_rotate();
        return 'ok';
    }

    public static function logout()
    {
        $wasActive = naab_session_is_active();
        $params = null;
        if ($wasActive && function_exists('session_get_cookie_params') && function_exists('session_name')) {
            $params = @session_get_cookie_params();
            if (!is_array($params)) {
                $params = null;
            }
        }
        $_SESSION = [];
        if ($wasActive && function_exists('session_destroy')) {
            @session_destroy();
        }
        if ($params !== null && function_exists('setcookie') && function_exists('session_name')) {
            // Expire the browser cookie too, not only the server session.
            @setcookie(session_name(), '', [
                'expires'  => time() - 42000,
                'path'     => isset($params['path']) ? (string) $params['path'] : '/',
                'domain'   => isset($params['domain']) ? (string) $params['domain'] : '',
                'secure'   => !empty($params['secure']),
                'httponly' => !empty($params['httponly']),
                'samesite' => isset($params['samesite']) && is_string($params['samesite']) && $params['samesite'] !== '' ? $params['samesite'] : 'Lax',
            ]);
        }
    }
}

/* ---------------------------------------------------------------------------
 * Bounded command execution (allow-listed, shell disabled, short timeout)
 * -------------------------------------------------------------------------*/

/** Reset the per-report command-probe budget (called by naab_collect_all). */
function naab_reset_probe_budget()
{
    $GLOBALS['NAAB_PROBE_BUDGET_END'] = null;
}

function naab_run_command(array $command, $timeoutMs = 800, $maxOutput = 4096)
{
    if (!naab_config('command_probes', false)) {
        return ['ok' => false, 'reason' => 'disabled', 'stdout' => '', 'stderr' => '', 'exit' => null];
    }
    $isWindows = DIRECTORY_SEPARATOR === '\\';
    // proc_get_status + usleep are required by the post-EOF deadline poll
    // below: without them proc_close() could block past the deadline on a
    // child that closed its stdio but never exits. Refuse to spawn instead.
    $required = ['proc_open', 'proc_close', 'proc_terminate', 'proc_get_status', 'usleep', 'fread', 'fclose', 'feof', 'stream_set_blocking'];
    if (!$isWindows) {
        $required[] = 'stream_select';
    }
    foreach ($required as $fn) {
        if (!function_exists($fn)) {
            return ['ok' => false, 'reason' => 'proc_open_unavailable', 'stdout' => '', 'stderr' => '', 'exit' => null];
        }
    }
    if (!$command) {
        return ['ok' => false, 'reason' => 'empty_command', 'stdout' => '', 'stderr' => '', 'exit' => null];
    }
    // Defence in depth: this helper executes argv directly, so only ever
    // accept an absolute executable path (both current callers pass fixed
    // allowlisted paths). A bare name would resolve via PATH/cwd.
    $argv0 = isset($command[0]) ? $command[0] : null;
    $argv0IsAbsolute = is_string($argv0) && $argv0 !== ''
        && ($argv0[0] === '/' || $argv0[0] === '\\' || preg_match('/^[A-Za-z]:[\\\\\/]/', $argv0) === 1);
    if (!$argv0IsAbsolute) {
        return ['ok' => false, 'reason' => 'invalid_command', 'stdout' => '', 'stderr' => '', 'exit' => null];
    }

    // Total budget for every probe spawned during one report, so a hanging
    // allow-listed binary cannot hold a worker for dozens of timeouts.
    // Held in a global (not a static) so naab_collect_all() can reset it
    // per report; a static would starve every later report in the process.
    if (!isset($GLOBALS['NAAB_PROBE_BUDGET_END']) || $GLOBALS['NAAB_PROBE_BUDGET_END'] === null) {
        $GLOBALS['NAAB_PROBE_BUDGET_END'] = microtime(true) + 5.0;
    }
    $remainingMs = (int) round(($GLOBALS['NAAB_PROBE_BUDGET_END'] - microtime(true)) * 1000);
    if ($remainingMs <= 0) {
        return ['ok' => false, 'reason' => 'probe_budget_exhausted', 'stdout' => '', 'stderr' => '', 'exit' => null];
    }
    $timeoutMs = (int) min($timeoutMs, $remainingMs);
    if ($timeoutMs <= 0) {
        return ['ok' => false, 'reason' => 'probe_budget_exhausted', 'stdout' => '', 'stderr' => '', 'exit' => null];
    }

    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $options = ['suppress_errors' => true];
    if ($isWindows) {
        $options['bypass_shell'] = true;
    }

    // Non-writable cwd and a minimal environment: wrapper binaries must not
    // pick up configuration or hooks from the web process environment/cwd.
    $cwd = $isWindows ? (naab_getenv('SystemRoot') ?: 'C:\\') : '/';
    // Fixed PATH/HOME: several allowlisted probes are scripts with
    // "#!/usr/bin/env node|php" shebangs, so an inherited tenant PATH would
    // decide what actually executes despite the fixed argv[0]. Inherited
    // HOME likewise lets npm/Composer config/plugins influence probes.
    if ($isWindows) {
        $systemRoot = naab_getenv('SystemRoot') ?: 'C:\\Windows';
        $env = [
            'SystemRoot' => $systemRoot,
            'PATH' => $systemRoot . '\\system32;' . $systemRoot,
            'TEMP' => naab_getenv('TEMP') ?: $systemRoot . '\\Temp',
            'TMP' => naab_getenv('TMP') ?: $systemRoot . '\\Temp',
        ];
    } else {
        $env = [
            'PATH' => '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin',
            'HOME' => '/',
            'TMPDIR' => '/tmp',
            'LANG' => 'C.UTF-8',
            'LC_ALL' => 'C.UTF-8',
        ];
    }

    $pipes = [];
    try {
        $process = @proc_open($command, $descriptors, $pipes, $cwd, $env, $options);
    } catch (Throwable $e) {
        $process = false;
    }
    if (!is_resource($process)) {
        return ['ok' => false, 'reason' => 'spawn_failed', 'stdout' => '', 'stderr' => '', 'exit' => null];
    }
    if (isset($pipes[0]) && is_resource($pipes[0])) {
        @fclose($pipes[0]);
    }

    $stdout = '';
    $stderr = '';
    $timedOut = false;
    $deadline = microtime(true) + ($timeoutMs / 1000);

    foreach ([1, 2] as $fd) {
        if (isset($pipes[$fd]) && is_resource($pipes[$fd])) {
            @stream_set_blocking($pipes[$fd], false);
        }
    }

    while (true) {
        $read = [];
        foreach ([1, 2] as $fd) {
            if (isset($pipes[$fd]) && is_resource($pipes[$fd]) && !@feof($pipes[$fd])) {
                $read[] = $pipes[$fd];
            }
        }
        if (!$read) {
            break;
        }
        if (microtime(true) > $deadline) {
            $timedOut = true;
            break;
        }
        if ($isWindows) {
            // stream_select() on Windows pipes can block far past its
            // timeout; poll non-blocking reads instead so the deadline
            // is honoured promptly.
            if (function_exists('usleep')) {
                @usleep(10000);
            }
        } else {
            $write = null;
            $except = null;
            $ready = @stream_select($read, $write, $except, 0, 50000);
            if ($ready === false) {
                if (microtime(true) > $deadline) {
                    $timedOut = true;
                }
                break;
            }
            if ($ready === 0) {
                continue;
            }
        }
        foreach ($read as $stream) {
            $chunk = @fread($stream, 1024);
            if ($chunk === false || $chunk === '') {
                continue;
            }
            if ($stream === $pipes[1]) {
                if (strlen($stdout) < $maxOutput) {
                    $stdout .= $chunk;
                }
            } else {
                if (strlen($stderr) < $maxOutput) {
                    $stderr .= $chunk;
                }
            }
        }
    }

    $exitFromStatus = null;
    if (!$timedOut && function_exists('proc_get_status')) {
        // Both pipes at EOF do not prove the child exited: it may have
        // closed its stdio and kept running (or daemonised). Poll until
        // exit or the deadline instead of blocking forever in proc_close().
        while (true) {
            $procStatus = @proc_get_status($process);
            if (!is_array($procStatus) || empty($procStatus['running'])) {
                if (is_array($procStatus) && isset($procStatus['exitcode']) && is_int($procStatus['exitcode']) && $procStatus['exitcode'] >= 0) {
                    $exitFromStatus = $procStatus['exitcode'];
                }
                break;
            }
            if (microtime(true) > $deadline) {
                $timedOut = true;
                break;
            }
            if (function_exists('usleep')) {
                @usleep(10000);
            } else {
                break;
            }
        }
    }

    if ($timedOut) {
        @proc_terminate($process, 9);
    }
    foreach ([1, 2] as $fd) {
        if (isset($pipes[$fd]) && is_resource($pipes[$fd])) {
            @fclose($pipes[$fd]);
        }
    }
    $status = @proc_close($process);
    // proc_get_status() may already have reaped the child, in which case
    // proc_close() reports -1; prefer the observed exit code then.
    $exit = is_int($status) && $status >= 0 ? $status : ($exitFromStatus !== null ? $exitFromStatus : (is_int($status) ? $status : null));

    return [
        'ok'      => !$timedOut && $exit === 0,
        'reason'  => $timedOut ? 'timeout' : ($exit === 0 ? 'ok' : 'exit_code'),
        'stdout'  => naab_truncate($stdout, $maxOutput),
        'stderr'  => naab_truncate($stderr, 1024),
        'exit'    => $exit,
    ];
}
/** Extract the first version-looking token from command output. */
function naab_parse_version_output($output)
{
    if (!is_string($output) || $output === '') {
        return null;
    }
    if (preg_match('/(\d+\.\d+(?:\.\d+)?(?:[-+~][0-9A-Za-z.\-]+)?)/', $output, $m)) {
        return $m[1];
    }
    return null;
}

/* ============================================================================
 *  PRIVATE RUNTIME STORAGE
 *
 *  NaaB SysCheck is deployed as a single PHP file. Authentication and settings
 *  are persisted in a small private directory created automatically OUTSIDE the
 *  public document root (for example ~/.naab-syscheck/<install-key>/).
 *
 *  Discovery is ordered and never touches the document root:
 *
 *    1. the effective execution user's home directory (POSIX passwd entry,
 *       HOME/USERPROFILE environment), and any directory the administrator
 *       pinned with the NAAB_SYSCHECK_DATA_DIR constant;
 *    2. other persistent private locations (the directory above the document
 *       root, the directory above the script);
 *    3. the system temporary directory (sys_get_temp_dir(), TMPDIR, /tmp,
 *       /var/tmp) as a last resort, clearly marked as temporary.
 *
 *  Every candidate is canonicalised, checked for writability, ownership,
 *  symlinks, and restrictive permissions before use. If no candidate passes,
 *  the application fails closed and shows an explanation instead of falling
 *  back to public storage.
 * ==========================================================================*/

final class NaabStore
{
    private static $ready = false;
    private static $dir = null;
    private static $base = null;
    private static $key = null;
    private static $euid = null;
    private static $error = null;
    private static $kind = null;
    private static $source = null;
    private static $candidates = null;
    private static $state = null;
    private static $stateLoaded = false;

    /** Initialise storage. Safe to call repeatedly. */
    public static function init()
    {
        if (self::$ready) {
            return true;
        }
        if (self::$error !== null) {
            return false;
        }

        if (defined('NAAB_SYSCHECK_DATA_DIR')) {
            $pinValue = constant('NAAB_SYSCHECK_DATA_DIR');
            $pinIsAbsolute = is_string($pinValue) && trim($pinValue) !== ''
                && ($pinValue[0] === '/' || $pinValue[0] === '\\' || preg_match('/^[A-Za-z]:[\\\\\/]/', $pinValue) === 1);
            if (!$pinIsAbsolute) {
                // A defined-but-invalid pin (empty, non-string, relative)
                // must fail closed, never silently fall through to HOME/tmp
                // and split the installation across backends.
                self::$error = 'pinned_invalid';
                self::$candidates = [[
                    'path'   => '(invalid NAAB_SYSCHECK_DATA_DIR)',
                    'kind'   => 'persistent',
                    'source' => 'configured (NAAB_SYSCHECK_DATA_DIR)',
                    'result' => 'pinned_invalid',
                ]];
                return false;
            }
        }

        try {
            $docRoot = self::documentRoot();
            $candidates = self::candidateBases($docRoot);
        } catch (Throwable $e) {
            // e.g. realpath()/is_dir() disabled by the host: fail closed
            // with a storage diagnostic instead of propagating an Error.
            self::$error = 'storage_error';
            self::$candidates = [];
            return false;
        }
        $report = [];
        if (!$candidates) {
            self::$error = 'home_not_found';
            self::$candidates = $report;
            return false;
        }
        // Without a real document root a web SAPI cannot prove any candidate
        // is outside the web root, so fail closed instead of guessing from
        // the script directory (which may be nested inside the real root).
        if ($docRoot === null && PHP_SAPI !== 'cli' && PHP_SAPI !== 'cli-server') {
            self::$error = 'document_root_unavailable';
            foreach ($candidates as $candidate) {
                $report[] = [
                    'path'   => $candidate['path'],
                    'kind'   => $candidate['kind'],
                    'source' => $candidate['source'],
                    'result' => 'document_root_unavailable',
                ];
            }
            self::$candidates = $report;
            return false;
        }

        $expectedKey = self::installKey();
        // Probe every candidate (both layouts) for existing state BEFORE any
        // preparation creates directories. If an installation already exists
        // anywhere, selecting a different empty backend/layout would
        // resurrect unauthenticated first-run setup (e.g. home becomes
        // writable after state was created in /tmp, or a squatted primary
        // container is removed after the alternate layout was used).
        $stateExistsSomewhere = false;
        foreach ($candidates as $probeCandidate) {
            // 'maybe' (own container/key-dir/base present but not
            // traversable, so state.json cannot be stat'ed) counts exactly
            // like 'exists': selecting an empty backend would resurrect
            // unauthenticated setup over a merely permission-hidden state.
            if (self::stateProbeAt($probeCandidate['path'], $expectedKey) !== 'none') {
                $stateExistsSomewhere = true;
                break;
            }
        }
        $skippedWithState = false;
        foreach ($candidates as $candidate) {
            $reason = null;
            try {
                if (!empty($candidate['pinned']) && function_exists('mkdir') && !@is_dir($candidate['path'])) {
                    // A pinned directory that does not exist yet is created
                    // (and then validated exactly like any other candidate)
                    // instead of silently falling through to a home/temp
                    // location the administrator explicitly did not pin.
                    @mkdir($candidate['path'], 0700, true);
                    if (function_exists('clearstatcache')) {
                        clearstatcache(true, $candidate['path']);
                    }
                }
                $result = self::prepare($candidate['path'], $docRoot, $reason);
            } catch (Throwable $e) {
                // e.g. a required filesystem function is disabled.
                $result = null;
                $reason = 'storage_error';
            }
            $report[] = [
                'path'   => $candidate['path'],
                'kind'   => $candidate['kind'],
                'source' => $candidate['source'],
                'result' => $result !== null ? 'selected' : $reason,
            ];
            if ($result !== null) {
                // If a higher-priority (preferred) backend already holds an
                // installation but failed preparation this request, silently
                // falling through to a backend without state would resurrect
                // unauthenticated first-run setup. Fail closed instead.
                $selectedHasState = function_exists('is_file')
                    && @is_file($result['dir'] . DIRECTORY_SEPARATOR . 'state.json');
                if (!$selectedHasState && ($skippedWithState || $stateExistsSomewhere)) {
                    // State exists in another backend or layout but the
                    // selected directory is empty: offering setup here would
                    // hand the installation to the first visitor. Fail closed;
                    // the administrator must restore/remove the old state
                    // directory deliberately (see README recovery section).
                    self::$error = 'backend_changed';
                    self::$candidates = $report;
                    return false;
                }
                self::$base = $result['base'];
                self::$dir = $result['dir'];
                self::$kind = $candidate['kind'];
                self::$source = $candidate['source'];
                self::$key = $result['key'];
                self::$candidates = $report;
                self::$ready = true;
                self::$error = null;
                return true;
            }
            if (!empty($candidate['pinned'])) {
                // An explicitly pinned location that cannot be prepared is
                // fatal: silently using another backend would split the
                // installation across directories with different passwords.
                self::$error = $reason;
                self::$candidates = $report;
                return false;
            }
            self::$error = $reason;
            if (!$skippedWithState && self::stateProbeAt($candidate['path'], $expectedKey) !== 'none') {
                $skippedWithState = true;
            }
        }

        self::$candidates = $report;
        if (self::$error === null) {
            self::$error = 'unavailable';
        }
        return false;
    }

    public static function dir()
    {
        return self::init() ? self::$dir : null;
    }

    public static function baseDir()
    {
        return self::init() ? self::$base : null;
    }

    /** 'persistent' or 'temporary'; null when storage is unavailable. */
    public static function kind()
    {
        return self::init() ? self::$kind : null;
    }

    /** True when the selected backend may be cleared by the operating system. */
    public static function isTemporary()
    {
        return self::kind() === 'temporary';
    }

    public static function error()
    {
        return self::$error;
    }

    /**
     * Resolution details for the current execution context. Never rendered to
     * unauthenticated visitors: the CLI and the authenticated Settings card
     * are the only consumers.
     */
    public static function diagnostics()
    {
        $ok = self::init();
        if (self::$candidates === null) {
            $docRoot = self::documentRoot();
            $report = [];
            foreach (self::candidateBases($docRoot) as $candidate) {
                $report[] = [
                    'path'   => $candidate['path'],
                    'kind'   => $candidate['kind'],
                    'source' => $candidate['source'],
                    'result' => 'not_tested',
                ];
            }
            self::$candidates = $report;
        }
        return [
            'context'        => PHP_SAPI === 'cli' ? 'CLI' : 'Web',
            'sapi'           => PHP_SAPI,
            'effective_user' => self::effectiveUser(),
            'document_root'  => self::documentRoot(),
            'available'      => $ok,
            'error'          => self::$error,
            'dir'            => $ok ? self::$dir : null,
            'kind'           => $ok ? self::$kind : null,
            'source'         => $ok ? self::$source : null,
            'mode'           => $ok && DIRECTORY_SEPARATOR !== '\\' ? self::fileMode(self::$dir) : null,
            'outside_root'   => $ok ? !self::isWithin(self::$dir, self::exclusionRoot(self::documentRoot())) : null,
            'candidates'     => (array) self::$candidates,
        ];
    }

    /** True only when a valid state file with a usable password hash exists. */
    public static function isInitialized()
    {
        $state = self::state();
        return is_array($state)
            && isset($state['password_hash'])
            && self::validHash($state['password_hash']);
    }

    public static function state()
    {
        if (self::$stateLoaded) {
            return self::$state;
        }
        if (!self::init()) {
            return null;
        }
        self::$stateLoaded = true;
        self::$state = null;

        $path = self::$dir . DIRECTORY_SEPARATOR . 'state.json';
        if (!function_exists('is_file') || !@is_file($path)) {
            return null;
        }
        $raw = self::readLocked($path);
        if ($raw === false) {
            self::$error = 'state_unreadable';
            return null;
        }
        if (!function_exists('json_decode')) {
            self::$error = 'state_corrupt';
            return null;
        }
        $data = @json_decode($raw, true);
        if (!is_array($data)) {
            self::$error = 'state_corrupt';
            return null;
        }
        if (empty($data['password_hash']) || !self::validHash($data['password_hash'])) {
            self::$error = 'state_corrupt';
            return null;
        }
        self::$state = $data;
        return self::$state;
    }

    public static function stateExists()
    {
        if (!self::init()) {
            return false;
        }
        return function_exists('is_file') && @is_file(self::$dir . DIRECTORY_SEPARATOR . 'state.json');
    }

    /** Cheap existence probe for a candidate base without preparing it. */
    private static function stateFileExistsAt($base, $key)
    {
        return self::stateProbeAt($base, $key) === 'exists';
    }

    /** Owner uid of a path, or null when unobservable. */
    private static function ownerUid($path)
    {
        if (!function_exists('fileowner')) {
            return null;
        }
        try {
            $owner = @fileowner($path);
        } catch (Throwable $e) {
            return null;
        }
        return $owner === false ? null : (int) $owner;
    }

    /** Path presence via lstat/file_exists/is_link (no traversal of it). */
    private static function pathPresent($path)
    {
        if (self::isLinkPath($path)) {
            return true;
        }
        if (function_exists('lstat')) {
            return @lstat($path) !== false;
        }
        return function_exists('file_exists') && @file_exists($path);
    }

    /**
     * Tri-state state probe for one candidate base: 'exists' (state.json
     * stat'ed), 'maybe' (our own container/key-dir/base is present but not
     * traversable, so a state file may be hidden behind permissions), or
     * 'none' (provably no state: absent, or a squatter's symlink/file/
     * other-owner container, which the alternate layout safely bypasses).
     */
    private static function stateProbeAt($base, $key)
    {
        if (!is_string($base) || $base === '') {
            return 'none';
        }
        $baseTrimmed = rtrim($base, '/\\');
        $layouts = [
            ['container' => $baseTrimmed . DIRECTORY_SEPARATOR . '.naab-syscheck',
             'keyDir' => $baseTrimmed . DIRECTORY_SEPARATOR . '.naab-syscheck' . DIRECTORY_SEPARATOR . $key],
            ['container' => $baseTrimmed . DIRECTORY_SEPARATOR . '.naab-syscheck-' . $key,
             'keyDir' => null],
        ];
        foreach ($layouts as $layout) {
            $stateDir = $layout['keyDir'] !== null ? $layout['keyDir'] : $layout['container'];
            if (function_exists('is_file') && @is_file($stateDir . DIRECTORY_SEPARATOR . 'state.json')) {
                return 'exists';
            }
        }
        if (DIRECTORY_SEPARATOR === '\\') {
            return 'none'; // POSIX mode/owner reasoning does not apply.
        }
        $expectedUid = self::expectedUid();
        // Own base that cannot be traversed hides everything below it.
        // An other-owner non-traversable base (e.g. /root seen by www-data)
        // is just an unusable candidate, not hidden state of ours.
        if (self::pathPresent($baseTrimmed) && function_exists('is_dir') && @is_dir($baseTrimmed)
            && function_exists('is_executable') && !@is_executable($baseTrimmed)) {
            $baseOwner = self::ownerUid($baseTrimmed);
            if ($expectedUid !== null && $baseOwner !== null && $baseOwner === $expectedUid) {
                return 'maybe';
            }
            if ($expectedUid === null || $baseOwner === null) {
                // Ownership unobservable and traversal impossible: only a
                // container we can still stat below could prove 'none'.
                if (!self::pathPresent($layouts[0]['container']) && !self::pathPresent($layouts[1]['container'])) {
                    return 'maybe';
                }
            }
        }
        foreach ($layouts as $layout) {
            $container = $layout['container'];
            if (!self::pathPresent($container)) {
                continue;
            }
            if (self::isLinkPath($container) || !(function_exists('is_dir') && @is_dir($container))) {
                continue; // squatter symlink/file: alternate layout is safe
            }
            $containerOwner = self::ownerUid($container);
            if ($expectedUid !== null && $containerOwner !== null && $containerOwner !== $expectedUid) {
                continue; // other-owner squat: alternate layout is safe
            }
            // Own (or owner-unobservable) container.
            if (!function_exists('is_executable') || !@is_executable($container)) {
                return 'maybe'; // cannot stat children: state may be hidden
            }
            if ($layout['keyDir'] !== null && self::pathPresent($layout['keyDir'])) {
                $keyDir = $layout['keyDir'];
                if (self::isLinkPath($keyDir) || !(function_exists('is_dir') && @is_dir($keyDir))) {
                    // A non-directory inside our own container is not a
                    // squat we can bypass; fail closed.
                    return 'maybe';
                }
                $keyOwner = self::ownerUid($keyDir);
                if ($expectedUid !== null && $keyOwner !== null && $keyOwner !== $expectedUid) {
                    return 'maybe';
                }
                if (!function_exists('is_executable') || !@is_executable($keyDir)) {
                    return 'maybe';
                }
                // Traversable key-dir and state.json stat'ed absent above:
                // provably no state in this layout.
            }
        }
        return 'none';
    }

    /** Symlink check tolerant of a disabled is_link(). */
    private static function isLinkPath($path)
    {
        if (function_exists('is_link')) {
            return @is_link($path);
        }
        if (function_exists('lstat')) {
            $st = @lstat($path);
            return is_array($st) && (($st['mode'] & 0120000) === 0120000);
        }
        return false;
    }

    /** Effective UID from POSIX when observable (avoids a write probe). */
    private static function expectedUid()
    {
        if (function_exists('posix_geteuid')) {
            $uid = @posix_geteuid();
            if (is_int($uid)) {
                return $uid;
            }
        }
        return null;
    }

    public static function passwordHash()
    {
        $state = self::state();
        return is_array($state) && isset($state['password_hash']) ? $state['password_hash'] : null;
    }

    public static function createdAt()
    {
        $state = self::state();
        return is_array($state) && isset($state['created_at']) ? (int) $state['created_at'] : null;
    }

    public static function authVersion()
    {
        $state = self::state();
        if (is_array($state) && isset($state['auth_version'])) {
            return (string) $state['auth_version'];
        }
        return '1';
    }

    public static function installId()
    {
        $state = self::state();
        if (is_array($state) && !empty($state['install_id']) && is_string($state['install_id'])) {
            return $state['install_id'];
        }
        return self::$key !== null ? self::$key : 'naab';
    }

    public static function settings()
    {
        $state = self::state();
        return is_array($state) && isset($state['settings']) && is_array($state['settings'])
            ? $state['settings']
            : [];
    }

    /** Create the first state file atomically under an initialization lock. */
    public static function initialize($hash, array $settings = [])
    {
        if (!self::init() || !self::validHash($hash)) {
            return false;
        }
        $lock = self::acquireLock('setup.lock');
        if (!$lock) {
            self::$error = 'lock_failed';
            return false;
        }
        // Re-read under the lock: another request may have initialized first.
        self::$stateLoaded = false;
        self::$state = null;
        $existing = self::state();
        if (is_array($existing)) {
            self::releaseLock($lock);
            return false;
        }
        if (self::stateExists()) {
            self::releaseLock($lock);
            self::$error = 'state_corrupt';
            return false;
        }
        $state = self::blankState();
        $state['password_hash'] = $hash;
        $state['password_changed_at'] = time();
        $state['settings'] = $settings;
        $ok = self::writeState($state);
        self::releaseLock($lock);
        return $ok;
    }

    /**
     * Replace the password hash under the state lock. When $expectedHash is
     * supplied, a concurrent password change aborts the write instead of
     * restoring the older credential.
     */
    public static function savePasswordHash($hash, $bumpVersion = false, $expectedHash = null)
    {
        if (!self::validHash($hash)) {
            return false;
        }
        return self::mutateState(function (array $state) use ($hash, $bumpVersion, $expectedHash) {
            if ($expectedHash !== null
                && (!isset($state['password_hash']) || !hash_equals((string) $state['password_hash'], (string) $expectedHash))) {
                return false;
            }
            $state['password_hash'] = $hash;
            $state['password_changed_at'] = time();
            if ($bumpVersion) {
                $state['auth_version'] = bin2hex(random_bytes(8));
            }
            return $state;
        });
    }

    /** Update settings without discarding a concurrent password change. */
    public static function updateSettings(array $settings)
    {
        return self::mutateState(function (array $state) use ($settings) {
            $state['settings'] = $settings;
            return $state;
        });
    }

    public static function fileMode($path)
    {
        if (!is_string($path) || $path === '' || DIRECTORY_SEPARATOR === '\\') {
            return null;
        }
        if (!function_exists('file_exists') || !function_exists('fileperms') || !@file_exists($path)) {
            return null;
        }
        $perms = @fileperms($path);
        if ($perms === false) {
            return null;
        }
        return substr(sprintf('%o', $perms), -4);
    }

    public static function isOutsideWebRoot()
    {
        if (!self::init()) {
            return false;
        }
        return !self::isWithin(self::$dir, self::exclusionRoot(self::documentRoot()));
    }

    /* ---------------------------------------------------------------------
     * Internals
     * -------------------------------------------------------------------*/

    private static function blankState()
    {
        return [
            'version'            => 1,
            'install_id'         => bin2hex(random_bytes(16)),
            'created_at'         => time(),
            'password_hash'      => '',
            'password_changed_at'=> 0,
            'auth_version'       => bin2hex(random_bytes(8)),
            'settings'           => [],
        ];
    }

    private static function validHash($hash)
    {
        if (!is_string($hash) || strlen($hash) < 20) {
            return false;
        }
        if (function_exists('password_get_info')) {
            $info = @password_get_info($hash);
            return isset($info['algoName']) && $info['algoName'] !== 'unknown';
        }
        return (bool) preg_match('/^\$(2y|2a|2b|argon2i|argon2id)\$/', $hash);
    }

    /**
     * Deterministic installation key from the canonical script path.
     * realpath() collapses symlinked/relative spellings of the same file;
     * on Windows the path is also lower-cased because the filesystem is
     * case-insensitive, so one deployment cannot split into two installs
     * (two passwords) through a differently-cased access path.
     */
    public static function installKey()
    {
        $file = __FILE__;
        if (function_exists('realpath')) {
            $real = @realpath($file);
            if (is_string($real) && $real !== '') {
                $file = $real;
            }
        }
        $file = str_replace('\\', '/', $file);
        if (DIRECTORY_SEPARATOR === '\\') {
            $file = strtolower($file);
        }
        return substr(hash('sha256', $file), 0, 16);
    }

    /**
     * Validate one candidate root and prepare the installation directory below
     * it. Returns ['base' => ..., 'dir' => ..., 'key' => ...] or null with the
     * rejection reason written to $reason.
     */
    private static function prepare($base, $docRoot, &$reason)
    {
        $excludeRoot = self::exclusionRoot($docRoot);
        $baseReal = @realpath($base);
        if ($baseReal === false || !@is_dir($baseReal)) {
            $reason = 'not_a_directory';
            return null;
        }
        if (!@is_writable($baseReal)) {
            $reason = 'not_writable';
            return null;
        }
        if (self::isWithin($baseReal, $excludeRoot)) {
            $reason = 'inside_web_root';
            return null;
        }

        $key = self::installKey();
        $containerName = '.naab-syscheck';
        $installIsContainer = false;
        $primaryContainer = rtrim($baseReal, '/\\') . DIRECTORY_SEPARATOR . '.naab-syscheck';
        $primaryUnusable = false;
        if (self::isLinkPath($primaryContainer)) {
            $primaryUnusable = true;
        } elseif (function_exists('file_exists') && @file_exists($primaryContainer) && !@is_dir($primaryContainer)) {
            $primaryUnusable = true;
        } elseif (@is_dir($primaryContainer)) {
            $expectedUidEarly = self::expectedUid();
            if ($expectedUidEarly !== null && !self::sameOwner($primaryContainer, $expectedUidEarly)) {
                $primaryUnusable = true;
            } elseif ((function_exists('is_writable') && !@is_writable($primaryContainer))
                || (DIRECTORY_SEPARATOR !== '\\' && function_exists('is_executable') && !@is_executable($primaryContainer))) {
                // Our own container, merely permission-inaccessible
                // (chmod 000/0500): state may exist inside it. Falling
                // back to the empty alternate layout would resurrect
                // unauthenticated setup, so fail this candidate instead;
                // init() sees the probe's exists/maybe and fails closed.
                // (Other-owner containers above remain squats -> alternate.
                // Owner-unobservable + inaccessible also fails closed.)
                $reason = 'not_writable';
                return null;
            } elseif (!self::permissionsPrivate($primaryContainer, true)) {
                @chmod($primaryContainer, 0700);
                clearstatcache(true, $primaryContainer);
                if (!self::permissionsPrivate($primaryContainer, true)) {
                    $primaryUnusable = true;
                }
            }
        }
        if ($primaryUnusable) {
            // Another local user pre-created the shared container name in a
            // world-writable base (classic /tmp squatting). Fall back to the
            // key-suffixed sibling container instead of failing closed
            // outright. The primary layout is always preferred when usable,
            // so existing installations never move.
            $containerName = '.naab-syscheck-' . $key;
            $installIsContainer = true;
        }

        $candidate = rtrim($baseReal, '/\\') . DIRECTORY_SEPARATOR . $containerName;
        if (self::isLinkPath($candidate)) {
            $reason = 'symlink_rejected';
            return null;
        }
        if (@file_exists($candidate) && !@is_dir($candidate)) {
            $reason = 'not_a_directory';
            return null;
        }
        if (!@file_exists($candidate)) {
            // Create with the restrictive mode in one step; umask is bypassed
            // by chmod() below so the result never depends on process umask.
            @mkdir($candidate, 0700);
            clearstatcache(true, $candidate);
            if (self::isLinkPath($candidate)) {
                $reason = 'symlink_rejected';
                return null;
            }
            if (!@is_dir($candidate)) {
                $reason = 'create_failed';
                return null;
            }
        }
        $real = @realpath($candidate);
        if ($real === false || !@is_dir($real)) {
            $reason = 'create_failed';
            return null;
        }
        if (self::isWithin($real, $excludeRoot)) {
            $reason = 'inside_web_root';
            return null;
        }
        if (!@is_writable($real)) {
            $reason = 'not_writable';
            return null;
        }
        if (self::isLinkPath($candidate)) {
            $reason = 'symlink_rejected';
            return null;
        }
        clearstatcache(true, $real);
        if (!self::permissionsPrivate($real, true)) {
            @chmod($real, 0700);
            clearstatcache(true, $real);
        }
        if (!self::permissionsPrivate($real, true)) {
            $reason = 'permissions_not_restrictive';
            return null;
        }
        // Skip the create/delete write probe when POSIX already identifies
        // this process and the directory owner matches it.
        $expectedUid = self::expectedUid();
        if ($expectedUid !== null && self::sameOwner($real, $expectedUid)) {
            $probe = $expectedUid;
        } else {
            $probe = self::writeProbe($real);
        }
        if ($probe === null) {
            $reason = 'not_writable';
            return null;
        }
        if ($probe !== false && !self::sameOwner($real, $probe)) {
            $reason = 'owner_mismatch';
            return null;
        }

        // Deterministic installation key: the deployed file path is stable
        // across requests, workers and restarts, and distinct per deployment.
        $dir = $installIsContainer ? $real : rtrim($real, '/\\') . DIRECTORY_SEPARATOR . $key;
        if (self::isLinkPath($dir)) {
            $reason = 'symlink_rejected';
            return null;
        }
        if (!@file_exists($dir)) {
            @mkdir($dir, 0700);
            clearstatcache(true, $dir);
            if (self::isLinkPath($dir)) {
                $reason = 'symlink_rejected';
                return null;
            }
            if (!@is_dir($dir)) {
                $reason = 'create_failed';
                return null;
            }
        }
        $dirReal = @realpath($dir);
        if ($dirReal === false || !@is_dir($dirReal)) {
            $reason = 'create_failed';
            return null;
        }
        if (!@is_writable($dirReal)
            || (DIRECTORY_SEPARATOR !== '\\' && function_exists('is_executable') && !@is_executable($dirReal))) {
            // Own key-dir present but inaccessible (chmod 000): candidate
            // fails; the probe reports maybe/exists so no empty backend
            // is selected over the hidden state.
            $reason = 'not_writable';
            return null;
        }
        if (self::isWithin($dirReal, $excludeRoot)) {
            $reason = 'inside_web_root';
            return null;
        }
        if (self::isLinkPath($dir)) {
            $reason = 'symlink_rejected';
            return null;
        }
        clearstatcache(true, $dirReal);
        if (!self::permissionsPrivate($dirReal, true)) {
            @chmod($dirReal, 0700);
            clearstatcache(true, $dirReal);
        }
        if (!self::permissionsPrivate($dirReal, true)) {
            $reason = 'permissions_not_restrictive';
            return null;
        }
        $expectedUid = self::expectedUid();
        if ($expectedUid !== null && self::sameOwner($dirReal, $expectedUid)) {
            $probe = $expectedUid;
        } else {
            $probe = self::writeProbe($dirReal);
        }
        if ($probe === null) {
            $reason = 'not_writable';
            return null;
        }
        if ($probe !== false) {
            self::$euid = $probe;
            if (!self::sameOwner($dirReal, $probe)) {
                $reason = 'owner_mismatch';
                return null;
            }
        }

        return ['base' => $baseReal, 'dir' => $dirReal, 'key' => $key];
    }

    private static function writeState(array $state)
    {
        if (!self::init()) {
            return false;
        }
        $lock = self::acquireLock('.lock');
        if (!$lock) {
            self::$error = 'lock_failed';
            return false;
        }
        $ok = self::writeStateData($state);
        self::releaseLock($lock);
        if ($ok) {
            self::$state = $state;
            self::$stateLoaded = true;
        }
        return $ok;
    }

    /** Read-modify-write the state under one exclusive lock. */
    private static function mutateState($mutator)
    {
        if (!self::init()) {
            return false;
        }
        $lock = self::acquireLock('.lock');
        if (!$lock) {
            self::$error = 'lock_failed';
            return false;
        }
        $path = self::$dir . DIRECTORY_SEPARATOR . 'state.json';
        if (self::isLinkPath($path)) {
            self::$error = 'state_symlink_rejected';
            self::releaseLock($lock);
            return false;
        }
        $raw = false;
        $state = null;
        try {
            $raw = function_exists('file_get_contents') ? @file_get_contents($path, false, null, 0, 65536) : false;
            $state = is_string($raw) && function_exists('json_decode') ? @json_decode($raw, true) : null;
        } catch (Throwable $e) {
            $state = null;
        }
        if (!is_array($state) || empty($state['password_hash']) || !self::validHash($state['password_hash'])) {
            self::$error = 'state_corrupt';
            self::releaseLock($lock);
            return false;
        }
        $state = $mutator($state);
        if (!is_array($state)) {
            self::$error = 'state_conflict';
            self::releaseLock($lock);
            return false;
        }
        $ok = self::writeStateData($state);
        self::releaseLock($lock);
        if ($ok) {
            self::$state = $state;
            self::$stateLoaded = true;
        }
        return $ok;
    }

    /** Write JSON atomically; caller must hold the state lock. */
    private static function writeStateData(array $state)
    {
        $path = self::$dir . DIRECTORY_SEPARATOR . 'state.json';
        if (!function_exists('json_encode')) {
            self::$error = 'state_encode_failed';
            return false;
        }
        $json = @json_encode($state, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($json)) {
            self::$error = 'state_encode_failed';
            return false;
        }

        $tmp = self::$dir . DIRECTORY_SEPARATOR . '.state-' . bin2hex(random_bytes(6)) . '.tmp';
        $ok = false;
        $flushFailed = false;
        try {
            if (function_exists('fopen') && function_exists('fwrite')) {
                $fp = @fopen($tmp, 'x');
                if (is_resource($fp)) {
                    if (function_exists('chmod')) {
                        @chmod($tmp, 0600);
                    }
                    $written = @fwrite($fp, $json);
                    $ok = $written === strlen($json);
                    if ($ok && function_exists('fflush') && @fflush($fp) !== true) {
                        // Buffered data may never reach disk: the rename
                        // must not publish a possibly-empty state file.
                        $ok = false;
                        $flushFailed = true;
                    }
                    if ($ok && function_exists('fsync')) {
                        @fsync($fp);
                    }
                    if (function_exists('fclose') && @fclose($fp) !== true && $ok) {
                        $ok = false;
                        $flushFailed = true;
                    }
                }
            }
            if (!$ok && !$flushFailed && function_exists('file_put_contents')) {
                $ok = @file_put_contents($tmp, $json, LOCK_EX) === strlen($json);
            }
        } catch (Throwable $e) {
            $ok = false;
        }
        if ($ok) {
            if (function_exists('chmod')) {
                @chmod($tmp, 0600);
                clearstatcache(true, $tmp);
            }
            if (!self::permissionsPrivate($tmp, false)) {
                // Verify the mode BEFORE the rename: reporting failure after
                // the new state is already in effect would tell the admin
                // setup/password-change failed while the new password works.
                self::$error = 'state_permissions_not_restrictive';
                if (function_exists('unlink')) {
                    @unlink($tmp);
                }
                return false;
            }
            $renamed = function_exists('rename') ? @rename($tmp, $path) : false;
            if (!$renamed) {
                // Windows cannot always replace an existing file with rename();
                // fall back to a locked in-place write. Readers take the
                // shared state lock, so they never observe a torn write.
                // Refuse to follow a planted symlink at the state path.
                if (self::isLinkPath($path)) {
                    self::$error = 'state_symlink_rejected';
                    $ok = false;
                } else {
                    $ok = function_exists('file_put_contents')
                        ? @file_put_contents($path, $json, LOCK_EX) === strlen($json)
                        : false;
                }
                if (function_exists('unlink')) {
                    @unlink($tmp);
                }
            } else {
                self::fsyncDir();
            }
        } elseif (function_exists('unlink')) {
            @unlink($tmp);
        }
        if ($ok) {
            if (function_exists('chmod')) {
                @chmod($path, 0600);
            }
            if (!self::permissionsPrivate($path, false)) {
                // The new state is already live (renamed/written): reporting
                // failure now would tell the admin setup/password-change
                // failed while the new password works. Retry chmod, then
                // only log; the verified 0700 directory still enforces
                // privacy, and the pre-rename check already gated the mode
                // the temp file carried into place.
                if (function_exists('chmod')) {
                    @chmod($path, 0600);
                    clearstatcache(true, $path);
                }
                if (!self::permissionsPrivate($path, false) && function_exists('naab_log_error')) {
                    naab_log_error('naab-syscheck: state file permissions not restrictive after write');
                }
            }
        } else {
            self::$error = 'state_write_failed';
        }
        return $ok;
    }

    /** Best-effort fsync of the state directory (POSIX, PHP >= 8.1). */
    private static function fsyncDir()
    {
        if (DIRECTORY_SEPARATOR === '\\' || !function_exists('fsync') || !function_exists('fopen')) {
            return;
        }
        try {
            $fp = @fopen(self::$dir, 'r');
            if (is_resource($fp)) {
                @fsync($fp);
                if (function_exists('fclose')) {
                    @fclose($fp);
                }
            }
        } catch (Throwable $e) {
            // Durability hint only; never fail the write for it.
        }
    }

    private static function readLocked($path)
    {
        if (self::isLinkPath($path)) {
            return false;
        }
        // Fail closed: never fall back to an unlocked read, which could
        // observe the torn file of an in-place Windows fallback write.
        $lock = self::acquireLock('.lock', LOCK_SH);
        if (!$lock) {
            return false;
        }
        try {
            $raw = function_exists('file_get_contents') ? @file_get_contents($path, false, null, 0, 65536) : false;
        } catch (Throwable $e) {
            $raw = false;
        }
        self::releaseLock($lock);
        return $raw;
    }

    private static function acquireLock($name, $mode = LOCK_EX)
    {
        if (!self::$ready) {
            return false;
        }
        if (!function_exists('fopen') || !function_exists('flock')) {
            return false;
        }
        $path = self::$dir . DIRECTORY_SEPARATOR . $name;
        if (self::isLinkPath($path)) {
            return false;
        }
        try {
            $fp = @fopen($path, 'c');
            if (!is_resource($fp)) {
                return false;
            }
            if (function_exists('chmod')) {
                @chmod($path, 0600);
            }
            if (!@flock($fp, $mode)) {
                if (function_exists('fclose')) {
                    @fclose($fp);
                }
                return false;
            }
        } catch (Throwable $e) {
            return false;
        }
        return $fp;
    }

    private static function releaseLock($fp)
    {
        if (is_resource($fp)) {
            if (function_exists('flock')) {
                @flock($fp, LOCK_UN);
            }
            if (function_exists('fclose')) {
                @fclose($fp);
            }
        }
    }

    /**
     * Ordered list of candidate storage roots. Persistent locations come first
     * so the same installation keeps using the same directory whenever one is
     * available; the system temporary directory is the documented last resort.
     */
    private static function candidateBases($docRoot)
    {
        $list = [];
        $push = function ($path, $kind, $source, $keepUnresolved = false, $pinned = false) use (&$list) {
            if (!is_string($path) || $path === '') {
                return;
            }
            $real = function_exists('realpath') ? @realpath($path) : false;
            if ($real === false || !function_exists('is_dir') || !@is_dir($real)) {
                if (!$keepUnresolved) {
                    return;
                }
                $real = $path;
            }
            $key = DIRECTORY_SEPARATOR === '\\' ? strtolower($real) : $real;
            foreach ($list as $entry) {
                $existing = DIRECTORY_SEPARATOR === '\\' ? strtolower($entry['path']) : $entry['path'];
                if ($existing === $key) {
                    return;
                }
            }
            $list[] = ['path' => $real, 'kind' => $kind, 'source' => $source, 'pinned' => $pinned];
        };

        // 1. Administrator-pinned location (fully validated like any other).
        if (defined('NAAB_SYSCHECK_DATA_DIR')) {
            $push(constant('NAAB_SYSCHECK_DATA_DIR'), 'persistent', 'configured (NAAB_SYSCHECK_DATA_DIR)', true, true);
        }

        // 2. Effective execution user's home directory. Environment variables
        //    first (fast, honours hosting overrides), then the POSIX passwd
        //    entry for the effective UID. get_current_user() is deliberately
        //    NOT used: it reports the owner of the script file, not the user
        //    PHP-FPM runs as.
        foreach (['HOME', 'USERPROFILE'] as $name) {
            $envVal = function_exists('getenv') ? @getenv($name) : false;
            $push($envVal, 'persistent', 'home directory (' . $name . ')');
            if (isset($_SERVER[$name]) && is_string($_SERVER[$name])) {
                $push($_SERVER[$name], 'persistent', 'home directory (' . $name . ')');
            }
        }
        $pw = self::passwdEntry();
        if (is_array($pw) && !empty($pw['dir'])) {
            $push($pw['dir'], 'persistent', 'home directory (passwd entry)');
        }

        // 3. Other persistent private locations: above the document root and
        //    above the script. These are the historical shared-hosting spots.
        if ($docRoot !== null) {
            $push(dirname($docRoot), 'persistent', 'parent of document root');
        }
        $push(dirname(__DIR__), 'persistent', 'parent of script directory');

        // 4. System temporary storage: last resort, marked temporary.
        $tmp = function_exists('sys_get_temp_dir') ? @sys_get_temp_dir() : null;
        $push($tmp, 'temporary', 'system temporary directory (sys_get_temp_dir)');
        foreach (['TMPDIR', 'TMP', 'TEMP'] as $name) {
            $value = function_exists('getenv') ? @getenv($name) : false;
            if (is_string($value) && $value !== '') {
                $push($value, 'temporary', 'temporary directory (' . $name . ')');
            }
        }
        if (DIRECTORY_SEPARATOR !== '\\') {
            $push('/tmp', 'temporary', 'temporary directory (/tmp)');
            $push('/var/tmp', 'temporary', 'temporary directory (/var/tmp)');
        }

        return $list;
    }

    private static function passwdEntry()
    {
        if (!function_exists('posix_getpwuid')) {
            return null;
        }
        $uid = function_exists('posix_geteuid') ? @posix_geteuid() : false;
        if ($uid === false && function_exists('posix_getuid')) {
            $uid = @posix_getuid();
        }
        if ($uid === false) {
            return null;
        }
        $pw = @posix_getpwuid($uid);
        return is_array($pw) ? $pw : null;
    }

    /**
     * Identify the effective execution user. get_current_user() is never used
     * as the answer: it reports the owner of the script file, which on PHP-FPM
     * is usually root even though the request runs as the pool user.
     */
    private static function effectiveUser()
    {
        $uid = null;
        if (function_exists('posix_geteuid')) {
            $uid = @posix_geteuid();
            if ($uid === false) {
                $uid = null;
            }
        }
        if ($uid === null && self::$euid !== null) {
            $uid = self::$euid; // Observed from a file this process created.
        }
        if ($uid === null && DIRECTORY_SEPARATOR === '\\') {
            $name = function_exists('get_current_user') ? (string) @get_current_user() : '';
            return $name !== '' ? $name . ' (Windows account; not a POSIX uid)' : 'unknown (Windows)';
        }
        if ($uid === null) {
            return 'unknown (uid not observable; posix extension unavailable)';
        }
        $name = null;
        if (function_exists('posix_getpwuid')) {
            $pw = @posix_getpwuid($uid);
            if (is_array($pw) && !empty($pw['name'])) {
                $name = (string) $pw['name'];
            }
        }
        return $name !== null ? $name . ' (uid ' . (int) $uid . ')' : 'uid ' . (int) $uid;
    }

    private static function documentRoot()
    {
        if (!empty($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT'])) {
            $real = function_exists('realpath') ? @realpath($_SERVER['DOCUMENT_ROOT']) : false;
            if ($real !== false) {
                return $real;
            }
        }
        // The script directory is only a document-root proxy for CLI
        // diagnostics (a trusted local operator), never for a web SAPI:
        // a nested script would otherwise misclassify its parent as
        // "outside the web root". Web requests without DOCUMENT_ROOT
        // fail closed in init().
        if (PHP_SAPI === 'cli' || PHP_SAPI === 'cli-server') {
            $script = !empty($_SERVER['SCRIPT_FILENAME']) && is_string($_SERVER['SCRIPT_FILENAME'])
                ? dirname($_SERVER['SCRIPT_FILENAME'])
                : '';
            $target = $script !== '' ? $script : dirname(__FILE__);
            $real = function_exists('realpath') ? @realpath($target) : false;
            if ($real !== false) {
                return $real;
            }
        }
        return null;
    }

    /** Root that candidates must stay outside when no document root is known. */
    private static function exclusionRoot($docRoot)
    {
        if ($docRoot !== null) {
            return $docRoot;
        }
        $real = function_exists('realpath') ? @realpath(dirname(__FILE__)) : false;
        return $real === false ? null : $real;
    }

    private static function isWithin($path, $root)
    {
        if ($root === null || $path === null) {
            return false;
        }
        $path = str_replace('\\', '/', rtrim($path, '/\\'));
        $root = str_replace('\\', '/', rtrim($root, '/\\'));
        if (DIRECTORY_SEPARATOR === '\\') {
            $path = strtolower($path);
            $root = strtolower($root);
        }
        return $path === $root || strpos($path . '/', $root . '/') === 0;
    }

    private static function permissionsPrivate($path, $isDir)
    {
        if (DIRECTORY_SEPARATOR === '\\') {
            return true; // Windows ACLs are not represented by POSIX mode bits.
        }
        if (!function_exists('fileperms')) {
            return false; // cannot verify privacy: fail closed
        }
        $perms = @fileperms($path);
        if ($perms === false) {
            return false;
        }
        // Include setuid/setgid/sticky bits: a setgid-inherited 02700 is
        // not the promised 0700, even though its low bits are restrictive.
        $mode = $perms & 07777;
        $max = $isDir ? 0700 : 0600;
        return ($mode & ~$max) === 0;
    }

    /**
     * Prove that this process can create a file in $dir, and learn its own
     * effective uid from the file it just created. Returns the uid, false when
     * the platform cannot report ownership, or null when the write failed.
     */
    private static function writeProbe($dir)
    {
        $probe = rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . '.write-probe-' . bin2hex(random_bytes(6));
        $fp = @fopen($probe, 'x');
        if (!$fp) {
            return null;
        }
        @fclose($fp);
        @chmod($probe, 0600);
        clearstatcache(true, $probe);
        $private = self::permissionsPrivate($probe, false);
        $owner = @fileowner($probe);
        @unlink($probe);
        if (!$private) {
            return null;
        }
        if ($owner === false || DIRECTORY_SEPARATOR === '\\') {
            return false;
        }
        return (int) $owner;
    }

    private static function sameOwner($path, $uid)
    {
        if (!function_exists('fileowner')) {
            return false;
        }
        try {
            $owner = @fileowner($path);
        } catch (Throwable $e) {
            return false;
        }
        return $owner !== false && (int) $owner === (int) $uid;
    }
}

/* ============================================================================
 *  COLLECTORS — system layer
 *  Every collector is independent, read-only, bounded and error tolerant.
 * ==========================================================================*/

/**
 * Build a diagnostic item.
 *
 * @param string      $labelKey translation key for the label
 * @param mixed       $value    display value (string|null)
 * @param string      $status   one of NStatus::*
 * @param array       $extra    desc, source, rec, details, available
 */
function naab_item($labelKey, $value, $status = NStatus::INFO, array $extra = [])
{
    $available = array_key_exists('available', $extra) ? (bool) $extra['available'] : ($value !== null);
    $availability = isset($extra['availability']) ? (string) $extra['availability'] : ($available ? 'available' : 'not_available');
    if ($value === null && $availability === 'available') {
        $availability = 'unknown';
    }
    // The boolean must agree with the classification. Semantics: available
    // means the thing is present/usable. 'detected' and 'installed' are
    // present (true); 'name_only' is present-but-partial (true: the
    // interface exists, only its addresses are unobserved);
    // 'not_configured' (a setting with a displayed default is not itself
    // configured), 'restricted', 'not_detected', 'not_available',
    // 'not_installed', 'not_supported', 'not_observable', 'disabled' and
    // 'unknown' are not available (false), even when a sentinel display
    // value ("Unknown", "Not configured") is shown. Status is untouched
    // here: known absence is legitimately INFO.
    $available = in_array($availability, ['available', 'detected', 'installed', 'name_only'], true)
        && $value !== null;
    if (array_key_exists('available', $extra) && !$extra['available']) {
        $status = NStatus::UNKNOWN;
    } elseif ($value === null) {
        $status = NStatus::UNKNOWN;
    }
    return [
        'id'           => isset($extra['id']) ? (string) $extra['id'] : (string) $labelKey,
        'label'        => $labelKey,
        'value'        => $value === null ? null : (string) $value,
        'status'       => $status,
        'availability' => $availability,
        'desc'         => isset($extra['desc']) ? $extra['desc'] : null,
        'source'       => isset($extra['source']) ? $extra['source'] : null,
        'rec'          => isset($extra['rec']) ? $extra['rec'] : null,
        'details'      => isset($extra['details']) ? $extra['details'] : [],
        'unit'         => isset($extra['unit']) ? $extra['unit'] : null,
        'available'    => $available,
        'progress'     => isset($extra['progress']) && is_numeric($extra['progress']) ? (float) $extra['progress'] : null,
        'cells'        => isset($extra['cells']) && is_array($extra['cells']) ? array_values($extra['cells']) : null,
        'search'       => isset($extra['search']) ? (string) $extra['search'] : null,
        'overridden'   => !empty($extra['overridden']),
        'raw'          => isset($extra['raw']) ? (string) $extra['raw'] : null,
        'version_kind' => isset($extra['version_kind']) ? (string) $extra['version_kind'] : null,
        'reference'    => isset($extra['reference']) ? (string) $extra['reference'] : null,
        'counted'      => array_key_exists('counted', $extra) ? (bool) $extra['counted'] : !isset($extra['reference']),
    ];
}

function naab_group($labelKey, array $items, $noteKey = null)
{
    return ['label' => $labelKey, 'items' => $items, 'note' => $noteKey];
}

/* ---------------------------------------------------------------------------
 * Operating system / container / virtualization
 * -------------------------------------------------------------------------*/

function naab_parse_os_release()
{
    $raw = naab_read_file('/etc/os-release', 8192);
    if ($raw === null) {
        $raw = naab_read_file('/usr/lib/os-release', 8192);
    }
    $out = [];
    if ($raw === null) {
        return $out;
    }
    foreach (preg_split('/\r?\n/', $raw) as $line) {
        $line = trim($line);
        if ($line === '' || $line[0] === '#' || strpos($line, '=') === false) {
            continue;
        }
        list($k, $v) = explode('=', $line, 2);
        $k = trim($k);
        if (!preg_match('/^[A-Za-z0-9_]+$/', $k)) {
            continue;
        }
        $v = trim($v);
        $len = strlen($v);
        if ($len >= 2 && ($v[0] === '"' || $v[0] === "'") && $v[$len - 1] === $v[0]) {
            $v = substr($v, 1, -1);
        }
        // os-release is host-controlled text: strip control/escape bytes
        // before any value reaches the report or exports.
        $v = naab_safe_text($v, 200);
        if ($v !== null) {
            $out[$k] = $v;
        }
    }
    return $out;
}

/** Placeholder strings firmware vendors use instead of real DMI values. */
function naab_dmi_is_placeholder($text)
{
    if (!is_string($text)) {
        return true;
    }
    $v = strtolower(trim($text));
    if ($v === '' || in_array($v, ['n/a', 'none', 'unknown', 'tbd', 'not available', 'oem'], true)) {
        return true;
    }
    foreach (['to be filled by o.e.m', 'not applicable', 'default string', 'system product name', 'system manufacturer', 'not specified', 'to be filled'] as $needle) {
        if (strpos($v, $needle) !== false) {
            return true;
        }
    }
    return false;
}

/** True when DMI text names a known virtualization platform. */
function naab_dmi_is_vm_text($text)
{
    return is_string($text) && (bool) preg_match('/(vmware|qemu|kvm|virtualbox|vbox|xen|hyper-v|hyperv|parallels|bochs|cloud-hypervisor|virtual machine)/i', $text);
}

/** Sanitised DMI value, or null for missing/placeholder firmware text. */
function naab_dmi_value($raw, $max = 160)
{
    $v = naab_safe_text($raw, $max);
    return ($v === null || naab_dmi_is_placeholder($v)) ? null : $v;
}

/**
 * Count processor entries in /proc/cpuinfo by streaming, so core counts on
 * many-core hosts are not silently truncated by the bounded in-memory read.
 */
/** /proc/cpuinfo read once per request (OS + hardware collectors share). */
function naab_cpuinfo_raw()
{
    static $cached = false;
    if ($cached === false) {
        $cached = naab_read_file('/proc/cpuinfo', 131072);
    }
    return $cached;
}

function naab_count_cpuinfo_processors()
{
    static $cached = false;
    if ($cached !== false) {
        return $cached;
    }
    $result = naab_count_cpuinfo_processors_uncached();
    $cached = $result;
    return $result;
}

function naab_count_cpuinfo_processors_uncached()
{
    if (!function_exists('fopen') || !function_exists('fgets') || !function_exists('feof')) {
        return null;
    }
    try {
        $fp = @fopen('/proc/cpuinfo', 'rb');
        if (!is_resource($fp)) {
            return null;
        }
        $count = 0;
        $bytes = 0;
        while (!@feof($fp) && $bytes < 8388608 && $count < 8192) {
            $line = @fgets($fp, 4096);
            if ($line === false) {
                break;
            }
            $bytes += strlen($line);
            if (preg_match('/^processor\s*:/i', $line)) {
                $count++;
            }
        }
        $hitEof = @feof($fp);
        if (function_exists('fclose')) {
            @fclose($fp);
        }
        // Hitting the byte/count cap without EOF means the exact count is
        // unknown; returning the cap would present a plausible wrong number.
        return $count > 0 && $hitEof ? $count : null;
    } catch (Throwable $e) {
        return null;
    }
}

function naab_detect_container()
{
    static $cached = null;
    if ($cached !== null) {
        return $cached;
    }
    $evidence = [];
    $type = null;
    // Positive evidence is definite; no evidence plus an unobservable
    // marker predicate is unknown, never a definite "not a container".
    $unknown = false;

    $dockerMarker = naab_fs_file_exists_tri('/.dockerenv');
    if ($dockerMarker === true) {
        $evidence[] = 'docker_marker';
        $type = 'docker';
    } elseif ($dockerMarker === null) {
        $unknown = true;
    }
    $podmanMarker = naab_fs_file_exists_tri('/run/.containerenv');
    if ($podmanMarker === true) {
        $evidence[] = 'podman_marker';
        $type = $type ? $type : 'podman';
    } elseif ($podmanMarker === null) {
        $unknown = true;
    }
    $containerEnv = naab_getenv('container');
    if (is_string($containerEnv) && $containerEnv !== '') {
        $evidence[] = 'container_env';
        if ($type === null) {
            // Only known values become the container type; anything else is
            // reported generically instead of trusting the raw env string.
            $envType = strtolower(trim($containerEnv));
            $known = ['docker' => 'docker', 'podman' => 'podman', 'lxc' => 'lxc', 'kubernetes' => 'kubernetes', 'systemd-nspawn' => 'systemd-nspawn', 'containerd' => 'container', 'oci' => 'container'];
            $type = isset($known[$envType]) ? $known[$envType] : 'container';
        }
    }
    $kubeHost = naab_getenv('KUBERNETES_SERVICE_HOST');
    if (is_string($kubeHost) && $kubeHost !== '') {
        $evidence[] = 'kubernetes_env';
        $type = $type ? $type : 'kubernetes';
    }
    $cgroup = naab_read_file('/proc/1/cgroup', 16384);
    if ($cgroup !== null) {
        if (preg_match('/kubepods/i', $cgroup)) {
            $evidence[] = 'cgroup_kubepods';
            $type = $type ? $type : 'kubernetes';
        }
        if (preg_match('/lxc/i', $cgroup)) {
            $evidence[] = 'cgroup_lxc';
            $type = $type ? $type : 'lxc';
        }
        if (preg_match('/docker/i', $cgroup)) {
            $evidence[] = 'cgroup_docker';
            $type = $type ? $type : 'docker';
        }
        if (preg_match('/(containerd|podman|garden|buildkit)/i', $cgroup)) {
            $evidence[] = 'cgroup_runtime';
            if ($type === null) {
                $type = 'container';
            }
        }
    }
    $selfCgroup = naab_read_file('/proc/self/cgroup', 8192);
    if ($selfCgroup !== null && preg_match('/(docker|kubepods|containerd|lxc)/i', $selfCgroup, $m)) {
        $token = strtolower($m[1]);
        $evidence[] = 'self_cgroup_' . $token;
        if ($type === null) {
            $map = ['kubepods' => 'kubernetes', 'docker' => 'docker', 'lxc' => 'lxc'];
            $type = isset($map[$token]) ? $map[$token] : 'container';
        }
    }

    $cached = [
        'type'     => $type,
        'evidence' => array_values(array_unique($evidence)),
        'isolated' => $type !== null,
        'unknown'  => $type === null && $unknown,
    ];
    return $cached;
}

/**
 * Base directory of this process's cgroup-v2 cgroup, resolved from
 * /proc/self/cgroup ("0::/path"). Reading only the hierarchy root would,
 * on a systemd host, report the root cgroup's "max"/aggregate instead of
 * the service slice this process actually runs under. Falls back to the
 * hierarchy root when no usable sub-cgroup path exists (the common case
 * inside Docker/Kubernetes cgroup namespaces).
 */
function naab_cgroup_v2_base()
{
    $raw = naab_read_file('/proc/self/cgroup', 8192);
    if ($raw !== null) {
        foreach (preg_split('/\r?\n/', $raw) as $line) {
            if (preg_match('/^0::(\/.*)$/', trim($line), $m)) {
                $sub = $m[1];
                // Reject only a real ".." path segment, not names containing
                // the substring (a..b is a legal cgroup name).
                if ($sub !== '' && preg_match('#(^|/)\.\.(/|$)#', $sub) !== 1) {
                    $candidate = '/sys/fs/cgroup' . $sub;
                    if (naab_fs_is_dir($candidate)) {
                        return rtrim($candidate, '/');
                    }
                }
                break;
            }
        }
    }
    return '/sys/fs/cgroup';
}

/** Base directory of this process's cgroup-v1 controller cgroup (see above). */
function naab_cgroup_v1_base($controller)
{
    $default = '/sys/fs/cgroup/' . $controller;
    $raw = naab_read_file('/proc/self/cgroup', 16384);
    if ($raw !== null) {
        foreach (preg_split('/\r?\n/', $raw) as $line) {
            $parts = explode(':', trim($line), 3);
            if (count($parts) !== 3) {
                continue;
            }
            $controllers = explode(',', $parts[1]);
            if (!in_array($controller, $controllers, true)) {
                continue;
            }
            $sub = $parts[2];
            if ($sub !== '' && preg_match('#(^|/)\.\.(/|$)#', $sub) !== 1) {
                $candidate = $default . $sub;
                if (naab_fs_is_dir($candidate)) {
                    return rtrim($candidate, '/');
                }
                // Combined-controller mounts (cpu,cpuacct) may exist only
                // under the joined name, with no single-controller alias.
                if (count($controllers) > 1) {
                    $combined = '/sys/fs/cgroup/' . implode(',', $controllers) . $sub;
                    if (naab_fs_is_dir($combined)) {
                        return rtrim($combined, '/');
                    }
                }
            }
            break;
        }
    }
    return $default;
}


/**
 * Ancestor chain of a cgroup directory, leaf first, up to and including the
 * hierarchy root. Effective limits are the minimum over the whole chain: a
 * leaf "max" under a limited parent is limited, not unlimited.
 */
function naab_cgroup_ancestors($base, $root)
{
    $base = rtrim((string) $base, '/');
    $root = rtrim((string) $root, '/');
    if ($base === '' || strpos($base . '/', $root . '/') !== 0) {
        return [$base];
    }
    $chain = [];
    $cur = $base;
    while (true) {
        $chain[] = $cur;
        if ($cur === $root) {
            break;
        }
        $parent = dirname($cur);
        if ($parent === $cur || strpos($parent . '/', $root . '/') !== 0) {
            break;
        }
        $cur = $parent;
    }
    return $chain;
}

/**
 * Effective CPU quota in cores over a cgroup chain.
 * Returns ['cores' => ?float, 'unlimited' => bool, 'known' => bool, 'raw' => ?string]
 * known=false when no finite limit was found but some level was unreadable,
 * so "unlimited" must not be claimed.
 */
function naab_cgroup_cpu_effective($base, $root, $version)
{
    $finite = null;
    $raw = null;
    $sawAny = false;
    $unknown = false;
    foreach (naab_cgroup_ancestors($base, $root) as $dir) {
        if ($version === 2) {
            $file = $dir . '/cpu.max';
            $content = naab_read_file($file, 128);
            if ($content === null) {
                if (naab_fs_is_dir($dir)) {
                    // On cgroup v2, the root directory never has cpu.max, and
                    // child directories omit it when parent subtree_control
                    // does not delegate the cpu controller.
                    if (naab_fs_is_file_tri($file) === false) {
                        if ($dir === $root) {
                            continue;
                        }
                        $subtree = naab_read_file(dirname($dir) . '/cgroup.subtree_control', 256);
                        if ($subtree !== null) {
                            $controllers = preg_split('/\s+/', trim($subtree));
                            if (!in_array('cpu', $controllers, true)) {
                                continue;
                            }
                        }
                    }
                    $unknown = true;
                }
                continue;
            }
            $sawAny = true;
            $parts = preg_split('/\s+/', trim($content));
            if (count($parts) >= 1 && strtolower($parts[0]) === 'max') {
                continue;
            }
            if (count($parts) >= 2 && is_numeric($parts[0]) && is_numeric($parts[1]) && (float) $parts[1] > 0 && (float) $parts[0] > 0) {
                $cores = (float) $parts[0] / (float) $parts[1];
                if ($finite === null || $cores < $finite) {
                    $finite = $cores;
                    $raw = trim($content);
                }
            } else {
                $unknown = true;
            }
        } else {
            $quota = naab_read_file($dir . '/cpu.cfs_quota_us', 64);
            $period = naab_read_file($dir . '/cpu.cfs_period_us', 64);
            if ($quota === null) {
                if (naab_fs_is_dir($dir)) {
                    $unknown = true;
                }
                continue;
            }
            $sawAny = true;
            if (trim($quota) === '-1') {
                continue;
            }
            if ($period !== null && is_numeric(trim($quota)) && is_numeric(trim($period)) && (float) trim($quota) > 0 && (float) trim($period) > 0) {
                $cores = (float) trim($quota) / (float) trim($period);
                if ($finite === null || $cores < $finite) {
                    $finite = $cores;
                    $raw = trim($quota) . ' / ' . trim($period);
                }
            } else {
                $unknown = true;
            }
        }
    }
    return [
        'cores' => $finite !== null ? round($finite, 4) : null,
        'unlimited' => $finite === null && $sawAny && !$unknown,
        // known/exact only when every level was readable: a finite limit
        // with an unreadable ancestor/other level is an upper bound (the
        // true limit may be lower), never an exact quota.
        'known' => $sawAny && !$unknown,
        'exact' => $sawAny && !$unknown,
        'upper_bound' => $finite !== null && $unknown,
        'raw' => $raw,
    ];
}

/** Effective memory limit (bytes, float-safe) over a cgroup chain. Same shape as CPU helper with 'limit'. */
function naab_cgroup_memory_effective($base, $root, $version)
{
    $finite = null;
    $sawAny = false;
    $unknown = false;
    foreach (naab_cgroup_ancestors($base, $root) as $dir) {
        if ($version === 2) {
            $file = $dir . '/memory.max';
            $content = naab_read_file($file, 64);
            if ($content === null) {
                if (naab_fs_is_dir($dir)) {
                    // On cgroup v2, the root directory never has memory.max,
                    // and child directories omit it when parent
                    // subtree_control does not delegate the memory controller.
                    if (naab_fs_is_file_tri($file) === false) {
                        if ($dir === $root) {
                            continue;
                        }
                        $subtree = naab_read_file(dirname($dir) . '/cgroup.subtree_control', 256);
                        if ($subtree !== null) {
                            $controllers = preg_split('/\s+/', trim($subtree));
                            if (!in_array('memory', $controllers, true)) {
                                continue;
                            }
                        }
                    }
                    $unknown = true;
                }
                continue;
            }
            $sawAny = true;
            $max = trim($content);
            if (strtolower($max) === 'max') {
                continue;
            }
            if (ctype_digit($max)) {
                $value = (float) $max;
                if ($finite === null || $value < $finite) {
                    $finite = $value;
                }
            } else {
                $unknown = true;
            }
        } else {
            $content = naab_read_file($dir . '/memory.limit_in_bytes', 64);
            if ($content === null) {
                if (naab_fs_is_dir($dir)) {
                    $unknown = true;
                }
                continue;
            }
            $sawAny = true;
            if (ctype_digit(trim($content))) {
                $value = (float) trim($content);
                if ($value > 0 && $value < 4611686018427387904.0) {
                    if ($finite === null || $value < $finite) {
                        $finite = $value;
                    }
                }
            } else {
                $unknown = true;
            }
        }
    }
    return [
        'limit' => $finite,
        'unlimited' => $finite === null && $sawAny && !$unknown,
        'known' => $sawAny && !$unknown,
        'exact' => $sawAny && !$unknown,
        'upper_bound' => $finite !== null && $unknown,
    ];
}

/** Tri-state: true when a cgroup-v2 hierarchy is mounted/present, false
 *  when provably absent, null when the predicate is unobservable. */
function naab_cgroup_v2_present()
{
    $unknown = false;
    foreach (['cgroup.controllers', 'cpu.max', 'memory.max'] as $name) {
        $r = naab_fs_is_file_tri('/sys/fs/cgroup/' . $name);
        if ($r === true) {
            return true;
        }
        if ($r === null) {
            $unknown = true;
        }
    }
    return $unknown ? null : false;
}

function naab_collect_os()
{
    $os = [
        'family'      => defined('PHP_OS_FAMILY') ? PHP_OS_FAMILY : PHP_OS,
        'name'        => null,
        'distro'      => null,
        'version'     => null,
        'kernel_name' => null,
        'kernel_release' => null,
        'kernel_version' => null,
        'architecture' => null,
        'hostname'    => null,
        'uptime'      => null,
        'boot_time'   => null,
        'container'   => naab_detect_container(),
        'virtualization' => null,
        'virt_evidence' => [],
        'source'      => [],
        'os_release'  => [],
        'wsl'         => false,
    ];

    $os['os_release'] = naab_parse_os_release();
    if ($os['os_release']) {
        $os['source'][] = '/etc/os-release';
        if (isset($os['os_release']['PRETTY_NAME'])) {
            $os['name'] = $os['os_release']['PRETTY_NAME'];
        } elseif (isset($os['os_release']['NAME'])) {
            $os['name'] = $os['os_release']['NAME'];
        }
        if (isset($os['os_release']['ID'])) {
            $os['distro'] = $os['os_release']['ID'];
        }
        if (isset($os['os_release']['VERSION_ID'])) {
            $os['version'] = $os['os_release']['VERSION_ID'];
        } elseif (isset($os['os_release']['VERSION'])) {
            $os['version'] = $os['os_release']['VERSION'];
        }
    }

    if (function_exists('php_uname')) {
        $os['kernel_name']    = naab_safe_version(@php_uname('s'));
        $os['kernel_release'] = naab_safe_version(@php_uname('r'));
        $os['kernel_version'] = naab_truncate(@php_uname('v'), 200);
        $os['architecture']   = naab_safe_version(@php_uname('m'));
        $os['hostname']       = naab_safe_version(@php_uname('n'));
        $os['source'][] = 'php_uname()';
    }

    if ($os['name'] === null) {
        if (defined('PHP_OS_FAMILY') && PHP_OS_FAMILY === 'Windows') {
            $os['name'] = 'Windows';
        } else {
            $os['name'] = $os['kernel_name'];
        }
    }

    if ($os['hostname'] === null && function_exists('gethostname')) {
        $os['hostname'] = naab_safe_version(@gethostname());
    }

    $wsl = naab_getenv('WSL_DISTRO_NAME');
    if (is_string($wsl) && $wsl !== '') {
        $os['wsl'] = true;
        $os['source'][] = 'WSL_DISTRO_NAME';
    }

    $uptimeRaw = naab_read_file('/proc/uptime', 256);
    if ($uptimeRaw !== null) {
        $parts = preg_split('/\s+/', trim($uptimeRaw));
        if (isset($parts[0]) && is_numeric($parts[0])) {
            $os['uptime'] = (int) floor((float) $parts[0]);
            $os['boot_time'] = time() - $os['uptime'];
            $os['source'][] = '/proc/uptime';
        }
    }

    // Virtualization indicators (never a single-source definitive claim).
    $cpuInfo = naab_cpuinfo_raw();
    $os['virt_unknown'] = !function_exists('is_readable') || !function_exists('file_get_contents') || !function_exists('is_file');
    if ($cpuInfo !== null && preg_match('/^flags\s*:.*\bhypervisor\b/mi', $cpuInfo)) {
        $os['virt_evidence'][] = 'cpuinfo_hypervisor_flag';
    }
    // Bare-metal x86 exposes DMI too, so readability alone is not evidence
    // of virtualization; only known VM platform names are.
    $dmiProduct = naab_dmi_value(naab_read_file('/sys/class/dmi/id/product_name', 512));
    $dmiVendor  = naab_dmi_value(naab_read_file('/sys/class/dmi/id/sys_vendor', 512));
    if ($dmiProduct !== null) {
        $os['dmi_product'] = $dmiProduct;
        if (naab_dmi_is_vm_text($dmiProduct)) {
            $os['virt_evidence'][] = 'dmi_product_name';
        }
    }
    if ($dmiVendor !== null) {
        $os['dmi_vendor'] = $dmiVendor;
        if (naab_dmi_is_vm_text($dmiVendor)) {
            $os['virt_evidence'][] = 'dmi_sys_vendor';
        }
    }
    if ($os['virt_evidence']) {
        $os['virtualization'] = 'virtualized_or_vm_indicators';
    }

    return $os;
}

/* ---------------------------------------------------------------------------
 * Hardware: CPU, limits, GPU/board
 * -------------------------------------------------------------------------*/

function naab_collect_hardware()
{
    $h = [
        'cpu_vendor'      => null,
        'cpu_model'       => null,
        'cpu_source'      => null,
        'cpu_arch'        => null,
        'cpu_mhz'         => null,
        'cpu_mhz_max'     => null,
        'physical_cores'  => null,
        'logical_cores'   => null,
        'sockets'         => null,
        'flags'           => [],
        'flags_total'     => 0,
        'flags_available' => false,
        'load'            => null,
        'quota_cores'     => null,
        'quota_unlimited' => false,
        'quota_upper_bound' => false,
        'quota_raw'       => null,
        'host_cpu_visible'=> null,
        'hypervisor'      => null,
        'container'       => null,
        'gpu'             => null,
        'gpu_vendor'      => null,
        'board_vendor'    => null,
        'board_name'      => null,
        'bios_version'    => null,
        'source'          => [],
        'notes'           => [],
    ];

    $cpuInfo = naab_cpuinfo_raw();
    if ($cpuInfo !== null) {
        $h['source'][] = '/proc/cpuinfo';
        $h['cpu_source'] = '/proc/cpuinfo';
        $processors = preg_split('/\r?\n\r?\n/', trim($cpuInfo));
        $physical = [];
        $sawCoreId = false;
        $logical = 0;
        $vendor = null;
        $model = null;
        $mhzMax = null;
        $flags = [];
        foreach ($processors as $block) {
            if (trim($block) === '') {
                continue;
            }
            $fields = [];
            foreach (preg_split('/\r?\n/', $block) as $line) {
                if (strpos($line, ':') === false) {
                    continue;
                }
                list($k, $v) = explode(':', $line, 2);
                $fields[strtolower(trim($k))] = trim($v);
            }
            if (!isset($fields['processor']) && !isset($fields['model name']) && !isset($fields['hardware'])) {
                continue;
            }
            $logical++;
            if ($vendor === null) {
                if (isset($fields['vendor_id'])) {
                    $vendor = $fields['vendor_id'];
                } elseif (isset($fields['cpu implementer'])) {
                    $impl = strtolower(trim($fields['cpu implementer']));
                    $implNames = ['0x41' => 'ARM', '0x42' => 'Broadcom', '0x43' => 'Cavium', '0x48' => 'HiSilicon', '0x50' => 'Apple', '0x51' => 'Qualcomm', '0x56' => 'Marvell', '0x61' => 'Intel'];
                    $vendor = isset($implNames[$impl]) ? $implNames[$impl] : 'ARM ' . $fields['cpu implementer'];
                } elseif (isset($fields['vendor'])) {
                    $vendor = $fields['vendor'];
                }
            }
            if ($model === null) {
                if (isset($fields['model name'])) {
                    $model = naab_safe_text($fields['model name']);
                } elseif (isset($fields['hardware'])) {
                    $model = naab_safe_text($fields['hardware']);
                } elseif (isset($fields['cpu model'])) {
                    $model = naab_safe_text($fields['cpu model']);
                }
            }
            if (isset($fields['cpu mhz']) && is_numeric($fields['cpu mhz'])) {
                $mhz = (float) $fields['cpu mhz'];
                if ($mhzMax === null || $mhz > $mhzMax) {
                    $mhzMax = $mhz;
                }
            }
            if (!$flags) {
                foreach (['flags', 'features'] as $flagKey) {
                    if (isset($fields[$flagKey]) && $fields[$flagKey] !== '') {
                        $flags = preg_split('/\s+/', $fields[$flagKey]);
                        break;
                    }
                }
            }
            if (isset($fields['core id'])) {
                $sawCoreId = true;
            }
            $socket = isset($fields['physical id']) ? $fields['physical id'] : '0';
            $core   = isset($fields['core id']) ? $fields['core id'] : (isset($fields['processor']) ? $fields['processor'] : (string) $logical);
            $physical[$socket . ':' . $core] = true;
        }
        $h['logical_cores'] = $logical > 0 ? $logical : null;
        // Without any "core id" topology evidence the processor fallback
        // above would report physical == logical (counting SMT siblings as
        // physical cores). That is a guess, so report unknown instead.
        $h['physical_cores'] = $sawCoreId && $physical ? count($physical) : null;
        // The bounded read may have truncated a many-core cpuinfo; get the
        // exact logical count by streaming and drop the partial physical
        // count rather than presenting an undercount as complete.
        $streamedLogical = naab_count_cpuinfo_processors();
        if ($streamedLogical !== null && ($h['logical_cores'] === null || $streamedLogical !== $h['logical_cores'])) {
            if ($h['logical_cores'] !== null && $streamedLogical > $h['logical_cores']) {
                // The bounded read truncated cpuinfo: partial samples (core
                // topology and the sampled max frequency) must not pose as
                // complete values.
                $h['physical_cores'] = null;
                $mhzMax = null;
            }
            $h['logical_cores'] = $streamedLogical;
        }
        $h['cpu_vendor'] = $vendor !== null ? naab_safe_text($vendor, 80) : null;
        $h['cpu_model']  = $model !== null ? naab_safe_text($model, 200) : null;
        if ($h['cpu_model'] === null) {
            // ARM64 boards usually expose the machine model only via the
            // device tree (NUL-terminated string), not in cpuinfo.
            $dtModel = naab_read_file('/sys/firmware/devicetree/base/model', 256);
            if ($dtModel !== null) {
                $dtModel = trim(rtrim($dtModel, "\x00"));
                if ($dtModel !== '') {
                    $h['cpu_model'] = naab_safe_text($dtModel, 200);
                    $h['source'][] = '/sys/firmware/devicetree/base/model';
                }
            }
        }
        if ($mhzMax !== null) {
            $h['cpu_mhz_max'] = round($mhzMax);
        }
        $h['flags_total'] = count($flags);
        $h['flags'] = array_slice($flags, 0, 120);
        $h['flags_available'] = (bool) $flags;
    }

    $h['cpu_arch'] = function_exists('php_uname') ? naab_safe_version(@php_uname('m')) : null;

    if (DIRECTORY_SEPARATOR === '\\') {
        $identifier = naab_getenv('PROCESSOR_IDENTIFIER');
        if (is_string($identifier) && $identifier !== '') {
            $h['cpu_model'] = naab_safe_text($identifier);
            $h['cpu_source'] = 'PROCESSOR_IDENTIFIER';
            $h['source'][] = 'PROCESSOR_IDENTIFIER';
        }
        $arch = naab_getenv('PROCESSOR_ARCHITECTURE');
        if (is_string($arch) && $arch !== '') {
            $h['cpu_arch'] = naab_safe_text($arch, 60);
        }
    }

    if ($h['logical_cores'] === null) {
        $n = naab_getenv('NUMBER_OF_PROCESSORS');
        if (is_string($n) && ctype_digit($n)) {
            $h['logical_cores'] = (int) $n;
            $h['source'][] = 'NUMBER_OF_PROCESSORS';
        }
    }

    if (function_exists('sys_getloadavg')) {
        $load = @sys_getloadavg();
        if (is_array($load) && count($load) === 3) {
            $h['load'] = array_map(function ($v) { return round((float) $v, 2); }, $load);
        }
    }

    // Container CPU quota: effective limit is the minimum over the whole
    // ancestor chain and over both hierarchies on hybrid mounts. A leaf
    // "max" under a limited parent is limited; an unreadable ancestor makes
    // "unlimited" unclaimable (Unknown instead).
    $cgV2Base = naab_cgroup_v2_base();
    // A hierarchy that is not mounted is known-absent, not unknown: on a
    // v1-only host the missing v2 files must not veto a v1 unlimited, and
    // vice versa.
    $cpuV2Present = naab_cgroup_v2_present();
    $cpuV2 = $cpuV2Present === true
        ? naab_cgroup_cpu_effective($cgV2Base, '/sys/fs/cgroup', 2)
        : ['cores' => null, 'unlimited' => false, 'known' => $cpuV2Present === false, 'exact' => $cpuV2Present === false, 'upper_bound' => false, 'raw' => null];
    $cgCpuBase = naab_cgroup_v1_base('cpu');
    // v1 root = /sys/fs/cgroup/<controller-or-combined>
    $cpuV1Parts = explode('/', trim($cgCpuBase, '/'));
    $cpuV1Root = '/' . implode('/', array_slice($cpuV1Parts, 0, 4));
    $cpuV1Present = naab_fs_is_dir_tri($cgCpuBase);
    $cpuV1 = $cpuV1Present === true
        ? naab_cgroup_cpu_effective($cgCpuBase, $cgCpuBase === $cpuV1Root || strpos($cgCpuBase . '/', $cpuV1Root . '/') === 0 ? $cpuV1Root : $cgCpuBase, 1)
        : ['cores' => null, 'unlimited' => false, 'known' => $cpuV1Present === false, 'exact' => $cpuV1Present === false, 'upper_bound' => false, 'raw' => null];
    $finiteQuotas = [];
    if ($cpuV2['cores'] !== null) {
        $finiteQuotas[] = $cpuV2['cores'];
    }
    if ($cpuV1['cores'] !== null) {
        $finiteQuotas[] = $cpuV1['cores'];
    }
    if ($finiteQuotas !== []) {
        $h['quota_cores'] = min($finiteQuotas);
        $h['quota_raw'] = $cpuV2['cores'] !== null && $cpuV2['cores'] <= $h['quota_cores'] ? $cpuV2['raw'] : $cpuV1['raw'];
        // Upper bound when any present hierarchy had an unreadable level
        // or an unobserved hierarchy could hide a lower limit.
        $h['quota_upper_bound'] = !empty($cpuV2['upper_bound']) || !empty($cpuV1['upper_bound'])
            || ($cpuV2['cores'] === null && empty($cpuV2['known']))
            || ($cpuV1['cores'] === null && empty($cpuV1['known']));
        $h['source'][] = 'cgroup cpu quota (effective, incl. ancestors)';
    } elseif ($cpuV2['unlimited'] || $cpuV1['unlimited']) {
        // Unlimited only when at least one hierarchy is fully known-unlimited
        // and neither hierarchy has an unreadable level hiding a limit.
        $otherUnknown = ($cpuV2['unlimited'] && !$cpuV1['known'])
            || ($cpuV1['unlimited'] && !$cpuV2['known']);
        if (!$otherUnknown) {
            $h['quota_unlimited'] = true;
            $h['source'][] = 'cgroup cpu quota (effective, incl. ancestors)';
        }
    }

    $h['container'] = naab_detect_container();

    // GPU / motherboard / BIOS: only reliable, non-invasive sources.
    // Several DRM cards may exist; use the first with a readable vendor ID.
    $gpuVendorFile = null;
    $gpuDeviceFile = null;
    foreach (['card0', 'card1', 'card2'] as $card) {
        $gpuVendorFile = naab_read_file('/sys/class/drm/' . $card . '/device/vendor', 64);
        if ($gpuVendorFile !== null) {
            $gpuDeviceFile = naab_read_file('/sys/class/drm/' . $card . '/device/device', 64);
            break;
        }
    }
    if ($gpuVendorFile !== null) {
        $h['gpu_vendor'] = naab_safe_version(trim($gpuVendorFile));
        $h['source'][] = '/sys/class/drm';
        $gpuDevice = $gpuDeviceFile !== null ? naab_safe_version(trim($gpuDeviceFile)) : null;
        // A bare PCI hex ID (0x....) is not a model name, and neither is the
        // vendor hex ID from the vendor file: leave the model unknown rather
        // than labelling a hex ID as the GPU model.
        if ($gpuDevice !== null && !preg_match('/^0x[0-9a-f]+$/i', $gpuDevice)) {
            $h['gpu'] = naab_t('ui.pci_device') . ' ' . $gpuDevice;
        }
    }

    $h['board_vendor'] = naab_dmi_value(naab_read_file('/sys/class/dmi/id/board_vendor', 256));
    $h['board_name'] = naab_dmi_value(naab_read_file('/sys/class/dmi/id/board_name', 256));
    $h['bios_version'] = naab_dmi_value(naab_read_file('/sys/class/dmi/id/bios_version', 256));

    return $h;
}

/* ---------------------------------------------------------------------------
 * Memory: host (if visible), cgroup, PHP
 * -------------------------------------------------------------------------*/

function naab_collect_memory()
{
    $m = [
        'total'          => null,
        'free'           => null,
        'available'      => null,
        'buffers'        => null,
        'cached'         => null,
        'used'           => null,
        'usage_percent'  => null,
        'swap_total'     => null,
        'swap_free'      => null,
        'swap_used'      => null,
        'source'         => [],
        'host_visible'   => false,
        'container_type' => null,
        'cgroup_limit'   => null,
        'cgroup_limit_unlimited' => false,
        'cgroup_limit_upper_bound' => false,
        'cgroup_current' => null,
        'cgroup_current_source' => null,
        'cgroup_source'  => null,
        'cgroup_swap'    => null,
        'php_usage'      => function_exists('memory_get_usage') ? memory_get_usage(true) : null,
        'php_peak'       => function_exists('memory_get_peak_usage') ? memory_get_peak_usage(true) : null,
        'php_limit'      => naab_parse_bytes(naab_safe_ini_get('memory_limit')),
        'php_limit_raw'  => ($v = naab_safe_ini_get('memory_limit')) !== false ? $v : null,
        'notes'          => [],
    ];

    $memInfo = naab_read_file('/proc/meminfo', 65536);
    if ($memInfo !== null) {
        $values = [];
        foreach (preg_split('/\r?\n/', $memInfo) as $line) {
            if (preg_match('/^([A-Za-z0-9_()]+):\s+(\d+)\s*kB/i', trim($line), $mm)) {
                $bytes = (float) $mm[2] * 1024;
                // Float beyond PHP_INT_MAX (32-bit builds) instead of
                // clamping, which fabricated used=0 / 0% on large hosts.
                $values[$mm[1]] = $bytes > (float) PHP_INT_MAX ? $bytes : (int) $bytes;
            }
        }
        if (isset($values['MemTotal'])) {
            $m['total'] = $values['MemTotal'];
            $m['free'] = isset($values['MemFree']) ? $values['MemFree'] : null;
            $m['available'] = isset($values['MemAvailable']) ? $values['MemAvailable'] : null;
            $m['buffers'] = isset($values['Buffers']) ? $values['Buffers'] : null;
            $m['cached']  = isset($values['Cached']) ? $values['Cached'] : null;
            $m['swap_total'] = isset($values['SwapTotal']) ? $values['SwapTotal'] : null;
            $m['swap_free']  = isset($values['SwapFree']) ? $values['SwapFree'] : null;
            if ($m['swap_total'] !== null && $m['swap_free'] !== null) {
                $m['swap_used'] = max(0, $m['swap_total'] - $m['swap_free']);
            }
            if ($m['available'] !== null) {
                $m['used'] = max(0, $m['total'] - $m['available']);
            } elseif ($m['free'] !== null) {
                $m['used'] = max(0, $m['total'] - $m['free'] - (int) $m['buffers'] - (int) $m['cached']);
            }
            if ($m['used'] !== null && $m['total'] > 0) {
                $m['usage_percent'] = round(($m['used'] / $m['total']) * 100, 1);
            }
            $m['source'][] = '/proc/meminfo';
            $m['host_visible'] = true;
        }
    }

    // Effective cgroup memory limit: minimum over ancestors and over both
    // hierarchies on hybrid mounts. Current usage is the leaf counter.
    // Source names are generic: full cgroup paths can embed pod/container
    // identifiers that must not leak when path display is masked.
    $cgV2Base = naab_cgroup_v2_base();
    $memV2Present = naab_cgroup_v2_present();
    $memV2 = $memV2Present === true
        ? naab_cgroup_memory_effective($cgV2Base, '/sys/fs/cgroup', 2)
        : ['limit' => null, 'unlimited' => false, 'known' => $memV2Present === false, 'exact' => $memV2Present === false, 'upper_bound' => false];
    $v2cur = naab_read_file($cgV2Base . '/memory.current', 64);
    $cgMemBase = naab_cgroup_v1_base('memory');
    $memV1Parts = explode('/', trim($cgMemBase, '/'));
    $memV1Root = '/' . implode('/', array_slice($memV1Parts, 0, 4));
    $memV1Present = naab_fs_is_dir_tri($cgMemBase);
    $memV1 = $memV1Present === true
        ? naab_cgroup_memory_effective($cgMemBase, $memV1Root, 1)
        : ['limit' => null, 'unlimited' => false, 'known' => $memV1Present === false, 'exact' => $memV1Present === false, 'upper_bound' => false];
    $finiteLimits = [];
    if ($memV2['limit'] !== null) {
        $finiteLimits[] = $memV2['limit'];
    }
    if ($memV1['limit'] !== null) {
        $finiteLimits[] = $memV1['limit'];
    }
    if ($finiteLimits !== []) {
        $effective = min($finiteLimits);
        // Keep int when safely representable; float beyond PHP_INT_MAX
        // (32-bit builds) instead of saturating to a wrong value.
        $m['cgroup_limit'] = $effective <= (float) PHP_INT_MAX ? (int) $effective : $effective;
        $m['cgroup_limit_upper_bound'] = !empty($memV2['upper_bound']) || !empty($memV1['upper_bound'])
            || ($memV2['limit'] === null && empty($memV2['known']))
            || ($memV1['limit'] === null && empty($memV1['known']));
        $m['cgroup_source'] = 'cgroup memory limit (effective, incl. ancestors)';
        $m['container_type'] = $memV2['limit'] !== null ? 'cgroup_v2' : 'cgroup_v1';
    } elseif ($memV2['unlimited'] || $memV1['unlimited']) {
        $otherUnknown = ($memV2['unlimited'] && !$memV1['known'])
            || ($memV1['unlimited'] && !$memV2['known']);
        if (!$otherUnknown) {
            $m['cgroup_limit_unlimited'] = true;
            $m['cgroup_source'] = 'cgroup memory limit (effective, incl. ancestors)';
            $m['container_type'] = $memV2['unlimited'] ? 'cgroup_v2' : 'cgroup_v1';
        }
    }
    if ($v2cur !== null && ctype_digit(trim($v2cur))) {
        $curFloat = (float) trim($v2cur);
        $m['cgroup_current'] = $curFloat <= (float) PHP_INT_MAX ? (int) $curFloat : $curFloat;
        $m['cgroup_current_source'] = 'cgroup v2 memory.current';
        if ($m['container_type'] === null) {
            $m['container_type'] = 'cgroup_v2';
        }
    } else {
        $v1cur = naab_read_file($cgMemBase . '/memory.usage_in_bytes', 64);
        if ($v1cur !== null && ctype_digit(trim($v1cur))) {
            $curFloat = (float) trim($v1cur);
            $m['cgroup_current'] = $curFloat <= (float) PHP_INT_MAX ? (int) $curFloat : $curFloat;
            $m['cgroup_current_source'] = 'cgroup v1 memory.usage_in_bytes';
            if ($m['container_type'] === null) {
                $m['container_type'] = 'cgroup_v1';
            }
        }
    }

    if ($m['cgroup_limit'] !== null && $m['cgroup_current'] === null && $m['used'] !== null) {
        // Usage unknown inside limit: do not derive host RAM from the limit.
        $m['notes'][] = 'cgroup_limit_without_usage';
    }

    return $m;
}

/* ---------------------------------------------------------------------------
 * Storage
 * -------------------------------------------------------------------------*/

function naab_collect_storage()
{
    $paths = [];

    $add = function ($key, $path, $kind) use (&$paths) {
        if (!is_string($path) || $path === '') {
            return;
        }
        // No ';' splitting here: that syntax belongs only to
        // session.save_path, which naab_session_save_path() already
        // resolves. A generic path containing ';' must stay intact.
        $real = naab_fs_realpath($path);
        $resolved = $real !== false ? $real : $path;
        $spacePath = ($kind === 'file' || naab_fs_is_file($resolved)) ? dirname($resolved) : $resolved;
        $mount = naab_mount_info($resolved);
        $totalSpace = function_exists('disk_total_space') ? @disk_total_space($spacePath) : false;
        $freeSpace  = function_exists('disk_free_space') ? @disk_free_space($spacePath) : false;
        $paths[] = [
            'key'      => $key,
            'path'     => $path,
            'real'     => $real !== false ? $real : $path,
            'kind'     => $kind,
            'total'    => $totalSpace === false ? null : $totalSpace,
            'free'     => $freeSpace === false ? null : $freeSpace,
            'readable' => naab_fs_is_readable_tri($path),
            'writable' => naab_fs_is_writable_tri($path),
            'exists'   => naab_fs_file_exists_tri($path),
            'mount'    => $mount['mount'],
            'device'   => $mount['device'],
            'fs'       => $mount['fs'],
        ];
    };

    $appDir = __DIR__;
    $script = isset($_SERVER['SCRIPT_FILENAME']) ? $_SERVER['SCRIPT_FILENAME'] : '';
    $docRoot = isset($_SERVER['DOCUMENT_ROOT']) ? $_SERVER['DOCUMENT_ROOT'] : '';
    $uploadTmp = naab_safe_ini_get('upload_tmp_dir');
    $sessionPath = naab_session_save_path();

    $add('app_dir', $appDir, 'dir');
    $add('script', $script, 'file');
    $add('doc_root', $docRoot, 'dir');
    $add('sys_temp', function_exists('sys_get_temp_dir') ? sys_get_temp_dir() : '', 'dir');
    $add('upload_tmp', is_string($uploadTmp) && $uploadTmp !== '' ? $uploadTmp : null, 'dir');
    $add('session_path', $sessionPath, 'dir');

    $seen = [];
    foreach ($paths as &$p) {
        if ($p['total'] !== null && $p['free'] !== null) {
            $p['used'] = max(0, $p['total'] - $p['free']);
            $p['percent'] = $p['total'] > 0 ? round(($p['used'] / $p['total']) * 100, 1) : null;
        } else {
            $p['used'] = null;
            $p['percent'] = null;
        }
        // Paths on the same mount share one capacity value; compare the mount
        // point and device, not only the resolved path.
        $fsKey = $p['mount'] !== null ? $p['mount'] . '|' . (string) $p['device'] : 'path|' . $p['real'];
        $p['same_filesystem_as'] = isset($seen[$fsKey]) ? $seen[$fsKey] : null;
        $p['note'] = isset($seen[$fsKey]) ? 'same_filesystem' : null;
        if (!isset($seen[$fsKey])) {
            $seen[$fsKey] = $p['key'];
        }
    }
    unset($p);

    return ['paths' => $paths];
}

/* ---------------------------------------------------------------------------
 * Network (no scanning, no external requests)
 * -------------------------------------------------------------------------*/

function naab_collect_network()
{
    $httpsContext = naab_https_context();
    // HTTP_HOST is client-supplied: only a syntactically valid host[:port]
    // (or bracketed IPv6 literal) is reflected into the report.
    $rawHost = naab_server('HTTP_HOST');
    $requestHost = null;
    if (is_string($rawHost) && preg_match('/^(?:[A-Za-z0-9._\-]+|\[[0-9A-Fa-f:]+\])(?::(\d{1,5}))?$/', trim($rawHost), $hostMatch)) {
        // A syntactically numeric but out-of-range port is not a valid host.
        if (!isset($hostMatch[1]) || $hostMatch[1] === '' || ((int) $hostMatch[1] >= 1 && (int) $hostMatch[1] <= 65535)) {
            $requestHost = naab_safe_text(trim($rawHost), 253);
        }
    }
    $n = [
        'server_addr'   => naab_safe_text(naab_server('SERVER_ADDR'), 60),
        'server_name'   => naab_safe_text(naab_server('SERVER_NAME')),
        'request_host'  => $requestHost,
        'server_port'   => naab_safe_text(naab_server('SERVER_PORT'), 16),
        'protocol'      => naab_safe_text(naab_server('SERVER_PROTOCOL'), 30),
        'scheme'        => null,
        'https'         => !empty($httpsContext['https']),
        'https_source'  => $httpsContext['source'],
        'hostname'      => null,
        'interfaces'    => [],
        'interface_source' => null,
        'dns'           => [],
        'client_ip'     => naab_client_ip(),
        'curl'          => null,
        'openssl'       => defined('OPENSSL_VERSION_TEXT') ? naab_safe_version(OPENSSL_VERSION_TEXT) : null,
        'sockets'       => naab_extension_loaded_tri('sockets'),
        'ipv4'          => null,
        'ipv6'          => null,
        'ipv4_interface' => null,
        'ipv6_interface' => null,
        'source'        => [],
    ];

    // Scheme must agree with the HTTPS verdict: when forwarded headers were
    // present but ignored as untrusted, REQUEST_SCHEME may still claim
    // https, so report the scheme as unknown instead of contradicting it.
    if ($n['https']) {
        $n['scheme'] = 'https';
    } elseif ($n['https_source'] !== 'untrusted_forwarded_ignored') {
        $requestScheme = isset($_SERVER['REQUEST_SCHEME']) && is_string($_SERVER['REQUEST_SCHEME'])
            ? strtolower(trim($_SERVER['REQUEST_SCHEME'])) : '';
        // Scheme must agree with the HTTPS verdict: REQUEST_SCHEME=https
        // with https=No is contradictory evidence, reported unknown.
        // No evidence of a scheme must stay unknown, not fabricated "http".
        $n['scheme'] = $requestScheme === 'http' ? 'http' : null;
    }

    if (function_exists('gethostname')) {
        $n['hostname'] = naab_safe_version(@gethostname());
    }
    if ($n['hostname'] === null && function_exists('php_uname')) {
        $n['hostname'] = naab_safe_version(@php_uname('n'));
    }

    if (!empty($n['server_addr']) && naab_valid_ip($n['server_addr'])) {
        $mapped = naab_unmap_ipv4($n['server_addr']);
        if ($mapped !== null) {
            $n['ipv4'] = $mapped;
        } elseif (strpos($n['server_addr'], ':') !== false) {
            $n['ipv6'] = $n['server_addr'];
        } else {
            $n['ipv4'] = $n['server_addr'];
        }
    }

    if (function_exists('curl_version')) {
        $cv = @curl_version();
        if (is_array($cv)) {
            $n['curl'] = [
                'version' => isset($cv['version']) ? naab_safe_version($cv['version']) : null,
                'ssl'     => isset($cv['ssl_version']) ? naab_safe_version($cv['ssl_version']) : null,
                'protocols' => isset($cv['protocols']) && is_array($cv['protocols']) ? count($cv['protocols']) : null,
            ];
        }
    }

    // Interface names and addresses. net_get_interfaces() is the portable, read-only
    // source; sysfs supplies names/state when it is unavailable.
    $interfaceMap = [];
    $n['interfaces_total'] = null;
    if (function_exists('net_get_interfaces')) {
        $raw = @net_get_interfaces();
        if (is_array($raw)) {
            $n['interfaces_total'] = count($raw);
            $n['interface_source'] = 'net_get_interfaces()';
            $n['source'][] = 'net_get_interfaces()';
            foreach ($raw as $name => $entry) {
                $rawName = naab_safe_text((string) $name, 80);
                if ($rawName === null) {
                    continue;
                }
                $descName = isset($entry['description']) && is_string($entry['description']) ? naab_safe_text($entry['description'], 80) : null;
                $isGuid = (bool) preg_match('/^\{[0-9A-Fa-f-]{20,}\}$/', $rawName);
                $displayName = ($isGuid && $descName !== null) ? $descName : $rawName;
                $addresses = [];
                $hasLoopAddr = false;
                if (isset($entry['unicast']) && is_array($entry['unicast'])) {
                    foreach ($entry['unicast'] as $unicast) {
                        if (!isset($unicast['address']) || !naab_valid_ip($unicast['address'])) {
                            continue;
                        }
                        $address = $unicast['address'];
                        if ($address === '127.0.0.1' || $address === '::1') {
                            $hasLoopAddr = true;
                        }
                        if (isset($unicast['prefix']) && is_numeric($unicast['prefix'])) {
                            $address .= '/' . (int) $unicast['prefix'];
                        }
                        $addresses[] = $address;
                    }
                }
                // MAC addresses are persistent hardware identifiers and are
                // deliberately not collected or exported (the documented
                // interface data is names, addresses, state and MTU only).
                $mac = null;
                // Windows reports 4294967295 (2^32-1) for loopback MTU; any
                // value >= 2^31 is a sentinel, not a real interface MTU.
                $mtu = isset($entry['mtu']) && is_numeric($entry['mtu']) && (int) $entry['mtu'] > 0 && (int) $entry['mtu'] < 2147483648
                    ? (int) $entry['mtu'] : null;
                $isLoopback = $rawName === 'lo'
                    || stripos($rawName, 'loopback') !== false
                    || ($descName !== null && stripos($descName, 'loopback') !== false)
                    || $hasLoopAddr;
                $interfaceMap[$rawName] = [
                    'id'        => $rawName,
                    'name'      => $displayName,
                    'state'     => isset($entry['up']) ? (!empty($entry['up']) ? 'up' : 'down') : null,
                    'addresses' => $addresses,
                    'mac'       => $mac,
                    'mtu'       => $mtu,
                    'loopback'  => $isLoopback,
                ];
                if (count($interfaceMap) >= 20) {
                    break;
                }
            }
        }
    }
    $ifacesAll = naab_list_dir('/sys/class/net', 500);
    if ($ifacesAll !== null && $n['interfaces_total'] === null) {
        $validIfaces = 0;
        foreach ($ifacesAll as $ifaceName) {
            if (preg_match('/^[A-Za-z0-9_.:@-]{1,32}$/', $ifaceName)) {
                $validIfaces++;
            }
        }
        $n['interfaces_total'] = $validIfaces;
    }
    $ifaces = $ifacesAll !== null ? array_slice($ifacesAll, 0, 20) : null;
    if ($ifaces !== null) {
        if ($n['interface_source'] === null) {
            $n['interface_source'] = '/sys/class/net';
            $n['source'][] = '/sys/class/net';
        }
        foreach ($ifaces as $iface) {
            if (!preg_match('/^[A-Za-z0-9_.:@-]{1,32}$/', $iface)) {
                continue;
            }
            $state = naab_read_file('/sys/class/net/' . $iface . '/operstate', 64);
            $mtu = naab_read_file('/sys/class/net/' . $iface . '/mtu', 32);
            if (!isset($interfaceMap[$iface])) {
                $interfaceMap[$iface] = [
                    'id'        => $iface,
                    'name'      => $iface,
                    'state'     => $state !== null ? naab_safe_text(trim($state), 20) : null,
                    'addresses' => [],
                    'mac'       => null,
                    'mtu'       => null,
                    'loopback'  => $iface === 'lo',
                ];
            }
            if ($interfaceMap[$iface]['state'] === null && $state !== null) {
                $interfaceMap[$iface]['state'] = naab_safe_text(trim($state), 20);
            }
            if ($interfaceMap[$iface]['mtu'] === null && $mtu !== null && ctype_digit(trim($mtu))) {
                $mtuValue = (int) trim($mtu);
                if ($mtuValue > 0 && $mtuValue < 2147483648) {
                    $interfaceMap[$iface]['mtu'] = $mtuValue;
                }
            }
        }
    }
    ksort($interfaceMap);
    $n['interfaces'] = array_values($interfaceMap);
    if ($n['interfaces_total'] !== null && $n['interfaces_total'] < count($n['interfaces'])) {
        $n['interfaces_total'] = count($n['interfaces']);
    }

    // Derive a visible IPv4/IPv6 address from the interface list only when the
    // web server did not provide SERVER_ADDR. Link-local and loopback
    // addresses are never presented as the server address; global addresses
    // win over private/ULA ones, and the chosen interface is recorded.
    if ($n['ipv4'] === null || $n['ipv6'] === null) {
        $scopeOf = function ($ip) {
            // Classify the embedded IPv4 of a mapped address by IPv4 rules
            // (::ffff:127.0.0.1 is loopback, not "global" by its zero prefix).
            $mappedEarly = naab_unmap_ipv4($ip);
            if ($mappedEarly !== null) {
                $ip = $mappedEarly;
            }
            $bin = naab_ip_bin($ip);
            if ($bin === false) {
                return 'invalid';
            }
            if (strlen($bin) === 4) {
                $b0 = ord($bin[0]);
                $b1 = ord($bin[1]);
                $b2 = ord($bin[2]);
                if ($b0 === 127) {
                    return 'loopback';
                }
                if ($b0 === 169 && $b1 === 254) {
                    return 'link_local';
                }
                if ($b0 === 10 || ($b0 === 172 && $b1 >= 16 && $b1 <= 31) || ($b0 === 192 && $b1 === 168)) {
                    return 'private';
                }
                if ($b0 === 100 && ($b1 & 0xc0) === 0x40) {
                    return 'shared'; // CGNAT 100.64.0.0/10: not globally routable
                }
                if ($b0 === 0 || $b0 >= 224
                    || ($b0 === 192 && $b1 === 0 && $b2 === 2)
                    || ($b0 === 198 && $b1 === 51 && $b2 === 100)
                    || ($b0 === 203 && $b1 === 0 && $b2 === 113)) {
                    return 'reserved'; // 0/8, documentation ranges, multicast/reserved 224/4
                }
                return 'global';
            }
            if ($bin === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01") {
                return 'loopback';
            }
            if ($bin === str_repeat("\x00", 16)) {
                return 'reserved'; // :: unspecified
            }
            $first = ord($bin[0]);
            $second = ord($bin[1]);
            if ($first === 0xfe && ($second & 0xc0) === 0x80) {
                return 'link_local';
            }
            if (($first & 0xfe) === 0xfc) {
                return 'private';
            }
            if (($first & 0xff) === 0xff) {
                return 'reserved'; // multicast ff00::/8
            }
            if ($first === 0x20 && $second === 0x01 && ord($bin[2]) === 0x0d && ord($bin[3]) === 0xb8) {
                return 'reserved'; // documentation 2001:db8::/32
            }
            return 'global';
        };
        $passes = [
            function ($iface, $scope) { return empty($iface['loopback']) && $iface['state'] === 'up' && $scope === 'global'; },
            function ($iface, $scope) { return empty($iface['loopback']) && $scope === 'global'; },
            function ($iface, $scope) { return empty($iface['loopback']) && $iface['state'] === 'up' && $scope === 'private'; },
            function ($iface, $scope) { return empty($iface['loopback']) && $scope === 'private'; },
            // CGNAT-only hosts have no global/private address at all; their
            // shared address is still the honest last-resort server address.
            function ($iface, $scope) { return empty($iface['loopback']) && $iface['state'] === 'up' && $scope === 'shared'; },
            function ($iface, $scope) { return empty($iface['loopback']) && $scope === 'shared'; },
        ];
        foreach ($passes as $match) {
            foreach ($n['interfaces'] as $iface) {
                foreach ($iface['addresses'] as $address) {
                    $ip = explode('/', $address, 2)[0];
                    if (!naab_valid_ip($ip)) {
                        continue;
                    }
                    $scope = $scopeOf($ip);
                    if ($scope === 'loopback' || $scope === 'link_local' || $scope === 'invalid' || $scope === 'reserved') {
                        continue;
                    }
                    if (!$match($iface, $scope)) {
                        continue;
                    }
                    $mapped = naab_unmap_ipv4($ip);
                    if ($mapped !== null) {
                        if ($n['ipv4'] === null) {
                            $n['ipv4'] = $mapped;
                            $n['ipv4_interface'] = $iface['name'];
                        }
                    } elseif (strpos($ip, ':') !== false) {
                        if ($n['ipv6'] === null) {
                            $n['ipv6'] = $ip;
                            $n['ipv6_interface'] = $iface['name'];
                        }
                    } else {
                        if ($n['ipv4'] === null) {
                            $n['ipv4'] = $ip;
                            $n['ipv4_interface'] = $iface['name'];
                        }
                    }
                }
            }
            if ($n['ipv4'] !== null && $n['ipv6'] !== null) {
                break;
            }
        }
    }

    $n['dns_total'] = null;
    $resolv = naab_read_file('/etc/resolv.conf', 8192);
    if ($resolv !== null) {
        $n['source'][] = '/etc/resolv.conf';
        $n['dns_total'] = 0;
        foreach (preg_split('/\r?\n/', $resolv) as $line) {
            if (preg_match('/^\s*nameserver\s+(\S+)/i', $line, $m)) {
                // Link-local resolvers may carry a zone id (fe80::1%eth0),
                // which filter_var rejects; validate the bare address and
                // keep the resolver token as written.
                $addrBase = strpos($m[1], '%') !== false ? substr($m[1], 0, strpos($m[1], '%')) : $m[1];
                if (naab_valid_ip($addrBase)) {
                    $n['dns_total']++;
                    if (count($n['dns']) < 5) {
                        $n['dns'][] = $m[1];
                    }
                }
            }
        }
    }

    return $n;
}

/* ============================================================================
 *  LABELS & MESSAGES — embedded English strings, no external service required.
 * ==========================================================================*/

function naab_dictionary()
{
    static $dict = null;
    if ($dict !== null) {
        return $dict;
    }
    $dict = [
        /* ---- application / navigation ---------------------------------- */
        'app.name' => 'NaaB SysCheck',
        'app.tagline' => 'Professional server & hosting environment diagnostics',
        'ui.dashboard' => 'Dashboard',
        'ui.nav' => 'Sections',
        'ui.sign_in' => 'Sign in',
        'ui.login' => 'Sign in to the dashboard',
        'ui.login_hint' => 'Enter the password to view server diagnostics.',
        'ui.password' => 'Password',
        'ui.logout' => 'Log out',
        'ui.search' => 'Search',
        'ui.search_placeholder' => 'Search diagnostic rows…',
        'ui.refresh' => 'Refresh system information',
        'ui.export_json' => 'Export JSON',
        'ui.export_shareable' => 'Export shareable JSON (redacted)',
        'ui.print' => 'Print report',
        'ui.copy_report' => 'Copy visible report',
        'ui.copy' => 'Copy',
        'ui.copied' => 'Copied',
        'ui.copy_failed' => 'Copy failed',
        'ui.expand_all' => 'Expand all details',
        'ui.collapse_all' => 'Collapse all details',
        'ui.expand_sections' => 'Expand all sections',
        'ui.collapse_sections' => 'Collapse all sections',
        'ui.warning' => 'Warning',
        'ui.critical' => 'Critical',
        'ui.unknown' => 'Unknown',
        'ui.collector_errors' => 'Collector errors',
        'ui.total_checks' => 'Total checks',
        'ui.unique_checks' => 'Unique checks',
        'ui.actionable_findings' => 'Actionable findings',
        'ui.count_scope' => 'Counts cover unique checks only; a finding repeated in another section is not counted again.',
        'ui.not_observable' => 'Not observable',
        'ui.unlimited' => 'Unlimited',
        'ini.max_input_time_inherit' => 'Uses max_execution_time (-1)',
        'ini.samesite_default' => 'Not configured — the browser applies its own default',
        'ui.good_checks' => 'Good checks',
        'ui.warning_checks' => 'Warnings',
        'ui.critical_checks' => 'Critical checks',
        'ui.unknown_checks' => 'Unknown checks',
        'ui.snapshot' => 'Snapshot',
        'ui.snapshot_note' => 'This information reflects the server only at the moment of this request. It is not continuous monitoring.',
        'ui.generated_at' => 'Report generated at',
        'ui.source' => 'Source',
        'ui.details' => 'Details',
        'ui.status' => 'Status',
        'ui.value' => 'Value',
        'ui.issues_only' => 'Only items needing attention',
        'ui.no_results' => 'No diagnostics match this search.',
        'ui.results' => 'results',
        'ui.login_error' => 'Incorrect password.',
        'ui.login_missing' => 'Enter the password.',
        'ui.login_locked' => 'Too many failed attempts. Sign-in is temporarily locked.',
        'ui.login_locked_wait' => 'seconds until you can try again.',
        'ui.csrf_error' => 'The security token is invalid. Reload the page.',
        'ui.tmp_storage_banner' => 'Temporary storage: this installation stores its password and settings in the system temporary directory. If temporary files are cleaned up, the setup page will appear again for the first visitor. Make the account home directory writable or pin NAAB_SYSCHECK_DATA_DIR to a persistent private directory.',
        'ui.http_warning' => 'Insecure connection: this page is served over plain HTTP. Your password and session will travel unencrypted. Use HTTPS before signing in on an untrusted network.',
        'ui.session_error' => 'A secure session could not be started, so sign-in is not possible. Check the PHP session configuration.',
        'ui.ip_denied' => 'Access from this IP address is not allowed.',
        'ui.access_denied' => 'Access denied.',
        'ui.footer' => 'NaaB SysCheck — server environment inspection. Delete the file when you are done.',
        'ui.hidden_path' => '••• (path hidden)',
        'ui.redacted' => '••• (redacted)',
        'ui.none' => 'None',
        'ui.on' => 'On',
        'ui.off' => 'Off',
        'ui.yes' => 'Yes',
        'ui.no' => 'No',
        'ui.available' => 'Available',
        'ui.not_available' => 'Not available',
        'ui.detected' => 'Detected',
        'ui.not_detected' => 'Not detected',
        'ui.not_applicable' => 'Not applicable',
        'ui.not_configured' => 'Not configured',
        'ui.not_supported' => 'Not supported',
        'ui.restricted' => 'Restricted',
        'ui.pci_device' => 'PCI device',
        'ui.logout_confirm' => 'Sign out?',
        'ui.skip' => 'Skip to main content',
        'ui.environment' => 'Environment',
        'ui.report' => 'Report',
        'ui.settings' => 'Settings',
        'ui.show_password' => 'Show',
        'ui.hide_password' => 'Hide',
        'ui.password_strength' => 'Password strength',

        /* ---- first-run setup ------------------------------------------- */
        'setup.welcome' => 'Welcome to NaaB SysCheck',
        'setup.intro' => 'Your server diagnostics tool is almost ready. Create a password to protect your server information.',
        'setup.create_password' => 'Create password',
        'setup.confirm_password' => 'Confirm password',
        'setup.password_hint' => 'At least 12 characters. Long passphrases are recommended.',
        'setup.submit' => 'Complete setup',
        'setup.once_note' => 'Setup runs only once. Your password is hashed and stored in private storage automatically; you never handle the hash.',
        'setup.err_length' => 'The password must be at least 12 characters long.',
        'setup.err_mismatch' => 'The passwords do not match.',
        'setup.err_storage' => 'The password could not be stored securely. Check the private storage permissions.',
        'setup.err_unavailable' => 'This setup is no longer available.',
        'setup.err_locked' => 'Too many setup attempts. Wait a few minutes and reload this page.',
        'setup.deploy_note' => 'If this file is reachable from the internet, complete setup now. If possible, restrict access to the file at the web-server level until setup is finished.',
        'setup.strength_weak' => 'Weak',
        'setup.strength_fair' => 'Fair',
        'setup.strength_good' => 'Good',
        'setup.strength_strong' => 'Strong',

        /* ---- password recovery ---------------------------------------- */
        'login.recovery_title' => 'Forgot your password?',
        'login.recovery_body' => 'There is no account or email system. To reset, remove the local authentication data:',
        'login.recovery_step_1' => 'Open File Manager in your hosting control panel and enable hidden files.',
        'login.recovery_step_2' => 'Delete the .naab-syscheck folder in your account home directory.',
        'login.recovery_step_3' => 'Reload this page and create a new password.',
        'login.recovery_note' => 'This resets only this tool’s local authentication and settings; no other server files are touched.',

        /* ---- settings -------------------------------------------------- */
        'settings.title' => 'Settings',
        'settings.subtitle' => 'Manage this installation. Most users do not need to change anything here.',
        'settings.general' => 'General',
        'settings.general_desc' => 'Session lifetime and idle timeout.',
        'settings.session_timeout' => 'Idle session timeout (seconds)',
        'settings.session_timeout_help' => 'Between 300 and 86400 seconds. You will need to sign in again after this period.',
        'settings.diagnostics' => 'Diagnostic collection',
        'settings.diagnostics_desc' => 'All checks are read-only. These options only change what is collected.',
        'settings.command_probes' => 'Software version probes',
        'settings.command_probes_help' => 'Runs a small, fixed allowlist of read-only version commands with short timeouts. Off by default.',
        'settings.probes_warning' => 'With this enabled, PHP may execute a limited set of binaries. Enable only if needed and if you understand the server.',
        'settings.sensitive_paths' => 'Show full filesystem paths',
        'settings.sensitive_paths_help' => 'Paths are masked by default. Enabling this shows the document root, PHP script, INI files, include path, home directory and temporary directories in the dashboard and JSON export. Share such reports only with people you trust.',
        'settings.sensitive_paths_warning' => 'Full filesystem paths are enabled in reports. Turn this off before sharing a report externally.',
        'settings.access' => 'Access',
        'settings.access_desc' => 'Restrict access and configure reverse proxies.',
        'settings.allowed_ips' => 'Allowed IP addresses',
        'settings.allowed_ips_help' => 'One IPv4/IPv6 address or CIDR per line. Empty = anyone may reach the login page (sign-in is still required).',
        'settings.trusted_proxies' => 'Trusted proxies',
        'settings.trusted_proxies_help' => 'Only if you are behind a proxy or load balancer you control. Empty = Forwarded headers are ignored.',
        'settings.current_ip' => 'Your current IP',
        'settings.ip_lockout_warning' => 'Your current IP is not in the allowlist. Saving it will lock you out.',
        'settings.save' => 'Save settings',
        'settings.saved' => 'Settings saved.',
        'settings.security' => 'Password',
        'settings.security_desc' => 'Change this installation’s password. Minimum 12 characters.',
        'settings.current_password' => 'Current password',
        'settings.current_password_stepup' => 'Current password (to confirm settings changes)',
        'settings.current_password_change' => 'Current password (to change password)',
        'settings.stepup_hint' => 'Required only when enabling version probes or full paths, or when changing the IP allowlist or trusted proxies.',
        'settings.new_password' => 'New password',
        'settings.change_password' => 'Change password',
        'settings.password_changed' => 'Password changed.',
        'settings.err_current' => 'The current password is incorrect.',
        'settings.err_password_mismatch' => 'The new password and confirmation do not match.',
        'settings.err_password_length' => 'The new password must be at least 12 characters long.',
        'settings.err_save' => 'Settings could not be saved. Check the private storage permissions.',
        'settings.err_ip' => 'These IP values are not valid:',
        'settings.err_timeout' => 'The session timeout must be between 300 and 86400 seconds.',
        'settings.err_lockout' => 'These settings would block your current IP address (as resolved with the proposed trusted proxies) and lock you out. Adjust the allowlist or trusted proxies first.',
        'settings.err_locked' => 'Too many failed password attempts. Wait a few minutes and try again.',
        'settings.err_password_changed_relogin' => 'The password was changed, but this session could not be upgraded. Please sign in with the new password.',
        'settings.err_reauth' => 'Enter your current password correctly to change security-sensitive settings.',
        'settings.storage' => 'Private storage',
        'settings.storage_desc' => 'Your password hash and settings live in a directory outside the web root.',
        'settings.storage_path' => 'Data directory',
        'settings.storage_outside' => 'Outside web root',
        'settings.storage_mode' => 'Directory mode',
        'settings.storage_backend' => 'Storage backend',
        'settings.storage_persistent' => 'Persistent',
        'settings.storage_temporary' => 'Temporary (system temp directory)',
        'settings.storage_tmp_notice' => 'This installation uses the system temporary directory because the account home directory is not writable. Your password hash and settings stay protected by 0700/0600 permissions, but temporary-file cleanup, host maintenance or a server restart may remove this directory. If that happens the setup page appears again and you will need to create a password.',
        'settings.installed_at' => 'Installed at',
        'settings.recovery_hint' => 'To reset the password, delete the .naab-syscheck folder shown above and reload this page. Other server files are untouched.',

        /* ---- storage failure ------------------------------------------ */
        'storage.title' => 'Private storage is unavailable',
        'storage.body' => 'NaaB SysCheck could not create a private, writable directory outside the web root, so it stopped to avoid exposing information.',
        'storage.explain' => 'Passwords and settings are never stored in a public folder. Check one of the following:',
        'storage.fix_home' => 'Make sure PHP can write to your account home directory (outside public_html).',
        'storage.fix_basedir' => 'If open_basedir is enabled, allow the account home directory.',
        'storage.fix_host' => 'If it persists, ask your host to allow writing to the account home directory.',
        'storage.fix_temp' => 'The system temporary directory (for example /tmp) must be writable by the PHP user and outside the web root.',
        'storage.detail' => 'No diagnostics are shown until this is resolved. For local troubleshooting you can run php naab-syscheck.php --storage from the command line.',

        'status.good' => 'Good',
        'status.warning' => 'Warning',
        'status.critical' => 'Critical',
        'status.info' => 'Information',
        'status.unknown' => 'Unknown',

        'unit.second_short' => 's',
        'unit.minute' => 'min',
        'unit.hour' => 'h',
        'unit.day' => 'd',
        'unit.cores' => 'cores',
        'unit.flags' => 'flags',
        'unit.values' => 'values',
        'unit.seconds' => 'seconds',
        'unit.hours' => 'hours',
        'unit.minutes' => 'minutes',
        'unit.entries' => 'entries',

        /* ---- sections --------------------------------------------------- */
        'section.overview' => 'Overview',
        'section.hardware' => 'Hardware',
        'section.os' => 'Operating system',
        'section.memory' => 'Memory',
        'section.storage' => 'Storage',
        'section.network' => 'Network',
        'section.web' => 'Web server',
        'section.php_runtime' => 'PHP runtime',
        'section.php_extensions' => 'PHP extensions',
        'section.php_config' => 'PHP configuration',
        'section.software' => 'Software & services',
        'section.database' => 'Database drivers',
        'section.cache' => 'Cache & performance',
        'section.security' => 'Security',
        'section.permissions' => 'Permissions',
        'section.datetime' => 'Date & time',
        'section.advanced' => 'Advanced information',

        /* ---- groups ----------------------------------------------------- */
        'group.overview_metrics' => 'Key metrics',
        'group.overview_environment' => 'Server environment',
        'group.cpu' => 'Processor',
        'group.cpu_limits' => 'CPU limits & load',
        'group.gpu' => 'Graphics',
        'group.board' => 'Motherboard',
        'group.virtualization' => 'Virtualization',
        'group.os_identity' => 'OS identity',
        'group.kernel' => 'Kernel & architecture',
        'group.os_time' => 'Runtime',
        'group.container' => 'Container',
        'group.memory_host' => 'Host memory',
        'group.memory_swap' => 'Swap',
        'group.memory_cgroup' => 'Container memory limit',
        'group.memory_php' => 'PHP memory',
        'group.storage_primary' => 'Primary volume',
        'group.storage_paths' => 'Related paths',
        'group.storage_status' => 'Access status',
        'group.network_server' => 'Server network',
        'group.network_client' => 'Request client',
        'group.network_interfaces' => 'Network interfaces',
        'group.network_dns' => 'DNS',
        'group.network_extensions' => 'PHP network capabilities',
        'group.web_server' => 'Web server & execution',
        'group.web_headers' => 'Response security headers',
        'group.web_modules' => 'Web server modules',
        'group.php_core' => 'PHP core',
        'group.php_config_files' => 'Configuration files & paths',
        'group.php_limits' => 'Execution limits',
        'group.php_flags' => 'Configuration flags',
        'group.php_process' => 'Current PHP process',
        'group.php_inventory' => 'Environment inventory',
        'group.ext_summary' => 'Extension summary',
        'group.ext_meta' => 'Library versions',
        'group.sw_policy' => 'Command execution policy',
        'group.db_drivers' => 'Available drivers',
        'group.db_pdo' => 'PDO',
        'group.opcache' => 'OPcache',
        'group.apcu' => 'APCu',
        'group.realpath' => 'Realpath cache',
        'group.php_security' => 'PHP security',
        'group.web_security' => 'Web security',
        'group.os_security' => 'Operating system security',
        'group.security_alert' => 'Security alert',
        'group.permissions_table' => 'Path permissions',
        'group.permissions_meta' => 'Additional information',
        'group.time_now' => 'Current time',
        'group.time_sync' => 'Time synchronization',
        'group.adv_config' => 'Configuration & process',
        'group.adv_env' => 'Environment variables (allow-listed)',
        'group.adv_server' => 'Server variables (allow-listed)',
        'group.adv_rlimits' => 'Process resource limits',
        'group.adv_constants' => 'PHP constants',

        'extcat.core' => 'Core & runtime',
        'extcat.database' => 'Database',
        'extcat.security' => 'Security & encryption',
        'extcat.network' => 'Networking',
        'extcat.image' => 'Image & media',
        'extcat.xml' => 'XML & document processing',
        'extcat.performance' => 'Performance & cache',
        'extcat.text' => 'Text & localization',
        'extcat.archive' => 'Archive & compression',
        'extcat.system' => 'System & process',
        'extcat.other' => 'Other extensions',

        /* ---- overview / hardware labels -------------------------------- */
        'overview.os' => 'Operating system',
        'overview.hostname' => 'Server hostname',
        'overview.cpu_model' => 'CPU model',
        'overview.cpu_cores' => 'Visible CPU cores',
        'overview.ram_total' => 'Total RAM',
        'overview.ram_available' => 'Available RAM',
        'overview.ram_usage' => 'RAM usage',
        'overview.disk_total' => 'Total disk space',
        'overview.disk_used' => 'Used disk space',
        'overview.disk_free' => 'Free disk space',
        'overview.php_version' => 'PHP version',
        'overview.php_sapi' => 'PHP SAPI',
        'overview.web_server' => 'Web server',
        'overview.uptime' => 'System uptime',
        'overview.server_time' => 'Server time',
        'overview.timezone' => 'Timezone',
        'overview.architecture' => 'Architecture',
        'overview.environment' => 'Environment type',
        'overview.os_family' => 'OS family',
        'overview.kernel' => 'Kernel',
        'overview.container' => 'Container',
        'overview.virtualization' => 'Virtualization',
        'overview.cpu_quota' => 'CPU quota',
        'overview.php_memory_limit' => 'PHP memory limit',
        'overview.disk_filesystem' => 'Filesystem',

        'hw.cpu_vendor' => 'CPU manufacturer',
        'hw.cpu_model' => 'CPU model',
        'hw.cpu_arch' => 'CPU architecture',
        'hw.cores_physical' => 'Physical cores',
        'hw.cores_logical' => 'Logical processors',
        'hw.cpu_frequency' => 'CPU frequency',
        'hw.cpu_threads' => 'CPU threads',
        'hw.cpu_flags' => 'CPU flags',
        'hw.load_average' => 'Load average',
        'hw.cpu_quota' => 'Container CPU quota',
        'hw.cpu_available' => 'Visible logical CPUs',
        'hw.gpu_model' => 'GPU model',
        'hw.gpu_vendor' => 'GPU vendor',
        'hw.gpu_available' => 'GPU availability',
        'hw.board_vendor' => 'Motherboard vendor',
        'hw.board_name' => 'Motherboard model',
        'hw.bios' => 'BIOS version',
        'hw.hypervisor' => 'Hypervisor',
        'hw.container_type' => 'Container type',

        'os.family' => 'OS family',
        'os.name' => 'OS name',
        'os.distro' => 'Linux distribution',
        'os.version' => 'Distribution version',
        'os.architecture' => 'OS architecture',
        'os.hostname' => 'Hostname',
        'os.wsl' => 'Windows Subsystem for Linux',
        'os.kernel_name' => 'Kernel name',
        'os.kernel_release' => 'Kernel release',
        'os.kernel_version' => 'Kernel version',
        'os.system_type' => 'System type',
        'os.uptime' => 'Uptime',
        'os.boot_time' => 'Boot time',
        'os.container_type' => 'Container type',
        'os.docker' => 'Docker',
        'os.podman' => 'Podman',
        'os.lxc' => 'LXC',
        'os.kubernetes' => 'Kubernetes',
        'os.container_evidence' => 'Detection evidence',
        'os.virtualization' => 'Virtualization',
        'os.virt_evidence' => 'Virtualization evidence',
        'os.dmi_product' => 'DMI product',
        'os.dmi_vendor' => 'DMI vendor',

        'mem.total' => 'Total physical memory',
        'mem.free' => 'Free memory',
        'mem.available' => 'Available memory',
        'mem.used' => 'Used memory',
        'mem.buffers' => 'Buffers',
        'mem.cached' => 'Cached',
        'mem.usage' => 'Usage',
        'mem.swap_total' => 'Swap total',
        'mem.swap_used' => 'Swap used',
        'mem.swap_free' => 'Swap free',
        'mem.swap_usage' => 'Swap usage',
        'mem.cgroup_limit' => 'Container memory limit',
        'mem.cgroup_current' => 'Container current usage',
        'mem.cgroup_usage' => 'Container usage',
        'mem.php_usage' => 'PHP memory usage',
        'mem.php_peak' => 'PHP peak memory',
        'mem.php_limit' => 'PHP memory limit',
        'mem.php_usage_percent' => 'Of PHP limit',

        'storage.total' => 'Total disk space',
        'storage.used' => 'Used disk space',
        'storage.free' => 'Free disk space',
        'storage.usage' => 'Usage',
        'storage.filesystem' => 'Filesystem type',
        'storage.app_dir' => 'Application directory',
        'storage.script' => 'Script file',
        'storage.doc_root' => 'Document root',
        'storage.sys_temp' => 'System temporary directory',
        'storage.upload_tmp' => 'Upload temporary directory',
        'storage.session_path' => 'Session storage path',
        'storage.free_short' => 'free',
        'storage.readable' => 'Readable',
        'storage.writable' => 'Writable',
        'storage.session_storage' => 'Session storage',

        'net.server_ip' => 'Server IP',
        'net.hostname' => 'Hostname',
        'net.server_name' => 'Server name',
        'net.server_port' => 'Server port',
        'net.protocol' => 'HTTP protocol',
        'net.scheme' => 'Request scheme',
        'net.https' => 'HTTPS',
        'net.ipv4' => 'IPv4',
        'net.ipv6' => 'IPv6',
        'net.client_ip' => 'Client IP',
        'net.interfaces' => 'Interfaces',
        'net.dns_resolvers' => 'DNS resolvers',
        'net.curl' => 'cURL',
        'net.openssl' => 'OpenSSL',
        'net.sockets' => 'Sockets',

        'web.software' => 'Server software',
        'web.type' => 'Web server type',
        'web.sapi' => 'Server API',
        'web.protocol' => 'Protocol',
        'web.https' => 'HTTPS',
        'web.gateway' => 'Gateway interface',
        'web.apache_version' => 'Apache version',
        'web.mpm' => 'Apache MPM',
        'web.h_x_frame' => 'X-Frame-Options',
        'web.h_content_type' => 'X-Content-Type-Options',
        'web.h_referrer' => 'Referrer-Policy',
        'web.h_csp' => 'Content-Security-Policy',
        'web.h_hsts' => 'Strict-Transport-Security',
        'web.h_permissions' => 'Permissions-Policy',
        'web.h_powered_by' => 'X-Powered-By',
        'web.h_server' => 'Server header',
        'web.modules' => 'Module count',

        'php.version' => 'PHP version',
        'php.version_id' => 'PHP version ID',
        'php.sapi' => 'PHP SAPI',
        'php.zend_version' => 'Zend Engine version',
        'php.zend_extension' => 'Zend extension version',
        'php.architecture' => 'PHP architecture',
        'php.int_size' => 'Integer size',
        'php.os' => 'PHP OS',
        'php.os_family' => 'PHP OS family',
        'php.thread_safe' => 'Thread safety',
        'php.debug_build' => 'Debug build',
        'php.ini_file' => 'Loaded php.ini',
        'php.ini_scanned' => 'Additional INI files',
        'php.include_path' => 'Include path',
        'php.timezone' => 'PHP timezone',
        'php.current_time' => 'PHP current time',
        'php.memory_limit' => 'memory_limit',
        'php.upload_max' => 'upload_max_filesize',
        'php.post_max' => 'post_max_size',
        'php.max_exec' => 'max_execution_time',
        'php.max_input_time' => 'max_input_time',
        'php.max_input_vars' => 'max_input_vars',
        'php.max_file_uploads' => 'max_file_uploads',
        'php.output_buffering' => 'output_buffering',
        'php.socket_timeout' => 'default_socket_timeout',
        'php.zlib_compression' => 'zlib.output_compression',
        'php.file_uploads' => 'file_uploads',
        'php.short_open_tag' => 'short_open_tag',
        'php.allow_url_fopen' => 'allow_url_fopen',
        'php.allow_url_include' => 'allow_url_include',
        'php.disabled_functions' => 'Disabled functions',
        'php.open_basedir' => 'open_basedir',
        'php.error_reporting' => 'error_reporting',
        'php.log_errors' => 'log_errors',
        'php.display_errors' => 'display_errors',
        'php.session_support' => 'Session support',
        'php.opcache_available' => 'OPcache',
        'php.memory_usage' => 'Current memory usage',
        'php.memory_peak' => 'Peak memory usage',
        'php.memory_of_limit' => 'Of memory limit',
        'php.pid' => 'Process ID',
        'php.current_user' => 'Script owner (get_current_user)',
        'php.process_user' => 'Process user',
        'php.cpu_time' => 'CPU time',
        'php.gc_enabled' => 'Garbage collection',
        'php.realpath_size' => 'Realpath cache size',
        'php.realpath_ttl' => 'Realpath cache TTL',
        'php.loaded_extensions' => 'Loaded extensions',
        'php.zend_extensions' => 'Zend extensions',
        'php.php_binary' => 'PHP binary',
        'php.sys_temp' => 'System temp directory',
        'php.upload_tmp' => 'Upload temp directory',

        'ext.total' => 'Total extensions',
        'ext.name' => 'Extension',
        'ext.version' => 'Version',
        'ext.type' => 'Type',
        'ext.functions' => 'Functions',
        'ext.type_zend' => 'Zend',
        'ext.type_php' => 'PHP',
        'ext.none' => 'No extensions detected',
        'ext.openssl_version' => 'OpenSSL version',
        'ext.icu_version' => 'ICU version',
        'ext.libxml_version' => 'libxml version',
        'ext.libzip_version' => 'libzip version',
        'ext.sodium_version' => 'Sodium version',
        'ext.pdo_drivers' => 'PDO drivers',

        'ini.directive' => 'Directive',
        'ini.current' => 'Current value',
        'ini.master' => 'Master value',
        'ini.recommended' => 'Recommended',

        'sw.name' => 'Software',
        'sw.binary' => 'Binary',
        'sw.version' => 'Version',
        'sw.languages' => 'Programming languages',
        'sw.web_servers' => 'Web servers',
        'sw.databases' => 'Database software',
        'sw.cache' => 'Cache software',
        'sw.dev_tools' => 'Development tools',
        'sw.utilities' => 'Server utilities',
        'sw.media' => 'Media tools',
        'sw.containers' => 'Containers',
        'sw.system' => 'System management',
        'sw.policy' => 'Execution policy',
        'sw.probes_enabled' => 'Version probes',
        'sw.probe_capability' => 'Command capability',
        'sw.php_cli' => 'PHP CLI',
        'sw.python3' => 'Python 3',
        'sw.python' => 'Python',
        'sw.node' => 'Node.js',
        'sw.perl' => 'Perl',
        'sw.ruby' => 'Ruby',
        'sw.composer' => 'Composer',
        'sw.git' => 'Git',
        'sw.npm' => 'npm',
        'sw.npx' => 'npx',
        'sw.curl' => 'cURL',
        'sw.wget' => 'Wget',
        'sw.zip' => 'Zip',
        'sw.unzip' => 'Unzip',
        'sw.tar' => 'Tar',
        'sw.rsync' => 'Rsync',
        'sw.imagemagick' => 'ImageMagick',
        'sw.ffmpeg' => 'FFmpeg',
        'sw.docker' => 'Docker',
        'sw.podman' => 'Podman',
        'sw.lxc' => 'LXC',
        'sw.systemctl' => 'systemctl',
        'sw.crontab' => 'cron',
        'sw.apt' => 'APT',
        'sw.dnf' => 'DNF',
        'sw.yum' => 'YUM',
        'sw.apk' => 'APK',
        'sw.pacman' => 'Pacman',
        'sw.mysql' => 'MySQL / MariaDB client',
        'sw.psql' => 'PostgreSQL',
        'sw.sqlite3' => 'SQLite',
        'sw.redis' => 'Redis',
        'sw.memcached' => 'Memcached',
        'sw.nginx' => 'Nginx',
        'sw.apache' => 'Apache',
        'sw.litespeed' => 'LiteSpeed',
        'sw.php_fpm' => 'PHP-FPM',

        'db.driver' => 'Driver',
        'db.client_version' => 'Client library version',
        'db.pdo_drivers' => 'Available PDO drivers',
        'db.connection_tested' => 'Connection tested?',

        'cache.opcache_enabled' => 'OPcache status',
        'cache.opcache_hit_rate' => 'Hit rate',
        'cache.opcache_hits' => 'Hits',
        'cache.opcache_misses' => 'Misses',
        'cache.opcache_scripts' => 'Cached scripts',
        'cache.opcache_used_memory' => 'Used memory',
        'cache.opcache_free_memory' => 'Free memory',
        'cache.opcache_wasted' => 'Wasted memory',
        'cache.opcache_restart_pending' => 'Restart pending',
        'cache.opcache_jit' => 'JIT',
        'cache.opcache_note' => 'OPcache note',
        'cache.opcache_available' => 'OPcache availability',
        'cache.apcu_enabled' => 'APCu status',
        'cache.apcu_version' => 'APCu version',
        'cache.realpath_enabled' => 'Cache status',
        'cache.realpath_size' => 'Cache size',
        'cache.realpath_entries' => 'Entries',

        'sec.display_errors' => 'display_errors',
        'sec.display_startup_errors' => 'display_startup_errors',
        'sec.expose_php' => 'expose_php',
        'sec.allow_url_include' => 'allow_url_include',
        'sec.disable_functions' => 'disable_functions',
        'sec.open_basedir' => 'open_basedir',
        'sec.session_use_strict_mode' => 'session.use_strict_mode',
        'sec.session_use_only_cookies' => 'session.use_only_cookies',
        'sec.session_use_trans_sid' => 'session.use_trans_sid',
        'sec.session_cookie_secure' => 'session.cookie_secure',
        'sec.session_cookie_httponly' => 'session.cookie_httponly',
        'sec.session_cookie_samesite' => 'session.cookie_samesite',
        'sec.https' => 'HTTPS',
        'sec.powered_by' => 'X-Powered-By',
        'sec.selinux' => 'SELinux',
        'sec.apparmor' => 'AppArmor',
        'sec.container_isolation' => 'Container isolation',
        'sec.php_user' => 'PHP process user',
        'sec.shadow_readable' => '/etc/shadow readable',
        'sec.passwd_readable' => '/etc/passwd readable',
        'sec.process_label' => 'Process security attribute (/proc/self/attr/current)',
        'sec.https_source' => 'HTTPS detection source',
        'sec.https_source_none' => 'Direct HTTP request',
        'sec.https_source_direct' => 'Direct HTTPS request',
        'sec.https_source_trusted_proxy' => 'Trusted reverse proxy',
        'sec.https_source_untrusted_forwarded_ignored' => 'Forwarded header ignored (source is not a trusted proxy)',
        'sec.running_as_root' => 'Running as root',
        'sec.selinux_enforcing' => 'Enforcing',
        'sec.selinux_permissive' => 'Permissive',
        'sec.selinux_present' => 'Present',
        'sec.apparmor_enabled' => 'Enabled',
        'sec.apparmor_disabled' => 'Disabled',
        'sec.apparmor_present' => 'Present',

        'perm.item' => 'Item',
        'perm.path' => 'Path',
        'perm.readable' => 'Read',
        'perm.writable' => 'Write',
        'perm.executable' => 'Execute',
        'perm.owner' => 'Owner',
        'perm.group' => 'Group',
        'perm.mode' => 'Mode',
        'perm.script' => 'Script file',
        'perm.script_dir' => 'Script directory',
        'perm.doc_root' => 'Document root',
        'perm.sys_temp' => 'System temp',
        'perm.upload_tmp' => 'Upload temp',
        'perm.session_path' => 'Session path',
        'perm.ini_file' => 'PHP INI file',
        'perm.paths_hidden' => 'Paths hidden',

        'time.server_time' => 'Server time',
        'time.utc' => 'UTC time',
        'time.offset' => 'UTC offset',
        'time.dst' => 'Daylight saving',
        'time.php_timezone' => 'PHP timezone',
        'time.os_timezone' => 'OS timezone',
        'time.synchronized' => 'Synchronization status',
        'time.timesyncd' => 'systemd-timesyncd',
        'time.chrony' => 'Chrony',
        'time.ntp' => 'NTP',
        'time.clocksource' => 'Clock source',
        'time.sync_provider' => 'Synchronization provider',
        'time.sync_reason' => 'Detection basis',
        'time.chrony_tracking' => 'chronyc tracking output',
        'time.chrony_running' => 'Running and synchronized',
        'time.chrony_not_synced' => 'Running; not synchronized',
        'time.chrony_installed_not_queried' => 'Installed; run state not queried',
        'time.chrony_state_unknown' => 'Tracking output unreadable; synchronization unknown',
        'time.chrony_query_failed' => 'Installed; state query failed',
        'time.timesyncd_configured_no_marker' => 'Configured; synchronization marker absent',
        'time.timesyncd_synced' => 'Configured and synchronized',
        'time.timesyncd_unsynced' => 'Configured; not synchronized',
        'time.timesyncd_marker_only' => 'Marker present only; configuration not detected',
        'time.reason.no_provider_evidence' => 'No readable Chrony or systemd-timesyncd evidence exists.',
        'time.reason.chrony_tracking_synced' => 'chronyc tracking reported Leap status Normal.',
        'time.reason.chrony_tracking_not_synced' => 'chronyc tracking did not confirm synchronization.',
        'time.reason.timesyncd_marker_synced' => 'The systemd-timesyncd marker contains 1.',
        'time.reason.timesyncd_marker_unsynced' => 'The systemd-timesyncd marker does not contain 1.',
        'time.reason.chrony_state_not_queried' => 'Chrony is installed but probing is disabled or did not run; synchronization is unknown.',
        'time.reason.chrony_tracking_unreadable' => 'chronyc tracking output contained no Leap status; synchronization is unknown.',
        'time.reason.chrony_query_failed' => 'chronyc tracking could not be run; synchronization is unknown.',

        'adv.ini_loaded' => 'Loaded INI file',
        'adv.ini_scanned' => 'Scanned INI files',
        'adv.config_path' => 'Config path',
        'adv.scan_dir' => 'Scan directory',
        'adv.include_path' => 'Include path',
        'adv.uid' => 'UID',
        'adv.gid' => 'GID',
        'adv.internal_functions' => 'Internal functions',
        'adv.declared_classes' => 'Declared classes',
        'adv.included_files' => 'Included files',
        'adv.env_total' => 'Total environment variables',
        'adv.server_total' => 'Total server variables',
        'adv.constants' => 'PHP constants',
        'adv.constants_paths_masked' => 'Paths masked',

        /* ---- environment / dynamic values ------------------------------ */
        'env.none_detected' => 'No container indicators detected',
        'env.none_container' => 'No container indicators detected',
        'env.none_virt' => 'No virtualization indicators detected',
        'env.docker' => 'Docker',
        'env.podman' => 'Podman',
        'env.lxc' => 'LXC',
        'env.kubernetes' => 'Kubernetes',
        'env.container' => 'Container',

        'details.path' => 'Path',
        'details.percent_used' => 'Percent used',
        'details.readable' => 'Readable',
        'details.writable' => 'Writable',
        'details.flags' => 'Flags',
        'details.evidence' => 'Evidence',
        'details.modules' => 'Modules',
        'details.capacity' => 'Capacity',
        'details.used' => 'Used',
        'details.total' => 'Total',
        'details.exists' => 'Exists',
        'details.truncated' => 'Truncated',
        'details.cgroup_current_scope' => 'Current usage scope',
        'details.cgroup_limit_scope' => 'Limit scope',
        'desc.truncated_list' => 'The list is truncated for display; the total count is shown in Details.',

        /* ---- descriptions ---------------------------------------------- */
        'desc.cpu_cores_guest' => 'Logical CPUs visible to this guest/container. This is not the complete physical host topology.',
        'desc.host_ram_not_visible' => 'Host physical memory is not readable from this environment. No value is shown so it is not confused with a container limit.',
        'desc.disk_quota_note' => 'Filesystem capacity is not necessarily the hosting account storage quota.',
        'desc.server_now' => 'Time read at the moment this report was generated.',
        'desc.virtualization_evidence' => 'Detection is based on multiple independent indicators, not a single one.',
        'desc.cpu_quota' => 'CPU quota available to the container; not equivalent to host physical CPUs.',
        'desc.cores_physical' => 'Guest-visible physical core count. This does not establish the complete physical CPU topology of the host.',
        'desc.cores_logical' => 'Guest-visible logical processors, including Hyper-Threading.',
        'desc.cpu_threads' => 'Guest-visible executable threads; not the host’s physical thread count.',
        'desc.cpu_flags' => 'The full list is available in Details.',
        'desc.cpu_flags_unavailable' => 'CPU flags are not exposed on this operating system.',
        'desc.load_average' => '1, 5 and 15 minute load averages; Unix only.',
        'desc.cpu_available' => 'Logical processors reported by the execution environment; this is not a cgroup CPU quota.',
        'desc.gpu_unavailable' => 'GPU information is not readable through PHP, or no GPU is present.',
        'desc.hypervisor_visibility' => 'Hypervisor type usually requires system-level access.',
        'desc.boot_time_derived' => 'Derived from uptime and the current time.',
        'desc.swap_unavailable' => 'Swap information is unavailable in this environment.',
        'desc.php_memory_limit' => 'The PHP limit is not the same as physical RAM or a container limit.',
        'desc.fs_capacity_note' => 'This is filesystem capacity, not a hosting quota.',
        'desc.storage_writable' => 'No write test is performed; status is read from existing permissions only.',
        'desc.client_ip' => 'Client IP of this request; forwarded headers are accepted only from trusted proxies.',
        'desc.interfaces_unavailable' => 'Network interfaces are not readable from this environment.',
        'desc.curl_version' => 'cURL and its SSL library versions.',
        'desc.mpm' => 'MPM detection requires access to Apache configuration.',
        'desc.header_missing_php_only' => 'This header was not seen in the current PHP response; the web server, proxy or CDN may still add it.',
        'desc.headers_php_only' => 'Only headers known to the PHP response are shown, not the final web server or CDN response.',
        'desc.zts' => 'Thread safety is enabled in ZTS builds.',
        'desc.ini_scanned' => 'Additional INI files PHP loads from the scan directory.',
        'desc.process_user' => 'Operating system user running the PHP process.',
        'desc.opcache_scripts' => 'Number of cached scripts; the script list itself is not exposed.',
        'desc.opcache_disabled' => 'OPcache is disabled; script loading will be slower.',
        'desc.opcache_unavailable' => 'The OPcache extension is not loaded in this environment.',
        'desc.selinux' => 'Status is read from the SELinux filesystem; absence does not prove it is disabled.',
        'desc.php_user' => 'The user running PHP code; running as root is dangerous.',
        'desc.shadow' => 'Readability of this file by the web user is a serious warning.',
        'desc.running_as_root' => 'The PHP process runs with root privileges. This should be fixed.',
        'desc.paths_hidden' => 'Sensitive paths are masked by default; enable show_sensitive_paths to display them.',
        'desc.time_sync' => 'Synchronization comes from a readable provider (Chrony or systemd-timesyncd); an absent systemd marker does not prove unsynchronized time.',
        'desc.time_chrony' => 'Installed Chrony with run/sync state, queried through chronyc tracking when permitted.',
        'desc.env_allowlist' => 'Only allow-listed variables are shown; sensitive values are redacted.',
        'desc.env_count_only' => 'Other variables are not shown to prevent information disclosure.',
        'desc.server_allowlist' => 'Only a subset of server variables is shown.',
        'desc.constants' => 'The full list is available in Details.',
        'desc.db_no_connection' => 'No database connection is made; only installed capabilities are reported.',

        /* ---- recommendations ------------------------------------------- */
        'rec.php_eol' => 'Security support for this PHP branch ended or ends on {value}. Upgrading is recommended.',
        'rec.resource_pressure' => 'Resource usage is near exhaustion. Free space/memory or raise the limit before it causes failures.',
        'rec.running_as_root' => 'Run the PHP process as a non-root user.',
        'rec.value' => 'Recommended: {value}',

        /* ---- ini descriptions ------------------------------------------ */
        'ini.desc.memory_limit' => 'Maximum memory a PHP script may allocate.',
        'ini.desc.max_execution_time' => 'Maximum script execution time in seconds; zero means unlimited.',
        'ini.desc.max_input_time' => 'Maximum time to parse request input, in seconds.',
        'ini.desc.max_input_vars' => 'Maximum number of accepted input variables.',
        'ini.desc.post_max_size' => 'Maximum size of a POST request body.',
        'ini.desc.upload_max_filesize' => 'Maximum size of a single uploaded file.',
        'ini.desc.max_file_uploads' => 'Maximum number of files per request.',
        'ini.desc.default_socket_timeout' => 'Default socket wait in seconds; the right value is workload-dependent and is not judged against a universal warning threshold.',
        'ini.desc.output_buffering' => 'Output buffering state and size.',
        'ini.desc.zlib_output_compression' => 'zlib output compression.',
        'ini.desc.display_errors' => 'Shows errors to users; should be off in production.',
        'ini.desc.display_startup_errors' => 'Shows startup errors; it should be off in production even when display_errors is off.',
        'ini.desc.log_errors' => 'Logs errors to the server log.',
        'ini.desc.error_reporting' => 'Error reporting level.',
        'ini.desc.short_open_tag' => 'Support for short open tags; a compatibility and coding-style preference, not a security vulnerability by itself.',
        'ini.desc.file_uploads' => 'Allows HTTP file uploads.',
        'ini.desc.allow_url_fopen' => 'Allows URLs to be opened as files.',
        'ini.desc.allow_url_include' => 'Allows including remote URLs; highly dangerous.',
        'ini.desc.expose_php' => 'Adds the X-Powered-By response header.',
        'ini.desc.disable_functions' => 'PHP functions disabled at server level.',
        'ini.desc.open_basedir' => 'Restricts PHP file access to specific paths.',
        'ini.desc.session_auto_start' => 'Starts a session automatically on every request.',
        'ini.desc.session_use_strict_mode' => 'Rejects client-supplied uninitialized session IDs.',
        'ini.desc.session_use_trans_sid' => 'Passes the session ID in the URL.',
        'ini.desc.session_use_only_cookies' => 'Uses cookies only for the session ID.',
        'ini.desc.session_cookie_secure' => 'Sends the session cookie only over HTTPS. Enable HTTPS first; turning this on for plain HTTP would break the session.',
        'ini.desc.session_cookie_httponly' => 'Prevents JavaScript from reading the session cookie.',
        'ini.desc.session_cookie_samesite' => 'Restricts cross-site cookie sending.',
        'ini.desc.session_use_cookies' => 'Uses cookies to store the session.',
        'ini.desc.session_gc_maxlifetime' => 'Lifetime of idle sessions in seconds.',
        'ini.desc.session_save_handler' => 'Session data storage handler.',
        'ini.desc.date_timezone' => 'Default PHP timezone.',
        'ini.desc.opcache_enable' => 'Enables the OPcache.',
        'ini.desc.opcache_enable_cli' => 'Enables OPcache for CLI.',
        'ini.desc.opcache_memory_consumption' => 'OPcache memory in megabytes, not bytes.',
        'ini.desc.opcache_max_accelerated_files' => 'Maximum keys/scripts in the OPcache hash table; a count, never converted to KB/MB.',
        'ini.desc.realpath_cache_size' => 'Realpath cache size.',
        'ini.desc.realpath_cache_ttl' => 'Realpath cache lifetime.',
        'ini.desc.zend_assertions' => 'Assertion level; -1 disables them.',
        'ini.desc.upload_tmp_dir' => 'Temporary directory for uploaded files.',
        'ini.desc.sys_temp_dir' => 'Default PHP temporary directory.',

        /* ---- notes / limitations --------------------------------------- */
        'note.overview_snapshot' => 'All values were collected during this request. “Unknown” means the value could not be read, not that a capability is disabled.',
        'note.cpu_visibility' => 'In containers or shared hosting, the visible CPU count may be only the allocated quota.',
        'note.cpu_container' => 'cgroup limits and load average may or may not reflect the physical host.',
        'note.gpu_limits' => 'GPU details usually require system-level access.',
        'note.dmi_limits' => 'DMI/BIOS data is usually readable only with root access.',
        'note.virt_multi_indicator' => 'Multiple independent indicators are checked to avoid incorrect conclusions.',
        'note.hardware_limits' => 'Some hardware details are unavailable in virtualized and shared environments and are reported as Unknown.',
        'note.container_detection' => 'Container detection relies on standard indicators and may be incomplete in custom environments.',
        'note.os_visibility' => 'Some OS values require system-level access.',
        'note.memory_host_source' => 'Values are read from /proc/meminfo and refer to memory visible in this environment.',
        'note.memory_host_hidden' => 'Host memory is not readable from this environment; no value is guessed.',
        'note.cgroup_memory' => 'The container limit differs from host RAM and the PHP memory limit.',
        'note.php_memory_limit' => 'The PHP memory limit is only the script allocation ceiling.',
        'note.memory_three_layers' => 'Host memory, container quota and the PHP limit are separate concepts and are not merged.',
        'note.storage_quota' => 'Filesystem capacity differs from an account storage quota.',
        'note.no_temp_write' => 'No temporary test file was created during this diagnostic check. Permissions were inspected read-only and no write test was performed; NaaB private storage uses its own separate write validation.',
        'note.interfaces' => 'Interface data comes from local resources and includes no network scanning.',
        'note.no_scanning' => 'No port scanning, network scanning or external requests are performed.',
        'note.header_visibility' => 'headers_list() shows only headers known to the PHP response; final headers from the web server, proxy or CDN may differ.',
        'note.web_detection' => 'The web server type is inferred from headers and SAPI and may be incomplete behind a proxy.',
        'note.php_runtime' => 'Information comes from standard PHP functions; phpinfo() is not used.',
        'note.ext_dynamic' => 'Extensions are read dynamically and are not limited to a predefined list.',
        'note.ini_source' => 'Values are read with ini_get_all(). “Master” is the global value; “Current” is the effective value for this request.',
        'note.ini_recommendation_limits' => 'Recommendations are generic; correct values depend on your workload and deployment.',
        'note.command_probes_on' => 'Version probes run only from a fixed allowlist, with bounded output and timeouts.',
        'note.command_probes_off' => 'Command probes are disabled; versions are reported only when read from fixed paths.',
        'note.command_policy_short' => 'Fixed allowlist, no shell, no user input, short timeout.',
        'note.software_limits' => 'A binary being present does not mean the service is running. Service state is not checked.',
        'note.db_no_connection' => 'No database connection is made and no credentials are searched for.',
        'note.db_security' => 'This section shows installed PHP capabilities, not the database server security posture.',
        'note.cache_measurement' => 'These are point-in-time samples; OPcache and caches change with traffic.',
        'note.security_readonly' => 'No security setting is modified. Recommendations are general.',
        'note.os_security' => 'Absence of evidence does not prove absence of protection; only readable evidence is reported.',
        'note.security_evidence' => 'Only readable evidence is reported; no definitive claim is made about firewalls or other modules.',
        'note.permissions_readonly' => 'Checks are read-only and no test file is created.',
        'note.permissions_limits' => 'Ownership and mode may not be readable on shared hosting or in containers.',
        'note.time_no_external' => 'No external time service is contacted.',
        'note.time_accuracy' => 'Clock accuracy cannot be confirmed without valid synchronization.',
        'note.env_redaction' => 'Environment variables are not dumped; sensitive values are redacted.',
        'note.rlimits' => 'Soft/hard process limits come from posix_getrlimit().',
        'note.advanced_limits' => 'This section is for advanced troubleshooting; sensitive values are redacted.',
        'ui.item' => 'Item',
        'ini.overridden' => 'Locally overridden',
        'note.collector_errors' => 'One or more collectors encountered an error. The remaining sections are still shown.',
        'desc.cookie_secure_http' => 'This request is plain HTTP, so Secure is not required for this session. Enable session.cookie_secure when the site is served over HTTPS.',
        'desc.powered_by' => 'The X-Powered-By header discloses the PHP version; disabling expose_php is recommended.',
        'php_eol_soon' => 'Security support ends soon.',
        'php_eol_passed' => 'Security support for this version has ended.',
        'php_supported' => 'This PHP branch is receiving security updates.',
        'php_security_only' => 'This PHP branch receives security fixes only and no longer has full support.',
        'cgroup_limit_without_usage' => 'The container limit was read but current usage is unavailable.',

        /* ---- accuracy corrections -------------------------------------- */
        'ini.type' => 'Type',
        'sw.state' => 'State',
        'group.permissions_risk' => 'Writable sensitive paths',
        'details.mount_point' => 'Mount point',
        'details.interface' => 'Interface',
        'date.timezone' => 'date.timezone',
        'opcache.enable' => 'opcache.enable',
        'opcache.enable_cli' => 'opcache.enable_cli',
        'opcache.interned_strings_buffer' => 'opcache.interned_strings_buffer',
        'opcache.max_accelerated_files' => 'opcache.max_accelerated_files',
        'opcache.max_wasted_percentage' => 'opcache.max_wasted_percentage',
        'opcache.memory_consumption' => 'opcache.memory_consumption',
        'opcache.revalidate_freq' => 'opcache.revalidate_freq',
        'session.auto_start' => 'session.auto_start',
        'session.cookie_httponly' => 'session.cookie_httponly',
        'session.cookie_samesite' => 'session.cookie_samesite',
        'session.cookie_secure' => 'session.cookie_secure',
        'session.gc_divisor' => 'session.gc_divisor',
        'session.gc_maxlifetime' => 'session.gc_maxlifetime',
        'session.gc_probability' => 'session.gc_probability',
        'session.save_handler' => 'session.save_handler',
        'session.save_path' => 'session.save_path',
        'session.use_cookies' => 'session.use_cookies',
        'session.use_only_cookies' => 'session.use_only_cookies',
        'session.use_strict_mode' => 'session.use_strict_mode',
        'session.use_trans_sid' => 'session.use_trans_sid',
        'zend.assertions' => 'zend.assertions',
        'zend.exception_ignore_args' => 'zend.exception_ignore_args',
        'zlib.output_compression' => 'zlib.output_compression',
        'ini.type.size' => 'Size (bytes)',
        'ini.type.size_mb' => 'Size (MB)',
        'ini.type.duration' => 'Duration (seconds)',
        'ini.type.count' => 'Count',
        'ini.type.boolean' => 'Boolean',
        'ini.type.enum' => 'Enum',
        'ini.type.string' => 'String',
        'ini.type.info' => 'Informational',
        'ini.raw_value' => 'Raw value',
        'ini.effective_value' => 'Effective value',
        'ini.explicitly_configured' => 'Non-empty value reported by PHP (not proof of an explicit INI file entry)',
        'ini.runtime_override' => 'Local/master differ (runtime override)',
        'ini.type.bitmask' => 'Bitmask',
        'ini.upload_tmp_default' => 'Not explicitly configured — using PHP default temporary directory',
        'ini.upload_tmp_unavailable' => 'Not explicitly configured and the default directory could not be determined',
        'ini.desc.generic' => 'Effective value of this PHP directive for this request.',
        'ini.desc.html_errors' => 'HTML formatting of errors; only relevant when error display is enabled.',
        'ini.desc.opcache_interned_strings_buffer' => 'Interned strings buffer size in megabytes.',
        'ini.desc.opcache_revalidate_freq' => 'File revalidation interval in seconds; workload-dependent.',
        'ini.desc.opcache_max_wasted_percentage' => 'Wasted OPcache memory percentage allowed before a restart; workload-dependent.',
        'ini.group.limits' => 'Resource limits',
        'ini.group.runtime' => 'Runtime configuration',
        'ini.group.files' => 'Files and URLs',
        'ini.group.session' => 'Session configuration',
        'ini.group.opcache' => 'OPcache and performance',
        'ini.group.other' => 'Other configuration',

        'ext.loaded_php' => 'Unique PHP modules',
        'ext.loaded_zend' => 'Unique Zend modules',
        'ext.count_note' => 'Counting policy',
        'ext.version_unavailable' => 'Loaded — Version unavailable',
        'ext.raw_php_count' => 'Raw get_loaded_extensions() count',
        'ext.raw_zend_count' => 'Raw get_loaded_extensions(true) count',
        'ext.detected_names' => 'Detected names',
        'ext.desc.dynamic' => 'This extension was read dynamically from PHP.',
        'ext.desc.loaded_no_version' => 'The module is loaded but PHP exposes no version; “unavailable” does not mean the module is absent.',
        'desc.ext_total' => 'Unique module count after merging justified aliases (such as ionCube); raw API counts are in the details.',
        'desc.ext_loaded' => 'Unique modules seen in get_loaded_extensions() output (Zend modules not double-counted).',
        'desc.ext_zend' => 'Unique Zend modules; these are also included in the total.',
        'desc.ext_count_policy' => 'Total = unique modules. Aliases of one module are counted once; total always equals PHP + Zend.',
        'note.ext_library_versions' => 'These are linked-library versions or API identifiers, not PHP extension versions.',
        'desc.ext_none' => 'PHP returned no extensions; this is unusual.',

        'sw.state_not_detected' => 'Not detected',
        'sw.state_version' => 'Detected; version read',
        'sw.state_metadata' => 'Detected via request metadata',
        'sw.state_version_metadata' => 'Detected; version from fixed source',
        'sw.state_probe_disabled' => 'Binary present; version probes are disabled',
        'sw.state_execution_unavailable' => 'Binary present; command execution is unavailable',
        'sw.state_detected_no_version' => 'Detected; version unavailable',
        'sw.state_upstream_eol' => 'Detected; upstream support has ended',
        'sw.state_security_only' => 'Detected; security fixes only',
        'sw.exit_code' => 'Exit code',
        'sw.raw_banner' => 'Raw version banner',
        'sw.product' => 'Identified product',
        'sw.utility_version' => 'Client utility/protocol version',
        'sw.database_server_version' => 'Database server version',
        'sw.request_metadata' => 'Request metadata (SERVER_SOFTWARE)',
        'sw.probe_reason' => 'Probe outcome',
        'sw.skipped_notice' => 'Software probes were not executed',
        'sw.reason.not_found' => 'No executable found in the allowlisted paths.',
        'sw.reason.available' => 'Command execution is available; no probe was run for this entry.',
        'sw.reason.probe_budget_exhausted' => 'The total command-probe time budget for this report was exhausted before this probe could run.',
        'sw.reason.probes_disabled' => 'Version probing is intentionally disabled.',
        'sw.reason.proc_open_unavailable' => 'proc_open is not available in this PHP build.',
        'sw.reason.proc_open_disabled' => 'proc_open is disabled by disable_functions.',
        'sw.reason.request_metadata' => 'Version came from SERVER_SOFTWARE, not from executing a command.',
        'sw.reason.timeout' => 'The command did not finish within the timeout.',
        'sw.reason.exit_code' => 'The command exited with a non-zero status; no version was read.',
        'sw.reason.version_not_identified' => 'The command ran but its output identifies only a utility/protocol version, not the product version.',
        'sw.reason.version_not_parsed' => 'The command ran but no version could be found in its output.',
        'sw.reason.spawn_failed' => 'Process could not be started.',
        'sw.reason.invalid_command' => 'The command path was not an absolute executable path; nothing was executed.',
        'sw.reason.disabled' => 'Command execution is disabled.',
        'sw.reason.empty_command' => 'No command was specified.',
        'sw.reason.ok' => 'The command completed successfully.',
        'desc.sw_probe_state' => 'Each state reflects binary presence, whether probing is enabled, and the actual execution result.',
        'desc.sw_lifecycle_eol' => 'The version was detected, but its branch no longer receives upstream security support. Detection success is not a support guarantee.',
        'desc.sw_lifecycle_security' => 'This branch receives security fixes only; it no longer gets full support or new features.',
        'rec.upstream_eol' => 'Upgrade to an upstream-supported branch; vendor backports may differ and must be verified independently.',
        'desc.sw_probes_enabled' => 'When off, no command runs and versions remain unverified.',
        'desc.sw_capability' => 'proc_open being present does not prove that a command ran successfully.',
        'desc.sw_disabled_explain' => 'Software version probes are intentionally disabled; detected binaries may be shown without a version.',
        'desc.sw_unavailable_explain' => 'Probing is enabled but PHP cannot execute commands; the reason is shown in each item’s details.',
        'note.software_probes_on' => 'Version probes ran from a fixed allowlist; “Detected” is green only when a version was actually read.',
        'note.software_probes_off' => 'Version probes are off; unread versions are not counted as healthy.',

        'db.extension_loaded' => 'Extension loaded',
        'db.pdo_driver' => 'PDO driver',
        'db.service_status' => 'Service status',
        'db.service_unknown' => 'Connection not tested',
        'db.server_version_not_tested' => 'Not tested — no connection was made',
        'desc.db_driver_scope' => 'A PHP driver being installed does not mean a database server is running.',
        'desc.db_service_unknown' => 'NaaB SysCheck makes no database connection or query.',

        'perm.type' => 'Type',
        'perm.type_dir' => 'Directory',
        'perm.type_file' => 'File',
        'perm.effective_access' => 'PHP process access',
        'perm.access_read_write' => 'Read and write',
        'perm.access_read' => 'Read only',
        'perm.access_write' => 'Write only',
        'perm.access_none' => 'No access',
        'perm.access_unknown' => 'Unknown',
        'perm.process_user' => 'Effective process user',
        'perm.upload_configured' => 'upload_tmp_dir explicit',
        'desc.perm_writable_risk' => 'The PHP user can modify this path. A writable application script or web root increases the impact of a compromise.',
        'desc.perm_scope' => 'Ownership and mode were inspected read-only; no write test was performed.',
        'desc.perm_unavailable' => 'This path does not exist or is not readable in the current environment.',
        'desc.perm_process_user' => 'The effective process identity is read from POSIX; get_current_user() is the script file owner, not a substitute.',
        'rec.perm_writable_risk' => 'Separate ownership of application code and the web root from the PHP execution user (for example root-owned, read-only for the web user). No permission was changed automatically.',
        'note.perm_writable_risk' => 'This is a warning, not an automatic change. A server administrator should review the permissions.',

        'storage.mount_point' => 'Mount point',
        'storage.shared_with' => 'Same filesystem as',
        'desc.mount_point' => 'Paths with the same mount point share one storage allocation.',
        'desc.same_filesystem' => 'This path is on the same filesystem/mount as the primary path; identical capacity does not mean a separate disk.',
        'note.storage_shared_fs' => 'Identical capacity for several paths is expected: they share one filesystem and are not separate quotas.',

        'net.request_host' => 'Request host',
        'net.loopback' => 'Loopback',
        'desc.request_host' => 'The HTTP Host header of this request; not the operating-system hostname.',
        'desc.server_name' => 'The web server’s SERVER_NAME value; it may be an IP address or a configured name.',
        'desc.interface_name_only' => 'The interface name was identified but its address is not readable from PHP.',
        'desc.https_none' => 'This request arrived over plain HTTP.',
        'desc.https_active' => 'This request was served over HTTPS.',
        'desc.https_request_http' => 'This request arrived over plain HTTP. That describes this request only and does not prove the deployment is HTTP-only. Enable HTTPS before requiring Secure cookies.',
        'desc.https_direct' => 'This request arrived directly over HTTPS.',
        'desc.https_trusted_proxy' => 'HTTPS was detected from a trusted reverse proxy header.',
        'desc.https_untrusted_forwarded_ignored' => 'A Forwarded header from an untrusted source was ignored; the request is treated as HTTP.',

        'hw.host_cores' => 'Host physical cores',
        'hw.virtualization' => 'Virtualization',
        'desc.cpu_model_unavailable' => 'The CPU model was not available from readable sources such as /proc/cpuinfo; no value is invented.',
        'desc.cpu_frequency_source' => 'Highest frequency sampled from /proc/cpuinfo at report time; not a guaranteed nominal frequency.',
        'desc.host_cores_unavailable' => 'The complete physical host CPU topology cannot be established from inside a VM or container.',
        'desc.int_size' => 'PHP_INT_SIZE is the integer size in bytes; the bit count is PHP_INT_SIZE × 8.',
        'desc.php_current_binary' => 'Executable of the current PHP process; under FPM this is php-fpm, not the PHP CLI.',
        'desc.php_cli_binary' => 'The PHP CLI binary was found at a fixed path; it was not executed.',
        'desc.php_cli_binary_unavailable' => 'No PHP CLI binary was found in the fixed paths; no value is invented.',
        'php.binary_fpm' => 'PHP-FPM executable',
        'php.binary_apache' => 'PHP Apache module',
        'php.binary_cli' => 'PHP CLI binary',
        'php.binary_cgi' => 'PHP CGI executable',
        'php.binary_current' => 'Current PHP executable',
        'desc.cpu_time_cumulative' => 'Cumulative worker process CPU time (user + system) from getrusage(); not the duration of this HTTP request.',
        'desc.process_label_unclassified' => 'Raw process security attribute; it is not interpreted as an SELinux or AppArmor label.',
        'desc.process_label_unavailable' => 'The process security attribute could not be read.',
        'desc.process_label_scope' => 'SELinux and AppArmor are reported separately and only from readable kernel interfaces.',
        'sec.process_label_class' => 'Classification',
        'sec.process_label_raw' => 'Raw, unclassified value',
        'sec.process_label_scope' => 'Scope',
        'desc.hsts_not_observable' => 'An absent HSTS entry in headers_list() does not prove the final web server or CDN response lacks it.',
        'desc.passwd_readable' => 'Reading /etc/passwd is normal on Linux and is not a vulnerability by itself; /etc/shadow is checked separately.',
        'lifecycle.stage' => 'Upstream lifecycle stage',
        'lifecycle.eol_date' => 'Upstream end of life',
        'lifecycle.source' => 'Lifecycle source',
        'lifecycle.as_of' => 'Metadata verified on',
        'lifecycle.scope' => 'Scope',
        'lifecycle.upstream_only' => 'Upstream support only; distribution or vendor support is separate.',
        'lifecycle.stage_active' => 'Active support',
        'lifecycle.stage_security' => 'Security fixes only',
        'lifecycle.stage_eol' => 'End of life',
        'lifecycle.stage_unknown' => 'Unknown',
        'lifecycle.stale' => 'Lifecycle metadata is stale; support status is reported as unknown.',
        'group.ext_empty' => 'Extensions',
        'ui.collector_failed' => 'Collection failed',
        'desc.collector_failed' => 'This section could not be collected due to a runtime error or environment restriction; remaining sections are still shown.',
    ];
    return $dict;
}

/* ============================================================================
 *  SOFTWARE SUPPORT LIFECYCLE
 *  Small, offline, date-stamped registry. No network access is performed.
 * ==========================================================================*/

/**
 * Upstream lifecycle metadata.
 *
 * Every entry records the upstream source and the date this snapshot was
 * verified. A version branch that is not present is reported as Unknown rather
 * than guessed. Vendor backports (for example a distribution that maintains an
 * older branch) are deliberately not represented here: only upstream support
 * is described.
 */
function naab_lifecycle_registry()
{
    return [
        'as_of' => '2026-12-10',
        'products' => [
            'php' => [
                'source' => 'https://www.php.net/supported-versions.php',
                'label'  => 'PHP',
                'branches' => [
                    '5.6' => ['active_end' => '2017-12-31', 'eol' => '2018-12-31'],
                    '7.0' => ['active_end' => '2017-12-03', 'eol' => '2019-01-10'],
                    '7.1' => ['active_end' => '2018-12-01', 'eol' => '2019-12-01'],
                    '7.2' => ['active_end' => '2019-11-30', 'eol' => '2020-11-30'],
                    '7.3' => ['active_end' => '2020-12-06', 'eol' => '2021-12-06'],
                    '7.4' => ['active_end' => '2021-11-28', 'eol' => '2022-11-28'],
                    '8.0' => ['active_end' => '2022-11-26', 'eol' => '2023-11-26'],
                    '8.1' => ['active_end' => '2023-11-25', 'eol' => '2025-12-31'],
                    '8.2' => ['active_end' => '2024-12-31', 'eol' => '2026-12-31'],
                    '8.3' => ['active_end' => '2025-12-31', 'eol' => '2027-12-31'],
                    '8.4' => ['active_end' => '2026-12-31', 'eol' => '2028-12-31'],
                    '8.5' => ['active_end' => '2027-12-31', 'eol' => '2029-12-31'],
                    '8.6' => ['active_end' => '2028-12-31', 'eol' => '2030-12-31'],
                ],
            ],
            'python' => [
                'source' => 'https://devguide.python.org/versions/',
                'label'  => 'Python',
                'branches' => [
                    '2.7'  => ['active_end' => '2020-04-01', 'eol' => '2020-04-01'],
                    '3.6'  => ['active_end' => '2021-12-23', 'eol' => '2021-12-23'],
                    '3.7'  => ['active_end' => '2023-06-27', 'eol' => '2023-06-27'],
                    '3.8'  => ['active_end' => '2024-10-07', 'eol' => '2024-10-07'],
                    '3.9'  => ['active_end' => '2025-10-31', 'eol' => '2025-10-31'],
                    '3.10' => ['active_end' => '2026-10-01', 'eol' => '2026-10-01'],
                    '3.11' => ['active_end' => '2027-10-31', 'eol' => '2027-10-31'],
                    '3.12' => ['active_end' => '2028-10-31', 'eol' => '2028-10-31'],
                    '3.13' => ['active_end' => '2029-10-31', 'eol' => '2029-10-31'],
                    '3.14' => ['active_end' => '2030-10-31', 'eol' => '2030-10-31'],
                    '3.15' => ['active_end' => '2031-10-31', 'eol' => '2031-10-31'],
                ],
            ],
            'node' => [
                'source' => 'https://nodejs.org/en/about/previous-releases',
                'label'  => 'Node.js',
                'branches' => [
                    '12' => ['active_end' => '2020-04-30', 'eol' => '2022-04-30'],
                    '14' => ['active_end' => '2021-04-30', 'eol' => '2023-04-30'],
                    '16' => ['active_end' => '2022-04-30', 'eol' => '2023-09-11'],
                    '18' => ['active_end' => '2023-10-18', 'eol' => '2025-04-30'],
                    '19' => ['active_end' => '2023-04-01', 'eol' => '2023-06-01'],
                    '20' => ['active_end' => '2024-10-22', 'eol' => '2026-04-30'],
                    '21' => ['active_end' => '2024-04-01', 'eol' => '2024-06-01'],
                    '22' => ['active_end' => '2025-10-21', 'eol' => '2027-04-30'],
                    '23' => ['active_end' => '2025-04-01', 'eol' => '2025-06-01'],
                    '24' => ['active_end' => '2026-10-20', 'eol' => '2028-04-30'],
                    '25' => ['active_end' => '2026-04-01', 'eol' => '2026-06-01'],
                    '26' => ['active_end' => '2027-10-20', 'eol' => '2029-04-30'],
                ],
            ],
        ],
    ];
}

/** Extract the lifecycle branch for a product from a full version string. */
function naab_lifecycle_branch($product, $version)
{
    if (!is_string($version) || $version === '') {
        return null;
    }
    if ($product === 'node') {
        return preg_match('/^v?(\d+)/', $version, $m) ? $m[1] : null;
    }
    return preg_match('/^v?(\d+\.\d+)/', $version, $m) ? $m[1] : null;
}

/**
 * Assess upstream support for a product version.
 *
 * Returns stage (active|security|eol|unknown), status, dates, source and the
 * metadata verification date. It never claims vendor backports.
 */
function naab_lifecycle_assess($product, $version, $onDate = null)
{
    $registry = naab_lifecycle_registry();
    $today = $onDate !== null ? (string) $onDate : date('Y-m-d');
    $result = [
        'product' => $product,
        'version' => $version,
        'branch'  => naab_lifecycle_branch($product, $version),
        'stage'   => 'unknown',
        'status'  => NStatus::INFO,
        'active_end' => null,
        'eol'     => null,
        'source'  => null,
        'as_of'   => $registry['as_of'],
        'note'    => 'lifecycle_unknown',
    ];
    if (!isset($registry['products'][$product])) {
        return $result;
    }
    $meta = $registry['products'][$product];
    $result['source'] = $meta['source'];
    if ($result['branch'] === null || !isset($meta['branches'][$result['branch']])) {
        return $result;
    }
    $ageDays = (strtotime($today) - strtotime($registry['as_of'])) / 86400;
    if ($ageDays > 365) {
        // Stale metadata must not be presented as a current support verdict.
        $result['note'] = 'lifecycle_stale';
        return $result;
    }
    $branch = $meta['branches'][$result['branch']];
    $result['active_end'] = $branch['active_end'];
    $result['eol'] = $branch['eol'];

    if ($today > $branch['eol']) {
        $result['stage'] = 'eol';
        $result['status'] = NStatus::WARNING;
        $result['note'] = 'lifecycle_eol';
    } elseif ($branch['active_end'] !== null && $today > $branch['active_end']) {
        $result['stage'] = 'security';
        $result['status'] = NStatus::INFO;
        $result['note'] = 'lifecycle_security_only';
    } else {
        $result['stage'] = 'active';
        $result['status'] = NStatus::GOOD;
        $result['note'] = 'lifecycle_active';
    }
    return $result;
}

/** Human label key for a lifecycle stage. */
function naab_lifecycle_stage_key($stage)
{
    $map = [
        'active'   => 'lifecycle.stage_active',
        'security' => 'lifecycle.stage_security',
        'eol'      => 'lifecycle.stage_eol',
        'unknown'  => 'lifecycle.stage_unknown',
    ];
    return isset($map[$stage]) ? $map[$stage] : 'lifecycle.stage_unknown';
}

/* ============================================================================
 *  COLLECTORS — web, PHP runtime, extensions, configuration, software
 * ==========================================================================*/

function naab_collect_web()
{
    $httpsContext = naab_https_context();
    $web = [
        'software'   => naab_safe_version(naab_server('SERVER_SOFTWARE')),
        'sapi'       => PHP_SAPI,
        'type'       => null,
        'mpm'        => null,
        'modules'    => null,
        'modules_total' => null,
        'https'      => !empty($httpsContext['https']),
        'https_source' => $httpsContext['source'],
        'protocol'   => naab_safe_version(naab_server('SERVER_PROTOCOL')),
        'headers'    => [],
        'gateway'    => naab_safe_version(naab_server('GATEWAY_INTERFACE')),
        'fcgi'       => false,
        'source'     => [],
        'notes'      => [],
    ];

    $software = strtolower((string) $web['software']);
    $sapi = strtolower((string) PHP_SAPI);

    // LiteSpeed banners also contain "Apache" for compatibility, so the
    // more specific product token must win over the generic Apache check.
    if (strpos($software, 'litespeed') !== false || strpos($software, 'openlitespeed') !== false || strpos($sapi, 'litespeed') !== false) {
        $web['type'] = 'LiteSpeed';
    } elseif (strpos($software, 'apache') !== false || strpos($sapi, 'apache') !== false) {
        $web['type'] = 'Apache';
    } elseif (strpos($software, 'nginx') !== false) {
        $web['type'] = 'Nginx';
    } elseif (strpos($software, 'microsoft-iis') !== false || strpos($software, 'iis') !== false || strpos($sapi, 'isapi') !== false) {
        $web['type'] = 'IIS';
    } elseif (strpos($software, 'caddy') !== false) {
        $web['type'] = 'Caddy';
    } elseif (strpos($software, 'cloudflare') !== false) {
        $web['type'] = 'Cloudflare (reverse proxy)';
    } elseif ($web['software'] !== null) {
        $web['type'] = 'Other';
    }

    if (strpos($sapi, 'fpm') !== false) {
        $web['fcgi'] = true;
        $web['notes'][] = 'php_fpm';
    } elseif (strpos($sapi, 'cgi') !== false || strpos($sapi, 'fcgi') !== false) {
        $web['fcgi'] = true;
        $web['notes'][] = 'fastcgi';
    }
    if ((strpos($sapi, 'apache') !== false) && function_exists('apache_get_modules')) {
        $modules = @apache_get_modules();
        if (is_array($modules)) {
            $web['modules_total'] = count($modules);
            $web['modules'] = array_slice(array_values($modules), 0, 200);
        }
    }
    // Apache MPM is visible as a module file name on Debian/RHEL layouts.
    // Only an enabled module on an Apache host counts; merely-available
    // packages (or Apache files on an Nginx host) prove nothing.
    $mpmDirs = $web['type'] === 'Apache'
        ? ['/etc/apache2/mods-enabled', '/etc/httpd/mods-enabled']
        : [];
    foreach ($mpmDirs as $mpmDir) {
        $entries = naab_list_dir($mpmDir, 500);
        if ($entries === null) {
            continue;
        }
        foreach ($entries as $entry) {
            if (preg_match('/^mpm_(prefork|worker|event)\.load$/', $entry, $mm)) {
                $web['mpm'] = $mm[1];
                $web['source'][] = $mpmDir;
                break 2;
            }
        }
    }
    if (function_exists('apache_get_version')) {
        $version = @apache_get_version();
        if (is_string($version) && $version !== '') {
            $web['apache_version'] = naab_safe_version($version);
        }
    }

    $rawHeaders = function_exists('headers_list') ? @headers_list() : [];
    if (is_array($rawHeaders)) {
        foreach ($rawHeaders as $header) {
            if (!is_string($header) || strpos($header, ':') === false) {
                continue;
            }
            list($name, $value) = explode(':', $header, 2);
            $name = strtolower(trim($name));
            $value = trim($value);
            // Allowlist at collection: only the exported security headers
            // (plus powered-by/server) are ever retained, so no other
            // response header value can leak into the report context.
            if (!in_array($name, ['x-frame-options', 'x-content-type-options', 'referrer-policy',
                'content-security-policy', 'strict-transport-security', 'permissions-policy',
                'x-powered-by', 'server'], true)) {
                continue;
            }
            if (naab_is_sensitive_name($name)) {
                continue;
            }
            // Never export the per-request CSP nonce; keep the policy shape.
            if ($name === 'content-security-policy') {
                $value = naab_redact_csp_header($value);
            }
            // Preserve duplicate headers: overwriting would hide an earlier
            // weakening policy behind a later restrictive one.
            $web['headers'][$name] = isset($web['headers'][$name])
                ? $web['headers'][$name] . ' | ' . $value
                : $value;
        }
        $web['source'][] = 'headers_list()';
    }

    return $web;
}

function naab_collect_php_runtime()
{
    $ini = function ($name) {
        $v = naab_safe_ini_get($name);
        return $v === false ? null : $v;
    };

    $rusage = null;
    if (function_exists('getrusage')) {
        $ru = @getrusage();
        if (is_array($ru)) {
            $rusage = [
                'user' => isset($ru['ru_utime.tv_sec']) ? (int) $ru['ru_utime.tv_sec'] + (isset($ru['ru_utime.tv_usec']) ? (int) $ru['ru_utime.tv_usec'] / 1000000 : 0) : null,
                'system' => isset($ru['ru_stime.tv_sec']) ? (int) $ru['ru_stime.tv_sec'] + (isset($ru['ru_stime.tv_usec']) ? (int) $ru['ru_stime.tv_usec'] / 1000000 : 0) : null,
            ];
        }
    }

    $binary = defined('PHP_BINARY') ? PHP_BINARY : null;
    $sapiLower = strtolower((string) PHP_SAPI);
    $binaryRole = 'php';
    if (strpos($sapiLower, 'fpm') !== false) {
        $binaryRole = 'fpm';
    } elseif (strpos($sapiLower, 'apache') !== false || strpos($sapiLower, 'isapi') !== false) {
        $binaryRole = 'apache_module';
    } elseif (strpos($sapiLower, 'cgi') !== false || strpos($sapiLower, 'fcgi') !== false) {
        $binaryRole = 'cgi';
    } elseif ($sapiLower === 'cli' || strpos($sapiLower, 'cli-server') !== false) {
        $binaryRole = 'cli';
    }
    $cliCandidate = null;
    if ($binaryRole === 'cli' && $binary !== null) {
        $cliCandidate = $binary;
    } else {
        // One shared candidate list with the software inventory (including
        // versioned distro names), and presence alone is not identity:
        // on POSIX the candidate must also be executable when observable.
        $winCli = (DIRECTORY_SEPARATOR === '\\' && defined('PHP_BINDIR')) ? PHP_BINDIR . DIRECTORY_SEPARATOR . 'php.exe' : null;
        $posixCli = defined('PHP_BINDIR') ? PHP_BINDIR . '/php' : null;
        $definitions = naab_software_definitions();
        $candidates = array_values(array_unique(array_merge(
            [$winCli, $posixCli],
            isset($definitions['php_cli']['paths']) ? $definitions['php_cli']['paths'] : []
        )));
        foreach ($candidates as $candidate) {
            if (naab_fs_is_file_tri($candidate) === true
                && (DIRECTORY_SEPARATOR === '\\' || naab_fs_is_executable_tri($candidate) !== false)) {
                $cliCandidate = $candidate;
                break;
            }
        }
    }
    // session_start disabled != session support absent: only a definitely
    // unloaded session extension is a definite No; otherwise unknown.
    $sessionEnabled = function_exists('session_start') ? true
        : (naab_extension_loaded_tri('session') === false ? false : null);
    $opcacheAvailable = function_exists('opcache_get_status') ? true
        : naab_extension_loaded_tri('Zend OPcache');
    $uploadTmp = naab_upload_tmp_info();
    list($processUser) = naab_process_user();
    // ini_get('error_reporting') is '' when no ini entry exists, although
    // PHP applies a compiled default; the runtime mask is the truth.
    $errorReportingRuntime = naab_error_reporting_runtime();
    $disabledFunctions = $ini('disable_functions');
    $loadedExtList = function_exists('get_loaded_extensions') ? @get_loaded_extensions(false) : null;
    $zendExtList = function_exists('get_loaded_extensions') ? @get_loaded_extensions(true) : null;

    return [
        'version'            => PHP_VERSION,
        'version_id'         => PHP_VERSION_ID,
        'sapi'               => PHP_SAPI,
        'zend_version'       => function_exists('zend_version') ? naab_safe_version(@zend_version()) : null,
        'zend_extension'     => defined('ZEND_EXTENSION_VERSION') ? naab_safe_version(ZEND_EXTENSION_VERSION) : (defined('ZEND_VERSION') ? naab_safe_version(ZEND_VERSION) : null),
        'architecture'       => function_exists('php_uname') ? naab_safe_version(@php_uname('m')) : null,
        'int_size'           => PHP_INT_SIZE,
        'int_size_bits'      => PHP_INT_SIZE * 8,
        'os'                 => PHP_OS,
        'family'             => defined('PHP_OS_FAMILY') ? PHP_OS_FAMILY : PHP_OS,
        'thread_safe'        => defined('ZEND_THREAD_SAFE') ? (bool) ZEND_THREAD_SAFE : null,
        'debug_build'        => defined('ZEND_DEBUG_BUILD') ? (bool) ZEND_DEBUG_BUILD : null,
        'ini_file'           => function_exists('php_ini_loaded_file') ? (php_ini_loaded_file() ?: null) : null,
        'ini_scanned'        => function_exists('php_ini_scanned_files') ? (php_ini_scanned_files() ?: null) : null,
        'include_path'       => $ini('include_path'),
        'timezone'           => function_exists('date_default_timezone_get') ? @date_default_timezone_get() : null,
        'memory_limit'       => $ini('memory_limit'),
        'upload_max'         => $ini('upload_max_filesize'),
        'post_max'           => $ini('post_max_size'),
        'max_exec'           => $ini('max_execution_time'),
        'max_input_time'     => $ini('max_input_time'),
        'max_input_vars'     => $ini('max_input_vars'),
        'max_file_uploads'   => $ini('max_file_uploads'),
        'output_buffering'   => $ini('output_buffering'),
        'zlib_compression'   => $ini('zlib.output_compression'),
        'error_reporting'    => $errorReportingRuntime !== null ? (string) $errorReportingRuntime : $ini('error_reporting'),
        'error_reporting_text' => $errorReportingRuntime !== null
            ? naab_error_reporting_text($errorReportingRuntime)
            : naab_error_reporting_text($ini('error_reporting')),
        'log_errors'         => $ini('log_errors'),
        'display_errors'     => $ini('display_errors'),
        'display_startup'    => $ini('display_startup_errors'),
        'file_uploads'       => $ini('file_uploads'),
        'short_open_tag'     => $ini('short_open_tag'),
        'allow_url_fopen'    => $ini('allow_url_fopen'),
        'allow_url_include'  => $ini('allow_url_include'),
        'disabled_functions' => $disabledFunctions,
        'disabled_functions_unavailable' => !function_exists('ini_get'),
        'open_basedir'       => $ini('open_basedir'),
        'realpath_size'      => $ini('realpath_cache_size'),
        'realpath_ttl'       => $ini('realpath_cache_ttl'),
        'session_enabled'    => $sessionEnabled,
        'opcache_available'  => $opcacheAvailable,
        'pid'                => function_exists('getmypid') ? @getmypid() : null,
        'current_user'       => function_exists('get_current_user') ? (($cu = @get_current_user()) !== false && $cu !== '' ? $cu : null) : null,
        'process_user'       => $processUser,
        'rusage'             => $rusage,
        'memory'             => function_exists('memory_get_usage') ? memory_get_usage(true) : null,
        'peak'               => function_exists('memory_get_peak_usage') ? memory_get_peak_usage(true) : null,
        'upload_tmp'         => $ini('upload_tmp_dir'),
        'upload_tmp_explicit' => $uploadTmp['explicit'],
        'upload_tmp_effective' => $uploadTmp['path'],
        'upload_tmp_writable' => $uploadTmp['writable'],
        'sys_temp'           => function_exists('sys_get_temp_dir') ? @sys_get_temp_dir() : null,
        'gc_enabled'         => function_exists('gc_enabled') ? (bool) @gc_enabled() : null,
        'default_socket_timeout' => $ini('default_socket_timeout'),
        'php_binary'         => $binary,
        'php_binary_role'    => $binaryRole,
        'php_cli_binary'     => $cliCandidate,
        'loaded_extensions'  => is_array($loadedExtList) ? count($loadedExtList) : null,
        'zend_extensions'    => is_array($zendExtList) ? count($zendExtList) : null,
        'ini_all_available'  => function_exists('ini_get_all'),
    ];
}

function naab_extension_categories()
{
    return [
        'extcat.core'        => ['core', 'date', 'filter', 'hash', 'json', 'spl', 'tokenizer', 'standard', 'reflection', 'pcre', 'random', 'ctype', 'zend opcache', 'zend optimizer'],
        'extcat.database'    => ['mysqli', 'pdo', 'pdo_mysql', 'pdo_pgsql', 'pdo_sqlite', 'pdo_sqlsrv', 'pgsql', 'sqlite3', 'sqlsrv', 'oci8', 'mongodb', 'odbc', 'pdo_odbc', 'pdo_firebird', 'interbase', 'dba', 'mysqlnd'],
        'extcat.security'    => ['openssl', 'sodium', 'ldap', 'bcmath'],
        'extcat.network'     => ['curl', 'sockets', 'ftp', 'imap', 'soap', 'snmp'],
        'extcat.image'       => ['gd', 'imagick', 'exif', 'fileinfo'],
        'extcat.xml'         => ['dom', 'xml', 'simplexml', 'xmlreader', 'xmlwriter', 'xsl', 'libxml'],
        'extcat.performance' => ['opcache', 'apcu', 'redis', 'memcached', 'memcache'],
        'extcat.text'        => ['mbstring', 'iconv', 'intl', 'gettext'],
        'extcat.archive'     => ['zlib', 'zip', 'phar', 'bz2'],
        'extcat.system'      => ['pcntl', 'posix', 'sysvmsg', 'sysvsem', 'sysvshm', 'shmop', 'ffi'],
    ];
}

/**
 * Canonical identity for an extension name.
 *
 * get_loaded_extensions(true) may return a marketing alias for the same
 * module ("the ionCube PHP Loader" versus "ionCube Loader"). Only justified
 * aliases are merged; every original name is preserved as evidence.
 */
function naab_extension_identity($name)
{
    $n = strtolower(trim((string) $name));
    $n = preg_replace('/\s+/', ' ', $n);
    $n = preg_replace('/^the /', '', $n);
    if (strpos($n, 'ioncube') !== false) {
        return 'ioncube loader';
    }
    return $n;
}

function naab_collect_extensions()
{
    // When the listing function itself is unavailable/disabled, totals must
    // stay null (Unknown) instead of collapsing to a fabricated zero.
    $extAvailable = function_exists('get_loaded_extensions');
    $regular = $extAvailable ? @get_loaded_extensions(false) : null;
    $zend = $extAvailable ? @get_loaded_extensions(true) : null;
    if (!is_array($regular)) {
        $regular = null;
    }
    if (!is_array($zend)) {
        $zend = null;
    }
    $categories = naab_extension_categories();
    $modules = [];

    foreach ([['names' => $regular === null ? [] : $regular, 'source' => 'get_loaded_extensions()', 'zend' => false],
              ['names' => $zend === null ? [] : $zend, 'source' => 'get_loaded_extensions(true)', 'zend' => true]] as $set) {
        foreach ($set['names'] as $name) {
            $identity = naab_extension_identity($name);
            if (!isset($modules[$identity])) {
                $modules[$identity] = [
                    'name' => $name,
                    'names' => [],
                    'sources' => [],
                    'zend' => false,
                    'version' => null,
                    'functions' => null,
                ];
            }
            $module = &$modules[$identity];
            if (!in_array($name, $module['names'], true)) {
                $module['names'][] = $name;
            }
            if (!in_array($set['source'], $module['sources'], true)) {
                $module['sources'][] = $set['source'];
            }
            if ($set['zend']) {
                $module['zend'] = true;
            }
            // Prefer a readable name from the regular extension list.
            if (!$set['zend']) {
                $module['name'] = $name;
            }
            if (function_exists('phpversion')) {
                $v = @phpversion($name);
                if (is_string($v) && $v !== '' && $module['version'] === null) {
                    $module['version'] = naab_safe_version($v);
                }
            }
            if (function_exists('get_extension_funcs')) {
                $funcs = @get_extension_funcs($name);
                if (is_array($funcs) && ($module['functions'] === null || count($funcs) > $module['functions'])) {
                    $module['functions'] = count($funcs);
                }
            }
            unset($module);
        }
    }

    // ionCube exposes its version through the regular module name only on some
    // builds; try the documented helper once before declaring it unavailable.
    if (isset($modules['ioncube loader']) && $modules['ioncube loader']['version'] === null) {
        if (function_exists('ionCube_Loader_version')) {
            $v = @ionCube_Loader_version();
            if (is_string($v) && $v !== '') {
                $modules['ioncube loader']['version'] = naab_safe_version($v);
            }
        }
        if ($modules['ioncube loader']['version'] === null && function_exists('phpversion')) {
            foreach (['ionCube Loader', 'ionCube', 'the ionCube PHP Loader'] as $alias) {
                $v = @phpversion($alias);
                if (is_string($v) && $v !== '') {
                    $modules['ioncube loader']['version'] = naab_safe_version($v);
                    break;
                }
            }
        }
    }

    $list = [];
    foreach ($modules as $identity => $module) {
        $lower = strtolower($module['name']);
        $category = 'extcat.other';
        foreach ($categories as $catKey => $names) {
            if (in_array($lower, $names, true)) {
                $category = $catKey;
                break;
            }
        }
        $version = $module['version'];
        $list[] = [
            'name'        => $module['name'],
            'identity'    => $identity,
            'detected_names' => $module['names'],
            'sources'     => $module['sources'],
            'version'     => $version,
            'version_kind' => $version !== null ? 'php_extension' : null,
            'type'        => $module['zend'] ? 'zend' : 'php',
            'functions'   => $module['functions'],
            'category'    => $category,
        ];
    }
    usort($list, function ($a, $b) {
        return strcasecmp($a['name'], $b['name']);
    });

    $counts = [];
    $zendModules = 0;
    foreach ($list as $ext) {
        $counts[$ext['category']] = isset($counts[$ext['category']]) ? $counts[$ext['category']] + 1 : 1;
        if ($ext['type'] === 'zend') {
            $zendModules++;
        }
    }

    return [
        'list'   => $list,
        'counts' => $counts,
        'available' => $extAvailable && $regular !== null && $zend !== null,
        'total'  => ($extAvailable && $regular !== null && $zend !== null) ? count($list) : null,
        'php_count' => ($extAvailable && $regular !== null && $zend !== null) ? count($list) - $zendModules : null,
        'zend_count' => ($extAvailable && $regular !== null && $zend !== null) ? $zendModules : null,
        'raw_regular_count' => $regular !== null ? count($regular) : null,
        'raw_zend_count'    => $zend !== null ? count($zend) : null,
    ];
}

/** Flat INI directive registry names (single source: naab_ini_categories). */
function naab_ini_registry_names()
{
    $names = [];
    foreach (naab_ini_categories() as $groupNames) {
        foreach ($groupNames as $name) {
            $names[] = $name;
        }
    }
    return $names;
}

function naab_collect_php_config()
{
    $config = ['directives' => [], 'source' => null,
        'ini_available' => function_exists('ini_get_all') || function_exists('ini_get')];
    $registry = array_flip(naab_ini_registry_names());
    if (function_exists('ini_get_all')) {
        $all = @ini_get_all(null, true);
        if (is_array($all)) {
            $config['source'] = 'ini_get_all()';
            foreach ($all as $name => $entry) {
                // Allowlist at collection: only registry directives are
                // retained, never the full ini table (paths/secrets of
                // unrelated extensions stay out of the report context).
                if (!isset($registry[$name])) {
                    continue;
                }
                $config['directives'][$name] = [
                    'global' => isset($entry['global_value']) ? $entry['global_value'] : null,
                    'local'  => isset($entry['local_value']) ? $entry['local_value'] : null,
                    'access' => isset($entry['access']) ? (int) $entry['access'] : null,
                ];
            }
        }
    }
    if (!$config['directives'] && function_exists('ini_get')) {
        // Fallback set is the registry itself, so it can never drift from
        // the assessed directive list again.
        foreach (naab_ini_registry_names() as $name) {
            $v = naab_safe_ini_get($name);
            if ($v !== false) {
                // ini_get() yields only the local value; copying it into
                // "global" would fabricate Master == Current and hide real
                // per-directory/per-pool overrides. Master stays unknown.
                $config['directives'][$name] = ['global' => null, 'local' => $v, 'access' => null];
            }
        }
        $config['source'] = 'ini_get()';
    }
    // When both ini functions are disabled the source stays null: claiming
    // ini_get() supplied values that were never read would be fabrication.
    return $config;
}

function naab_collect_database()
{
    $db = [
        'pdo_drivers' => null,
        'pdo_list' => [],
        'items' => [],
        'notes' => [],
    ];

    if (class_exists('PDO') && method_exists('PDO', 'getAvailableDrivers')) {
        $drivers = @PDO::getAvailableDrivers();
        if (is_array($drivers)) {
            $db['pdo_list'] = array_values($drivers);
            $db['pdo_drivers'] = $drivers ? implode(', ', $drivers) : naab_t('ui.none');
        }
    }

    $db['items'] = [
        'mysqli' => [
            'loaded'  => naab_extension_loaded_tri('mysqli'),
            'version' => function_exists('mysqli_get_client_info') ? naab_safe_version(@mysqli_get_client_info()) : null,
        ],
        'pdo' => [
            'loaded'  => naab_extension_loaded_tri('pdo'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pdo')) : null,
        ],
        'pdo_mysql' => ['loaded' => naab_extension_loaded_tri('pdo_mysql'), 'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pdo_mysql')) : null],
        'pgsql' => [
            'loaded'  => naab_extension_loaded_tri('pgsql'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pgsql')) : null,
        ],
        'pdo_pgsql' => ['loaded' => naab_extension_loaded_tri('pdo_pgsql'), 'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pdo_pgsql')) : null],
        'sqlite3' => [
            'loaded'  => naab_extension_loaded_tri('sqlite3'),
            'version' => (class_exists('SQLite3') && method_exists('SQLite3', 'version')) ? (($sv = @SQLite3::version()) && isset($sv['versionString']) ? naab_safe_version($sv['versionString']) : null) : null,
        ],
        'pdo_sqlite' => ['loaded' => naab_extension_loaded_tri('pdo_sqlite'), 'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pdo_sqlite')) : null],
        'sqlsrv' => [
            'loaded'  => naab_extension_loaded_tri('sqlsrv'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('sqlsrv')) : null,
        ],
        'pdo_sqlsrv' => ['loaded' => naab_extension_loaded_tri('pdo_sqlsrv'), 'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pdo_sqlsrv')) : null],
        'oci8' => [
            'loaded'  => naab_extension_loaded_tri('oci8'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('oci8')) : null,
        ],
        'mongodb' => [
            'loaded'  => naab_extension_loaded_tri('mongodb'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('mongodb')) : null,
        ],
        'interbase' => ['loaded' => naab_extension_loaded_tri('interbase'), 'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('interbase')) : null],
        'pdo_firebird' => ['loaded' => naab_extension_loaded_tri('pdo_firebird'), 'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pdo_firebird')) : null],
        'odbc' => [
            'loaded'  => naab_extension_loaded_tri('odbc'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('odbc')) : null,
        ],
        'pdo_odbc' => ['loaded' => naab_extension_loaded_tri('pdo_odbc'), 'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pdo_odbc')) : null],
    ];

    // Link each driver to the PDO driver list where PDO has an equivalent.
    $pdoMap = [
        'pdo_mysql' => 'mysql', 'pdo_pgsql' => 'pgsql', 'pdo_sqlite' => 'sqlite',
        'pdo_sqlsrv' => 'sqlsrv', 'pdo_odbc' => 'odbc', 'pdo_firebird' => 'firebird',
    ];
    foreach ($db['items'] as $key => &$entry) {
        $entry['pdo_driver'] = null;
        if (isset($pdoMap[$key])) {
            $entry['pdo_driver'] = in_array($pdoMap[$key], $db['pdo_list'], true) ? $pdoMap[$key] : null;
        }
        // Positive evidence is definite even when extension_loaded() is
        // disabled: a listed PDO driver or a client version proves loaded.
        if ($entry['loaded'] === null && ($entry['pdo_driver'] !== null
            || (isset($entry['version']) && $entry['version'] !== null))) {
            $entry['loaded'] = true;
        } elseif ($entry['loaded'] === null && function_exists('phpversion')
            && !in_array($key, ['mysqli', 'sqlite3'], true) && @phpversion($key) === false) {
            $entry['loaded'] = false; // phpversion() false is definite absence
        }
    }
    unset($entry);

    return $db;
}

function naab_software_definitions()
{
    // Keep the allowlist explicit; never resolve binaries from user input.
    return [
        'php_cli' => [
            // Versioned names cover Debian/Ubuntu installs that ship only
            // php8.x (no unversioned php) from the distro packages.
            'paths' => ['/usr/bin/php', '/usr/local/bin/php', '/usr/local/php/bin/php', '/usr/bin/php8.5', '/usr/bin/php8.4', '/usr/bin/php8.3', '/usr/bin/php8.2', '/usr/bin/php8.1', '/usr/bin/php8.0', '/usr/bin/php7.4', 'C:\\php\\php.exe', 'C:\\xampp\\php\\php.exe'],
            'args'  => ['-v'],
        ],
        'php_fpm' => ['paths' => ['/usr/sbin/php-fpm', '/usr/local/sbin/php-fpm', '/usr/sbin/php-fpm8.5', '/usr/sbin/php-fpm8.4', '/usr/sbin/php-fpm8.3', '/usr/sbin/php-fpm8.2', '/usr/sbin/php-fpm8.1', '/usr/sbin/php-fpm8.0', '/usr/sbin/php-fpm7.4'], 'args' => ['-v']],
        'nginx'   => ['paths' => ['/usr/sbin/nginx', '/usr/bin/nginx'], 'args' => ['-v']],
        'apache'  => ['paths' => ['/usr/sbin/apache2', '/usr/sbin/httpd', '/usr/bin/httpd'], 'args' => ['-v']],
        'litespeed' => ['paths' => ['/usr/local/lsws/bin/lshttpd', '/usr/local/lsws/bin/openlitespeed'], 'args' => ['-v']],
        // Debian/Ubuntu's php*-fpm packages ship only the versioned binary
        // (e.g. /usr/sbin/php-fpm8.3); without these the inventory would
        // report php-fpm missing while it is serving the request.
        'mysql'   => ['paths' => ['/usr/bin/mysql', '/usr/local/bin/mysql'], 'args' => ['--version']],
        'psql'    => ['paths' => ['/usr/bin/psql', '/usr/local/bin/psql'], 'args' => ['--version']],
        'sqlite3' => ['paths' => ['/usr/bin/sqlite3', '/usr/local/bin/sqlite3'], 'args' => ['--version']],
        'redis'   => ['paths' => ['/usr/bin/redis-server', '/usr/local/bin/redis-server'], 'args' => ['--version']],
        'memcached' => ['paths' => ['/usr/bin/memcached', '/usr/local/bin/memcached'], 'args' => ['--version']],
        'python3' => ['paths' => ['/usr/bin/python3', '/usr/local/bin/python3', 'C:\\Python311\\python.exe'], 'args' => ['--version']],
        'python'  => ['paths' => ['/usr/bin/python', '/usr/local/bin/python'], 'args' => ['--version']],
        'node'    => ['paths' => ['/usr/bin/node', '/usr/local/bin/node', 'C:\\Program Files\\nodejs\\node.exe'], 'args' => ['--version']],
        'perl'    => ['paths' => ['/usr/bin/perl', '/usr/local/bin/perl'], 'args' => ['--version']],
        'ruby'    => ['paths' => ['/usr/bin/ruby', '/usr/local/bin/ruby'], 'args' => ['--version']],
        'composer' => ['paths' => ['/usr/local/bin/composer', '/usr/bin/composer'], 'args' => ['--version']],
        'git'     => ['paths' => ['/usr/bin/git', '/usr/local/bin/git', 'C:\\Program Files\\Git\\cmd\\git.exe'], 'args' => ['--version']],
        'npm'     => ['paths' => ['/usr/bin/npm', '/usr/local/bin/npm'], 'args' => ['--version']],
        'npx'     => ['paths' => ['/usr/bin/npx', '/usr/local/bin/npx'], 'args' => ['--version']],
        'curl'    => ['paths' => ['/usr/bin/curl', '/usr/local/bin/curl', 'C:\\Windows\\System32\\curl.exe'], 'args' => ['--version']],
        'wget'    => ['paths' => ['/usr/bin/wget', '/usr/local/bin/wget'], 'args' => ['--version']],
        'zip'     => ['paths' => ['/usr/bin/zip'], 'args' => ['--version']],
        'unzip'   => ['paths' => ['/usr/bin/unzip'], 'args' => ['-v']],
        'tar'     => ['paths' => ['/bin/tar', '/usr/bin/tar'], 'args' => ['--version']],
        'rsync'   => ['paths' => ['/usr/bin/rsync', '/usr/local/bin/rsync'], 'args' => ['--version']],
        'imagemagick' => ['paths' => ['/usr/bin/convert', '/usr/local/bin/convert'], 'args' => ['--version']],
        'ffmpeg'  => ['paths' => ['/usr/bin/ffmpeg', '/usr/local/bin/ffmpeg'], 'args' => ['-version']],
        'docker'  => ['paths' => ['/usr/bin/docker', '/usr/local/bin/docker'], 'args' => ['--version']],
        'podman'  => ['paths' => ['/usr/bin/podman', '/usr/local/bin/podman'], 'args' => ['--version']],
        'lxc'     => ['paths' => ['/usr/bin/lxc-info', '/usr/local/bin/lxc-info'], 'args' => ['--version']],
        'systemctl' => ['paths' => ['/usr/bin/systemctl', '/bin/systemctl'], 'args' => ['--version']],
        // Never probe /usr/bin/cron itself: the daemon ignores --version
        // semantics on some distros and would actually start, violating the
        // read-only contract. The crontab client is the safe probe target.
        'crontab' => ['paths' => ['/usr/bin/crontab'], 'args' => ['--version']],
        'apt'     => ['paths' => ['/usr/bin/apt', '/usr/bin/apt-get'], 'args' => ['--version']],
        'dnf'     => ['paths' => ['/usr/bin/dnf'], 'args' => ['--version']],
        'yum'     => ['paths' => ['/usr/bin/yum'], 'args' => ['--version']],
        'apk'     => ['paths' => ['/sbin/apk', '/usr/sbin/apk'], 'args' => ['--version']],
        'pacman'  => ['paths' => ['/usr/bin/pacman'], 'args' => ['--version']],
    ];
}


/** Parse Chrony's tracking output into a synchronization decision. */
function naab_parse_chrony_tracking($output)
{
    if (!is_string($output) || trim($output) === '') {
        return null;
    }
    if (preg_match('/Leap status\s*:\s*(Normal|Insert second|Delete second|Not synchronised)/i', $output, $m)) {
        // Insert/Delete second are synchronized states (leap second pending).
        return strtolower($m[1]) !== 'not synchronised';
    }
    return null;
}

/**
 * Parse a software version from a program's own banner.
 *
 * A client utility version is not the database server version. For MySQL and
 * MariaDB the "Distrib" token is authoritative; a bare "Ver 15.1" is the
 * client protocol version and is kept separately as utility_version.
 */
function naab_parse_software_output($key, $stdout, $stderr = '')
{
    $text = trim((string) $stdout);
    if ($text === '') {
        $text = trim((string) $stderr);
    }
    if ($text === '') {
        return ['version' => null, 'product' => null, 'utility_version' => null, 'version_kind' => null, 'banner' => null];
    }
    $lines = preg_split('/\r?\n/', $text);
    $banner = naab_safe_text(trim($lines[0]), 200);
    $out = ['version' => null, 'product' => null, 'utility_version' => null, 'version_kind' => null, 'banner' => $banner];

    if ($key === 'mysql') {
        if (preg_match('/Distrib\s+([0-9]+(?:\.[0-9]+)+)(?:[- ]([A-Za-z][A-Za-z0-9]*))?/i', $text, $m)) {
            $out['version'] = naab_safe_version($m[1]);
            $out['version_kind'] = 'client_distribution';
            if (!empty($m[2])) {
                $out['product'] = strcasecmp($m[2], 'mariadb') === 0 ? 'MariaDB' : 'MySQL';
            } elseif (stripos($text, 'mariadb') !== false) {
                $out['product'] = 'MariaDB';
            } else {
                $out['product'] = 'MySQL-compatible';
            }
            if (preg_match('/Ver\s+([0-9]+\.[0-9]+)/', $text, $v)) {
                $out['utility_version'] = $v[1];
            }
            return $out;
        }
        if (preg_match('/Ver\s+([0-9]+\.[0-9]+\.[0-9][0-9A-Za-z.\-_~]*)/', $text, $m)) {
            $out['version'] = naab_safe_version($m[1]);
            $out['version_kind'] = 'client_version';
            $out['product'] = stripos($text, 'mariadb') !== false ? 'MariaDB' : 'MySQL';
            return $out;
        }
        if (preg_match('/Ver\s+([0-9]+\.[0-9]+)/', $text, $m)) {
            $out['utility_version'] = $m[1];
            $out['version_kind'] = 'client_protocol';
            $out['product'] = stripos($text, 'mariadb') !== false ? 'MariaDB' : 'MySQL-compatible';
        }
        return $out;
    }

    if ($key === 'systemctl') {
        if (preg_match('/systemd\s+([0-9][0-9A-Za-z.\-_]*)/i', $text, $m)) {
            $out['version'] = naab_safe_version($m[1]);
            $out['product'] = 'systemd';
            $out['version_kind'] = 'utility_version';
            return $out;
        }
    }

    if ($key === 'apache') {
        if (preg_match('/Apache\/([0-9][0-9A-Za-z.\-_]*)/i', $text, $m)) {
            $out['version'] = naab_safe_version($m[1]);
            $out['product'] = 'Apache HTTP Server';
            $out['version_kind'] = 'server_version';
            return $out;
        }
    }

    if ($key === 'nginx') {
        if (preg_match('/nginx\/([0-9][0-9A-Za-z.\-_]*)/i', $text, $m)) {
            $out['version'] = naab_safe_version($m[1]);
            $out['product'] = 'nginx';
            $out['version_kind'] = 'server_version';
            return $out;
        }
    }

    if ($key === 'litespeed') {
        if (preg_match('/LiteSpeed\/([0-9][0-9A-Za-z.\-_]*)/i', $text, $m)) {
            $out['version'] = naab_safe_version($m[1]);
            $out['product'] = 'LiteSpeed';
            $out['version_kind'] = 'server_version';
            return $out;
        }
        // Slashless form printed by some editions, e.g.
        // "LiteSpeed Web Server Enterprise 5.0.4".
        if (preg_match('/LiteSpeed(?: Web Server)?(?: Enterprise| Community)?\s+([0-9][0-9A-Za-z.\-_]*)/i', $text, $m)) {
            $out['version'] = naab_safe_version($m[1]);
            $out['product'] = 'LiteSpeed';
            $out['version_kind'] = 'server_version';
            return $out;
        }
    }

    $out['version'] = naab_parse_version_output($text);
    $out['version_kind'] = $out['version'] !== null ? 'utility_version' : null;
    return $out;
}

function naab_collect_software()
{
    $disabled = (string) naab_safe_ini_get('disable_functions');
    $disabledList = array_filter(array_map('trim', explode(',', strtolower($disabled))));
    // Probe capability requires the full function set naab_run_command()
    // needs, not proc_open alone.
    $requiredProbeFns = ['proc_open', 'proc_close', 'proc_terminate', 'proc_get_status',
        'usleep', 'fread', 'fclose', 'feof', 'stream_set_blocking'];
    if (DIRECTORY_SEPARATOR !== '\\') {
        $requiredProbeFns[] = 'stream_select';
    }
    $procAvailable = true;
    foreach ($requiredProbeFns as $requiredFn) {
        if (!function_exists($requiredFn) || in_array($requiredFn, $disabledList, true)) {
            $procAvailable = false;
            break;
        }
    }
    $software = [
        'items' => [],
        'probes_enabled' => (bool) naab_config('command_probes', false),
        'probe_available' => $procAvailable,
        // A function in disable_functions also makes function_exists()
        // return false, so membership in the parsed list must be tested
        // before concluding proc_open is unavailable in this build.
        'probe_reason' => $procAvailable ? 'available' : (in_array('proc_open', $disabledList, true) ? 'proc_open_disabled' : 'probe_functions_unavailable'),
        'disabled_functions' => $disabled !== '' ? $disabled : null,
    ];

    foreach (naab_software_definitions() as $key => $def) {
        $found = null;
        $existenceUnknown = false;
        foreach ($def['paths'] as $candidate) {
            // Presence alone is not executability (Windows extension checks
            // are not meaningful, so only POSIX requires is_executable()).
            // A disabled predicate makes absence unprovable (unknown), while
            // a found executable remains definite positive evidence.
            $isFile = naab_fs_is_file_tri($candidate);
            if ($isFile === null) {
                $existenceUnknown = true;
                continue;
            }
            if ($isFile) {
                $isExec = DIRECTORY_SEPARATOR === '\\' ? true : naab_fs_is_executable_tri($candidate);
                // Keep candidate when executability is true or unobservable
                // (null, e.g. is_executable disabled); only definite false skips.
                if ($isExec !== false) {
                    $found = $candidate;
                    break;
                }
            }
        }
        $version = null;
        $parsed = null;
        $probe = ['ran' => false, 'reason' => null, 'exit' => null, 'timed_out' => false, 'banner' => null];
        $versionSource = null;
        if ($found !== null && $software['probes_enabled']) {
            if (!$software['probe_available']) {
                $probe['reason'] = $software['probe_reason'];
            } else {
                $result = naab_run_command(array_merge([$found], $def['args']), 800, 4096);
                $probe['ran'] = true;
                $probe['reason'] = $result['reason'];
                $probe['exit'] = $result['exit'];
                $probe['timed_out'] = $result['reason'] === 'timeout';
                // Many tools print their banner then exit non-zero for a
                // version flag: parse the banner anyway, keeping the
                // exit/timeout reason visible instead of discarding it.
                if ($result['ok'] || trim((string) $result['stdout']) !== '' || trim((string) $result['stderr']) !== '') {
                    $parsed = naab_parse_software_output($key, $result['stdout'], $result['stderr']);
                    $probe['banner'] = $parsed['banner'];
                    $version = $parsed['version'];
                    if ($version !== null) {
                        $versionSource = 'command';
                    } elseif ($result['ok'] && $parsed['utility_version'] !== null) {
                        $probe['reason'] = 'version_not_identified';
                    } elseif ($result['ok']) {
                        $probe['reason'] = 'version_not_parsed';
                    }
                }
            }
        } elseif ($found === null) {
            $probe['reason'] = $existenceUnknown ? 'restricted' : 'not_found';
        } else {
            $probe['reason'] = 'probes_disabled';
        }
        $software['items'][$key] = [
            'binary'         => $found,
            'version'        => $version,
            'version_source' => $versionSource,
            'product'        => $parsed !== null ? $parsed['product'] : null,
            'utility_version' => $parsed !== null ? $parsed['utility_version'] : null,
            'version_kind'   => $parsed !== null ? $parsed['version_kind'] : null,
            'probe'          => $probe,
            'metadata_only'  => false,
            'request_metadata' => null,
            'existence_unknown' => $found === null && $existenceUnknown,
        ];
    }

    // The current web server is already known from request metadata; it must
    // not disappear from Software just because no version command was run.
    $serverSoftware = isset($_SERVER['SERVER_SOFTWARE']) ? (string) $_SERVER['SERVER_SOFTWARE'] : '';
    if ($serverSoftware !== '') {
        $lower = strtolower($serverSoftware);
        $key = null;
        // Same precedence as the web collector: LiteSpeed banners contain
        // "Apache", so the specific token must win.
        if (strpos($lower, 'litespeed') !== false || strpos($lower, 'openlitespeed') !== false) {
            $key = 'litespeed';
        } elseif (strpos($lower, 'apache') !== false) {
            $key = 'apache';
        } elseif (strpos($lower, 'nginx') !== false) {
            $key = 'nginx';
        }
        if ($key !== null) {
            $metadataVersion = null;
            if (preg_match('/(?:Apache|nginx|LiteSpeed)\/([0-9][0-9A-Za-z.\-_]*)/i', $serverSoftware, $m)) {
                $metadataVersion = naab_safe_version($m[1]);
            }
            $item = &$software['items'][$key];
            $item['request_metadata'] = naab_safe_text($serverSoftware, 120);
            if ($item['version'] === null && $metadataVersion !== null) {
                // Only the request banner supplied a version; this is not a
                // successful command probe and must be labelled as metadata.
                $item['version'] = $metadataVersion;
                $item['version_source'] = 'request_metadata';
                $item['version_kind'] = 'server_banner';
                $item['metadata_only'] = true;
                if (empty($item['probe']['ran']) && ($item['probe']['reason'] === null || $item['probe']['reason'] === 'not_found')) {
                    $item['probe']['reason'] = 'request_metadata';
                }
            } elseif ($item['binary'] === null) {
                $item['metadata_only'] = true;
            } elseif ($item['version'] !== null) {
                $item['version_source'] = $item['version_source'] !== null ? $item['version_source'] : 'request_metadata';
                $item['metadata_only'] = $item['version_source'] === 'request_metadata';
            }
            // An executable that exists but whose probe failed stays detected;
            // the probe reason is preserved instead of being overwritten.
            unset($item);
        }
    }
    $software['current_server'] = naab_safe_text($serverSoftware, 120);

    return $software;
}

function naab_collect_cache()
{
    $cache = [
        'opcache' => null,
        // Loaded is definite when a status function exists or the
        // extension check says so; null when extension_loaded() is
        // disabled and no function proves it.
        'opcache_loaded' => function_exists('opcache_get_status') ? true
            : naab_extension_loaded_tri('Zend OPcache'),
        'apcu' => null,
        'realpath' => null,
        'source' => [],
    ];

    $opcacheIniEnabled = PHP_SAPI === 'cli'
        ? naab_ini_bool(naab_safe_ini_get('opcache.enable_cli'))
        : naab_ini_bool(naab_safe_ini_get('opcache.enable'));
    if (!function_exists('ini_get')) {
        $opcacheIniEnabled = null;
    }

    if (function_exists('opcache_get_status')) {
        $status = @opcache_get_status(false);
        if (is_array($status)) {
            $cache['opcache_loaded'] = true;
            $conf = function_exists('opcache_get_configuration') ? @opcache_get_configuration() : null;
            $cache['source'][] = 'opcache_get_status(false)';
            $hits = isset($status['opcache_statistics']['hits']) ? (int) $status['opcache_statistics']['hits'] : null;
            $misses = isset($status['opcache_statistics']['misses']) ? (int) $status['opcache_statistics']['misses'] : null;
            $cache['opcache'] = [
                'enabled'        => !empty($status['opcache_enabled']),
                'restricted'     => false,
                // Hit rate is n/a (null) before any lookup, never 0%/100%.
                'hit_rate'       => ($hits !== null && $misses !== null && ($hits + $misses) > 0
                    && isset($status['opcache_statistics']['opcache_hit_rate']))
                    ? round((float) $status['opcache_statistics']['opcache_hit_rate'], 1) : null,
                'hits'           => $hits,
                'misses'         => $misses,
                'scripts'        => isset($status['opcache_statistics']['num_cached_scripts']) ? (int) $status['opcache_statistics']['num_cached_scripts'] : null,
                'used_memory'    => isset($status['memory_usage']['used_memory']) ? (int) $status['memory_usage']['used_memory'] : null,
                'free_memory'    => isset($status['memory_usage']['free_memory']) ? (int) $status['memory_usage']['free_memory'] : null,
                'wasted_memory'  => isset($status['memory_usage']['wasted_memory']) ? (int) $status['memory_usage']['wasted_memory'] : null,
                'restart_pending' => !empty($status['restart_pending']),
                'max_files'      => isset($conf['directives']['opcache.max_accelerated_files']) ? $conf['directives']['opcache.max_accelerated_files'] : null,
                'memory_consumption' => isset($conf['directives']['opcache.memory_consumption']) ? $conf['directives']['opcache.memory_consumption'] : null,
                'jit'            => isset($status['jit']['enabled']) ? (bool) $status['jit']['enabled'] : null,
            ];
        } elseif ($opcacheIniEnabled === false) {
            // Status false + ini Off is a definite Off, not restricted.
            $cache['opcache'] = ['enabled' => false, 'restricted' => false];
        } else {
            // Status unavailable (restricted API): enabled follows ini,
            // unknown when ini itself is unobservable.
            $cache['opcache'] = ['enabled' => $opcacheIniEnabled, 'restricted' => true];
        }
    } elseif ($cache['opcache_loaded'] === true) {
        $cache['opcache'] = ['enabled' => $opcacheIniEnabled, 'restricted' => true];
    }

    // APCu: availability is the extension, not one function (apcu_cache_info
    // may be disabled while APCu works). Enabled respects apc.enable_cli
    // under CLI and apcu_enabled() when present; unknown when ini is
    // unobservable and no function can answer.
    $apcuLoaded = function_exists('apcu_cache_info') || function_exists('apcu_enabled')
        ? true : naab_extension_loaded_tri('apcu');
    $apcuVersion = function_exists('phpversion') ? naab_safe_version(@phpversion('apcu')) : null;
    if ($apcuLoaded === null && $apcuVersion !== null) {
        $apcuLoaded = true;
    } elseif ($apcuLoaded === null && function_exists('phpversion') && @phpversion('apcu') === false) {
        $apcuLoaded = false; // phpversion() false is definite absence
    }
    $apcuEnabled = null;
    if (function_exists('apcu_enabled')) {
        $apcuEnabled = (bool) @apcu_enabled();
    } elseif (function_exists('ini_get')) {
        $apcuEnabled = naab_ini_bool(naab_safe_ini_get('apc.enabled'));
        if (PHP_SAPI === 'cli' && $apcuEnabled === true) {
            $apcuEnabled = naab_ini_bool(naab_safe_ini_get('apc.enable_cli'));
        }
    }
    if ($apcuLoaded === false) {
        $apcuEnabled = false;
    }
    $cache['apcu'] = [
        'enabled'  => $apcuEnabled,
        'available' => $apcuLoaded,
        'version'  => $apcuVersion,
    ];

    // Realpath cache: capacity (ini) and used size are distinct facts.
    // Enabled is unknown when capacity is unobservable; a disabled
    // realpath_cache_* function does not prove the cache is Off when the
    // configured capacity is non-zero.
    $capacity = function_exists('ini_get')
        ? naab_parse_bytes(naab_safe_ini_get('realpath_cache_size')) : null;
    $used = null;
    $entries = null;
    if (function_exists('realpath_cache_size')) {
        $usedRaw = @realpath_cache_size();
        $used = is_numeric($usedRaw) ? (int) $usedRaw : null;
    }
    if (function_exists('realpath_cache_get')) {
        $entryList = @realpath_cache_get();
        $entries = is_array($entryList) ? count($entryList) : null;
    }
    $cache['realpath'] = [
        'enabled' => $capacity === null ? null : $capacity > 0,
        'capacity' => $capacity,
        'size'    => $used,
        'entries' => $entries,
        'restricted' => !function_exists('realpath_cache_size') || !function_exists('realpath_cache_get'),
    ];

    return $cache;
}

function naab_collect_security()
{
    list($processUser, $processEuid, $processUserSource) = naab_process_user();
    $s = [
        'selinux' => null,
        'selinux_unknown' => false,
        'apparmor' => null,
        'apparmor_unknown' => false,
        'process_label' => null,
        'shadow_readable' => null,
        'passwd_readable' => null,
        'open_basedir' => naab_safe_ini_get('open_basedir'),
        'https_context' => naab_https_context(),
        'php_user' => $processUser,
        'php_euid' => $processEuid,
        'php_user_source' => $processUserSource,
        'source' => [],
        'container' => naab_detect_container(),
    ];

    $selinuxPath = '/sys/fs/selinux/enforce';
    $selinuxFile = naab_fs_is_file_tri($selinuxPath);
    if ($selinuxFile === true) {
        $value = naab_read_file($selinuxPath, 8);
        if ($value !== null) {
            $trimmed = trim($value);
            $s['selinux'] = $trimmed === '1' ? 'enforcing' : ($trimmed === '0' ? 'permissive' : 'present');
            $s['source'][] = $selinuxPath;
        } else {
            $s['selinux'] = 'present'; // marker exists, mode unreadable
        }
    } elseif ($selinuxFile === null) {
        $s['selinux_unknown'] = true;
    }

    $apparmorPath = '/sys/module/apparmor/parameters/enabled';
    $apparmorFile = naab_fs_is_file_tri($apparmorPath);
    if ($apparmorFile === true) {
        $value = naab_read_file($apparmorPath, 8);
        if ($value !== null) {
            $flag = strtoupper(trim($value));
            $s['apparmor'] = $flag === 'Y' ? 'enabled' : ($flag === 'N' ? 'disabled' : 'present');
            $s['source'][] = $apparmorPath;
        } else {
            $s['apparmor'] = 'present';
        }
    } elseif ($apparmorFile === null) {
        $s['apparmor_unknown'] = true;
    }

    $label = naab_read_file('/proc/self/attr/current', 512);
    if ($label !== null && trim($label) !== '') {
        $rawLabel = naab_safe_text(trim($label), 200);
        $s['process_label'] = $rawLabel;
        $s['process_label_raw'] = $rawLabel;
        // The literal value is evidence only. "kernel" is not an SELinux or
        // AppArmor context, so the raw attribute stays unclassified.
        $s['process_label_class'] = 'raw_unclassified';
        $s['process_label_source'] = '/proc/self/attr/current';
    }

    // Only meaningful where these files/concepts exist (POSIX). On Windows
    // both are simply absent, which must read Unknown, never a definite
    // "No" — let alone a Good for an unreadable shadow file.
    if (DIRECTORY_SEPARATOR !== '\\') {
        // Tri-state: disabled is_file/is_readable yields null (unknown),
        // never a definite readable/unreadable fact.
        $shadowFile = naab_fs_is_file_tri('/etc/shadow');
        $s['shadow_readable'] = $shadowFile === true ? naab_fs_is_readable_tri('/etc/shadow') : null;
        $s['shadow_unknown'] = $shadowFile === null
            || ($shadowFile === true && $s['shadow_readable'] === null);
        $passwdFile = naab_fs_is_file_tri('/etc/passwd');
        $s['passwd_readable'] = $passwdFile === true ? naab_fs_is_readable_tri('/etc/passwd') : null;
        $s['passwd_unknown'] = $passwdFile === null
            || ($passwdFile === true && $s['passwd_readable'] === null);
    }

    return $s;
}

function naab_collect_permissions()
{
    $sessionPath = naab_session_save_path();
    $upload = naab_upload_tmp_info();
    list($processUser, , $processUserSource) = naab_process_user();

    $paths = [
        'script'      => isset($_SERVER['SCRIPT_FILENAME']) ? $_SERVER['SCRIPT_FILENAME'] : null,
        'script_dir'  => __DIR__,
        'doc_root'    => isset($_SERVER['DOCUMENT_ROOT']) ? $_SERVER['DOCUMENT_ROOT'] : null,
        'sys_temp'    => function_exists('sys_get_temp_dir') ? sys_get_temp_dir() : null,
        'upload_tmp'  => $upload['path'],
        'session_path' => $sessionPath,
        'ini_file'    => function_exists('php_ini_loaded_file') ? (php_ini_loaded_file() ?: null) : null,
    ];

    $out = [];
    foreach ($paths as $key => $path) {
        if (!is_string($path) || $path === '') {
            $out[$key] = ['available' => false, 'effective_user' => $processUser];
            continue;
        }
        $exists = naab_fs_file_exists_tri($path);
        list($owner, $group) = naab_file_owner_group($path);
        $readable = naab_fs_is_readable_tri($path);
        $writable = naab_fs_is_writable_tri($path);
        $isDir = $exists === true ? naab_fs_is_dir_tri($path) : null;
        if ($exists !== true || $readable === null || $writable === null) {
            // A configured path that does not exist, or whose predicates
            // are disabled, has unknown access, not a definite "none".
            $access = 'unknown';
        } elseif ($readable && $writable) {
            $access = 'read_write';
        } elseif ($readable) {
            $access = 'read';
        } elseif ($writable) {
            $access = 'write';
        } else {
            $access = 'none';
        }
        // ini_file is in the risk set too: a writable php.ini is code-exec
        // adjacent (auto_prepend_file and friends).
        $sensitive = in_array($key, ['script', 'script_dir', 'doc_root', 'ini_file'], true);
        $out[$key] = [
            'available' => true,
            'path'      => $path,
            'real'      => naab_fs_realpath($path) ?: null,
            'exists'    => $exists,
            'type'      => $isDir === null ? null : ($isDir ? 'dir' : 'file'),
            'readable'  => $readable,
            'writable'  => $writable,
            'executable' => naab_fs_is_executable_tri($path),
            'owner'     => $owner,
            'group'     => $group,
            'mode'      => naab_file_mode($path),
            'is_dir'    => $isDir,
            'mount'     => naab_mount_info($path),
            'effective_user' => $processUser,
            'effective_access' => $access,
            'upload_configured' => $key === 'upload_tmp' ? $upload['explicit'] : null,
            'risk'      => $sensitive ? $writable : false,
        ];
    }
    return [
        'paths' => $out,
        'process_user' => $processUser,
        'process_user_source' => $processUserSource,
    ];
}

function naab_collect_datetime()
{
    $osTimezone = null;
    $tzFile = naab_read_file('/etc/timezone', 256);
    if ($tzFile !== null && trim($tzFile) !== '') {
        $osTimezone = naab_safe_version(trim($tzFile));
    }
    if ($osTimezone === null && function_exists('readlink')) {
        $link = @readlink('/etc/localtime');
        if (is_string($link) && strpos($link, 'zoneinfo/') !== false) {
            $parts = explode('zoneinfo/', $link, 2);
            $osTimezone = naab_safe_version($parts[1]);
        }
    }

    $chronyBin = null;
    $chronyExistenceUnknown = false;
    foreach (['/usr/bin/chronyc', '/usr/local/bin/chronyc', '/sbin/chronyc'] as $candidate) {
        $candidateFile = naab_fs_is_file_tri($candidate);
        if ($candidateFile === null) {
            $chronyExistenceUnknown = true;
            continue;
        }
        if ($candidateFile
            && (DIRECTORY_SEPARATOR === '\\' || naab_fs_is_executable_tri($candidate) !== false)) {
            $chronyBin = $candidate;
            break;
        }
    }
    $chronyTracking = null;
    $chronySynced = null;
    $chronyQueryFailed = false;
    if ($chronyBin !== null && naab_config('command_probes', false)) {
        // Fixed binary, fixed arguments, short timeout. No shell, no input.
        $tracking = naab_run_command([$chronyBin, 'tracking'], 700, 2048);
        if ($tracking['ok'] && trim($tracking['stdout']) !== '') {
            $chronyTracking = naab_safe_text(trim($tracking['stdout']), 600);
            $chronySynced = naab_parse_chrony_tracking($chronyTracking);
        } else {
            $chronyQueryFailed = true;
        }
    }
    // systemd-timesyncd touches this file (empty) on each successful
    // synchronization; its mere presence is the synchronized signal, the
    // content carries no '1'. Deriving "not synchronized" from empty
    // content inverts the verdict for the normal case.
    $markerExists = naab_fs_is_file_tri('/run/systemd/timesync/synchronized');
    $timesyncdMarker = $markerExists === true ? naab_read_file('/run/systemd/timesync/synchronized', 8) : null;
    $markerSynced = $markerExists === true ? true : null;

    $syncProvider = null;
    $syncValue = null;
    $syncReason = 'no_provider_evidence';
    if ($chronySynced !== null) {
        $syncProvider = 'chrony';
        $syncValue = $chronySynced;
        $syncReason = $chronySynced ? 'chrony_tracking_synced' : 'chrony_tracking_not_synced';
    } elseif ($markerSynced !== null) {
        $syncProvider = 'systemd-timesyncd';
        $syncValue = $markerSynced;
        $syncReason = $markerSynced ? 'timesyncd_marker_synced' : 'timesyncd_marker_unsynced';
    } elseif ($chronyTracking !== null) {
        // The probe ran and returned output, but no Leap-status line could
        // be parsed: the sync state is unknown, not "not synchronized".
        $syncProvider = 'chrony';
        $syncReason = 'chrony_tracking_unreadable';
    } elseif ($chronyQueryFailed) {
        $syncReason = 'chrony_query_failed';
    } elseif ($chronyBin !== null || naab_fs_is_file_tri('/etc/chrony.conf') === true || naab_fs_is_file_tri('/etc/chrony/chrony.conf') === true) {
        $syncReason = 'chrony_state_not_queried';
    }
    $chronyConfA = naab_fs_is_file_tri('/etc/chrony.conf');
    $chronyConfB = naab_fs_is_file_tri('/etc/chrony/chrony.conf');
    $ntp = [
        'timesyncd_conf' => naab_fs_is_file_tri('/etc/systemd/timesyncd.conf'),
        'chrony_conf'    => ($chronyConfA === true || $chronyConfB === true) ? true
            : (($chronyConfA === null || $chronyConfB === null || $chronyExistenceUnknown) ? null : false),
        'chrony_existence_unknown' => $chronyBin === null && $chronyExistenceUnknown,
        'chrony_binary'  => $chronyBin,
        'chrony_tracking' => $chronyTracking,
        'chrony_synced'  => $chronySynced,
        'chrony_query_failed' => $chronyQueryFailed,
        'ntp_conf'       => naab_fs_is_file_tri('/etc/ntp.conf'),
        'synchronized'   => $timesyncdMarker,
        'marker_synced'  => $markerSynced,
        'provider'       => $syncProvider,
        'synced'         => $syncValue,
        'reason'         => $syncReason,
        'clocksource'    => naab_read_file('/sys/devices/system/clocksource/clocksource0/current_clocksource', 64),
    ];

    return [
        'time'        => time(),
        'utc'         => gmdate('Y-m-d H:i:s'),
        'php_time'    => date('Y-m-d H:i:s'),
        'php_timezone' => function_exists('date_default_timezone_get') ? @date_default_timezone_get() : null,
        'os_timezone' => $osTimezone,
        'ntp'         => $ntp,
        'offset'      => date('P'),
        'dst'         => date('I') === '1',
    ];
}

function naab_collect_advanced()
{
    $envAllow = ['LANG', 'LC_ALL', 'LC_CTYPE', 'TZ', 'TMPDIR', 'TEMP', 'HOME', 'PATH', 'SHELL', 'container', 'KUBERNETES_SERVICE_HOST', 'WSL_DISTRO_NAME', 'HOSTNAME'];
    $env = [];
    foreach ($envAllow as $name) {
        $value = naab_getenv($name);
        if (is_string($value)) {
            $env[$name] = naab_redact_value($name, naab_truncate($value, 300));
        }
    }
    $envTotal = null;
    if (function_exists('getenv')) {
        $all = @getenv();
        if (is_array($all)) {
            $envTotal = count($all);
        }
    }

    $serverAllow = ['SERVER_SOFTWARE', 'SERVER_PROTOCOL', 'GATEWAY_INTERFACE', 'REQUEST_METHOD', 'DOCUMENT_ROOT', 'SCRIPT_FILENAME', 'SCRIPT_NAME', 'QUERY_STRING'];
    $server = [];
    foreach ($serverAllow as $name) {
        if (isset($_SERVER[$name])) {
            $value = (string) $_SERVER[$name];
            if (in_array($name, ['DOCUMENT_ROOT', 'SCRIPT_FILENAME', 'SCRIPT_NAME'], true)) {
                $value = naab_mask_path($value);
            }
            if ($name === 'QUERY_STRING') {
                $value = ''; // never echo potential tokens
            }
            $server[$name] = naab_truncate($value, 300);
        }
    }

    $rlimits = null;
    if (function_exists('posix_getrlimit')) {
        $limits = @posix_getrlimit();
        if (is_array($limits)) {
            $rlimits = $limits;
        }
    }

    $constants = [
        'PHP_VERSION', 'PHP_VERSION_ID', 'PHP_MAJOR_VERSION', 'PHP_MINOR_VERSION',
        'PHP_RELEASE_VERSION', 'PHP_EXTRA_VERSION', 'PHP_ZTS', 'PHP_DEBUG',
        'PHP_MAXPATHLEN', 'PHP_OS', 'PHP_OS_FAMILY', 'PHP_SAPI', 'PHP_EOL',
        'PHP_INT_SIZE', 'PHP_INT_MAX', 'PHP_FLOAT_DIG', 'DEFAULT_INCLUDE_PATH',
        'PEAR_INSTALL_DIR', 'PEAR_EXTENSION_DIR', 'PHP_EXTENSION_DIR', 'PHP_PREFIX',
        'PHP_BINDIR', 'PHP_BINARY', 'PHP_MANDIR', 'PHP_LIBDIR', 'PHP_DATADIR',
        'PHP_SYSCONFDIR', 'PHP_LOCALSTATEDIR', 'PHP_CONFIG_FILE_PATH',
        'PHP_CONFIG_FILE_SCAN_DIR', 'PHP_SHLIB_SUFFIX', 'PHP_FD_SETSIZE',
    ];
    $constValues = [];
    foreach ($constants as $const) {
        if (defined($const)) {
            $value = constant($const);
            if (is_bool($value)) {
                $value = $value ? 'true' : 'false';
            }
            $constValues[$const] = (string) $value;
        }
    }

    $definedFunctions = null;
    if (function_exists('get_defined_functions')) {
        $allFunctions = @get_defined_functions();
        if (is_array($allFunctions) && isset($allFunctions['internal']) && is_array($allFunctions['internal'])) {
            $definedFunctions = count($allFunctions['internal']);
        }
    }
    $declaredClasses = null;
    if (function_exists('get_declared_classes')) {
        $classes = @get_declared_classes();
        $declaredClasses = is_array($classes) ? count($classes) : null;
    }
    $includedFiles = null;
    if (function_exists('get_included_files')) {
        $files = @get_included_files();
        $includedFiles = is_array($files) ? count($files) : null;
    }

    return [
        'env' => $env,
        'env_total' => $envTotal,
        'server' => $server,
        'server_total' => is_array($_SERVER) ? count($_SERVER) : null,
        'rlimits' => $rlimits,
        'constants' => $constValues,
        'php_user' => function_exists('get_current_user') ? @get_current_user() : null,
        'uid' => function_exists('posix_geteuid') ? @posix_geteuid() : null,
        'gid' => function_exists('posix_getegid') ? @posix_getegid() : null,
        'defined_functions' => $definedFunctions,
        'declared_classes' => $declaredClasses,
        'included_files' => $includedFiles,
        'server_api' => PHP_SAPI,
        'ini_loaded' => function_exists('php_ini_loaded_file') ? (php_ini_loaded_file() ?: null) : null,
        'ini_scanned' => function_exists('php_ini_scanned_files') ? (php_ini_scanned_files() ?: null) : null,
    ];
}

/** Collect everything once. Each collector runs in isolation. */
function naab_collect_all()
{
    // Fresh probe budget per report (see naab_run_command).
    naab_reset_probe_budget();
    $ctx = [
        'os'       => null,
        'hardware' => null,
        'memory'   => null,
        'storage'  => null,
        'network'  => null,
        'web'      => null,
        'php'      => null,
        'extensions' => null,
        'php_config' => null,
        'database' => null,
        'software' => null,
        'cache'    => null,
        'security' => null,
        'permissions' => null,
        'datetime' => null,
        'advanced' => null,
        'errors'   => [],
    ];

    $collectors = [
        'os'       => 'naab_collect_os',
        'hardware' => 'naab_collect_hardware',
        'memory'   => 'naab_collect_memory',
        'storage'  => 'naab_collect_storage',
        'network'  => 'naab_collect_network',
        'web'      => 'naab_collect_web',
        'php'      => 'naab_collect_php_runtime',
        'extensions' => 'naab_collect_extensions',
        'php_config' => 'naab_collect_php_config',
        'database' => 'naab_collect_database',
        // Datetime (chronyc probe) runs before the software inventory so
        // dozens of version probes cannot starve it of probe budget.
        'datetime' => 'naab_collect_datetime',
        'software' => 'naab_collect_software',
        'cache'    => 'naab_collect_cache',
        'security' => 'naab_collect_security',
        'permissions' => 'naab_collect_permissions',
        'advanced' => 'naab_collect_advanced',
    ];

    foreach ($collectors as $key => $fn) {
        try {
            $ctx[$key] = $fn();
        } catch (Throwable $e) {
            $ctx[$key] = null;
            $ctx['errors'][] = ['collector' => $key, 'error' => 'collector_failed'];
        }
    }

    return $ctx;
}

/* ============================================================================
 *  REPORT — assembly and system sections
 * ==========================================================================*/

function naab_section($id, $labelKey, $icon, array $groups, array $notes = [])
{
    return [
        'id'     => $id,
        'label'  => $labelKey,
        'icon'   => $icon,
        'groups' => $groups,
        'notes'  => $notes,
    ];
}

function naab_unavailable_section($id, $labelKey, $icon)
{
    return naab_section($id, $labelKey, $icon, [
        naab_group($labelKey, [
            naab_item('ui.collector_failed', null, NStatus::UNKNOWN, [
                'id'   => $id . '.collector_failed',
                'desc' => 'desc.collector_failed',
            ]),
        ]),
    ], ['note.collector_errors']);
}

function naab_build_report()
{
    $ctx = naab_collect_all();
    $sections = [];
    // Builders are isolated like collectors: one builder failure degrades
    // to an unavailable section instead of breaking the whole report.
    $build = function ($fn, $id, $label, $icon) use (&$ctx, &$sections) {
        try {
            $sections[] = $fn($ctx);
        } catch (Throwable $e) {
            $ctx['errors'][] = ['collector' => $id, 'error' => 'builder_failed'];
            $sections[] = naab_unavailable_section($id, $label, $icon);
        }
    };
    $build('naab_build_overview', 'overview', 'section.overview', 'grid');
    $build('naab_build_hardware', 'hardware', 'section.hardware', 'cpu');
    $build('naab_build_os', 'os', 'section.os', 'server');
    $build('naab_build_memory', 'memory', 'section.memory', 'memory');
    $build('naab_build_storage', 'storage', 'section.storage', 'disk');
    $build('naab_build_network', 'network', 'section.network', 'network');
    $build('naab_build_web', 'web', 'section.web', 'globe');
    $build('naab_build_php_runtime', 'php_runtime', 'section.php_runtime', 'code');
    $build('naab_build_extensions', 'php_extensions', 'section.php_extensions', 'puzzle');
    $build('naab_build_php_config', 'php_config', 'section.php_config', 'sliders');
    $build('naab_build_software', 'software', 'section.software', 'package');
    $build('naab_build_database', 'database', 'section.database', 'database');
    $build('naab_build_cache', 'cache', 'section.cache', 'bolt');
    $build('naab_build_security', 'security', 'section.security', 'shield');
    $build('naab_build_permissions', 'permissions', 'section.permissions', 'lock');
    $build('naab_build_datetime', 'datetime', 'section.datetime', 'clock');
    $build('naab_build_advanced', 'advanced', 'section.advanced', 'terminal');

    // A reference must always point at an existing primary check. When the
    // target section degraded (collector/builder failure) the reference
    // would dangle, so the item is promoted to a primary check instead.
    $primaryIds = [];
    foreach ($sections as $section) {
        foreach ($section['groups'] as $group) {
            if (empty($group['items'])) {
                continue;
            }
            foreach ($group['items'] as $item) {
                $isCounted = !array_key_exists('counted', $item) || $item['counted'];
                if ($isCounted && isset($item['id']) && (string) $item['id'] !== '') {
                    $primaryIds[(string) $item['id']] = true;
                }
            }
        }
    }
    // Only the FIRST referrer to a missing target is promoted (e.g. both
    // net.https and sec.ref.https reference web.https; promoting both would
    // count one finding twice). Later referrers are rewritten to reference
    // the promoted item instead, and promoted IDs join the primary set.
    $promotedTargets = [];
    foreach ($sections as &$section) {
        foreach ($section['groups'] as &$group) {
            if (empty($group['items'])) {
                continue;
            }
            foreach ($group['items'] as &$item) {
                if (empty($item['reference'])) {
                    continue;
                }
                $target = (string) $item['reference'];
                if (isset($promotedTargets[$target])) {
                    $item['reference'] = $promotedTargets[$target];
                    continue;
                }
                if (isset($primaryIds[$target])) {
                    continue;
                }
                $ownId = isset($item['id']) ? (string) $item['id'] : '';
                if ($ownId !== '' && isset($primaryIds[$ownId])) {
                    // Own ID is already a primary (builder collision): never
                    // promote, and never leave the dangling reference either.
                    unset($item['reference']);
                    continue;
                }
                unset($item['reference']);
                $item['counted'] = true;
                if ($ownId !== '') {
                    $primaryIds[$ownId] = true;
                    $promotedTargets[$target] = $ownId;
                }
            }
            unset($item);
        }
        unset($group);
    }
    unset($section);

    $report = [
        'app'          => 'NaaB SysCheck',
        'app_version'  => NAAB_SYSCHECK_VERSION,
        'schema'       => 'naab-syscheck.report/2',
        'schema_version' => 2,
        'generated_at' => time(),
        'generated_iso' => naab_fmt_iso(time()),
        'language'     => 'en',
        'environment'  => [
            'hostname' => isset($ctx['os']['hostname']) ? $ctx['os']['hostname'] : null,
            'container' => isset($ctx['os']['container']['type']) ? $ctx['os']['container']['type'] : null,
        ],
        'summary'      => naab_summarize_sections($sections),
        'sections'     => $sections,
        'privacy'      => [
            'sensitive_paths_included' => (bool) naab_config('show_sensitive_paths', false),
            'path_masking' => naab_config('show_sensitive_paths', false) ? 'disabled_by_administrator' : 'enabled',
            'csp_nonce_redacted' => true,
            'secrets_redacted' => true,
            'request_query_string_exported' => false,
        ],
        'collector_errors' => $ctx['errors'],
        'limitations'  => [
            'snapshot_not_monitoring',
            'php_response_headers_only',
            'shell_visibility_limits',
            'container_host_limits',
        ],
    ];
    return $report;
}

/**
 * Shareable copy of a report: same checks, statuses and summary, with
 * identifying values removed so the JSON can be attached to a support
 * ticket or shared with a host. This is stronger than the default
 * export: hostname and server/client IPs are always removed and
 * filesystem paths are masked even when the administrator enabled
 * show_sensitive_paths. Pure function — the input report is untouched
 * and nothing is stored.
 */
function naab_redact_report_for_sharing(array $report)
{
    $hostname = isset($report['environment']['hostname']) && is_string($report['environment']['hostname'])
        ? $report['environment']['hostname'] : null;
    $crossScrubKeys = [
        'net.server_name' => '<host>',
        'net.request_host' => '<host>',
        'php.current_user' => '<user>',
        'php.process_user' => '<user>',
        'sec.php_user' => '<user>',
        'perm.process_user' => '<user>',
    ];
    $genericNames = [
        'web' => true, 'php' => true, 'api' => true, 'app' => true,
        'www' => true, 'dev' => true, 'sql' => true, 'db' => true,
        'root' => true, 'http' => true, 'https' => true, 'user' => true,
        'host' => true, 'home' => true, 'test' => true, 'prod' => true,
        'main' => true, 'data' => true, 'html' => true, 'site' => true,
        'mail' => true, 'ftp' => true, 'ssh' => true, 'dns' => true,
        'cgi' => true, 'fpm' => true, 'srv' => true, 'var' => true,
        'etc' => true, 'bin' => true, 'lib' => true, 'opt' => true,
        'tmp' => true, 'log' => true, 'logs' => true, 'true' => true,
        'false' => true, 'null' => true, 'none' => true, 'auto' => true,
        'open' => true, 'read' => true, 'info' => true, 'good' => true,
        'warn' => true, 'fail' => true, 'unknown' => true, 'nobody' => true,
        'daemon' => true, 'apache' => true, 'nginx' => true, 'httpd' => true,
        'www-data' => true, 'caddy' => true, 'litespeed' => true,
        'system' => true, 'default' => true, 'localhost' => true,
        'localdomain' => true, 'server' => true, 'unavailable' => true,
        'not available' => true,
    ];
    $crossScrubMap = [];
    if (isset($report['sections']) && is_array($report['sections'])) {
        foreach ($report['sections'] as $sec) {
            if (!isset($sec['groups']) || !is_array($sec['groups'])) {
                continue;
            }
            foreach ($sec['groups'] as $grp) {
                if (!isset($grp['items']) || !is_array($grp['items'])) {
                    continue;
                }
                foreach ($grp['items'] as $itm) {
                    if (!is_array($itm) || !isset($itm['id'])) {
                        continue;
                    }
                    $id = (string) $itm['id'];
                    if (!isset($crossScrubKeys[$id])) {
                        continue;
                    }
                    foreach (['value', 'raw'] as $f) {
                        if (!isset($itm[$f]) || !is_string($itm[$f])) {
                            continue;
                        }
                        $candidate = trim($itm[$f]);
                        if (strlen($candidate) < 4 || strpos($candidate, ' ') !== false || strpos($candidate, "\n") !== false) {
                            continue;
                        }
                        if (isset($genericNames[strtolower($candidate)])) {
                            continue;
                        }
                        if (filter_var($candidate, FILTER_VALIDATE_IP) !== false) {
                            continue;
                        }
                        $crossScrubMap[$candidate] = $crossScrubKeys[$id];
                    }
                }
            }
        }
    }
    uksort($crossScrubMap, function ($a, $b) {
        return strlen($b) - strlen($a);
    });
    $scrub = function ($value) use (&$scrub, $hostname, $genericNames, $crossScrubMap) {
        if (is_array($value)) {
            $out = [];
            foreach ($value as $k => $v) {
                $out[$k] = $scrub($v);
            }
            return $out;
        }
        if (!is_string($value) || $value === '') {
            return $value;
        }
        $text = $value;
        if ($hostname !== null && strlen($hostname) >= 3 && !isset($genericNames[strtolower($hostname)])) {
            $text = (string) preg_replace(
                '/(?<![A-Za-z0-9._-])' . preg_quote($hostname, '/') . '(?![A-Za-z0-9._-])/i',
                '<hostname>',
                $text
            );
        }
        foreach ($crossScrubMap as $needle => $replacement) {
            $text = (string) preg_replace(
                '/(?<![A-Za-z0-9._-])' . preg_quote($needle, '/') . '(?![A-Za-z0-9._-])/i',
                $replacement,
                $text
            );
        }
        // IPv4 / IPv6 literals (a four-part version string in a value is
        // also masked: in a shareable report privacy beats precision).
        $text = (string) preg_replace('/\b(?:\d{1,3}\.){3}\d{1,3}\b/', '<ip>', $text);
        $text = (string) preg_replace('/\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*::[0-9a-fA-F:]+\b(?:%[A-Za-z][A-Za-z0-9._-]*)?/', '<ip>', $text);
        // Trailing-:: IPv6 literals (e.g. 2001:db8::, fe80::, 2001:db8::/32)
        // while leaving scope operators like Foo::bar untouched.
        $text = (string) preg_replace('/(?<![\w:])(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})+|[0-9a-fA-F]*[0-9][0-9a-fA-F]{0,3})::(?:%[A-Za-z][A-Za-z0-9._-]*)?(?![\w:])/', '<ip>', $text);
        $text = (string) preg_replace('/(?<![0-9a-fA-F:])::[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*\b(?:%[A-Za-z][A-Za-z0-9._-]*)?/', '<ip>', $text);
        $text = (string) preg_replace('/\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b(?:%[A-Za-z][A-Za-z0-9._-]*)?/', '<ip>', $text);
        // Identifying filesystem paths; generic system paths such as
        // /etc/php or /usr/bin are not identifying and stay readable.
        $text = (string) preg_replace('#(?<![\w.-])/(?:home|users|usr/home|var/www|www/wwwroot|srv|root)/[^\s\'",;]+#i', '<path>', $text);
        $text = (string) preg_replace('#\b[A-Za-z]:[\\\\/][^\s\'",;]+#', '<path>', $text);
        return $text;
    };
    $identityIds = [
        'overview.hostname' => true, 'os.hostname' => true,
        'net.hostname' => true, 'net.server_ip' => true,
        'net.client_ip' => true, 'net.server_name' => true,
        'net.request_host' => true, 'net.dns_resolvers' => true,
        'php.current_user' => true, 'php.process_user' => true,
        'sec.php_user' => true, 'perm.process_user' => true,
    ];
    if (isset($report['environment']) && is_array($report['environment'])) {
        $report['environment']['hostname'] = null;
    }
    if (isset($report['sections']) && is_array($report['sections'])) {
        foreach ($report['sections'] as &$section) {
            if (!is_array($section)) {
                continue;
            }
            if (isset($section['metrics']) && is_array($section['metrics'])) {
                foreach ($section['metrics'] as &$metric) {
                    if (!is_array($metric)) {
                        continue;
                    }
                    $derived = isset($metric['derived_from']) ? (string) $metric['derived_from'] : '';
                    $label = isset($metric['label']) ? (string) $metric['label'] : '';
                    if (($derived !== '' && isset($identityIds[$derived])) || ($label !== '' && isset($identityIds[$label]))) {
                        $metric['value'] = '••• (redacted)';
                    } elseif (array_key_exists('value', $metric)) {
                        $metric['value'] = $scrub($metric['value']);
                    }
                }
                unset($metric);
            }
            if (isset($section['notes']) && is_array($section['notes'])) {
                $section['notes'] = $scrub($section['notes']);
            }
            if (!isset($section['groups']) || !is_array($section['groups'])) {
                continue;
            }
            foreach ($section['groups'] as &$group) {
                if (!isset($group['items']) || !is_array($group['items'])) {
                    continue;
                }
                foreach ($group['items'] as &$item) {
                    if (!is_array($item)) {
                        continue;
                    }
                    if (isset($item['id']) && isset($identityIds[(string) $item['id']])) {
                        $item['value'] = '••• (redacted)';
                        $item['raw'] = null;
                        $item['details'] = [];
                        $item['cells'] = null;
                        if (array_key_exists('search', $item)) {
                            $item['search'] = null;
                        }
                        continue;
                    }
                    foreach (['value', 'details', 'cells', 'raw', 'search', 'source', 'desc', 'rec'] as $field) {
                        if (array_key_exists($field, $item)) {
                            $item[$field] = $scrub($item[$field]);
                        }
                    }
                }
                unset($item);
            }
            unset($group);
        }
        unset($section);
    }
    $privacy = isset($report['privacy']) && is_array($report['privacy']) ? $report['privacy'] : [];
    $privacy['sensitive_paths_included'] = false;
    $privacy['path_masking'] = 'enabled';
    $privacy['shareable_redacted'] = true;
    $privacy['hostname_included'] = false;
    $privacy['ip_addresses_included'] = false;
    $report['privacy'] = $privacy;
    return $report;
}

/**
 * Diff two exported reports (snapshot comparison without any stored
 * history: the caller supplies both JSON files). Primary checks are
 * compared by ID; values are stringified and capped. Pure function.
 */
function naab_diff_reports(array $before, array $after)
{
    $index = function (array $report) {
        $items = [];
        foreach ((array) (isset($report['sections']) ? $report['sections'] : []) as $section) {
            foreach ((array) (isset($section['groups']) ? $section['groups'] : []) as $group) {
                foreach ((array) (isset($group['items']) ? $group['items'] : []) as $item) {
                    if (!is_array($item) || !isset($item['id']) || (string) $item['id'] === '') {
                        continue;
                    }
                    if (array_key_exists('counted', $item) && !$item['counted']) {
                        continue;
                    }
                    $id = (string) $item['id'];
                    if (!isset($items[$id])) {
                        $items[$id] = [
                            'section' => isset($section['id']) ? (string) $section['id'] : null,
                            'status' => isset($item['status']) ? (string) $item['status'] : null,
                            'value' => isset($item['value']) && is_scalar($item['value'])
                                ? (function_exists('mb_substr')
                                    ? mb_substr((string) $item['value'], 0, 500, 'UTF-8')
                                    : substr((string) $item['value'], 0, 500))
                                : null,
                        ];
                    }
                }
            }
        }
        return $items;
    };
    $a = $index($before);
    $b = $index($after);
    $changed = [];
    foreach ($b as $id => $item) {
        if (isset($a[$id]) && ($a[$id]['status'] !== $item['status'] || $a[$id]['value'] !== $item['value'])) {
            $changed[] = [
                'id' => $id, 'section' => $item['section'],
                'from_status' => $a[$id]['status'], 'to_status' => $item['status'],
                'from_value' => $a[$id]['value'], 'to_value' => $item['value'],
            ];
        }
    }
    $summaryDelta = [];
    foreach (['good', 'warning', 'critical', 'unknown', 'info', 'total'] as $key) {
        $from = isset($before['summary'][$key]) ? (int) $before['summary'][$key] : 0;
        $to = isset($after['summary'][$key]) ? (int) $after['summary'][$key] : 0;
        $summaryDelta[$key] = $to - $from;
    }
    return [
        'schema' => 'naab-syscheck.diff/1',
        'from_generated_iso' => isset($before['generated_iso']) ? $before['generated_iso'] : null,
        'to_generated_iso' => isset($after['generated_iso']) ? $after['generated_iso'] : null,
        'summary_delta' => $summaryDelta,
        'changed' => $changed,
        'added' => array_values(array_diff(array_keys($b), array_keys($a))),
        'removed' => array_values(array_diff(array_keys($a), array_keys($b))),
    ];
}

function naab_summarize_sections(array $sections)
{
    // Two counters are reported:
    //  - status totals count unique primary checks (references are excluded);
    //  - unique_findings counts distinct warning/critical checks.
    // Presentation-only metadata is never counted.
    // The FIRST counted emission of an ID wins: a later duplicate ID (only
    // possible from a builder bug) is emitted but never double-counted, so
    // `total` always equals the number of distinct primary check IDs that
    // carry an ID, and `unique_checks` repeats that count.
    $summary = [
        'good' => 0, 'warning' => 0, 'critical' => 0, 'unknown' => 0, 'info' => 0,
        'total' => 0, 'unique_checks' => 0, 'unique_findings' => 0,
        'emitted_total' => 0, 'referenced_items' => 0,
    ];
    $seenChecks = [];
    $seenFindings = [];
    $countedIds = [];

    foreach ($sections as $section) {
        foreach ($section['groups'] as $group) {
            if (empty($group['items'])) {
                continue;
            }
            foreach ($group['items'] as $item) {
                $summary['emitted_total']++;
                $counted = !array_key_exists('counted', $item) || $item['counted'];
                if (!$counted) {
                    $summary['referenced_items']++;
                    continue;
                }
                $id = isset($item['id']) ? (string) $item['id'] : '';
                if ($id !== '') {
                    if (isset($countedIds[$id])) {
                        continue;
                    }
                    $countedIds[$id] = true;
                }
                $status = isset($item['status']) ? $item['status'] : NStatus::UNKNOWN;
                if (!isset($summary[$status])) {
                    $status = NStatus::UNKNOWN;
                }
                $summary[$status]++;
                $summary['total']++;
                if ($id !== '') {
                    $seenChecks[$id] = true;
                    if (($status === NStatus::WARNING || $status === NStatus::CRITICAL) && !isset($seenFindings[$id])) {
                        $seenFindings[$id] = true;
                    }
                }
            }
        }
    }
    $summary['unique_checks'] = count($seenChecks);
    $summary['unique_findings'] = count($seenFindings);
    return $summary;
}

function naab_php_version_assessment($version, $onDate = null)
{
    $assessment = naab_lifecycle_assess('php', $version, $onDate);
    if ($assessment['branch'] === null || $assessment['stage'] === 'unknown') {
        return [
            'status' => NStatus::UNKNOWN,
            'note'   => isset($assessment['note']) && $assessment['note'] === 'lifecycle_stale' ? 'lifecycle.stale' : null,
        ];
    }
    if ($assessment['stage'] === 'eol') {
        return ['status' => NStatus::CRITICAL, 'note' => 'php_eol_passed', 'eol' => $assessment['eol'], 'stage' => 'eol'];
    }
    $nowTs = $onDate !== null ? strtotime((string) $onDate) : time();
    $months = (strtotime($assessment['eol']) - $nowTs) / 2629800;
    if ($months < 6) {
        return ['status' => NStatus::WARNING, 'note' => 'php_eol_soon', 'eol' => $assessment['eol'], 'stage' => $assessment['stage']];
    }
    if ($assessment['stage'] === 'security') {
        return ['status' => NStatus::INFO, 'note' => 'php_security_only', 'eol' => $assessment['eol'], 'stage' => 'security'];
    }
    return ['status' => NStatus::GOOD, 'note' => 'php_supported', 'eol' => $assessment['eol'], 'stage' => 'active'];
}

function naab_environment_label($container)
{
    if (!$container || empty($container['type'])) {
        return naab_t('env.none_detected');
    }
    $type = strtolower((string) $container['type']);
    if (strpos($type, 'docker') !== false) {
        return naab_t('env.docker');
    }
    if (strpos($type, 'podman') !== false) {
        return naab_t('env.podman');
    }
    if (strpos($type, 'lxc') !== false) {
        return naab_t('env.lxc');
    }
    if (strpos($type, 'kubernetes') !== false || strpos($type, 'kube') !== false) {
        return naab_t('env.kubernetes');
    }
    return naab_t('env.container');
}

function naab_progress($percent)
{
    if ($percent === null || !is_numeric($percent)) {
        return null;
    }
    return max(0, min(100, round((float) $percent, 1)));
}

function naab_filesystem_type($path)
{
    $info = naab_mount_info($path);
    return isset($info['fs']) ? $info['fs'] : null;
}

/* ---------------------------------------------------------------------------
 * Overview
 * -------------------------------------------------------------------------*/

/** Warning/critical status for a usage percentage (null = INFO). */
function naab_usage_status($percent, $warnAt, $critAt)
{
    if ($percent === null || !is_numeric($percent)) {
        return NStatus::INFO;
    }
    if ((float) $percent >= $critAt) {
        return NStatus::CRITICAL;
    }
    if ((float) $percent >= $warnAt) {
        return NStatus::WARNING;
    }
    return NStatus::INFO;
}

/** Status for an observed security header value (weakening values warn). */
function naab_header_status($name, $value)
{
    if ($value === null) {
        return NStatus::UNKNOWN;
    }
    $v = strtolower(trim((string) $value));
    switch ($name) {
        case 'strict-transport-security':
            // Evaluate each duplicate header independently (joined by ' | '):
            // max-age=00 is zero (disabled), and a missing max-age is invalid.
            foreach (explode('|', $v) as $headerVal) {
                $headerVal = trim($headerVal);
                if (!preg_match_all('/max-age\s*=\s*(\d+)/', $headerVal, $m) || !$m[1]) {
                    return NStatus::WARNING;
                }
                foreach ($m[1] as $age) {
                    if ((int) $age <= 0) {
                        return NStatus::WARNING;
                    }
                }
            }
            return NStatus::INFO;
        case 'x-frame-options':
            return (strpos($v, 'allowall') !== false || strpos($v, 'allow-from') !== false) ? NStatus::WARNING : NStatus::INFO;
        case 'x-content-type-options':
            // Exact token only: "nosniff|sniff" or "nosniff2" is not nosniff.
            foreach (explode('|', $v) as $token) {
                if (trim($token) !== 'nosniff') {
                    return NStatus::WARNING;
                }
            }
            return NStatus::INFO;
        case 'referrer-policy':
            return strpos($v, 'unsafe-url') !== false ? NStatus::WARNING : NStatus::INFO;
        case 'content-security-policy':
            // Duplicate CSP headers are joined with ' | ' and enforced
            // independently; split policies before splitting directives.
            foreach (explode('|', $v) as $policy) {
                $policy = trim($policy);
                if ($policy === '') {
                    continue;
                }
                if (strpos($policy, "'unsafe-inline'") !== false || strpos($policy, "'unsafe-eval'") !== false) {
                    return NStatus::WARNING;
                }
                foreach (explode(';', $policy) as $directive) {
                    $tokens = preg_split('/\s+/', trim($directive));
                    if (!$tokens || count($tokens) < 2) {
                        continue;
                    }
                    $directiveName = $tokens[0];
                    if ($directiveName !== 'script-src' && $directiveName !== 'default-src'
                        && $directiveName !== 'script-src-elem' && $directiveName !== 'script-src-attr') {
                        continue;
                    }
                    foreach (array_slice($tokens, 1) as $source) {
                        // A bare * source allows any origin. A scheme source
                        // such as https: is narrower and does not warn here.
                        if ($source === '*') {
                            return NStatus::WARNING;
                        }
                    }
                }
            }
            return NStatus::INFO;
        case 'permissions-policy':
            // Evaluate each duplicate header independently (joined by ' | '):
            // camera=* (or camera=(*)) grants the feature to every origin.
            foreach (explode('|', $v) as $headerVal) {
                if (preg_match('/(?:^|[,;])\s*[a-z][a-z0-9-]*\s*=\s*\(?\s*\*/', trim($headerVal))) {
                    return NStatus::WARNING;
                }
            }
            return NStatus::INFO;
        default:
            return NStatus::INFO;
    }
}

function naab_build_overview(array $ctx)
{
    $os = is_array($ctx['os']) ? $ctx['os'] : ['name' => null, 'source' => [], 'hostname' => null, 'uptime' => null, 'architecture' => null, 'container' => ['type' => null, 'evidence' => []], 'family' => null, 'kernel_name' => null, 'kernel_release' => null, 'virtualization' => null];
    $hw = is_array($ctx['hardware']) ? $ctx['hardware'] : ['cpu_model' => null, 'source' => [], 'logical_cores' => null, 'quota_cores' => null, 'quota_raw' => null];
    $mem = is_array($ctx['memory']) ? $ctx['memory'] : ['host_visible' => false, 'total' => null, 'available' => null, 'usage_percent' => null];
    $storage = is_array($ctx['storage']) ? $ctx['storage'] : ['paths' => []];
    $php = is_array($ctx['php']) ? $ctx['php'] : ['version' => PHP_VERSION, 'sapi' => PHP_SAPI, 'memory_limit' => null];
    $web = is_array($ctx['web']) ? $ctx['web'] : ['type' => null, 'software' => null];
    $time = is_array($ctx['datetime']) ? $ctx['datetime'] : ['php_time' => date('Y-m-d H:i:s'), 'php_timezone' => null];

    $groups = [];

    $hostMemoryVisible = !empty($mem['host_visible']);
    $phpAssessment = naab_php_version_assessment($php['version']);
    $appMount = null;
    foreach ($storage['paths'] as $p) {
        if ($p['key'] === 'app_dir') {
            $appMount = $p;
        }
    }

    $cpuLogical = isset($hw['logical_cores']) ? $hw['logical_cores'] : null;
    $ramTotal = $hostMemoryVisible ? $mem['total'] : null;
    $ramAvail = $hostMemoryVisible ? $mem['available'] : null;

    // Overview is a summary of primary checks elsewhere: every item that
    // duplicates a primary is a reference to it (same value and status,
    // counted once at the primary). Only the composite kernel string has
    // no exact primary and remains counted here.
    $containerUnknown = !empty($os['container']['unknown']) && empty($os['container']['type']);
    $containerValue = $containerUnknown ? null : naab_environment_label($os['container']);
    $containerStatus = $containerUnknown ? NStatus::UNKNOWN : NStatus::INFO;
    $containerExtra = $containerUnknown ? ['availability' => 'restricted'] : [];
    $virtUnknown = empty($os['virtualization']) && !empty($os['virt_unknown']);
    $ramUsageStatus = ($hostMemoryVisible && $mem['usage_percent'] !== null)
        ? naab_usage_status($mem['usage_percent'], 90, 97) : NStatus::INFO;
    $items = [
        naab_item('overview.os', $os['name'], NStatus::INFO, ['source' => $os['source'] ? implode(', ', $os['source']) : null, 'reference' => 'os.name']),
        naab_item('overview.hostname', $os['hostname'], NStatus::INFO, ['reference' => 'os.hostname']),
        naab_item('overview.cpu_model', $hw['cpu_model'], NStatus::INFO, ['source' => $hw['source'] ? implode(', ', $hw['source']) : null, 'reference' => 'hw.cpu_model']),
        naab_item('overview.cpu_cores', $cpuLogical !== null ? (string) $cpuLogical : null, NStatus::INFO, ['desc' => 'desc.cpu_cores_guest', 'reference' => 'hw.cores_logical']),
        naab_item('overview.ram_total', naab_fmt_bytes($ramTotal), NStatus::INFO, ['desc' => $hostMemoryVisible ? null : 'desc.host_ram_not_visible', 'reference' => 'mem.total']),
        naab_item('overview.ram_available', naab_fmt_bytes($ramAvail), NStatus::INFO, ['reference' => 'mem.available']),
        naab_item(
            'overview.ram_usage',
            ($hostMemoryVisible && $mem['usage_percent'] !== null) ? $mem['usage_percent'] . '%' : null,
            $ramUsageStatus,
            ['progress' => $hostMemoryVisible ? naab_progress($mem['usage_percent']) : null, 'reference' => 'mem.usage']
        ),
        naab_item('overview.disk_total', naab_fmt_bytes($appMount ? $appMount['total'] : null), NStatus::INFO, ['desc' => 'desc.disk_quota_note', 'reference' => 'storage.total']),
        naab_item('overview.disk_used', naab_fmt_bytes($appMount ? $appMount['used'] : null), NStatus::INFO, ['reference' => 'storage.used']),
        naab_item('overview.disk_free', naab_fmt_bytes($appMount ? $appMount['free'] : null), NStatus::INFO, ['reference' => 'storage.free']),
        naab_item('overview.php_version', $php['version'], $phpAssessment['status'], [
            'desc' => $phpAssessment['note'],
            'rec'  => isset($phpAssessment['eol']) ? 'rec.php_eol|' . $phpAssessment['eol'] : null,
            // Same measurement as php.version in the PHP runtime section;
            // counted there, referenced here so one EOL counts once.
            'reference' => 'php.version',
        ]),
        naab_item('overview.php_sapi', $php['sapi'], NStatus::INFO, ['reference' => 'php.sapi']),
        naab_item('overview.web_server', $web['type'] !== null ? $web['type'] : $web['software'], NStatus::INFO, [
            'reference' => $web['type'] !== null ? 'web.type' : 'web.software',
        ]),
        naab_item('overview.uptime', naab_fmt_duration($os['uptime']), NStatus::INFO, ['reference' => 'os.uptime']),
        naab_item('overview.server_time', $time['php_time'], NStatus::INFO, ['desc' => 'desc.server_now', 'reference' => 'time.server_time']),
        naab_item('overview.timezone', $time['php_timezone'], NStatus::INFO, ['reference' => 'time.php_timezone']),
        naab_item('overview.architecture', $os['architecture'], NStatus::INFO, ['reference' => 'os.architecture']),
        naab_item('overview.environment', $containerValue, $containerStatus, array_merge([
            'reference' => 'os.container_type',
            'details' => $os['container']['evidence'] ? [['label' => 'details.evidence', 'value' => implode(', ', $os['container']['evidence'])]] : [],
        ], $containerExtra)),
    ];

    // Attach progress bars to disk items.
    $diskPercent = $appMount ? naab_progress($appMount['percent']) : null;
    if ($diskPercent !== null) {
        $items[8]['progress'] = $diskPercent;
    }

    $groups[] = naab_group('group.overview_metrics', $items);
    $quotaValue = $hw['quota_cores'] !== null
        ? (!empty($hw['quota_upper_bound']) ? '≤ ' : '') . $hw['quota_cores'] . ' ' . naab_t('unit.cores')
        : (!empty($hw['quota_unlimited']) ? naab_t('ui.unlimited') : null);
    $memLimitRaw = isset($php['memory_limit']) ? trim((string) $php['memory_limit']) : '';
    $memLimitValue = $memLimitRaw === '-1' ? (naab_t('ui.unlimited') . ' (-1)')
        : naab_ini_display_value('memory_limit', isset($php['memory_limit']) ? $php['memory_limit'] : null);
    $groups[] = naab_group('group.overview_environment', [
        naab_item('overview.os_family', $os['family'], NStatus::INFO, ['reference' => 'os.family']),
        // Composite name+release has no exact primary: counted here.
        naab_item('overview.kernel', $os['kernel_name'] !== null ? trim($os['kernel_name'] . ' ' . (string) $os['kernel_release']) : null, NStatus::INFO),
        naab_item('overview.container', $containerValue, $containerStatus, array_merge(['reference' => 'os.container_type'], $containerExtra)),
        naab_item('overview.virtualization', $virtUnknown ? null : ($os['virtualization'] !== null ? naab_t('ui.detected') : naab_t('env.none_detected')), $virtUnknown ? NStatus::UNKNOWN : NStatus::INFO, ['desc' => 'desc.virtualization_evidence', 'reference' => 'os.virtualization', 'availability' => $virtUnknown ? 'restricted' : 'available']),
        naab_item('overview.cpu_quota', $quotaValue, NStatus::INFO, ['desc' => 'desc.cpu_quota', 'source' => $hw['quota_raw'], 'reference' => 'hw.cpu_quota']),
        naab_item('overview.php_memory_limit', $memLimitValue, NStatus::INFO, ['reference' => 'php.memory_limit']),
        naab_item('overview.disk_filesystem', $appMount ? naab_filesystem_type($appMount['real']) : null, NStatus::INFO, ['source' => '/proc/mounts', 'reference' => 'storage.filesystem']),
    ]);

    $metricIndexes = [0, 1, 2, 3, 4, 6, 7, 8, 10, 12, 13, 17];
    $metrics = [];
    foreach ($metricIndexes as $index) {
        if (!isset($items[$index])) {
            continue;
        }
        $item = $items[$index];
        // Display-only copies of diagnostics already counted in groups.
        $metrics[] = [
            'label'      => $item['label'],
            'value'      => $item['value'],
            'status'     => $item['status'],
            'progress'   => $item['progress'],
            'derived_from' => $item['id'],
            'counted'    => false,
        ];
    }

    $section = naab_section('overview', 'section.overview', 'grid', $groups, ['note.overview_snapshot']);
    $section['metrics'] = $metrics;
    return $section;
}

/* ---------------------------------------------------------------------------
 * Hardware
 * -------------------------------------------------------------------------*/

function naab_build_hardware(array $ctx)
{
    if (!is_array($ctx['hardware'])) {
        return naab_unavailable_section('hardware', 'section.hardware', 'cpu');
    }
    $hw = $ctx['hardware'];
    $osCtx = is_array($ctx['os']) ? $ctx['os'] : ['virtualization' => null, 'virt_evidence' => []];
    $groups = [];

    $cpuItems = [
        naab_item('hw.cpu_vendor', $hw['cpu_vendor'], NStatus::INFO, ['source' => $hw['cpu_source']]),
        naab_item('hw.cpu_model', $hw['cpu_model'], NStatus::INFO, ['desc' => $hw['cpu_model'] === null ? 'desc.cpu_model_unavailable' : null, 'source' => $hw['cpu_source']]),
        naab_item('hw.cpu_arch', $hw['cpu_arch'], NStatus::INFO),
        naab_item('hw.cores_physical', $hw['physical_cores'] !== null ? (string) $hw['physical_cores'] : null, NStatus::INFO, ['desc' => 'desc.cores_physical']),
        naab_item('hw.cores_logical', $hw['logical_cores'] !== null ? (string) $hw['logical_cores'] : null, NStatus::INFO, ['desc' => 'desc.cores_logical']),
        naab_item('hw.cpu_frequency', $hw['cpu_mhz_max'] !== null ? $hw['cpu_mhz_max'] . ' MHz' : null, NStatus::INFO, ['desc' => 'desc.cpu_frequency_source', 'source' => $hw['cpu_mhz_max'] !== null ? '/proc/cpuinfo' : null]),
        naab_item('hw.cpu_threads', $hw['logical_cores'] !== null ? (string) $hw['logical_cores'] : null, NStatus::INFO, ['desc' => 'desc.cpu_threads', 'reference' => 'hw.cores_logical']),
        naab_item('hw.host_cores', null, NStatus::UNKNOWN, ['desc' => 'desc.host_cores_unavailable', 'availability' => 'not_available']),
    ];
    if ($hw['flags']) {
        $totalFlags = !empty($hw['flags_total']) ? (int) $hw['flags_total'] : count($hw['flags']);
        $flagCountLabel = $totalFlags > count($hw['flags']) ? (count($hw['flags']) . ' / ' . $totalFlags) : (string) $totalFlags;
        $cpuItems[] = naab_item('hw.cpu_flags', $flagCountLabel . ' ' . naab_t('unit.flags'), NStatus::INFO, [
            'details' => [['label' => 'details.flags', 'value' => implode(' ', $hw['flags'])]],
            'desc' => 'desc.cpu_flags',
        ]);
    } else {
        $cpuItems[] = naab_item('hw.cpu_flags', null, NStatus::UNKNOWN, ['desc' => 'desc.cpu_flags_unavailable']);
    }
    $groups[] = naab_group('group.cpu', $cpuItems, 'note.cpu_visibility');

    // Denominator is min(quota, logical): a quota above the visible core
    // count cannot be used, and an upper-bound quota is not exact, so the
    // ratio then uses logical cores (a lower-bound severity only).
    $loadCores = null;
    if ($hw['logical_cores'] !== null && $hw['logical_cores'] > 0) {
        $loadCores = (float) $hw['logical_cores'];
    }
    if ($hw['quota_cores'] !== null && $hw['quota_cores'] > 0 && empty($hw['quota_upper_bound'])) {
        $loadCores = $loadCores === null ? (float) $hw['quota_cores'] : min($loadCores, (float) $hw['quota_cores']);
    }
    $loadStatus = NStatus::INFO;
    if ($hw['load'] !== null && $loadCores !== null && isset($hw['load'][0])) {
        $loadRatio = (float) $hw['load'][0] / $loadCores;
        $loadStatus = $loadRatio >= 3 ? NStatus::CRITICAL : ($loadRatio >= 1.5 ? NStatus::WARNING : NStatus::INFO);
    }
    $loadItems = [
        naab_item('hw.load_average', $hw['load'] !== null ? implode(' / ', $hw['load']) : null, $loadStatus, ['desc' => 'desc.load_average', 'source' => $hw['load'] !== null ? 'sys_getloadavg()' : null, 'rec' => $loadStatus !== NStatus::INFO ? 'rec.resource_pressure' : null]),
        naab_item('hw.cpu_quota', $hw['quota_cores'] !== null ? (!empty($hw['quota_upper_bound']) ? '≤ ' : '') . $hw['quota_cores'] . ' ' . naab_t('unit.cores') : (!empty($hw['quota_unlimited']) ? naab_t('ui.unlimited') : null), NStatus::INFO, ['desc' => 'desc.cpu_quota', 'source' => $hw['quota_raw']]),
        naab_item('hw.cpu_available', $hw['logical_cores'] !== null ? (string) $hw['logical_cores'] : null, NStatus::INFO, ['desc' => 'desc.cpu_available']),
    ];
    $groups[] = naab_group('group.cpu_limits', $loadItems, 'note.cpu_container');

    $gpuItems = [
        naab_item('hw.gpu_model', $hw['gpu'], NStatus::INFO, ['desc' => $hw['gpu'] === null ? 'desc.gpu_unavailable' : null]),
        naab_item('hw.gpu_vendor', $hw['gpu_vendor'], NStatus::INFO),
        naab_item('hw.gpu_available', $hw['gpu'] !== null ? naab_t('ui.available') : naab_t('ui.unknown'), $hw['gpu'] !== null ? NStatus::INFO : NStatus::UNKNOWN, ['availability' => $hw['gpu'] !== null ? 'available' : 'unknown']),
    ];
    $groups[] = naab_group('group.gpu', $gpuItems, 'note.gpu_limits');

    $groups[] = naab_group('group.board', [
        naab_item('hw.board_vendor', $hw['board_vendor'], NStatus::INFO),
        naab_item('hw.board_name', $hw['board_name'], NStatus::INFO),
        naab_item('hw.bios', $hw['bios_version'], NStatus::INFO),
    ], 'note.dmi_limits');

    $virtDetected = $osCtx['virtualization'] !== null;
    $virtUnknown = !$virtDetected && !empty($osCtx['virt_unknown']);
    $containerUnknown = $hw['container']['type'] === null && !empty($hw['container']['unknown']);
    $groups[] = naab_group('group.virtualization', [
        naab_item('hw.virtualization', $virtUnknown ? null : ($virtDetected ? naab_t('ui.detected') : naab_t('env.none_virt')), $virtUnknown ? NStatus::UNKNOWN : NStatus::INFO, [
            'desc' => 'desc.virtualization_evidence',
            'availability' => $virtUnknown ? 'restricted' : 'available',
            'details' => $osCtx['virt_evidence'] ? [['label' => 'details.evidence', 'value' => implode(', ', $osCtx['virt_evidence'])]] : [],
        ]),
        naab_item('hw.hypervisor', null, NStatus::UNKNOWN, ['desc' => 'desc.hypervisor_visibility', 'availability' => 'not_available']),
        naab_item('hw.container_type', $containerUnknown ? null : ($hw['container']['type'] !== null ? naab_environment_label($hw['container']) : naab_t('env.none_container')), $containerUnknown ? NStatus::UNKNOWN : NStatus::INFO, ['availability' => $containerUnknown ? 'restricted' : 'available']),
    ], 'note.virt_multi_indicator');

    return naab_section('hardware', 'section.hardware', 'cpu', $groups, ['note.hardware_limits']);
}

/* ---------------------------------------------------------------------------
 * Operating system
 * -------------------------------------------------------------------------*/

function naab_build_os(array $ctx)
{
    if (!is_array($ctx['os'])) {
        return naab_unavailable_section('os', 'section.os', 'server');
    }
    $os = $ctx['os'];
    $container = $os['container'];
    $groups = [];

    $groups[] = naab_group('group.os_identity', [
        naab_item('os.family', $os['family'], NStatus::INFO),
        naab_item('os.name', $os['name'], NStatus::INFO),
        naab_item('os.distro', $os['distro'], NStatus::INFO),
        naab_item('os.version', $os['version'], NStatus::INFO),
        naab_item('os.architecture', $os['architecture'], NStatus::INFO),
        naab_item('os.hostname', $os['hostname'], NStatus::INFO),
        naab_item('os.wsl', $os['wsl'] ? naab_t('ui.yes') : naab_t('ui.no'), NStatus::INFO),
    ]);

    $groups[] = naab_group('group.kernel', [
        naab_item('os.kernel_name', $os['kernel_name'], NStatus::INFO),
        naab_item('os.kernel_release', $os['kernel_release'], NStatus::INFO),
        naab_item('os.kernel_version', $os['kernel_version'], NStatus::INFO),
        naab_item('os.system_type', $os['architecture'], NStatus::INFO, ['reference' => 'os.architecture']),
    ]);

    $groups[] = naab_group('group.os_time', [
        naab_item('os.uptime', naab_fmt_duration($os['uptime']), NStatus::INFO, ['source' => $os['uptime'] !== null ? '/proc/uptime' : null]),
        naab_item('os.boot_time', naab_fmt_datetime($os['boot_time']), NStatus::INFO, ['desc' => 'desc.boot_time_derived']),
    ]);

    $ev = (array) $container['evidence'];
    $ctype = strtolower((string) $container['type']);
    $isDocker = in_array('docker_marker', $ev, true) || in_array('cgroup_docker', $ev, true) || in_array('self_cgroup_docker', $ev, true) || strpos($ctype, 'docker') !== false;
    $isPodman = in_array('podman_marker', $ev, true) || strpos($ctype, 'podman') !== false;
    $isLxc    = in_array('cgroup_lxc', $ev, true) || in_array('self_cgroup_lxc', $ev, true) || strpos($ctype, 'lxc') !== false;
    $isKube   = in_array('kubernetes_env', $ev, true) || in_array('cgroup_kubepods', $ev, true) || in_array('self_cgroup_kubepods', $ev, true) || strpos($ctype, 'kubernetes') !== false;
    $containerUnknown = $container['type'] === null && !empty($container['unknown']);
    $detectedItem = function ($labelKey, $isDetected) use ($containerUnknown) {
        if ($isDetected) {
            return naab_item($labelKey, naab_t('ui.detected'), NStatus::INFO);
        }
        return $containerUnknown
            ? naab_item($labelKey, null, NStatus::UNKNOWN, ['availability' => 'restricted'])
            : naab_item($labelKey, naab_t('ui.not_detected'), NStatus::INFO);
    };
    $groups[] = naab_group('group.container', [
        naab_item('os.container_type', $containerUnknown ? null : naab_environment_label($container), $containerUnknown ? NStatus::UNKNOWN : NStatus::INFO, ['availability' => $containerUnknown ? 'restricted' : 'available']),
        $detectedItem('os.docker', $isDocker),
        $detectedItem('os.podman', $isPodman),
        $detectedItem('os.lxc', $isLxc),
        $detectedItem('os.kubernetes', $isKube),
        naab_item('os.container_evidence', $container['evidence'] ? implode(', ', $container['evidence']) : null, NStatus::INFO),
    ], 'note.container_detection');

    $virtUnknown = $os['virtualization'] === null && !empty($os['virt_unknown']);
    $groups[] = naab_group('group.virtualization', [
        naab_item('os.virtualization', $virtUnknown ? null : ($os['virtualization'] !== null ? naab_t('ui.detected') : naab_t('env.none_detected')), $virtUnknown ? NStatus::UNKNOWN : NStatus::INFO, ['availability' => $virtUnknown ? 'restricted' : 'available']),
        naab_item('os.virt_evidence', $os['virt_evidence'] ? implode(', ', $os['virt_evidence']) : null, NStatus::INFO),
        naab_item('os.dmi_product', isset($os['dmi_product']) ? $os['dmi_product'] : null, NStatus::INFO),
        naab_item('os.dmi_vendor', isset($os['dmi_vendor']) ? $os['dmi_vendor'] : null, NStatus::INFO),
    ], 'note.virt_multi_indicator');

    return naab_section('os', 'section.os', 'server', $groups, ['note.os_visibility']);
}

/* ---------------------------------------------------------------------------
 * Memory
 * -------------------------------------------------------------------------*/

function naab_build_memory(array $ctx)
{
    if (!is_array($ctx['memory'])) {
        return naab_unavailable_section('memory', 'section.memory', 'memory');
    }
    $m = $ctx['memory'];
    $groups = [];

    $hostVisible = !empty($m['host_visible']);
    // Thresholds use the unrounded ratio; rounding first could hide a
    // 96.96% usage below the 97% critical line (displayed as 97.0%).
    $usageRaw = ($m['used'] !== null && $m['total'] !== null && $m['total'] > 0)
        ? ($m['used'] / $m['total']) * 100 : $m['usage_percent'];
    $host = [
        naab_item('mem.total', naab_fmt_bytes($m['total']), NStatus::INFO, ['source' => $hostVisible ? '/proc/meminfo' : null, 'desc' => $hostVisible ? null : 'desc.host_ram_not_visible']),
        naab_item('mem.free', naab_fmt_bytes($m['free']), NStatus::INFO),
        naab_item('mem.available', naab_fmt_bytes($m['available']), NStatus::INFO),
        naab_item('mem.used', naab_fmt_bytes($m['used']), NStatus::INFO),
        naab_item('mem.buffers', naab_fmt_bytes($m['buffers']), NStatus::INFO),
        naab_item('mem.cached', naab_fmt_bytes($m['cached']), NStatus::INFO),
        naab_item('mem.usage', $m['usage_percent'] !== null ? $m['usage_percent'] . '%' : null, naab_usage_status($usageRaw, 90, 97), ['progress' => naab_progress($m['usage_percent']), 'rec' => naab_usage_status($usageRaw, 90, 97) !== NStatus::INFO ? 'rec.resource_pressure' : null]),
    ];
    $groups[] = naab_group('group.memory_host', $host, $hostVisible ? 'note.memory_host_source' : 'note.memory_host_hidden');

    if ($m['swap_total'] !== null) {
        $swapRaw = $m['swap_total'] > 0 && $m['swap_used'] !== null
            ? ($m['swap_used'] / $m['swap_total']) * 100
            : null;
        $swapPercent = $swapRaw !== null ? round($swapRaw, 1) : null;
        $groups[] = naab_group('group.memory_swap', [
            naab_item('mem.swap_total', naab_fmt_bytes($m['swap_total']), NStatus::INFO),
            naab_item('mem.swap_used', naab_fmt_bytes($m['swap_used']), NStatus::INFO),
            naab_item('mem.swap_free', naab_fmt_bytes($m['swap_free']), NStatus::INFO),
            // Zero swap is a known configuration, not an unknown: usage is
            // not applicable (INFO/not_available), never UNKNOWN-counted.
            $m['swap_total'] === 0 || $m['swap_total'] === 0.0
                ? naab_item('mem.swap_usage', naab_t('ui.not_available'), NStatus::INFO, ['availability' => 'not_available'])
                : naab_item('mem.swap_usage', $swapPercent !== null ? $swapPercent . '%' : null, naab_usage_status($swapRaw, 80, 95), ['progress' => naab_progress($swapPercent), 'rec' => naab_usage_status($swapRaw, 80, 95) !== NStatus::INFO ? 'rec.resource_pressure' : null]),
        ]);
    } else {
        $groups[] = naab_group('group.memory_swap', [
            naab_item('mem.swap_total', null, NStatus::UNKNOWN, ['desc' => 'desc.swap_unavailable']),
        ]);
    }

    $cgroupRaw = null;
    if ($m['cgroup_limit'] !== null && $m['cgroup_current'] !== null && $m['cgroup_limit'] > 0) {
        $cgroupRaw = ($m['cgroup_current'] / $m['cgroup_limit']) * 100;
    }
    $cgroupPercent = $cgroupRaw !== null ? round($cgroupRaw, 1) : null;
    $limitUpper = !empty($m['cgroup_limit_upper_bound']);
    $groups[] = naab_group('group.memory_cgroup', [
        naab_item('mem.cgroup_limit', !empty($m['cgroup_limit_unlimited']) ? naab_t('ui.unlimited') : ($m['cgroup_limit'] !== null && $limitUpper ? '≤ ' . naab_fmt_bytes($m['cgroup_limit']) : naab_fmt_bytes($m['cgroup_limit'])), NStatus::INFO, ['source' => $m['cgroup_source']]),
        naab_item('mem.cgroup_current', naab_fmt_bytes($m['cgroup_current']), NStatus::INFO, ['source' => isset($m['cgroup_current_source']) && $m['cgroup_current_source'] !== null ? $m['cgroup_current_source'] : $m['cgroup_source']]),
        // Current is the leaf counter; the limit is the effective ancestor
        // minimum. With an upper-bound limit the percent is a lower bound
        // (≥), and its status is at-least severity, never exact.
        naab_item('mem.cgroup_usage', $cgroupPercent !== null ? ($limitUpper ? '≥ ' : '') . $cgroupPercent . '%' : null, naab_usage_status($cgroupRaw, 85, 95), [
            'progress' => naab_progress($cgroupPercent),
            'rec' => naab_usage_status($cgroupRaw, 85, 95) !== NStatus::INFO ? 'rec.resource_pressure' : null,
            'details' => [
                ['label' => 'details.cgroup_current_scope', 'value' => 'leaf cgroup counter'],
                ['label' => 'details.cgroup_limit_scope', 'value' => $limitUpper ? 'effective limit (upper bound; an ancestor/other hierarchy was unreadable)' : 'effective limit incl. ancestors'],
            ],
        ]),
    ], 'note.cgroup_memory');

    $phpPercent = null;
    if ($m['php_limit'] !== null && $m['php_limit'] > 0 && $m['php_usage'] !== null) {
        $phpPercent = round(($m['php_usage'] / $m['php_limit']) * 100, 1);
    }
    $groups[] = naab_group('group.memory_php', [
        naab_item('mem.php_usage', naab_fmt_bytes($m['php_usage']), NStatus::INFO, ['source' => 'memory_get_usage(true)']),
        naab_item('mem.php_peak', naab_fmt_bytes($m['php_peak']), NStatus::INFO, ['source' => 'memory_get_peak_usage(true)']),
        naab_item('mem.php_limit', $m['php_limit_raw'], NStatus::INFO, ['desc' => 'desc.php_memory_limit']),
        naab_item('mem.php_usage_percent', $phpPercent !== null ? $phpPercent . '%' : null, NStatus::INFO, ['progress' => naab_progress($phpPercent)]),
    ], 'note.php_memory_limit');

    return naab_section('memory', 'section.memory', 'memory', $groups, ['note.memory_three_layers']);
}

/* ---------------------------------------------------------------------------
 * Storage
 * -------------------------------------------------------------------------*/

function naab_build_storage(array $ctx)
{
    if (!is_array($ctx['storage'])) {
        return naab_unavailable_section('storage', 'section.storage', 'disk');
    }
    $storage = $ctx['storage'];
    $groups = [];

    $byKey = [];
    foreach ($storage['paths'] as $p) {
        $byKey[$p['key']] = $p;
    }
    $primary = isset($byKey['app_dir']) ? $byKey['app_dir'] : null;

    if ($primary) {
        $groups[] = naab_group('group.storage_primary', [
            naab_item('storage.total', naab_fmt_bytes($primary['total']), NStatus::INFO, ['source' => 'disk_total_space()', 'desc' => 'desc.fs_capacity_note']),
            naab_item('storage.used', naab_fmt_bytes($primary['used']), NStatus::INFO),
            naab_item('storage.free', naab_fmt_bytes($primary['free']), NStatus::INFO),
            naab_item('storage.usage', $primary['percent'] !== null ? $primary['percent'] . '%' : null, naab_usage_status(($primary['used'] !== null && $primary['total'] !== null && $primary['total'] > 0) ? ($primary['used'] / $primary['total']) * 100 : $primary['percent'], 85, 95), ['progress' => naab_progress($primary['percent']), 'rec' => naab_usage_status(($primary['used'] !== null && $primary['total'] !== null && $primary['total'] > 0) ? ($primary['used'] / $primary['total']) * 100 : $primary['percent'], 85, 95) !== NStatus::INFO ? 'rec.resource_pressure' : null]),
            naab_item('storage.filesystem', naab_filesystem_type($primary['real']), NStatus::INFO, ['source' => '/proc/mounts']),
            naab_item('storage.mount_point', isset($primary['mount']) ? naab_mask_path($primary['mount']) : null, NStatus::INFO, ['source' => '/proc/mounts', 'desc' => 'desc.mount_point']),
        ]);
    }

    $labelMap = [
        'app_dir'      => 'storage.app_dir',
        'script'       => 'storage.script',
        'doc_root'     => 'storage.doc_root',
        'sys_temp'     => 'storage.sys_temp',
        'upload_tmp'   => 'storage.upload_tmp',
        'session_path' => 'storage.session_path',
    ];
    $pathItems = [];
    foreach ($storage['paths'] as $p) {
        $labelKey = isset($labelMap[$p['key']]) ? $labelMap[$p['key']] : $p['key'];
        $value = naab_fmt_bytes($p['total']) !== null
            ? naab_fmt_bytes($p['total']) . (naab_fmt_bytes($p['free']) !== null ? ' — ' . naab_fmt_bytes($p['free']) . ' ' . naab_t('storage.free_short') : '')
            : naab_t('ui.not_available');
        $sharedWith = isset($p['same_filesystem_as']) && $p['same_filesystem_as'] !== null
            ? (isset($labelMap[$p['same_filesystem_as']]) ? naab_t($labelMap[$p['same_filesystem_as']]) : $p['same_filesystem_as'])
            : null;
        $pathItems[] = naab_item($labelKey, $value, NStatus::INFO, [
            'id' => 'storage.path.' . $p['key'],
            'desc' => $p['note'] === 'same_filesystem' ? 'desc.same_filesystem' : null,
            'details' => [
                ['label' => 'details.path', 'value' => naab_mask_path($p['path'])],
                ['label' => 'details.mount_point', 'value' => isset($p['mount']) && $p['mount'] !== null ? naab_mask_path($p['mount']) : naab_t('ui.unknown')],
                ['label' => 'storage.shared_with', 'value' => $sharedWith !== null ? $sharedWith : naab_t('ui.none')],
                ['label' => 'details.percent_used', 'value' => $p['percent'] !== null ? $p['percent'] . '%' : naab_t('ui.unknown')],
                ['label' => 'details.readable', 'value' => $p['readable'] === null ? naab_t('ui.unknown') : ($p['readable'] ? naab_t('ui.yes') : naab_t('ui.no'))],
                ['label' => 'details.writable', 'value' => $p['writable'] === null ? naab_t('ui.unknown') : ($p['writable'] ? naab_t('ui.yes') : naab_t('ui.no'))],
                ['label' => 'details.exists', 'value' => !isset($p['exists']) || $p['exists'] === null ? naab_t('ui.unknown') : ($p['exists'] ? naab_t('ui.yes') : naab_t('ui.no'))],
            ],
        ]);
    }
    if ($pathItems) {
        $shared = false;
        foreach ($storage['paths'] as $p) {
            if ($p['note'] === 'same_filesystem') {
                $shared = true;
                break;
            }
        }
        $groups[] = naab_group('group.storage_paths', $pathItems, $shared ? 'note.storage_shared_fs' : null);
    }

    $triItem = function ($labelKey, $tri, $trueStatus, $falseStatus, $trueValue, $falseValue, $extra = []) {
        if ($tri === null) {
            return naab_item($labelKey, null, NStatus::UNKNOWN, array_merge(['availability' => 'restricted'], $extra));
        }
        return naab_item($labelKey, $tri ? $trueValue : $falseValue, $tri ? $trueStatus : $falseStatus, $extra);
    };
    $groups[] = naab_group('group.storage_status', [
        $triItem('storage.readable', $primary ? $primary['readable'] : null, NStatus::GOOD, NStatus::WARNING, naab_t('ui.yes'), naab_t('ui.no')),
        $triItem('storage.writable', $primary ? $primary['writable'] : null, NStatus::INFO, NStatus::INFO, naab_t('ui.yes'), naab_t('ui.no'), ['desc' => 'desc.storage_writable']),
        $triItem('storage.session_storage', isset($byKey['session_path']) ? $byKey['session_path']['writable'] : null, NStatus::INFO, NStatus::WARNING, naab_t('ui.available'), naab_t('ui.not_available')),
    ], 'note.storage_quota');

    return naab_section('storage', 'section.storage', 'disk', $groups, ['note.no_temp_write']);
}

/* ---------------------------------------------------------------------------
 * Network
 * -------------------------------------------------------------------------*/

function naab_build_network(array $ctx)
{
    if (!is_array($ctx['network'])) {
        return naab_unavailable_section('network', 'section.network', 'network');
    }
    $n = $ctx['network'];
    $groups = [];

    $httpsSourceKey = 'desc.https_' . (isset($n['https_source']) ? $n['https_source'] : 'none');
    $groups[] = naab_group('group.network_server', [
        naab_item('net.server_ip', $n['server_addr'], NStatus::INFO, ['source' => 'SERVER_ADDR']),
        naab_item('net.hostname', $n['hostname'], NStatus::INFO, ['source' => 'gethostname()/php_uname()']),
        naab_item('net.request_host', isset($n['request_host']) ? $n['request_host'] : null, NStatus::INFO, ['source' => 'HTTP Host header', 'desc' => 'desc.request_host']),
        naab_item('net.server_name', $n['server_name'], NStatus::INFO, ['source' => 'SERVER_NAME', 'desc' => 'desc.server_name']),
        naab_item('net.server_port', $n['server_port'], NStatus::INFO),
        naab_item('net.protocol', $n['protocol'], NStatus::INFO),
        naab_item('net.scheme', $n['scheme'], NStatus::INFO, ['desc' => $httpsSourceKey]),
        naab_item('net.https', $n['https'] ? naab_t('ui.yes') : naab_t('ui.no'), $n['https'] ? NStatus::GOOD : NStatus::INFO, [
            'id' => 'net.https', 'reference' => 'web.https',
            'desc' => $n['https'] ? 'desc.https_active' : 'desc.https_request_http',
        ]),
        naab_item('net.ipv4', $n['ipv4'], NStatus::INFO, ['details' => !empty($n['ipv4_interface']) ? [['label' => 'details.interface', 'value' => $n['ipv4_interface']]] : []]),
        naab_item('net.ipv6', $n['ipv6'], NStatus::INFO, ['details' => !empty($n['ipv6_interface']) ? [['label' => 'details.interface', 'value' => $n['ipv6_interface']]] : []]),
    ]);

    $groups[] = naab_group('group.network_client', [
        naab_item('net.client_ip', $n['client_ip'] !== '' ? $n['client_ip'] : null, NStatus::INFO, ['desc' => 'desc.client_ip', 'availability' => $n['client_ip'] !== '' ? 'available' : 'not_available']),
    ]);

    $ifaceItems = [];
    $seenIfaceIds = [];
    foreach ($n['interfaces'] as $iface) {
        $bits = [];
        $addresses = isset($iface['addresses']) ? $iface['addresses'] : [];
        if ($addresses) {
            $bits[] = implode(', ', $addresses);
        }
        if ($iface['state'] !== null) {
            $bits[] = $iface['state'];
        }
        if (!empty($iface['loopback'])) {
            $bits[] = naab_t('net.loopback');
        }
        // MAC addresses are not displayed or exported (see collector).
        if ($iface['mtu'] !== null) {
            $bits[] = 'MTU ' . $iface['mtu'];
        }
        $desc = null;
        if (!$addresses) {
            $desc = 'desc.interface_name_only';
        }
        $rawId = isset($iface['id']) ? (string) $iface['id'] : (string) $iface['name'];
        $safeId = trim((string) preg_replace('/[^A-Za-z0-9_.:@-]+/', '_', $rawId), '_');
        if ($safeId === '') {
            $safeId = substr(hash('sha256', $rawId), 0, 12);
        }
        $baseId = 'net.iface.' . $safeId;
        $fullId = $baseId;
        $suffix = 1;
        while (isset($seenIfaceIds[$fullId])) {
            $suffix++;
            $fullId = $baseId . '.' . $suffix;
        }
        $seenIfaceIds[$fullId] = true;
        $ifaceItems[] = naab_item($iface['name'], $bits ? implode(' · ', $bits) : null, NStatus::INFO, [
            'id' => $fullId,
            'desc' => $desc,
            'source' => isset($n['interface_source']) ? $n['interface_source'] : null,
            'availability' => $addresses ? 'available' : 'name_only',
        ]);
    }
    if (!$ifaceItems) {
        $ifaceItems[] = naab_item('net.interfaces', null, NStatus::UNKNOWN, ['desc' => 'desc.interfaces_unavailable', 'availability' => 'not_available']);
    } elseif (isset($n['interfaces_total']) && $n['interfaces_total'] !== null
        && $n['interfaces_total'] > count($ifaceItems)) {
        // Truncation indicator (reference, not a second counted check).
        $ifaceItems[] = naab_item('net.interfaces_total', count($ifaceItems) . ' / ' . $n['interfaces_total'], NStatus::INFO, [
            'id' => 'net.interfaces_truncated',
            'reference' => $ifaceItems[0]['id'],
            'desc' => 'desc.truncated_list',
        ]);
    }
    $groups[] = naab_group('group.network_interfaces', $ifaceItems, 'note.interfaces');

    $dnsTruncated = isset($n['dns_total']) && $n['dns_total'] !== null && $n['dns_total'] > count($n['dns']);
    $groups[] = naab_group('group.network_dns', [
        naab_item('net.dns_resolvers', $n['dns'] ? implode(', ', $n['dns']) . ($dnsTruncated ? ' (+' . ($n['dns_total'] - count($n['dns'])) . ' more, ' . $n['dns_total'] . ' total)' : '') : null, NStatus::INFO, [
            'source' => $n['dns'] ? '/etc/resolv.conf' : null,
            'details' => isset($n['dns_total']) && $n['dns_total'] !== null
                ? [['label' => 'details.total', 'value' => (string) $n['dns_total']]] : [],
        ]),
    ]);

    $curlVal = $n['curl'] ? trim((string) $n['curl']['version'] . ' ' . (string) $n['curl']['ssl']) : '';
    $groups[] = naab_group('group.network_extensions', [
        naab_item('net.curl', $curlVal !== '' ? $curlVal : null, NStatus::INFO, ['desc' => 'desc.curl_version']),
        naab_item('net.openssl', $n['openssl'], NStatus::INFO),
        $n['sockets'] === null
            ? naab_item('net.sockets', null, NStatus::UNKNOWN, ['availability' => 'restricted'])
            : naab_item('net.sockets', $n['sockets'] ? naab_t('ui.available') : naab_t('ui.not_available'), $n['sockets'] ? NStatus::GOOD : NStatus::INFO),
    ]);

    return naab_section('network', 'section.network', 'network', $groups, ['note.no_scanning']);
}

/* ---------------------------------------------------------------------------
 * Web server
 * -------------------------------------------------------------------------*/

function naab_build_web(array $ctx)
{
    if (!is_array($ctx['web'])) {
        return naab_unavailable_section('web', 'section.web', 'globe');
    }
    $w = $ctx['web'];
    $groups = [];

    $groups[] = naab_group('group.web_server', [
        naab_item('web.software', $w['software'], NStatus::INFO),
        naab_item('web.type', $w['type'], NStatus::INFO),
        naab_item('web.sapi', $w['sapi'], NStatus::INFO),
        naab_item('web.protocol', $w['protocol'], NStatus::INFO),
        naab_item('web.https', $w['https'] ? naab_t('ui.yes') : naab_t('ui.no'), $w['https'] ? NStatus::GOOD : NStatus::INFO, [
            'desc' => $w['https'] ? 'desc.https_active' : 'desc.https_request_http',
            'source' => isset($w['https_source']) ? $w['https_source'] : 'request',
        ]),
        naab_item('web.gateway', $w['gateway'], NStatus::INFO),
        naab_item('web.apache_version', isset($w['apache_version']) ? $w['apache_version'] : null, NStatus::INFO),
        naab_item('web.mpm', $w['mpm'], NStatus::INFO, ['desc' => 'desc.mpm']),
    ]);

    $headerDefs = [
        'x-frame-options'        => 'web.h_x_frame',
        'x-content-type-options' => 'web.h_content_type',
        'referrer-policy'        => 'web.h_referrer',
        'content-security-policy' => 'web.h_csp',
        'strict-transport-security' => 'web.h_hsts',
        'permissions-policy'     => 'web.h_permissions',
        'x-powered-by'           => 'web.h_powered_by',
        'server'                 => 'web.h_server',
    ];
    $headerItems = [];
    foreach ($headerDefs as $name => $labelKey) {
        $value = isset($w['headers'][$name]) ? $w['headers'][$name] : null;
        $status = naab_header_status($name, $value);
        if ($name === 'x-powered-by' && $value !== null) {
            $status = NStatus::WARNING;
        }
        $headerItems[] = naab_item($labelKey, $value, $status, [
            'desc' => $value === null ? ($name === 'strict-transport-security' ? 'desc.hsts_not_observable' : 'desc.header_missing_php_only') : 'desc.headers_php_only',
            'source' => 'headers_list()',
            'availability' => $value !== null ? 'available' : 'not_observable',
        ]);
    }
    $groups[] = naab_group('group.web_headers', $headerItems, 'note.header_visibility');

    if ($w['modules'] !== null) {
        $modulesTotal = isset($w['modules_total']) && $w['modules_total'] !== null
            ? (int) $w['modules_total'] : count($w['modules']);
        $moduleDetails = [['label' => 'details.modules', 'value' => implode(', ', array_slice($w['modules'], 0, 60))]];
        if ($modulesTotal > 60) {
            $moduleDetails[] = ['label' => 'details.truncated', 'value' => 'showing 60 of ' . $modulesTotal . ' modules'];
        }
        $groups[] = naab_group('group.web_modules', [
            naab_item('web.modules', (string) $modulesTotal, NStatus::INFO, [
                'details' => $moduleDetails,
                'source' => 'apache_get_modules()',
            ]),
        ]);
    }

    return naab_section('web', 'section.web', 'globe', $groups, ['note.web_detection']);
}

/* ============================================================================
 *  REPORT — PHP, software, security and remaining sections
 * ==========================================================================*/

function naab_ini_get($ctx, $name, $which = 'local')
{
    if (isset($ctx['php_config']['directives'][$name])) {
        $entry = $ctx['php_config']['directives'][$name];
        if ($which === 'master') {
            return $entry['global'];
        }
        return $entry['local'];
    }
    if ($which === 'master') {
        // ini_get() yields only the local value. Returning it as the master
        // value would fabricate Master == Current for every directive the
        // collector did not supply; master stays unknown instead.
        return null;
    }
    $v = naab_safe_ini_get($name);
    return $v === false ? null : $v;
}

function naab_ini_specs()
{
    return [
        'memory_limit' => [
            'type' => 'bytes_min', 'unit' => 'bytes', 'min' => 134217728, 'recommended' => '128M+',
            'desc' => 'ini.desc.memory_limit',
        ],
        'max_execution_time' => [
            'type' => 'seconds_min', 'unit' => 'seconds', 'min' => 30, 'zero_unlimited' => true, 'recommended' => '30–120 seconds',
            'desc' => 'ini.desc.max_execution_time',
        ],
        'max_input_time' => [
            'type' => 'seconds_min', 'unit' => 'seconds', 'min' => 30, 'zero_unlimited' => true, 'recommended' => '30–60 seconds',
            'desc' => 'ini.desc.max_input_time',
        ],
        'max_input_vars' => [
            'type' => 'count_min', 'unit' => 'count', 'min' => 1000, 'recommended' => '1000+',
            'desc' => 'ini.desc.max_input_vars',
        ],
        'post_max_size' => [
            'type' => 'bytes_min', 'unit' => 'bytes', 'min' => 8388608, 'zero_unlimited' => true, 'recommended' => '8M+',
            'desc' => 'ini.desc.post_max_size',
        ],
        'upload_max_filesize' => [
            'type' => 'bytes_min', 'unit' => 'bytes', 'min' => 2097152, 'recommended' => '2M+',
            'desc' => 'ini.desc.upload_max_filesize',
        ],
        'max_file_uploads' => [
            'type' => 'count_min', 'unit' => 'count', 'min' => 20, 'recommended' => '20',
            'desc' => 'ini.desc.max_file_uploads',
        ],
        'default_socket_timeout' => [
            'type' => 'info', 'unit' => 'seconds', 'recommended' => 'workload-dependent',
            'desc' => 'ini.desc.default_socket_timeout',
        ],
        'output_buffering' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.output_buffering',
        ],
        'zlib.output_compression' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.zlib_output_compression',
        ],
        'display_errors' => [
            'type' => 'bool', 'expect' => false, 'recommended' => 'Off', 'severity' => NStatus::CRITICAL,
            'desc' => 'ini.desc.display_errors',
        ],
        'display_startup_errors' => [
            'type' => 'bool', 'expect' => false, 'recommended' => 'Off',
            'desc' => 'ini.desc.display_startup_errors',
        ],
        'log_errors' => [
            'type' => 'bool', 'expect' => true, 'recommended' => 'On',
            'desc' => 'ini.desc.log_errors',
        ],
        'error_reporting' => [
            'type' => 'bitmask', 'unit' => 'bitmask', 'recommended' => 'E_ALL', 'desc' => 'ini.desc.error_reporting',
        ],
        'short_open_tag' => [
            'type' => 'preference_bool', 'expect' => false, 'recommended' => 'Off (compatibility preference)',
            'desc' => 'ini.desc.short_open_tag',
        ],
        'file_uploads' => [
            'type' => 'bool', 'expect' => true, 'recommended' => 'On',
            'desc' => 'ini.desc.file_uploads',
        ],
        'allow_url_fopen' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.allow_url_fopen',
        ],
        'allow_url_include' => [
            'type' => 'bool', 'expect' => false, 'recommended' => 'Off', 'severity' => NStatus::CRITICAL,
            'desc' => 'ini.desc.allow_url_include',
        ],
        'expose_php' => [
            'type' => 'bool', 'expect' => false, 'recommended' => 'Off',
            'desc' => 'ini.desc.expose_php',
        ],
        'disable_functions' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.disable_functions',
        ],
        'open_basedir' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.open_basedir',
        ],
        'session.auto_start' => [
            'type' => 'bool', 'expect' => false, 'recommended' => 'Off',
            'desc' => 'ini.desc.session_auto_start',
        ],
        'session.use_strict_mode' => [
            'type' => 'bool', 'expect' => true, 'recommended' => 'On',
            'desc' => 'ini.desc.session_use_strict_mode',
        ],
        'session.use_trans_sid' => [
            'type' => 'bool', 'expect' => false, 'recommended' => 'Off', 'severity' => NStatus::CRITICAL,
            'desc' => 'ini.desc.session_use_trans_sid',
        ],
        'session.use_only_cookies' => [
            'type' => 'bool', 'expect' => true, 'recommended' => 'On', 'severity' => NStatus::CRITICAL,
            'desc' => 'ini.desc.session_use_only_cookies',
        ],
        'session.cookie_secure' => [
            'type' => 'context_bool', 'context' => 'cookie_secure', 'expect' => true, 'recommended' => 'On when HTTPS is served',
            'desc' => 'ini.desc.session_cookie_secure',
        ],
        'session.cookie_httponly' => [
            'type' => 'bool', 'expect' => true, 'recommended' => 'On',
            'desc' => 'ini.desc.session_cookie_httponly',
        ],
        'session.cookie_samesite' => [
            'type' => 'enum', 'allowed' => ['lax', 'strict'], 'recommended' => 'Lax / Strict',
            'desc' => 'ini.desc.session_cookie_samesite',
        ],
        'session.use_cookies' => [
            'type' => 'bool', 'expect' => true, 'recommended' => 'On',
            'desc' => 'ini.desc.session_use_cookies',
        ],
        'session.gc_maxlifetime' => [
            'type' => 'seconds_min', 'unit' => 'seconds', 'min' => 1440, 'recommended' => '≥ 1440 seconds',
            'desc' => 'ini.desc.session_gc_maxlifetime',
        ],
        'session.save_handler' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.session_save_handler',
        ],
        'date.timezone' => [
            'type' => 'nonempty', 'recommended' => 'UTC or region/city',
            'desc' => 'ini.desc.date_timezone',
        ],
        'opcache.enable' => [
            'type' => 'bool', 'expect' => true, 'recommended' => 'On',
            'desc' => 'ini.desc.opcache_enable',
        ],
        'opcache.enable_cli' => [
            'type' => 'info', 'recommended' => 'workload-dependent', 'desc' => 'ini.desc.opcache_enable_cli',
        ],
        'opcache.memory_consumption' => [
            'type' => 'mb_min', 'unit' => 'megabytes', 'min' => 64, 'recommended' => '64 MB+',
            'desc' => 'ini.desc.opcache_memory_consumption',
        ],
        'opcache.interned_strings_buffer' => [
            'type' => 'mb_min', 'unit' => 'megabytes', 'min' => 8, 'recommended' => '8 MB+',
            'desc' => 'ini.desc.opcache_interned_strings_buffer',
        ],
        'opcache.max_accelerated_files' => [
            'type' => 'count_min', 'unit' => 'count', 'min' => 10000, 'recommended' => '10000+ entries',
            'desc' => 'ini.desc.opcache_max_accelerated_files',
        ],
        'opcache.revalidate_freq' => [
            'type' => 'info', 'unit' => 'seconds', 'recommended' => 'workload-dependent',
            'desc' => 'ini.desc.opcache_revalidate_freq',
        ],
        'opcache.max_wasted_percentage' => [
            'type' => 'info', 'unit' => 'percent', 'recommended' => 'workload-dependent',
            'desc' => 'ini.desc.opcache_max_wasted_percentage',
        ],
        'realpath_cache_size' => [
            'type' => 'bytes_min', 'unit' => 'bytes', 'min' => 1048576, 'recommended' => '1M+',
            'desc' => 'ini.desc.realpath_cache_size',
        ],
        'realpath_cache_ttl' => [
            'type' => 'seconds_min', 'unit' => 'seconds', 'min' => 120, 'recommended' => '120+ seconds',
            'desc' => 'ini.desc.realpath_cache_ttl',
        ],
        'zend.assertions' => [
            'type' => 'info', 'recommended' => '-1', 'desc' => 'ini.desc.zend_assertions',
        ],
        'upload_tmp_dir' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.upload_tmp_dir',
        ],
        'sys_temp_dir' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.sys_temp_dir',
        ],
        'max_input_nesting_level' => [
            'type' => 'count_min', 'unit' => 'count', 'min' => 64, 'recommended' => '64+', 'desc' => 'ini.desc.generic',
        ],
        'html_errors' => [
            'type' => 'context_bool', 'context' => 'html_errors', 'expect' => false, 'recommended' => 'Off', 'desc' => 'ini.desc.html_errors',
        ],
        'ignore_repeated_errors' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.generic',
        ],
        'ignore_repeated_source' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.generic',
        ],
        'include_path' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.generic',
        ],
        'default_mimetype' => [
            'type' => 'nonempty', 'recommended' => 'text/html', 'desc' => 'ini.desc.generic',
        ],
        'session.gc_probability' => [
            'type' => 'info', 'unit' => 'count', 'recommended' => '—', 'desc' => 'ini.desc.generic',
        ],
        'session.gc_divisor' => [
            'type' => 'info', 'unit' => 'count', 'recommended' => '—', 'desc' => 'ini.desc.generic',
        ],
        'session.save_path' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.generic',
        ],

        'zend.exception_ignore_args' => [
            'type' => 'bool', 'expect' => true, 'recommended' => 'On', 'desc' => 'ini.desc.generic',
        ],
    ];
}

/** Logical groups for the PHP configuration table. */
function naab_ini_categories()
{
    return [
        'ini.group.limits' => [
            'memory_limit', 'max_execution_time', 'max_input_time', 'max_input_vars',
            'post_max_size', 'upload_max_filesize', 'max_file_uploads',
            'default_socket_timeout', 'max_input_nesting_level',
        ],
        'ini.group.runtime' => [
            'output_buffering', 'zlib.output_compression', 'error_reporting', 'log_errors',
            'display_errors', 'display_startup_errors', 'html_errors',
            'ignore_repeated_errors', 'ignore_repeated_source',
        ],
        'ini.group.files' => [
            'file_uploads', 'upload_tmp_dir', 'sys_temp_dir', 'allow_url_fopen', 'allow_url_include',
            'open_basedir', 'include_path', 'default_mimetype',
        ],
        'ini.group.session' => [
            'session.auto_start', 'session.use_strict_mode', 'session.use_trans_sid',
            'session.use_only_cookies', 'session.use_cookies', 'session.cookie_secure', 'session.cookie_httponly',
            'session.cookie_samesite', 'session.gc_maxlifetime', 'session.gc_probability',
            'session.gc_divisor', 'session.save_handler', 'session.save_path',
        ],
        'ini.group.opcache' => [
            'opcache.enable', 'opcache.enable_cli', 'opcache.memory_consumption',
            'opcache.interned_strings_buffer', 'opcache.max_accelerated_files',
            'opcache.revalidate_freq', 'opcache.max_wasted_percentage',
            'realpath_cache_size', 'realpath_cache_ttl',
        ],
        'ini.group.other' => [
            'expose_php', 'short_open_tag', 'date.timezone', 'disable_functions',
            'zend.assertions', 'zend.exception_ignore_args',
        ],
    ];
}

function naab_ini_type_label($type)
{
    $map = [
        'bytes_min' => 'ini.type.size', 'mb_min' => 'ini.type.size_mb',
        'seconds_min' => 'ini.type.duration', 'count_min' => 'ini.type.count',
        'bool' => 'ini.type.boolean', 'context_bool' => 'ini.type.boolean',
        'preference_bool' => 'ini.type.boolean', 'enum' => 'ini.type.enum',
        'nonempty' => 'ini.type.string', 'info' => 'ini.type.info',
        'bitmask' => 'ini.type.bitmask',
    ];
    return naab_t(isset($map[$type]) ? $map[$type] : 'ini.type.info');
}

/** Raw numeric value of a directive, converting size suffixes when needed. */
function naab_ini_numeric($value, $unit = null)
{
    if ($value === null) {
        return null;
    }
    $v = trim((string) $value);
    if ($v === '') {
        return null;
    }
    if ($unit === 'megabytes' && !is_numeric($v)) {
        $bytes = naab_parse_bytes($v);
        return $bytes === null ? null : $bytes / 1048576;
    }
    if (!is_numeric($v)) {
        return null;
    }
    return (float) $v;
}

/**
 * Directive-aware display formatting.
 *
 * The unit comes from the directive registry, never from the number alone.
 * Counts, seconds and percentages are therefore never rendered as KB/MB.
 */
function naab_ini_format_value($name, $value, $unit = null)
{
    if ($value === null) {
        return null;
    }
    $raw = trim((string) $value);
    if ($raw === '') {
        return null;
    }
    if ($unit === 'seconds') {
        if (!is_numeric($raw)) {
            return $raw;
        }
        $seconds = (int) $raw;
        if ($seconds < 0) {
            // max_input_time=-1 means "use max_execution_time", not unlimited.
            return $name === 'max_input_time'
                ? naab_t('ini.max_input_time_inherit')
                : naab_t('ui.unlimited') . ' (-1)';
        }
        $specsForZero = naab_ini_specs();
        if ($seconds === 0 && isset($specsForZero[$name]['zero_unlimited'])) {
            return naab_t('ui.unlimited') . ' (0)';
        }
        $display = number_format($seconds, 0, '.', ',') . ' ' . naab_t('unit.seconds');
        if ($seconds >= 60) {
            $hours = intdiv($seconds, 3600);
            $minutes = intdiv($seconds % 3600, 60);
            $parts = [];
            if ($hours > 0) {
                $parts[] = $hours . ' ' . ($hours === 1 ? naab_t('unit.hour') : naab_t('unit.hours'));
            }
            if ($minutes > 0) {
                $parts[] = $minutes . ' ' . ($minutes === 1 ? naab_t('unit.minute') : naab_t('unit.minutes'));
            }
            if ($parts) {
                $display .= ' (' . implode(' ', $parts) . ')';
            }
        }
        return $display;
    }
    if ($unit === 'megabytes') {
        $mb = naab_ini_numeric($raw, 'megabytes');
        if ($mb === null) {
            return $raw;
        }
        return (floor($mb) == $mb ? number_format($mb, 0, '.', ',') : number_format($mb, 2, '.', '')) . ' MB';
    }
    if ($unit === 'kilobytes') {
        $kb = naab_parse_bytes($raw);
        if ($kb === null) {
            return $raw;
        }
        return naab_fmt_bytes($kb * 1024);
    }
    if ($unit === 'bytes') {
        $bytes = naab_parse_bytes($raw);
        if ($bytes === null) {
            return $raw;
        }
        if ($bytes < 0) {
            return naab_t('ui.unlimited') . ' (' . $raw . ')';
        }
        $specsForZero = naab_ini_specs();
        if ($bytes === 0 && isset($specsForZero[$name]['zero_unlimited'])) {
            return naab_t('ui.unlimited') . ' (0)';
        }
        if ($bytes >= 1024 || preg_match('/[KMGTP]B?$/i', $raw)) {
            return $raw . ' (' . naab_fmt_bytes($bytes) . ')';
        }
        return $raw;
    }
    if ($unit === 'count') {
        if (!is_numeric($raw)) {
            return $raw;
        }
        $count = number_format((float) $raw, 0, '.', ',');
        if ($name === 'opcache.max_accelerated_files') {
            $count .= ' ' . naab_t('unit.entries');
        }
        return $count;
    }
    if ($unit === 'percent') {
        return is_numeric($raw) ? $raw . '%' : $raw;
    }
    if ($unit === 'minutes') {
        return is_numeric($raw) ? number_format((float) $raw, 0, '.', ',') . ' ' . ((float) $raw === 1.0 ? naab_t('unit.minute') : naab_t('unit.minutes')) : $raw;
    }
    if ($unit === 'milliseconds') {
        return is_numeric($raw) ? number_format((float) $raw, 0, '.', ',') . ' ms' : $raw;
    }
    if ($unit === 'bitmask') {
        return is_numeric($raw) ? naab_error_reporting_text((int) $raw) : $raw;
    }
    return $raw;
}

/** Directives whose effective value is a filesystem path. */
function naab_ini_is_path($name)
{
    return in_array($name, [
        'open_basedir', 'upload_tmp_dir', 'sys_temp_dir', 'session.save_path',
        'include_path', 'error_log', 'extension_dir',
    ], true);
}

/** Backwards-compatible wrapper used by PHP runtime values. */
function naab_ini_display_value($name, $value)
{
    return naab_ini_format_value($name, $value, 'bytes');
}

function naab_ini_status(array $spec, $current, array $ctx = [])
{
    if ($current === null) {
        return NStatus::UNKNOWN;
    }
    $type = isset($spec['type']) ? $spec['type'] : 'info';
    $raw = trim((string) $current);

    if ($type === 'bytes_min') {
        $bytes = naab_parse_bytes($raw);
        if ($bytes === null) {
            return NStatus::UNKNOWN;
        }
        if ($bytes < 0 || ($bytes === 0 && !empty($spec['zero_unlimited']))) {
            return NStatus::INFO;
        }
        return $bytes >= $spec['min'] ? NStatus::GOOD : NStatus::WARNING;
    }
    if ($type === 'mb_min') {
        $mb = naab_ini_numeric($raw, 'megabytes');
        if ($mb === null) {
            return NStatus::UNKNOWN;
        }
        return $mb >= $spec['min'] ? NStatus::GOOD : NStatus::WARNING;
    }
    if ($type === 'seconds_min' || $type === 'count_min') {
        $n = naab_ini_numeric($raw);
        if ($n === null) {
            return NStatus::UNKNOWN;
        }
        if ($n <= 0.0 && !empty($spec['zero_unlimited'])) {
            return NStatus::INFO;
        }
        return $n >= $spec['min'] ? NStatus::GOOD : NStatus::WARNING;
    }
    if ($type === 'bool' || $type === 'context_bool' || $type === 'preference_bool') {
        $b = naab_ini_bool($raw);
        if ($b === null) {
            return NStatus::UNKNOWN;
        }
        if ($type === 'preference_bool') {
            return $b === $spec['expect'] ? NStatus::GOOD : NStatus::INFO;
        }
        if ($type === 'context_bool' && isset($spec['context'])) {
            if ($spec['context'] === 'cookie_secure' && !naab_is_https()) {
                return NStatus::INFO;
            }
            if ($spec['context'] === 'html_errors') {
                $display = isset($ctx['php']['display_errors']) ? $ctx['php']['display_errors'] : null;
                if ($display !== null && naab_ini_bool($display) === false) {
                    return NStatus::INFO;
                }
            }
        }
        if ($b === $spec['expect']) {
            return NStatus::GOOD;
        }
        return isset($spec['severity']) ? $spec['severity'] : NStatus::WARNING;
    }
    if ($type === 'enum') {
        return in_array(strtolower($raw), $spec['allowed'], true) ? NStatus::GOOD : NStatus::WARNING;
    }
    if ($type === 'nonempty') {
        return $raw !== '' ? NStatus::GOOD : NStatus::WARNING;
    }
    return NStatus::INFO;
}

/* ---------------------------------------------------------------------------
 * PHP runtime
 * -------------------------------------------------------------------------*/

function naab_build_php_runtime(array $ctx)
{
    if (!is_array($ctx['php'])) {
        return naab_unavailable_section('php_runtime', 'section.php_runtime', 'code');
    }
    $p = $ctx['php'];
    $assessment = naab_php_version_assessment($p['version']);
    $groups = [];
    $binaryLabels = [
        'fpm' => 'php.binary_fpm', 'apache_module' => 'php.binary_apache',
        'cli' => 'php.binary_cli', 'cgi' => 'php.binary_cgi', 'php' => 'php.binary_current',
    ];
    $binaryLabel = isset($binaryLabels[$p['php_binary_role']]) ? $binaryLabels[$p['php_binary_role']] : 'php.binary_current';

    $groups[] = naab_group('group.php_core', [
        naab_item('php.version', $p['version'], $assessment['status'], [
            'desc' => $assessment['note'],
            'rec'  => isset($assessment['eol']) ? 'rec.php_eol|' . $assessment['eol'] : null,
        ]),
        naab_item('php.version_id', (string) $p['version_id'], NStatus::INFO),
        naab_item('php.sapi', $p['sapi'], NStatus::INFO),
        naab_item('php.zend_version', $p['zend_version'], NStatus::INFO),
        naab_item('php.zend_extension', $p['zend_extension'], NStatus::INFO),
        naab_item('php.architecture', $p['architecture'], NStatus::INFO),
        naab_item('php.int_size', $p['int_size'] . ' bytes (' . $p['int_size_bits'] . '-bit)', NStatus::INFO, ['desc' => 'desc.int_size', 'source' => 'PHP_INT_SIZE']),
        naab_item('php.os', $p['os'], NStatus::INFO),
        naab_item('php.os_family', $p['family'], NStatus::INFO),
        naab_item('php.thread_safe', naab_fmt_bool($p['thread_safe']), NStatus::INFO, ['desc' => 'desc.zts']),
        naab_item('php.debug_build', naab_fmt_bool($p['debug_build']), NStatus::INFO),
    ]);

    $configFileItems = [
        naab_item('php.ini_file', naab_mask_path($p['ini_file']), NStatus::INFO),
        naab_item('php.ini_scanned', $p['ini_scanned'] !== null ? naab_mask_path($p['ini_scanned']) : null, NStatus::INFO, ['desc' => 'desc.ini_scanned']),
        naab_item('php.include_path', $p['include_path'] !== null ? naab_mask_path($p['include_path']) : null, NStatus::INFO),
        naab_item('php.timezone', $p['timezone'], NStatus::INFO),
        naab_item('php.current_time', date('Y-m-d H:i:s'), NStatus::INFO, ['desc' => 'desc.server_now']),
        naab_item($binaryLabel, $p['php_binary'] !== null ? naab_mask_path($p['php_binary']) : null, NStatus::INFO, ['id' => 'php.current_binary', 'desc' => 'desc.php_current_binary', 'source' => 'PHP_BINARY']),
    ];
    // Only list the CLI binary separately when it differs from the current
    // process binary; under CLI the two rows would be exact duplicates.
    if ($p['php_cli_binary'] !== $p['php_binary']) {
        $configFileItems[] = naab_item('php.binary_cli', $p['php_cli_binary'] !== null ? naab_mask_path($p['php_cli_binary']) : naab_t('ui.not_detected'), NStatus::INFO, [
            'id' => 'php.binary_cli',
            'desc' => $p['php_cli_binary'] !== null ? 'desc.php_cli_binary' : 'desc.php_cli_binary_unavailable',
            'source' => 'PHP_BINDIR / fixed paths',
            'availability' => $p['php_cli_binary'] !== null ? 'available' : 'not_detected',
        ]);
    }
    $groups[] = naab_group('group.php_config_files', $configFileItems);

    $memLimitRaw = trim((string) $p['memory_limit']);
    $memLimitDisplay = $memLimitRaw === '-1' ? (naab_t('ui.unlimited') . ' (-1)') : naab_ini_display_value('memory_limit', $p['memory_limit']);
    $groups[] = naab_group('group.php_limits', [
        naab_item('php.memory_limit', $memLimitDisplay, NStatus::INFO),
        naab_item('php.upload_max', $p['upload_max'], NStatus::INFO),
        naab_item('php.post_max', $p['post_max'], NStatus::INFO),
        naab_item('php.max_exec', naab_ini_format_value('max_execution_time', $p['max_exec'], 'seconds'), NStatus::INFO),
        naab_item('php.max_input_time', naab_ini_format_value('max_input_time', $p['max_input_time'], 'seconds'), NStatus::INFO),
        naab_item('php.max_input_vars', $p['max_input_vars'], NStatus::INFO),
        naab_item('php.max_file_uploads', $p['max_file_uploads'], NStatus::INFO),
        naab_item('php.output_buffering', $p['output_buffering'], NStatus::INFO),
        naab_item('php.socket_timeout', naab_ini_format_value('default_socket_timeout', $p['default_socket_timeout'], 'seconds'), NStatus::INFO),
        naab_item('php.zlib_compression', naab_fmt_bool(naab_ini_bool($p['zlib_compression'])), NStatus::INFO),
    ]);

    $groups[] = naab_group('group.php_flags', [
        naab_item('php.file_uploads', naab_fmt_bool(naab_ini_bool($p['file_uploads'])), NStatus::INFO),
        naab_item('php.short_open_tag', naab_fmt_bool(naab_ini_bool($p['short_open_tag'])), NStatus::INFO),
        naab_item('php.allow_url_fopen', naab_fmt_bool(naab_ini_bool($p['allow_url_fopen'])), NStatus::INFO),
        naab_item('php.allow_url_include', naab_fmt_bool(naab_ini_bool($p['allow_url_include'])), NStatus::INFO),
        naab_item('php.disabled_functions', !empty($p['disabled_functions_unavailable']) ? null : ($p['disabled_functions'] !== null && trim((string) $p['disabled_functions']) !== '' ? naab_truncate($p['disabled_functions'], 300) : naab_t('ui.none')), NStatus::INFO),
        naab_item('php.open_basedir', $p['open_basedir'] !== null && trim((string) $p['open_basedir']) !== '' ? naab_mask_path($p['open_basedir']) : naab_t('ui.not_configured'), NStatus::INFO, [
            'desc' => 'ini.desc.open_basedir',
            'availability' => $p['open_basedir'] !== null && trim((string) $p['open_basedir']) !== '' ? 'available' : 'not_configured',
        ]),
        naab_item('php.error_reporting', $p['error_reporting_text'], NStatus::INFO, [
            'desc' => 'ini.desc.error_reporting',
            'details' => [['label' => 'ini.raw_value', 'value' => $p['error_reporting'] !== null ? (string) $p['error_reporting'] : null]],
            'source' => 'error_reporting()',
        ]),
        naab_item('php.log_errors', naab_fmt_bool(naab_ini_bool($p['log_errors'])), NStatus::INFO),
        naab_item('php.display_errors', in_array(strtolower(trim((string) $p['display_errors'])), ['stdout', 'stderr'], true) ? strtolower(trim((string) $p['display_errors'])) : naab_fmt_bool(naab_ini_bool($p['display_errors'])), NStatus::INFO),
        // Tri-state: null means unobservable (function/extension check
        // disabled), reported Unknown/restricted, never a definite No.
        !isset($p['session_enabled']) || $p['session_enabled'] === null
            ? naab_item('php.session_support', null, NStatus::UNKNOWN, ['availability' => 'restricted'])
            : naab_item('php.session_support', $p['session_enabled'] ? naab_t('ui.available') : naab_t('ui.not_available'), $p['session_enabled'] ? NStatus::GOOD : NStatus::WARNING, ['availability' => $p['session_enabled'] ? 'available' : 'not_available']),
        !isset($p['opcache_available']) || $p['opcache_available'] === null
            ? naab_item('php.opcache_available', null, NStatus::UNKNOWN, ['availability' => 'restricted'])
            : naab_item('php.opcache_available', $p['opcache_available'] ? naab_t('ui.available') : naab_t('ui.not_available'), $p['opcache_available'] ? NStatus::GOOD : NStatus::INFO, ['availability' => $p['opcache_available'] ? 'available' : 'not_available']),
    ]);

    $memPercent = null;
    $limitBytes = naab_parse_bytes($p['memory_limit']);
    if ($limitBytes !== null && $limitBytes > 0 && $p['memory'] !== null) {
        $memPercent = round(($p['memory'] / $limitBytes) * 100, 1);
    }
    $groups[] = naab_group('group.php_process', [
        naab_item('php.memory_usage', naab_fmt_bytes($p['memory']), NStatus::INFO, ['source' => 'memory_get_usage(true)']),
        naab_item('php.memory_peak', naab_fmt_bytes($p['peak']), NStatus::INFO, ['source' => 'memory_get_peak_usage(true)']),
        naab_item('php.memory_of_limit', $memPercent !== null ? $memPercent . '%' : null, NStatus::INFO, ['progress' => naab_progress($memPercent)]),
        naab_item('php.pid', $p['pid'], NStatus::INFO),
        naab_item('php.current_user', $p['current_user'], NStatus::INFO),
        naab_item('php.process_user', $p['process_user'], NStatus::INFO, ['desc' => 'desc.process_user']),
        naab_item('php.cpu_time', $p['rusage'] !== null && $p['rusage']['user'] !== null ? round((float) $p['rusage']['user'] + (float) $p['rusage']['system'], 3) . ' s' : null, NStatus::INFO, [
            'source' => 'getrusage()',
            'desc' => 'desc.cpu_time_cumulative',
        ]),
        naab_item('php.gc_enabled', naab_fmt_bool($p['gc_enabled']), NStatus::INFO),
        naab_item('php.realpath_size', $p['realpath_size'], NStatus::INFO),
        naab_item('php.realpath_ttl', $p['realpath_ttl'], NStatus::INFO),
    ]);

    $uploadDisplay = null;
    $uploadAvailability = 'not_configured';
    if (!empty($p['upload_tmp_explicit'])) {
        $uploadDisplay = $p['upload_tmp'] !== null ? naab_mask_path($p['upload_tmp']) : null;
        $uploadAvailability = 'available';
    } elseif ($p['upload_tmp_effective'] !== null) {
        $uploadDisplay = naab_t('ini.upload_tmp_default') . ': ' . naab_mask_path($p['upload_tmp_effective']);
    } else {
        $uploadDisplay = naab_t('ini.upload_tmp_unavailable');
    }
    $uploadDetails = [
        ['label' => 'perm.upload_configured', 'value' => !empty($p['upload_tmp_explicit']) ? naab_t('ui.yes') : naab_t('ui.no')],
    ];
    if ($p['upload_tmp_writable'] !== null) {
        $uploadDetails[] = ['label' => 'details.writable', 'value' => $p['upload_tmp_writable'] ? naab_t('ui.yes') : naab_t('ui.no')];
    }
    $groups[] = naab_group('group.php_inventory', [
        naab_item('php.loaded_extensions', $p['loaded_extensions'] !== null ? (string) $p['loaded_extensions'] : null, NStatus::INFO, ['desc' => 'desc.ext_loaded', 'source' => 'get_loaded_extensions()']),
        naab_item('php.zend_extensions', $p['zend_extensions'] !== null ? (string) $p['zend_extensions'] : null, NStatus::INFO, ['desc' => 'desc.ext_zend', 'source' => 'get_loaded_extensions(true)']),
        naab_item('php.php_binary', $p['php_binary'] !== null ? naab_mask_path($p['php_binary']) : null, NStatus::INFO, ['desc' => 'desc.php_current_binary', 'reference' => 'php.current_binary']),
        naab_item('php.sys_temp', $p['sys_temp'] !== null ? naab_mask_path($p['sys_temp']) : null, NStatus::INFO),
        naab_item('php.upload_tmp', $uploadDisplay, NStatus::INFO, ['desc' => 'ini.desc.upload_tmp_dir', 'availability' => $uploadAvailability, 'details' => $uploadDetails]),
    ]);

    return naab_section('php_runtime', 'section.php_runtime', 'code', $groups, ['note.php_runtime']);
}

/* ---------------------------------------------------------------------------
 * Extensions
 * -------------------------------------------------------------------------*/

function naab_build_extensions(array $ctx)
{
    if (!is_array($ctx['extensions'])) {
        return naab_unavailable_section('php_extensions', 'section.php_extensions', 'puzzle');
    }
    $ext = $ctx['extensions'];
    $groups = [];
    $phpCount = isset($ext['php_count']) ? $ext['php_count'] : null;
    $zend = isset($ext['zend_count']) ? $ext['zend_count'] : null;

    $extTotal = isset($ext['total']) ? $ext['total'] : null;
    $groups[] = naab_group('group.ext_summary', [
        naab_item('ext.total', $extTotal !== null ? (string) $extTotal : null, NStatus::INFO, [
            'desc' => 'desc.ext_total',
            'availability' => $extTotal !== null ? 'available' : 'unknown',
            'source' => 'canonical module identities',
            'details' => [
                ['label' => 'ext.raw_php_count', 'value' => isset($ext['raw_regular_count']) && $ext['raw_regular_count'] !== null ? (string) $ext['raw_regular_count'] : naab_t('ui.unknown')],
                ['label' => 'ext.raw_zend_count', 'value' => isset($ext['raw_zend_count']) && $ext['raw_zend_count'] !== null ? (string) $ext['raw_zend_count'] : naab_t('ui.unknown')],
            ],
        ]),
        naab_item('ext.loaded_php', $phpCount !== null ? (string) $phpCount : null, NStatus::INFO, ['desc' => 'desc.ext_loaded', 'source' => 'canonical PHP modules']),
        naab_item('ext.loaded_zend', $zend !== null ? (string) $zend : null, NStatus::INFO, ['desc' => 'desc.ext_zend', 'source' => 'canonical Zend modules']),
        naab_item('ext.count_note', 'PHP + Zend', NStatus::INFO, ['desc' => 'desc.ext_count_policy', 'availability' => 'available', 'source' => 'unique module identities']),
    ]);

    if (!empty($ext['list'])) {
        $categoryGroups = [];
        foreach ($ext['list'] as $e) {
            $categoryGroups[$e['category']][] = $e;
        }
        $order = ['extcat.core', 'extcat.database', 'extcat.security', 'extcat.network', 'extcat.image', 'extcat.xml', 'extcat.performance', 'extcat.text', 'extcat.archive', 'extcat.system', 'extcat.other'];
        foreach ($order as $category) {
            if (empty($categoryGroups[$category])) {
                continue;
            }
            $items = [];
            foreach ($categoryGroups[$category] as $e) {
                $typeLabel = $e['type'] === 'zend' ? naab_t('ext.type_zend') : naab_t('ext.type_php');
                $loaded = $e['version'] === null;
                $status = $loaded ? NStatus::INFO : NStatus::GOOD;
                $versionField = $loaded ? naab_t('ext.version_unavailable') : $e['version'];
                $versionCell = $versionField;
                $functionCell = $e['functions'] !== null ? (string) $e['functions'] : naab_t('ui.not_available');
                $items[] = naab_item($e['name'], $versionField, $status, [
                    'id'     => 'ext.' . strtolower($e['name']),
                    'desc'   => $loaded ? 'ext.desc.loaded_no_version' : 'ext.desc.dynamic',
                    'source' => implode(' + ', $e['sources']),
                    'availability' => 'available',
                    'version_kind' => 'php_extension',
                    'details' => [['label' => 'ext.detected_names', 'value' => implode(', ', $e['detected_names'])]],
                    'cells'  => [$e['name'], $versionCell, $typeLabel, $functionCell],
                    'search' => $e['name'] . ' ' . implode(' ', $e['detected_names']) . ' ' . $category . ' ' . $e['type'],
                ]);
            }
            $groups[] = [
                'label'   => $category,
                'columns' => ['ext.name', 'ext.version', 'ext.type', 'ext.functions'],
                'items'   => $items,
                'note'    => null,
            ];
            unset($categoryGroups[$category]);
        }
        // Defensive: a future category is still shown instead of being dropped.
        foreach ($categoryGroups as $category => $entries) {
            $items = [];
            foreach ($entries as $e) {
                $loaded = $e['version'] === null;
                $versionField = $loaded ? naab_t('ext.version_unavailable') : $e['version'];
                $items[] = naab_item($e['name'], $versionField, $loaded ? NStatus::INFO : NStatus::GOOD, [
                    'id'     => 'ext.' . strtolower($e['name']),
                    'desc'   => $loaded ? 'ext.desc.loaded_no_version' : 'ext.desc.dynamic',
                    'availability' => 'available',
                    'version_kind' => 'php_extension',
                    'cells'  => [$e['name'], $versionField, $e['type'] === 'zend' ? naab_t('ext.type_zend') : naab_t('ext.type_php'), $e['functions'] !== null ? (string) $e['functions'] : naab_t('ui.not_available')],
                    'search' => $e['name'] . ' ' . $category . ' ' . $e['type'],
                ]);
            }
            $groups[] = ['label' => $category, 'columns' => ['ext.name', 'ext.version', 'ext.type', 'ext.functions'], 'items' => $items, 'note' => null];
        }
    } else {
        $groups[] = naab_group('group.ext_empty', [naab_item('ext.none', null, NStatus::UNKNOWN, ['desc' => 'desc.ext_none', 'availability' => 'not_available'])]);
    }

    $pdoDrivers = class_exists('PDO') ? @PDO::getAvailableDrivers() : null;
    $pdoDriversText = is_array($pdoDrivers) ? ($pdoDrivers ? implode(', ', $pdoDrivers) : naab_t('ui.none')) : null;
    $metaItems = [
        naab_item('ext.openssl_version', defined('OPENSSL_VERSION_TEXT') ? naab_safe_version(OPENSSL_VERSION_TEXT) : null, NStatus::INFO, ['version_kind' => 'linked_library', 'source' => 'OPENSSL_VERSION_TEXT']),
        naab_item('ext.icu_version', defined('INTL_ICU_VERSION') ? naab_safe_version(INTL_ICU_VERSION) : null, NStatus::INFO, ['version_kind' => 'linked_library', 'source' => 'INTL_ICU_VERSION']),
        naab_item('ext.libxml_version', defined('LIBXML_DOTTED_VERSION') ? naab_safe_version(LIBXML_DOTTED_VERSION) : null, NStatus::INFO, ['version_kind' => 'linked_library', 'source' => 'LIBXML_DOTTED_VERSION']),
        naab_item('ext.libzip_version', defined('ZipArchive::LIBZIP_VERSION') ? naab_safe_version(ZipArchive::LIBZIP_VERSION) : null, NStatus::INFO, ['version_kind' => 'linked_library', 'source' => 'ZipArchive::LIBZIP_VERSION']),
        naab_item('ext.sodium_version', defined('SODIUM_LIBRARY_VERSION') ? naab_safe_version(SODIUM_LIBRARY_VERSION) : null, NStatus::INFO, ['version_kind' => 'linked_library', 'source' => 'SODIUM_LIBRARY_VERSION']),
        naab_item('ext.pdo_drivers', $pdoDriversText, NStatus::INFO, ['source' => 'PDO::getAvailableDrivers()', 'version_kind' => 'api_identifier']),
    ];
    $groups[] = naab_group('group.ext_meta', $metaItems, 'note.ext_library_versions');

    return naab_section('php_extensions', 'section.php_extensions', 'puzzle', $groups, ['note.ext_dynamic']);
}

/* ---------------------------------------------------------------------------
 * PHP configuration table
 * -------------------------------------------------------------------------*/

/**
 * Canonical assessment of one INI directive.
 *
 * Configuration and Security both consume this result so the effective value
 * and status cannot disagree. The raw master/local values are preserved.
 */
/** Semantic (not textual) equality of two raw INI values. */
function naab_ini_values_equal($a, $b, $unit = null, $type = null)
{
    $a = trim((string) $a);
    $b = trim((string) $b);
    if ($a === $b) {
        return true;
    }
    if ($type === 'bool' || $type === 'context_bool' || $type === 'preference_bool') {
        $ba = naab_ini_bool($a);
        $bb = naab_ini_bool($b);
        return $ba !== null && $bb !== null && $ba === $bb;
    }
    if ($unit === 'bytes') {
        $pa = naab_parse_bytes($a);
        $pb = naab_parse_bytes($b);
        if ($pa !== null && $pb !== null) {
            return $pa === $pb;
        }
    }
    if ($unit === 'megabytes') {
        $na = naab_ini_numeric($a, 'megabytes');
        $nb = naab_ini_numeric($b, 'megabytes');
        if ($na !== null && $nb !== null) {
            return $na === $nb;
        }
    }
    if (is_numeric($a) && is_numeric($b)) {
        return (float) $a === (float) $b;
    }
    return false;
}

function naab_ini_assess(array $ctx, $name)
{
    $specs = naab_ini_specs();
    $spec = isset($specs[$name]) ? $specs[$name] : ['type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.generic'];
    $local = naab_ini_get($ctx, $name, 'local');
    $master = naab_ini_get($ctx, $name, 'master');
    $iniObservable = isset($ctx['php_config']['ini_available'])
        ? (bool) $ctx['php_config']['ini_available']
        : (function_exists('ini_get_all') || function_exists('ini_get'));
    $exists = isset($ctx['php_config']['directives'][$name])
        || ($iniObservable && naab_safe_ini_get($name) !== false);
    $recommended = isset($spec['recommended']) ? $spec['recommended'] : '—';
    $rec = ($recommended !== '—' && $recommended !== '') ? 'rec.value|' . $recommended : null;
    $type = isset($spec['type']) ? $spec['type'] : 'info';
    $unit = isset($spec['unit']) ? $spec['unit'] : null;
    $localRaw = $local === null ? '' : trim((string) $local);
    $masterRaw = $master === null ? '' : trim((string) $master);
    $configured = $exists && ($localRaw !== '' || $masterRaw !== '');
    $availability = $configured ? 'available' : 'not_configured';
    $details = [];
    $desc = isset($spec['desc']) ? $spec['desc'] : 'ini.desc.generic';
    $currentDisplay = null;
    $masterDisplay = null;

    if (!$exists) {
        // Absent from the table AND no ini function can observe it is
        // Unknown, not "Not supported": with ini_get+ini_get_all disabled
        // every directive would otherwise be fabricated as unsupported.
        $unobservable = !$iniObservable;
        return [
            'name' => $name, 'spec' => $spec, 'status' => NStatus::UNKNOWN,
            'availability' => $unobservable ? 'unknown' : 'not_supported',
            'display' => $unobservable ? naab_t('ui.unknown') : naab_t('ui.not_supported'),
            'master_display' => $unobservable ? naab_t('ui.unknown') : naab_t('ui.not_supported'),
            'rec' => null,
            'details' => [], 'raw' => null, 'configured' => false, 'overridden' => false,
            'desc' => $desc, 'unit' => $unit, 'recommended' => $recommended, 'type' => $type,
        ];
    }

    $errorReportingMask = null;
    if ($type === 'bool' || $type === 'context_bool' || $type === 'preference_bool') {
        // display_errors is tri-state in PHP: Off / On (stdout) / stderr.
        // Rendering stderr|stdout as "Off" would invert the truth.
        $boolDisplay = function ($raw) {
            $token = strtolower(trim((string) $raw));
            if ($token === 'stdout' || $token === 'stderr') {
                return $token;
            }
            $b = naab_ini_bool($raw);
            // An unparseable token (php -d display_errors=banana) is stored
            // verbatim by PHP: show Unknown, never a fabricated Off.
            return $b === null ? naab_t('ui.unknown') : naab_fmt_bool($b);
        };
        $currentDisplay = $boolDisplay($localRaw);
        $masterDisplay = $boolDisplay($masterRaw);
        if ($type === 'context_bool' && isset($spec['context']) && $spec['context'] === 'cookie_secure') {
            $desc = naab_is_https() ? 'ini.desc.session_cookie_secure' : 'desc.cookie_secure_http';
        }
        $details[] = ['label' => 'ini.effective_value', 'value' => $currentDisplay];
        $details[] = ['label' => 'ini.explicitly_configured', 'value' => $configured ? naab_t('ui.yes') : naab_t('ui.no')];
    } elseif ($name === 'error_reporting') {
        // ini values can be empty when no ini entry exists, although PHP
        // applies a compiled default; the runtime mask is the effective
        // current value in that case (never cast '' to a fabricated 0).
        $runtimeMask = naab_error_reporting_runtime();
        $errorReportingMask = is_numeric($localRaw) ? (int) $localRaw : $runtimeMask;
        // Master must not be fabricated from the (possibly overridden)
        // runtime mask when no master value is observable.
        $masterMask = is_numeric($masterRaw) ? (int) $masterRaw : null;
        $currentDisplay = naab_error_reporting_text($errorReportingMask);
        $masterDisplay = $masterMask !== null ? naab_error_reporting_text($masterMask) : naab_t('ui.unknown');
        $details[] = ['label' => 'ini.raw_value', 'value' => $errorReportingMask !== null ? (string) $errorReportingMask : naab_t('ui.unknown')];
        $rec = null;
    } elseif ($name === 'upload_tmp_dir' && $localRaw === '') {
        $upload = naab_upload_tmp_info();
        if ($upload['path'] !== null) {
            $currentDisplay = naab_t('ini.upload_tmp_default') . ': ' . naab_mask_path($upload['path']);
            $details[] = ['label' => 'details.writable', 'value' => $upload['writable'] === null ? naab_t('ui.unknown') : ($upload['writable'] ? naab_t('ui.yes') : naab_t('ui.no'))];
        } else {
            $currentDisplay = naab_t('ini.upload_tmp_unavailable');
        }
        $masterDisplay = $masterRaw === '' ? $currentDisplay : naab_ini_format_value($name, $master, $unit);
        $rec = null;
    } elseif ($name === 'open_basedir' && $localRaw === '') {
        $availability = 'not_configured';
        $currentDisplay = naab_t('ui.not_configured');
        $masterDisplay = $masterRaw === '' ? naab_t('ui.not_configured') : naab_ini_format_value($name, $master, $unit);
        $rec = null;
    } elseif ($name === 'session.save_path' && $localRaw === '') {
        $availability = 'not_configured';
        $currentDisplay = naab_t('ui.not_configured');
        $masterDisplay = $masterRaw === '' ? naab_t('ui.not_configured') : naab_ini_format_value($name, $master, $unit);
        $rec = null;
    } elseif ($name === 'session.cookie_samesite' && $localRaw === '') {
        $availability = 'not_configured';
        $currentDisplay = naab_t('ini.samesite_default');
        $masterDisplay = $masterRaw === '' ? $currentDisplay : naab_ini_format_value($name, $master, $unit);
        $rec = null;
    } elseif ($localRaw === '') {
        $currentDisplay = $name === 'disable_functions' ? naab_t('ui.none') : naab_t('ui.not_configured');
        $masterDisplay = $masterRaw === '' ? $currentDisplay : naab_ini_format_value($name, $master, $unit);
        $rec = null;
    } else {
        $currentDisplay = naab_truncate(naab_ini_format_value($name, $local, $unit), 300);
        $masterDisplay = $master === null ? naab_t('ui.unknown') : naab_truncate(naab_ini_format_value($name, $master, $unit), 300);
        if ($unit !== null) {
            $details[] = ['label' => 'ini.raw_value', 'value' => naab_truncate($localRaw, 200)];
        }
        $details[] = ['label' => 'ini.explicitly_configured', 'value' => $configured ? naab_t('ui.yes') : naab_t('ui.no')];
    }

    if ($master === null) {
        // No master value is observable (ini_get_all() unavailable): the
        // Master column must read Unknown in every branch above, never a
        // copy of the current value or a fabricated Off.
        $masterDisplay = naab_t('ui.unknown');
    }

    if ($currentDisplay !== null && $localRaw !== '' && naab_ini_is_path($name)) {
        $currentDisplay = naab_mask_path($currentDisplay);
    }
    if ($masterDisplay !== null && $masterRaw !== '' && naab_ini_is_path($name)) {
        $masterDisplay = naab_mask_path($masterDisplay);
    }
    $runtimeOverride = $exists && $master !== null && !naab_ini_values_equal($localRaw, $masterRaw, $unit, $type);
    $details[] = ['label' => 'ini.runtime_override', 'value' => $master === null ? naab_t('ui.unknown') : ($runtimeOverride ? naab_t('ui.yes') : naab_t('ui.no'))];

    $status = naab_ini_status($spec, $localRaw, $ctx);
    if ($localRaw === '' && ($type === 'bool' || $type === 'context_bool' || $type === 'preference_bool')) {
        // An empty boolean directive still has a definite effective value (Off).
        $status = naab_ini_status($spec, '0', $ctx);
    }
    if ($name === 'display_errors') {
        $token = strtolower($localRaw);
        if ($token === 'stdout') {
            // stdout means errors are shown to the client, like On.
            $status = isset($spec['severity']) ? $spec['severity'] : NStatus::WARNING;
        } elseif ($token === 'stderr') {
            // Errors go to the server log stream, not to the client.
            $status = NStatus::INFO;
        }
    }
    if ($name === 'session.cookie_samesite' && strtolower($localRaw) === 'none') {
        // SameSite=None is valid only with Secure; browsers reject
        // None without session.cookie_secure even on HTTPS.
        $cookieSecure = naab_ini_bool(naab_ini_get($ctx, 'session.cookie_secure', 'local'));
        $status = (naab_is_https() && $cookieSecure === true) ? NStatus::GOOD : NStatus::WARNING;
    }
    if ($name === 'date.timezone' && $localRaw !== '') {
        $validTz = function_exists('timezone_identifiers_list')
            ? in_array($localRaw, timezone_identifiers_list(), true)
            : true;
        if (!$validTz) {
            $status = NStatus::WARNING;
        }
    }
    if ($name === 'open_basedir' || $name === 'session.save_path') {
        $status = NStatus::INFO;
    }
    if ($name === 'upload_tmp_dir' && $localRaw === '') {
        $status = NStatus::INFO;
    }
    if ($name === 'session.cookie_samesite' && $localRaw === '') {
        $status = NStatus::INFO;
    }

    return [
        'name' => $name, 'spec' => $spec, 'status' => $status,
        'availability' => $availability, 'display' => $currentDisplay,
        'master_display' => $masterDisplay, 'rec' => $rec, 'details' => $details,
        'raw' => ($name === 'error_reporting' && $errorReportingMask !== null)
            ? (string) $errorReportingMask
            : ($localRaw === '' ? null : (naab_ini_is_path($name) ? naab_mask_path($localRaw) : $localRaw)), 'configured' => $configured, 'overridden' => $runtimeOverride,
        'desc' => $desc, 'unit' => $unit, 'recommended' => $recommended, 'type' => $type,
    ];
}

function naab_build_php_config(array $ctx)
{
    $groups = [];

    foreach (naab_ini_categories() as $groupKey => $names) {
        $items = [];
        foreach ($names as $name) {
            $a = naab_ini_assess($ctx, $name);
            $overridden = !empty($a['overridden']);
            // Path-bearing directives must not leak through a search string.
            $searchValue = naab_ini_is_path($name) ? (string) $a['display'] : (string) $a['raw'];
            $search = $name . ' ' . $searchValue . ' ' . (string) $a['master_display'] . ' ' . $a['recommended'];
            $items[] = naab_item($name, $a['display'], $a['status'], [
                'id'           => 'ini.' . $name,
                'desc'         => $a['desc'],
                'source'       => isset($ctx['php_config']['source']) && $ctx['php_config']['source'] !== null
                    ? $ctx['php_config']['source'] : 'ini_get_all() / ini_get()',
                'rec'          => $a['rec'],
                'availability' => $a['availability'],
                'details'      => $a['details'],
                'raw'          => $a['raw'],
                'unit'         => $a['unit'],
                'cells'        => [$name, $a['display'], $a['master_display'], naab_ini_type_label($a['type']), $a['recommended']],
                'search'       => $search,
                'overridden'   => $overridden,
            ]);
        }
        $groups[] = [
            'label'   => $groupKey,
            'columns' => ['ini.directive', 'ini.current', 'ini.master', 'ini.type', 'ini.recommended'],
            'items'   => $items,
            'note'    => 'note.ini_source',
            'type'    => 'ini',
        ];
    }

    return naab_section('php_config', 'section.php_config', 'sliders', $groups, ['note.ini_recommendation_limits']);
}

/* ---------------------------------------------------------------------------
 * Software & services
 * -------------------------------------------------------------------------*/

function naab_software_groups()
{
    return [
        'sw.languages'    => ['php_cli', 'python3', 'python', 'node', 'perl', 'ruby'],
        'sw.web_servers'  => ['nginx', 'apache', 'litespeed', 'php_fpm'],
        'sw.databases'    => ['mysql', 'psql', 'sqlite3'],
        'sw.cache'        => ['redis', 'memcached'],
        'sw.dev_tools'    => ['composer', 'git', 'npm', 'npx'],
        'sw.utilities'    => ['curl', 'wget', 'zip', 'unzip', 'tar', 'rsync'],
        'sw.media'        => ['imagemagick', 'ffmpeg'],
        'sw.containers'   => ['docker', 'podman', 'lxc'],
        'sw.system'       => ['systemctl', 'crontab', 'apt', 'dnf', 'yum', 'apk', 'pacman'],
    ];
}

function naab_build_software(array $ctx)
{
    if (!is_array($ctx['software'])) {
        return naab_unavailable_section('software', 'section.software', 'package');
    }
    $sw = $ctx['software'];
    $groups = [];
    $names = [
        'php_cli' => 'sw.php_cli', 'python3' => 'sw.python3', 'python' => 'sw.python',
        'node' => 'sw.node', 'perl' => 'sw.perl', 'ruby' => 'sw.ruby',
        'composer' => 'sw.composer', 'git' => 'sw.git', 'npm' => 'sw.npm', 'npx' => 'sw.npx',
        'curl' => 'sw.curl', 'wget' => 'sw.wget', 'zip' => 'sw.zip', 'unzip' => 'sw.unzip',
        'tar' => 'sw.tar', 'rsync' => 'sw.rsync', 'imagemagick' => 'sw.imagemagick',
        'ffmpeg' => 'sw.ffmpeg', 'docker' => 'sw.docker', 'podman' => 'sw.podman',
        'lxc' => 'sw.lxc', 'systemctl' => 'sw.systemctl', 'crontab' => 'sw.crontab',
        'apt' => 'sw.apt', 'dnf' => 'sw.dnf', 'yum' => 'sw.yum', 'apk' => 'sw.apk',
        'pacman' => 'sw.pacman', 'mysql' => 'sw.mysql', 'psql' => 'sw.psql',
        'redis' => 'sw.redis', 'memcached' => 'sw.memcached', 'sqlite3' => 'sw.sqlite3',
        'nginx' => 'sw.nginx', 'apache' => 'sw.apache', 'litespeed' => 'sw.litespeed', 'php_fpm' => 'sw.php_fpm',
    ];

    $runtimeVersion = isset($ctx['php']['version']) ? (string) $ctx['php']['version'] : PHP_VERSION;
    $pythonSameBinary = false;
    if (isset($sw['items']['python'], $sw['items']['python3'])
        && $sw['items']['python']['binary'] !== null && $sw['items']['python3']['binary'] !== null
        && $sw['items']['python']['version'] !== null
        && $sw['items']['python']['version'] === $sw['items']['python3']['version']) {
        $pythonReal = naab_fs_realpath($sw['items']['python']['binary']);
        $python3Real = naab_fs_realpath($sw['items']['python3']['binary']);
        $pythonSameBinary = ($pythonReal !== false && $python3Real !== false && $pythonReal === $python3Real)
            || $sw['items']['python']['binary'] === $sw['items']['python3']['binary'];
    }
    $statusByKey = [];
    foreach (naab_software_groups() as $groupKey => $keys) {
        $items = [];
        foreach ($keys as $key) {
            $entry = isset($sw['items'][$key]) ? $sw['items'][$key] : null;
            $labelKey = isset($names[$key]) ? $names[$key] : $key;
            $label = naab_t($labelKey);
            if ($entry === null) {
                continue;
            }
            $metadata = !empty($entry['metadata_only']);
            $ran = !empty($entry['probe']['ran']);
            $reason = isset($entry['probe']['reason']) ? (string) $entry['probe']['reason'] : null;
            $version = $entry['version'] !== null ? $entry['version'] : naab_t('ui.unknown');
            $availability = 'available';
            $versionSource = isset($entry['version_source']) ? $entry['version_source'] : null;
            $details = [];

            $lifecycleKeys = ['php_cli' => 'php', 'php_fpm' => 'php', 'python3' => 'python', 'python' => 'python', 'node' => 'node'];
            $lifecycle = null;
            if ($entry['version'] !== null && isset($lifecycleKeys[$key])) {
                $lifecycle = naab_lifecycle_assess($lifecycleKeys[$key], $entry['version']);
            }

            if ($entry['binary'] === null && !$metadata && !empty($entry['existence_unknown'])) {
                // Existence predicate disabled: absence is unprovable.
                $state = naab_t('sw.state_execution_unavailable');
                $status = NStatus::UNKNOWN;
                $availability = 'restricted';
            } elseif ($entry['binary'] === null && !$metadata) {
                $state = naab_t('sw.state_not_detected');
                $status = NStatus::INFO;
                $availability = 'not_detected';
            } elseif ($lifecycle !== null && $lifecycle['stage'] === 'eol') {
                $state = naab_t('sw.state_upstream_eol') . ' (' . $lifecycle['eol'] . ')';
                $status = NStatus::WARNING;
                $availability = 'detected';
            } elseif ($lifecycle !== null && $lifecycle['stage'] === 'security') {
                $state = naab_t('sw.state_security_only') . ' (' . $lifecycle['eol'] . ')';
                $status = NStatus::INFO;
                $availability = 'detected';
            } elseif ($metadata) {
                // A version filled from SERVER_SOFTWARE after a failed or
                // absent probe is metadata, never a successful version read.
                $state = naab_t('sw.state_metadata');
                $status = NStatus::INFO;
                $availability = 'detected';
            } elseif ($lifecycle !== null && $lifecycle['stage'] === 'unknown') {
                $state = naab_t('sw.state_version');
                $status = NStatus::INFO;
                $availability = 'detected';
            } elseif ($ran && $versionSource === 'command' && $entry['version'] !== null) {
                $state = naab_t('sw.state_version');
                $status = NStatus::GOOD;
                $availability = 'detected';
            } elseif ($entry['version'] !== null) {
                $state = naab_t('sw.state_version_metadata');
                $status = NStatus::INFO;
                $availability = 'detected';
            } elseif (!$sw['probes_enabled']) {
                $state = naab_t('sw.state_probe_disabled');
                $status = NStatus::INFO;
                $availability = $entry['binary'] !== null ? 'detected' : 'disabled';
            } elseif (!$sw['probe_available']) {
                $state = naab_t('sw.state_execution_unavailable');
                $status = NStatus::INFO;
                $availability = 'restricted';
            } else {
                $state = naab_t('sw.state_detected_no_version');
                $status = NStatus::INFO;
                $availability = 'detected';
            }

            if ($lifecycle !== null) {
                $details[] = ['label' => 'lifecycle.stage', 'value' => naab_t(naab_lifecycle_stage_key($lifecycle['stage']))];
                if ($lifecycle['eol'] !== null) {
                    $details[] = ['label' => 'lifecycle.eol_date', 'value' => $lifecycle['eol']];
                }
                $details[] = ['label' => 'lifecycle.source', 'value' => $lifecycle['source']];
                $details[] = ['label' => 'lifecycle.as_of', 'value' => $lifecycle['as_of']];
                $details[] = ['label' => 'lifecycle.scope', 'value' => naab_t('lifecycle.upstream_only')];
            }
            if ($reason !== null) {
                $details[] = ['label' => 'sw.probe_reason', 'value' => naab_t('sw.reason.' . $reason, $reason)];
            }
            if (!empty($entry['probe']['exit'])) {
                $details[] = ['label' => 'sw.exit_code', 'value' => (string) $entry['probe']['exit']];
            }
            if (!empty($entry['probe']['banner'])) {
                $details[] = ['label' => 'sw.raw_banner', 'value' => $entry['probe']['banner']];
            }
            if (!empty($entry['product'])) {
                $details[] = ['label' => 'sw.product', 'value' => $entry['product']];
            }
            if (!empty($entry['utility_version'])) {
                $details[] = ['label' => 'sw.utility_version', 'value' => $entry['utility_version']];
            }
            if ($key === 'mysql') {
                $details[] = ['label' => 'sw.database_server_version', 'value' => naab_t('db.server_version_not_tested')];
            }

            $binaryCell = $metadata
                ? ($entry['binary'] !== null ? naab_t('sw.request_metadata') . '; ' . naab_mask_path($entry['binary']) : naab_t('sw.request_metadata'))
                : ($entry['binary'] !== null ? naab_mask_path($entry['binary']) : naab_t('ui.none'));
            $desc = 'desc.sw_probe_state';
            if ($lifecycle !== null && $lifecycle['stage'] === 'eol') {
                $desc = 'desc.sw_lifecycle_eol';
            } elseif ($lifecycle !== null && $lifecycle['stage'] === 'security') {
                $desc = 'desc.sw_lifecycle_security';
            }
            $valueField = $entry['version'] !== null ? $entry['version'] : naab_t('ui.unknown');
            // PHP CLI/FPM at the runtime version is the same EOL finding as
            // php.version: reference it (copying its status) instead of
            // counting a second WARNING. A differing version stays counted.
            $reference = null;
            if (($key === 'php_cli' || $key === 'php_fpm')
                && $entry['version'] !== null && (string) $entry['version'] === $runtimeVersion) {
                $reference = 'php.version';
                $status = naab_php_version_assessment($runtimeVersion)['status'];
            } elseif ($key === 'python' && $pythonSameBinary && isset($statusByKey['python3'])) {
                $reference = 'sw.python3';
                $status = $statusByKey['python3'];
            }
            $statusByKey[$key] = $status;
            $itemExtra = [
                'id'           => 'sw.' . $key,
                'desc'         => $desc,
                'availability' => $availability,
                'rec'          => $lifecycle !== null && $lifecycle['stage'] === 'eol' ? 'rec.upstream_eol' : null,
                'details'      => $details,
                'version_kind' => isset($entry['version_kind']) ? $entry['version_kind'] : null,
                'raw'          => isset($entry['probe']['banner']) ? $entry['probe']['banner'] : null,
                'cells'        => [$label, $binaryCell, $version, $state],
                'search'       => $label . ' ' . $key . ' ' . (string) $version . ' ' . $binaryCell . ' ' . $state . ' ' . (string) $versionSource,
            ];
            if ($reference !== null) {
                $itemExtra['reference'] = $reference;
            }
            $items[] = naab_item($labelKey, $valueField, $status, $itemExtra);
        }
        if ($items) {
            $groups[] = [
                'label'   => $groupKey,
                'columns' => ['sw.name', 'sw.binary', 'sw.version', 'sw.state'],
                'items'   => $items,
                'note'    => $sw['probes_enabled'] ? 'note.software_probes_on' : 'note.software_probes_off',
            ];
        }
    }

    $probeNote = $sw['probes_enabled'] ? 'note.command_probes_on' : 'note.command_probes_off';
    $capability = $sw['probe_available'] ? naab_t('ui.available') : naab_t('ui.not_available');
    $policyItems = [
        naab_item('sw.probes_enabled', $sw['probes_enabled'] ? naab_t('ui.on') : naab_t('ui.off'), NStatus::INFO, ['desc' => 'desc.sw_probes_enabled']),
        naab_item('sw.probe_capability', $capability, NStatus::INFO, ['desc' => 'desc.sw_capability', 'details' => [['label' => 'sw.probe_reason', 'value' => naab_t('sw.reason.' . $sw['probe_reason'], $sw['probe_reason'])]]]),
        naab_item('sw.policy', naab_t('note.command_policy_short'), NStatus::INFO),
    ];
    if (!$sw['probes_enabled']) {
        $policyItems[] = naab_item('sw.skipped_notice', naab_t('sw.state_probe_disabled'), NStatus::INFO, ['desc' => 'desc.sw_disabled_explain', 'availability' => 'disabled']);
    } elseif (!$sw['probe_available']) {
        $policyItems[] = naab_item('sw.skipped_notice', naab_t('sw.state_execution_unavailable'), NStatus::INFO, ['desc' => 'desc.sw_unavailable_explain', 'availability' => 'restricted']);
    }
    $groups[] = naab_group('group.sw_policy', $policyItems, $probeNote);

    return naab_section('software', 'section.software', 'package', $groups, ['note.software_limits']);
}

/* ---------------------------------------------------------------------------
 * Database drivers
 * -------------------------------------------------------------------------*/

function naab_build_database(array $ctx)
{
    if (!is_array($ctx['database'])) {
        return naab_unavailable_section('database', 'section.database', 'database');
    }
    $db = $ctx['database'];
    $groups = [];

    $names = [
        'mysqli' => 'MySQLi', 'pdo' => 'PDO', 'pdo_mysql' => 'PDO MySQL',
        'pgsql' => 'PostgreSQL (pgsql)', 'pdo_pgsql' => 'PDO PostgreSQL',
        'sqlite3' => 'SQLite3', 'pdo_sqlite' => 'PDO SQLite',
        'sqlsrv' => 'SQL Server (sqlsrv)', 'pdo_sqlsrv' => 'PDO SQL Server',
        'oci8' => 'OCI8', 'mongodb' => 'MongoDB', 'interbase' => 'Firebird (interbase)',
        'pdo_firebird' => 'PDO Firebird', 'odbc' => 'ODBC', 'pdo_odbc' => 'PDO ODBC',
    ];

    $items = [];
    foreach ($db['items'] as $key => $entry) {
        $name = isset($names[$key]) ? $names[$key] : $key;
        $loaded = isset($entry['loaded']) ? $entry['loaded'] : null;
        $pdoCell = $loaded && isset($entry['pdo_driver']) && $entry['pdo_driver'] !== null
            ? $entry['pdo_driver']
            : ($loaded ? naab_t('ui.not_applicable') : ($loaded === null ? naab_t('ui.unknown') : naab_t('ui.not_available')));
        $versionCell = isset($entry['version']) && $entry['version'] !== null ? $entry['version'] : naab_t('ui.unknown');
        $items[] = naab_item(
            $name,
            $loaded === null ? null : ($loaded ? naab_t('ui.available') : naab_t('ui.not_available')),
            $loaded === null ? NStatus::UNKNOWN : ($loaded ? NStatus::GOOD : NStatus::INFO),
            [
                'id'           => 'db.' . $key,
                'desc'         => 'desc.db_driver_scope',
                'availability' => $loaded === null ? 'restricted' : ($loaded ? 'installed' : 'not_installed'),
                'cells'        => [
                    $name,
                    $loaded === null ? naab_t('ui.unknown') : ($loaded ? naab_t('ui.yes') : naab_t('ui.no')),
                    $pdoCell,
                    $versionCell,
                    naab_t('db.service_unknown'),
                ],
                'search'       => $key . ' ' . $name . ' ' . $pdoCell,
            ]
        );
    }

    $groups[] = [
        'label'   => 'group.db_drivers',
        'columns' => ['db.driver', 'db.extension_loaded', 'db.pdo_driver', 'db.client_version', 'db.service_status'],
        'items'   => $items,
        'note'    => 'note.db_no_connection',
    ];

    $groups[] = naab_group('group.db_pdo', [
        naab_item('db.pdo_drivers', $db['pdo_drivers'], NStatus::INFO, ['source' => 'PDO::getAvailableDrivers()']),
        naab_item('db.connection_tested', naab_t('ui.no'), NStatus::INFO, ['desc' => 'desc.db_no_connection']),
        naab_item('db.service_status', naab_t('db.service_unknown'), NStatus::INFO, ['desc' => 'desc.db_service_unknown']),
    ]);

    return naab_section('database', 'section.database', 'database', $groups, ['note.db_security']);
}

/* ---------------------------------------------------------------------------
 * Cache & performance
 * -------------------------------------------------------------------------*/

function naab_build_cache(array $ctx)
{
    if (!is_array($ctx['cache'])) {
        return naab_unavailable_section('cache', 'section.cache', 'bolt');
    }
    $c = $ctx['cache'];
    $groups = [];
    $o = isset($c['opcache']) ? $c['opcache'] : null;
    // Older/synthetic contexts may not carry opcache_loaded; a status array
    // can only exist when the extension was loaded to produce it.
    $opcacheLoaded = array_key_exists('opcache_loaded', $c) ? $c['opcache_loaded'] : ($o !== null ? true : false);
    if ($opcacheLoaded === null && $o !== null) {
        $opcacheLoaded = true;
    }

    if ($opcacheLoaded === null) {
        $groups[] = naab_group('group.opcache', [
            naab_item('cache.opcache_available', null, NStatus::UNKNOWN, ['desc' => 'desc.opcache_unavailable', 'availability' => 'restricted']),
        ]);
    } elseif (!$opcacheLoaded) {
        $groups[] = naab_group('group.opcache', [
            naab_item('cache.opcache_available', naab_t('ui.not_available'), NStatus::INFO, ['desc' => 'desc.opcache_unavailable', 'availability' => 'not_available']),
        ]);
    } elseif ($o !== null && !empty($o['enabled']) && empty($o['restricted'])) {
        $hitRate = isset($o['hit_rate']) ? $o['hit_rate'] : null;
        $hits = isset($o['hits']) ? $o['hits'] : null;
        $misses = isset($o['misses']) ? $o['misses'] : null;
        $groups[] = naab_group('group.opcache', [
            naab_item('cache.opcache_enabled', naab_t('ui.on'), NStatus::GOOD, ['source' => 'opcache_get_status(false)', 'availability' => 'available']),
            // n/a before any lookup (hits+misses=0), unknown if unobserved.
            $hitRate !== null
                ? naab_item('cache.opcache_hit_rate', $hitRate . '%', NStatus::INFO, ['availability' => 'available'])
                : (($hits !== null && $misses !== null)
                    ? naab_item('cache.opcache_hit_rate', naab_t('ui.not_available'), NStatus::INFO, ['availability' => 'not_available'])
                    : naab_item('cache.opcache_hit_rate', null, NStatus::UNKNOWN, ['availability' => 'unknown'])),
            naab_item('cache.opcache_hits', $hits !== null ? (string) $hits : null, NStatus::INFO, ['availability' => $hits !== null ? 'available' : 'unknown']),
            naab_item('cache.opcache_misses', $misses !== null ? (string) $misses : null, NStatus::INFO, ['availability' => $misses !== null ? 'available' : 'unknown']),
            naab_item('cache.opcache_scripts', isset($o['scripts']) && $o['scripts'] !== null ? (string) $o['scripts'] : null, NStatus::INFO, ['desc' => 'desc.opcache_scripts', 'availability' => isset($o['scripts']) && $o['scripts'] !== null ? 'available' : 'unknown']),
            naab_item('cache.opcache_used_memory', naab_fmt_bytes(isset($o['used_memory']) ? $o['used_memory'] : null), NStatus::INFO, ['availability' => isset($o['used_memory']) && $o['used_memory'] !== null ? 'available' : 'unknown']),
            naab_item('cache.opcache_free_memory', naab_fmt_bytes(isset($o['free_memory']) ? $o['free_memory'] : null), NStatus::INFO, ['availability' => isset($o['free_memory']) && $o['free_memory'] !== null ? 'available' : 'unknown']),
            naab_item('cache.opcache_wasted', naab_fmt_bytes(isset($o['wasted_memory']) ? $o['wasted_memory'] : null), NStatus::INFO, ['availability' => isset($o['wasted_memory']) && $o['wasted_memory'] !== null ? 'available' : 'unknown']),
            naab_item('cache.opcache_restart_pending', !empty($o['restart_pending']) ? naab_t('ui.yes') : naab_t('ui.no'), !empty($o['restart_pending']) ? NStatus::WARNING : NStatus::GOOD, ['availability' => 'available']),
            naab_item('cache.opcache_jit', !isset($o['jit']) || $o['jit'] === null ? null : naab_fmt_bool($o['jit']), NStatus::INFO, ['availability' => isset($o['jit']) && $o['jit'] !== null ? 'available' : 'unknown']),
        ]);
    } elseif ($o !== null && !empty($o['restricted'])) {
        $enabled = isset($o['enabled']) ? $o['enabled'] : null;
        $groups[] = naab_group('group.opcache', [
            $enabled === null
                ? naab_item('cache.opcache_enabled', null, NStatus::UNKNOWN, ['source' => 'ini_get()', 'availability' => 'restricted'])
                : naab_item('cache.opcache_enabled', $enabled ? naab_t('ui.on') : naab_t('ui.off'), $enabled ? NStatus::INFO : NStatus::WARNING, ['source' => 'ini_get()', 'availability' => 'restricted']),
            naab_item('cache.opcache_note', naab_t('ui.restricted'), NStatus::INFO, ['availability' => 'restricted']),
        ]);
    } elseif ($o !== null) {
        $groups[] = naab_group('group.opcache', [
            naab_item('cache.opcache_enabled', naab_t('ui.off'), NStatus::WARNING, ['desc' => 'desc.opcache_disabled', 'availability' => 'available']),
        ]);
    } else {
        $groups[] = naab_group('group.opcache', [
            naab_item('cache.opcache_available', naab_t('ui.not_available'), NStatus::INFO, ['desc' => 'desc.opcache_unavailable', 'availability' => 'not_available']),
        ]);
    }

    $apcu = isset($c['apcu']) && is_array($c['apcu']) ? $c['apcu'] : [];
    $apcuAvailable = array_key_exists('available', $apcu) ? $apcu['available'] : false;
    $apcuEnabled = isset($apcu['enabled']) ? $apcu['enabled'] : null;
    if ($apcuAvailable === null) {
        $groups[] = naab_group('group.apcu', [
            naab_item('cache.apcu_enabled', null, NStatus::UNKNOWN, ['availability' => 'restricted']),
            naab_item('cache.apcu_version', isset($apcu['version']) ? $apcu['version'] : null, NStatus::INFO, ['availability' => isset($apcu['version']) && $apcu['version'] !== null ? 'available' : 'restricted']),
        ]);
    } elseif (!$apcuAvailable) {
        $groups[] = naab_group('group.apcu', [
            naab_item('cache.apcu_enabled', naab_t('ui.not_available'), NStatus::INFO, ['availability' => 'not_available']),
            naab_item('cache.apcu_version', naab_t('ui.not_available'), NStatus::INFO, ['availability' => 'not_available']),
        ]);
    } else {
        $groups[] = naab_group('group.apcu', [
            $apcuEnabled === null
                ? naab_item('cache.apcu_enabled', null, NStatus::UNKNOWN, ['availability' => 'restricted'])
                : naab_item('cache.apcu_enabled', $apcuEnabled ? naab_t('ui.on') : naab_t('ui.off'), NStatus::INFO, ['availability' => 'available']),
            naab_item('cache.apcu_version', isset($apcu['version']) ? $apcu['version'] : null, NStatus::INFO, ['availability' => 'available']),
        ]);
    }

    $realpath = isset($c['realpath']) && is_array($c['realpath']) ? $c['realpath'] : [];
    $rpEnabled = isset($realpath['enabled']) ? $realpath['enabled'] : null;
    $rpUsed = isset($realpath['size']) ? $realpath['size'] : null;
    $rpCapacity = isset($realpath['capacity']) ? $realpath['capacity'] : null;
    $rpEntries = isset($realpath['entries']) ? $realpath['entries'] : null;
    $rpDetails = [];
    if ($rpCapacity !== null) {
        $rpDetails[] = ['label' => 'details.capacity', 'value' => naab_fmt_bytes($rpCapacity)];
    }
    if ($rpUsed !== null) {
        $rpDetails[] = ['label' => 'details.used', 'value' => naab_fmt_bytes($rpUsed)];
    }
    $groups[] = naab_group('group.realpath', [
        $rpEnabled === null
            ? naab_item('cache.realpath_enabled', null, NStatus::UNKNOWN, ['availability' => 'restricted', 'details' => $rpDetails])
            : naab_item('cache.realpath_enabled', $rpEnabled ? naab_t('ui.on') : naab_t('ui.off'), NStatus::INFO, ['availability' => 'available', 'details' => $rpDetails]),
        // Used size, labelled distinctly from capacity above.
        $rpUsed !== null
            ? naab_item('cache.realpath_size', naab_fmt_bytes($rpUsed), NStatus::INFO, ['availability' => 'available', 'details' => $rpDetails])
            : naab_item('cache.realpath_size', $rpEnabled === false ? naab_t('ui.not_available') : null, $rpEnabled === false ? NStatus::INFO : NStatus::UNKNOWN, ['availability' => $rpEnabled === false ? 'not_available' : 'restricted']),
        $rpEntries !== null
            ? naab_item('cache.realpath_entries', (string) $rpEntries, NStatus::INFO, ['availability' => 'available'])
            : naab_item('cache.realpath_entries', $rpEnabled === false ? naab_t('ui.not_available') : null, $rpEnabled === false ? NStatus::INFO : NStatus::UNKNOWN, ['availability' => $rpEnabled === false ? 'not_available' : 'restricted']),
    ]);

    return naab_section('cache', 'section.cache', 'bolt', $groups, ['note.cache_measurement']);
}

/* ---------------------------------------------------------------------------
 * Security
 * -------------------------------------------------------------------------*/

function naab_build_security(array $ctx)
{
    if (!is_array($ctx['security'])) {
        return naab_unavailable_section('security', 'section.security', 'shield');
    }
    $security = $ctx['security'];
    $specs = naab_ini_specs();
    $groups = [];

    $phpNames = [
        'display_errors', 'display_startup_errors', 'expose_php', 'allow_url_include',
        'disable_functions', 'open_basedir', 'session.use_strict_mode',
        'session.use_only_cookies', 'session.use_trans_sid', 'session.cookie_secure',
        'session.cookie_httponly', 'session.cookie_samesite',
    ];
    $phpItems = [];
    foreach ($phpNames as $name) {
        // One canonical assessment; the Security row is a reference, not a
        // second, independently calculated finding.
        $a = naab_ini_assess($ctx, $name);
        $secDetails = $a['details'];
        $phpItems[] = naab_item('sec.' . str_replace('.', '_', $name), $a['display'], $a['status'], [
            'id'           => 'sec.' . str_replace('.', '_', $name),
            'reference'    => 'ini.' . $name,
            'desc'         => $a['desc'],
            'rec'          => $a['rec'],
            'availability' => $a['availability'],
            'details'      => $secDetails,
            'raw'          => $a['raw'],
        ]);
    }
    $groups[] = naab_group('group.php_security', $phpItems, 'note.security_readonly');

    $headerChecks = [
        'x-frame-options' => 'web.h_x_frame',
        'x-content-type-options' => 'web.h_content_type',
        'referrer-policy' => 'web.h_referrer',
        'content-security-policy' => 'web.h_csp',
        'strict-transport-security' => 'web.h_hsts',
        'permissions-policy' => 'web.h_permissions',
    ];
    $webItems = [];
    foreach ($headerChecks as $name => $labelKey) {
        $value = isset($ctx['web']['headers'][$name]) ? $ctx['web']['headers'][$name] : null;
        $desc = 'desc.headers_php_only';
        if ($name === 'strict-transport-security' && $value === null) {
            $desc = 'desc.hsts_not_observable';
        }
        // Same measurement, same status as the Web section. This is a
        // secondary representation and is not counted as another check.
        $webItems[] = naab_item($labelKey, $value === null ? naab_t('ui.not_observable') : $value, naab_header_status($name, $value), [
            'id'        => 'sec.ref.' . str_replace('-', '_', $name),
            'reference' => $labelKey,
            'desc'      => $desc,
            'source'    => 'headers_list()',
            'availability' => $value !== null ? 'available' : 'not_observable',
        ]);
    }
    $httpsSource = isset($ctx['security']['https_context']['source']) ? $ctx['security']['https_context']['source'] : 'none';
    $isHttps = isset($ctx['web']['https']) ? (bool) $ctx['web']['https'] : naab_is_https();
    $webItems[] = naab_item('sec.https', $isHttps ? naab_t('ui.yes') : naab_t('ui.no'), $isHttps ? NStatus::GOOD : NStatus::INFO, [
        'id'        => 'sec.ref.https',
        'reference' => 'web.https',
        'desc'      => $isHttps ? 'desc.https_active' : 'desc.https_request_http',
        'details'   => [['label' => 'sec.https_source', 'value' => naab_t('sec.https_source_' . $httpsSource, $httpsSource)]],
    ]);
    // Mirror the Web section exactly: absence from the PHP response is
    // "not observable" (UNKNOWN), never a proven GOOD.
    $poweredBy = isset($ctx['web']['headers']['x-powered-by']) ? $ctx['web']['headers']['x-powered-by'] : null;
    $webItems[] = naab_item('sec.powered_by', $poweredBy !== null ? $poweredBy : naab_t('ui.not_observable'), $poweredBy !== null ? NStatus::WARNING : NStatus::UNKNOWN, [
        'id' => 'sec.powered_by', 'desc' => 'desc.powered_by',
        'reference' => 'web.h_powered_by',
        'availability' => $poweredBy !== null ? 'available' : 'not_observable',
    ]);
    $groups[] = naab_group('group.web_security', $webItems, 'note.header_visibility');

    $selinux = $security['selinux'];
    $apparmor = $security['apparmor'];
    $containerUnknown = empty($security['container']['isolated']) && !empty($security['container']['unknown']);
    $groups[] = naab_group('group.os_security', [
        !empty($security['selinux_unknown'])
            ? naab_item('sec.selinux', null, NStatus::UNKNOWN, ['desc' => 'desc.selinux', 'availability' => 'restricted'])
            : naab_item('sec.selinux', $selinux === null ? null : naab_t('sec.selinux_' . $selinux), $selinux === 'enforcing' ? NStatus::GOOD : NStatus::INFO, ['desc' => 'desc.selinux']),
        !empty($security['apparmor_unknown'])
            ? naab_item('sec.apparmor', null, NStatus::UNKNOWN, ['availability' => 'restricted'])
            : naab_item('sec.apparmor', $apparmor === null ? null : naab_t('sec.apparmor_' . $apparmor), $apparmor === 'enabled' ? NStatus::GOOD : NStatus::INFO),
        $containerUnknown
            ? naab_item('sec.container_isolation', null, NStatus::UNKNOWN, ['availability' => 'restricted'])
            : naab_item('sec.container_isolation', $security['container']['isolated'] ? naab_environment_label($security['container']) : naab_t('env.none_detected'), NStatus::INFO),
        naab_item('sec.php_user', $security['php_user'], NStatus::INFO, [
            'id' => 'sec.php_user',
            'desc' => 'desc.php_user',
            'source' => isset($security['php_user_source']) ? $security['php_user_source'] : null,
        ]),
        $security['shadow_readable'] === null
            ? naab_item('sec.shadow_readable', null, NStatus::UNKNOWN, ['desc' => 'desc.shadow', 'availability' => !empty($security['shadow_unknown']) ? 'restricted' : 'unknown'])
            : naab_item('sec.shadow_readable', $security['shadow_readable'] ? naab_t('ui.yes') : naab_t('ui.no'), $security['shadow_readable'] ? NStatus::WARNING : NStatus::GOOD, ['desc' => 'desc.shadow']),
        $security['passwd_readable'] === null
            ? naab_item('sec.passwd_readable', null, NStatus::UNKNOWN, ['desc' => 'desc.passwd_readable', 'availability' => !empty($security['passwd_unknown']) ? 'restricted' : 'unknown'])
            : naab_item('sec.passwd_readable', $security['passwd_readable'] ? naab_t('ui.yes') : naab_t('ui.no'), NStatus::INFO, ['desc' => 'desc.passwd_readable']),
        naab_item('sec.process_label', $security['process_label'] !== null ? $security['process_label'] : naab_t('ui.not_observable'), $security['process_label'] !== null ? NStatus::INFO : NStatus::UNKNOWN, [
            'desc' => $security['process_label'] !== null ? 'desc.process_label_unclassified' : 'desc.process_label_unavailable',
            'source' => '/proc/self/attr/current',
            'availability' => $security['process_label'] !== null ? 'available' : 'not_observable',
            'details' => $security['process_label'] !== null ? [
                ['label' => 'sec.process_label_class', 'value' => naab_t('sec.process_label_raw')],
                ['label' => 'sec.process_label_scope', 'value' => naab_t('desc.process_label_scope')],
            ] : [],
        ]),
    ], 'note.os_security');

    // Writable application code or web root increases the impact of a compromise.
    $riskPaths = [];
    $riskUnknownPaths = [];
    if (isset($ctx['permissions']['paths'])) {
        foreach (['script', 'script_dir', 'doc_root', 'ini_file'] as $riskKey) {
            if (!isset($ctx['permissions']['paths'][$riskKey])) {
                continue;
            }
            $riskValue = isset($ctx['permissions']['paths'][$riskKey]['risk'])
                ? $ctx['permissions']['paths'][$riskKey]['risk'] : false;
            if ($riskValue === true) {
                $riskPaths[] = $riskKey;
            } elseif ($riskValue === null && !empty($ctx['permissions']['paths'][$riskKey]['available'])) {
                $riskUnknownPaths[] = $riskKey;
            }
        }
    }
    if ($riskPaths || $riskUnknownPaths) {
        $riskLabels = ['script' => 'perm.script', 'script_dir' => 'perm.script_dir', 'doc_root' => 'perm.doc_root', 'ini_file' => 'perm.ini_file'];
        $riskItems = [];
        foreach ($riskPaths as $riskKey) {
            $riskItems[] = naab_item($riskLabels[$riskKey], naab_t('ui.yes'), NStatus::WARNING, [
                'id' => 'sec.writable.' . $riskKey,
                'reference' => 'perm.' . $riskKey,
                'desc' => 'desc.perm_writable_risk',
                'rec' => 'rec.perm_writable_risk',
                'availability' => 'available',
            ]);
        }
        foreach ($riskUnknownPaths as $riskKey) {
            // Writability unobservable: reference the permissions primary
            // (UNKNOWN there) instead of asserting safe or risky.
            $riskItems[] = naab_item($riskLabels[$riskKey], null, NStatus::UNKNOWN, [
                'id' => 'sec.writable.' . $riskKey,
                'reference' => 'perm.' . $riskKey,
                'desc' => 'desc.perm_writable_risk',
                'availability' => 'restricted',
            ]);
        }
        $groups[] = naab_group('group.permissions_risk', $riskItems, 'note.perm_writable_risk');
    }

    $isRoot = (isset($security['php_euid']) && $security['php_euid'] === 0)
        || $security['php_user'] === 'root' || $security['php_user'] === '0';
    if ($isRoot) {
        $groups[] = naab_group('group.security_alert', [
            naab_item('sec.running_as_root', naab_t('ui.yes'), NStatus::CRITICAL, ['desc' => 'desc.running_as_root', 'rec' => 'rec.running_as_root']),
        ]);
    } elseif (!isset($security['php_euid']) || $security['php_euid'] === null) {
        // EUID unobservable: the check must not vanish (which read as
        // "not root"); report UNKNOWN instead.
        $groups[] = naab_group('group.security_alert', [
            naab_item('sec.running_as_root', null, NStatus::UNKNOWN, ['desc' => 'desc.running_as_root', 'availability' => 'restricted']),
        ]);
    }

    return naab_section('security', 'section.security', 'shield', $groups, ['note.security_evidence']);
}

/* ---------------------------------------------------------------------------
 * Permissions
 * -------------------------------------------------------------------------*/

function naab_build_permissions(array $ctx)
{
    if (!is_array($ctx['permissions'])) {
        return naab_unavailable_section('permissions', 'section.permissions', 'lock');
    }
    $perms = $ctx['permissions'];
    $names = [
        'script' => 'perm.script', 'script_dir' => 'perm.script_dir', 'doc_root' => 'perm.doc_root',
        'sys_temp' => 'perm.sys_temp', 'upload_tmp' => 'perm.upload_tmp',
        'session_path' => 'perm.session_path', 'ini_file' => 'perm.ini_file',
    ];
    $accessLabels = [
        'read_write' => 'perm.access_read_write', 'read' => 'perm.access_read',
        'write' => 'perm.access_write', 'none' => 'perm.access_none',
    ];
    $items = [];
    foreach ($perms['paths'] as $key => $p) {
        $labelKey = isset($names[$key]) ? $names[$key] : $key;
        $label = naab_t($labelKey);
        if (empty($p['available'])) {
            $items[] = naab_item($labelKey, null, NStatus::UNKNOWN, [
                'id' => 'perm.' . $key, 'availability' => 'not_available', 'desc' => 'desc.perm_unavailable',
                'cells' => [$label, naab_t('ui.not_available'), naab_t('ui.unknown'), naab_t('ui.unknown'), naab_t('ui.unknown'), naab_t('ui.unknown'), naab_t('ui.unknown'), naab_t('ui.unknown'), naab_t('ui.unknown'), naab_t('ui.unknown')],
                'search' => $label,
            ]);
            continue;
        }
        $risk = array_key_exists('risk', $p) ? $p['risk'] : false;
        // Directories PHP must write to (uploads, sessions, temp) are not
        // healthy when merely readable; files only need to be readable.
        $writeRequired = in_array($key, ['upload_tmp', 'session_path', 'sys_temp'], true);
        $readable = isset($p['readable']) ? $p['readable'] : null;
        $writable = isset($p['writable']) ? $p['writable'] : null;
        $exists = array_key_exists('exists', $p) ? $p['exists'] : true;
        if ($risk === true) {
            $status = NStatus::WARNING;
        } elseif ($risk === null || $readable === null || ($writeRequired && $writable === null) || $exists === null) {
            $status = NStatus::UNKNOWN;
        } else {
            $status = ($readable && (!$writeRequired || $writable)) ? NStatus::GOOD : NStatus::WARNING;
        }
        $details = [];
        $details[] = ['label' => 'details.mount_point', 'value' => isset($p['mount']['mount']) && $p['mount']['mount'] !== null ? naab_mask_path($p['mount']['mount']) : naab_t('ui.unknown')];
        if ($key === 'upload_tmp') {
            $details[] = ['label' => 'perm.upload_configured', 'value' => !empty($p['upload_configured']) ? naab_t('ui.yes') : naab_t('ui.no')];
        }
        $maskedPath = naab_mask_path($p['path']);
        $items[] = naab_item($labelKey, naab_t(isset($accessLabels[$p['effective_access']]) ? $accessLabels[$p['effective_access']] : 'perm.access_unknown'), $status, [
            'id'           => 'perm.' . $key,
            'desc'         => $risk === true ? 'desc.perm_writable_risk' : 'desc.perm_scope',
            'availability' => $status === NStatus::UNKNOWN ? 'restricted' : ($exists === false ? 'not_available' : 'available'),
            'rec'          => $risk === true ? 'rec.perm_writable_risk' : null,
            'details'      => $details,
            'cells'        => [
                $label,
                $maskedPath,
                $p['type'] === 'dir' ? naab_t('perm.type_dir') : ($p['type'] === 'file' ? naab_t('perm.type_file') : naab_t('ui.unknown')),
                $readable === null ? naab_t('ui.unknown') : ($readable ? naab_t('ui.yes') : naab_t('ui.no')),
                $writable === null ? naab_t('ui.unknown') : ($writable ? naab_t('ui.yes') : naab_t('ui.no')),
                !isset($p['executable']) || $p['executable'] === null ? naab_t('ui.unknown') : ($p['executable'] ? naab_t('ui.yes') : naab_t('ui.no')),
                $p['owner'] !== null ? $p['owner'] : naab_t('ui.unknown'),
                $p['group'] !== null ? $p['group'] : naab_t('ui.unknown'),
                $p['mode'] !== null ? $p['mode'] : naab_t('ui.unknown'),
                naab_t(isset($accessLabels[$p['effective_access']]) ? $accessLabels[$p['effective_access']] : 'perm.access_unknown'),
            ],
            'search'       => $label . ' ' . $maskedPath,
        ]);
    }

    $groups[] = [
        'label'   => 'group.permissions_table',
        'columns' => ['perm.item', 'perm.path', 'perm.type', 'perm.readable', 'perm.writable', 'perm.executable', 'perm.owner', 'perm.group', 'perm.mode', 'perm.effective_access'],
        'items'   => $items,
        'note'    => 'note.permissions_readonly',
    ];

    $groups[] = naab_group('group.permissions_meta', [
        naab_item('perm.process_user', isset($perms['process_user']) ? $perms['process_user'] : null, NStatus::INFO, ['desc' => 'desc.perm_process_user', 'source' => isset($perms['process_user_source']) ? $perms['process_user_source'] : null]),
        naab_item('perm.group', isset($perms['paths']['script']['group']) ? $perms['paths']['script']['group'] : null, NStatus::INFO),
        naab_item('perm.paths_hidden', naab_config('show_sensitive_paths', false) ? naab_t('ui.no') : naab_t('ui.yes'), NStatus::INFO, ['desc' => 'desc.paths_hidden']),
    ]);

    return naab_section('permissions', 'section.permissions', 'lock', $groups, ['note.permissions_limits']);
}

/* ---------------------------------------------------------------------------
 * Date & time
 * -------------------------------------------------------------------------*/

function naab_build_datetime(array $ctx)
{
    if (!is_array($ctx['datetime'])) {
        return naab_unavailable_section('datetime', 'section.datetime', 'clock');
    }
    $t = $ctx['datetime'];
    $groups = [];

    $groups[] = naab_group('group.time_now', [
        naab_item('time.server_time', $t['php_time'], NStatus::INFO, ['desc' => 'desc.server_now']),
        naab_item('time.utc', $t['utc'], NStatus::INFO),
        naab_item('time.offset', $t['offset'], NStatus::INFO),
        naab_item('time.dst', $t['dst'] ? naab_t('ui.yes') : naab_t('ui.no'), NStatus::INFO),
        naab_item('time.php_timezone', $t['php_timezone'], NStatus::INFO),
        naab_item('time.os_timezone', $t['os_timezone'], NStatus::INFO),
    ]);

    $ntp = $t['ntp'];
    $syncStatus = NStatus::UNKNOWN;
    if ($ntp['synced'] === true) {
        $syncValue = naab_t('ui.yes');
        $syncStatus = NStatus::GOOD;
    } elseif ($ntp['synced'] === false) {
        $syncValue = naab_t('ui.no');
        $syncStatus = NStatus::WARNING;
    } else {
        $syncValue = naab_t('ui.unknown');
    }

    $syncDetails = [
        ['label' => 'time.sync_provider', 'value' => $ntp['provider'] !== null ? $ntp['provider'] : naab_t('ui.unknown')],
        ['label' => 'time.sync_reason', 'value' => naab_t('time.reason.' . $ntp['reason'], $ntp['reason'])],
    ];
    if ($ntp['chrony_tracking'] !== null) {
        $syncDetails[] = ['label' => 'time.chrony_tracking', 'value' => $ntp['chrony_tracking']];
    }
    $syncSource = 'no writable NTP state';
    if ($ntp['provider'] === 'chrony') {
        $syncSource = 'chronyc tracking';
    } elseif ($ntp['provider'] === 'systemd-timesyncd') {
        $syncSource = '/run/systemd/timesync/synchronized';
    }

    if ($ntp['chrony_tracking'] !== null) {
        if ($ntp['chrony_synced'] === true) {
            $chronyValue = naab_t('time.chrony_running');
            $chronyStatus = NStatus::GOOD;
        } elseif ($ntp['chrony_synced'] === false) {
            $chronyValue = naab_t('time.chrony_not_synced');
            // Same severity as time.synchronized=false: not synchronized
            // is a warning whichever item reports it.
            $chronyStatus = NStatus::WARNING;
        } else {
            $chronyValue = naab_t('time.chrony_state_unknown');
            $chronyStatus = NStatus::UNKNOWN;
        }
    } elseif (!empty($ntp['chrony_query_failed'])) {
        $chronyValue = naab_t('time.chrony_query_failed');
        $chronyStatus = NStatus::UNKNOWN;
    } elseif ($ntp['chrony_binary'] !== null || $ntp['chrony_conf'] === true) {
        $chronyValue = naab_t('time.chrony_installed_not_queried');
        $chronyStatus = NStatus::INFO;
    } elseif ($ntp['chrony_conf'] === null || !empty($ntp['chrony_existence_unknown'])) {
        $chronyValue = null;
        $chronyStatus = NStatus::UNKNOWN;
    } else {
        $chronyValue = naab_t('ui.not_detected');
        $chronyStatus = NStatus::INFO;
    }

    $timesyncdConf = isset($ntp['timesyncd_conf']) ? $ntp['timesyncd_conf'] : null;
    $timesyncdValue = $timesyncdConf === null && $ntp['marker_synced'] === null
        ? null
        : ($timesyncdConf
            ? ($ntp['marker_synced'] === null ? naab_t('time.timesyncd_configured_no_marker') : ($ntp['marker_synced'] ? naab_t('time.timesyncd_synced') : naab_t('time.timesyncd_unsynced')))
            : ($ntp['marker_synced'] === null ? naab_t('ui.not_detected') : naab_t('time.timesyncd_marker_only')));

    $groups[] = naab_group('group.time_sync', [
        naab_item('time.synchronized', $syncValue, $syncStatus, [
            'desc' => 'desc.time_sync',
            'source' => $syncSource,
            'availability' => $ntp['synced'] === null ? 'unknown' : 'available',
            'details' => $syncDetails,
        ]),
        naab_item('time.chrony', $chronyValue, $chronyStatus, ['desc' => 'desc.time_chrony', 'availability' => ($ntp['chrony_binary'] !== null || $ntp['chrony_conf'] === true) ? 'available' : ($chronyValue === null ? 'restricted' : 'not_detected')]),
        naab_item('time.timesyncd', $timesyncdValue, $timesyncdValue === null ? NStatus::UNKNOWN : NStatus::INFO, ['availability' => ($timesyncdConf === true || $ntp['marker_synced'] !== null) ? 'available' : ($timesyncdValue === null ? 'restricted' : 'not_detected')]),
        !isset($ntp['ntp_conf']) || $ntp['ntp_conf'] === null
            ? naab_item('time.ntp', null, NStatus::UNKNOWN, ['availability' => 'restricted'])
            : naab_item('time.ntp', $ntp['ntp_conf'] ? naab_t('ui.available') : naab_t('ui.not_detected'), NStatus::INFO, ['availability' => $ntp['ntp_conf'] ? 'available' : 'not_detected']),
        naab_item('time.clocksource', $ntp['clocksource'] !== null ? naab_safe_version(trim($ntp['clocksource'])) : null, NStatus::INFO),
    ], 'note.time_no_external');

    return naab_section('datetime', 'section.datetime', 'clock', $groups, ['note.time_accuracy']);
}

/* ---------------------------------------------------------------------------
 * Advanced
 * -------------------------------------------------------------------------*/

function naab_build_advanced(array $ctx)
{
    if (!is_array($ctx['advanced'])) {
        return naab_unavailable_section('advanced', 'section.advanced', 'terminal');
    }
    $a = $ctx['advanced'];
    $groups = [];

    $groups[] = naab_group('group.adv_config', [
        naab_item('adv.ini_loaded', $a['ini_loaded'] !== null ? naab_mask_path($a['ini_loaded']) : null, NStatus::INFO),
        naab_item('adv.ini_scanned', $a['ini_scanned'] !== null ? naab_mask_path($a['ini_scanned']) : null, NStatus::INFO),
        naab_item('adv.config_path', defined('PHP_CONFIG_FILE_PATH') ? naab_mask_path(PHP_CONFIG_FILE_PATH) : null, NStatus::INFO),
        naab_item('adv.scan_dir', defined('PHP_CONFIG_FILE_SCAN_DIR') ? naab_mask_path(PHP_CONFIG_FILE_SCAN_DIR) : null, NStatus::INFO),
        naab_item('adv.include_path', naab_ini_get($ctx, 'include_path', 'local') !== null ? naab_mask_path(naab_ini_get($ctx, 'include_path', 'local')) : null, NStatus::INFO),
        naab_item('adv.uid', $a['uid'], NStatus::INFO),
        naab_item('adv.gid', $a['gid'], NStatus::INFO),
        naab_item('adv.internal_functions', $a['defined_functions'] !== null ? (string) $a['defined_functions'] : null, NStatus::INFO),
        naab_item('adv.declared_classes', $a['declared_classes'] !== null ? (string) $a['declared_classes'] : null, NStatus::INFO),
        naab_item('adv.included_files', $a['included_files'] !== null ? (string) $a['included_files'] : null, NStatus::INFO),
    ]);

    $envItems = [];
    foreach ($a['env'] as $name => $value) {
        $isPath = in_array($name, ['HOME', 'PATH', 'TMPDIR', 'TEMP', 'SHELL'], true)
            // TZ is normally a zone name (safe to show), but a TZ holding an
            // absolute tzfile path is a filesystem path like any other.
            || ($name === 'TZ' && is_string($value) && $value !== '' && $value[0] === '/');
        $display = $isPath ? naab_mask_path($value) : $value;
        $envItems[] = naab_item($name, $display, NStatus::INFO, ['desc' => 'desc.env_allowlist']);
    }
    $envItems[] = naab_item('adv.env_total', $a['env_total'] !== null ? (string) $a['env_total'] : null, NStatus::INFO, ['desc' => 'desc.env_count_only']);
    $groups[] = naab_group('group.adv_env', $envItems, 'note.env_redaction');

    $serverItems = [];
    foreach ($a['server'] as $name => $value) {
        // QUERY_STRING is deliberately never exported; show it as unknown
        // rather than a fabricated empty value.
        $serverItems[] = naab_item($name, ($name === 'QUERY_STRING' && $value === '') ? null : $value, NStatus::INFO);
    }
    $serverItems[] = naab_item('adv.server_total', isset($a['server_total']) && $a['server_total'] !== null ? (string) $a['server_total'] : null, NStatus::INFO, ['desc' => 'desc.server_allowlist']);
    $groups[] = naab_group('group.adv_server', $serverItems);

    if (is_array($a['rlimits'])) {
        $limitItems = [];
        foreach ($a['rlimits'] as $name => $value) {
            if (!is_scalar($value)) {
                continue;
            }
            $limitItems[] = naab_item($name, ($value === -1 || $value === '-1') ? naab_t('ui.unlimited') . ' (-1)' : (string) $value, NStatus::INFO);
        }
        if ($limitItems) {
            $groups[] = naab_group('group.adv_rlimits', $limitItems, 'note.rlimits');
        }
    }

    if ($a['constants']) {
        $details = [];
        foreach ($a['constants'] as $name => $value) {
            $display = naab_config('show_sensitive_paths', false) ? $value : naab_maybe_mask_path($value);
            $details[] = ['label' => $name, 'value' => naab_truncate($display, 200)];
        }
        $groups[] = naab_group('group.adv_constants', [
            naab_item('adv.constants', (string) count($details) . ' ' . naab_t('unit.values'), NStatus::INFO, [
                'details' => $details,
                'desc' => 'desc.constants',
            ]),
            naab_item('adv.constants_paths_masked', naab_config('show_sensitive_paths', false) ? naab_t('ui.no') : naab_t('ui.yes'), NStatus::INFO),
        ]);
    }

    return naab_section('advanced', 'section.advanced', 'terminal', $groups, ['note.advanced_limits']);
}

/* ============================================================================
 *  PRESENTATION — professional dark enterprise theme
 *  All styling is embedded; no external fonts, images or stylesheets.
 * ==========================================================================*/

function naab_css()
{
    return <<<'CSS'
*,*::before,*::after{box-sizing:border-box}
:root{
  color-scheme:dark;
  --font:"Segoe UI",Tahoma,Roboto,"Helvetica Neue",Arial,sans-serif;
  --bg:#10141c;--bg-2:#151b26;--card:#1b2330;--elev:#222d3b;--line:#303b4a;--line-soft:#27313f;
  --text:#edf1f7;--muted:#a1acbd;--dim:#8fa0b5;
  --accent:#648ff0;--accent-2:#46b8c5;--accent-soft:rgba(100,143,240,.13);--accent-line:rgba(100,143,240,.35);
  --good:#35b982;--good-bg:rgba(53,185,130,.12);--good-line:rgba(53,185,130,.32);
  --warn:#e9ac4b;--warn-bg:rgba(233,172,75,.12);--warn-line:rgba(233,172,75,.32);
  --crit:#e56870;--crit-bg:rgba(229,104,112,.12);--crit-line:rgba(229,104,112,.34);
  --info:#7aa2f7;--info-bg:rgba(100,143,240,.12);--info-line:rgba(100,143,240,.30);
  --unk:#93a1b5;--unk-bg:rgba(147,161,181,.10);--unk-line:rgba(147,161,181,.25);
  --radius:14px;--shadow:0 1px 2px rgba(0,0,0,.25),0 16px 40px -30px rgba(0,0,0,.8);
}
html{-webkit-text-size-adjust:100%;scroll-behavior:smooth;scroll-padding-top:132px}
body{margin:0;background:var(--bg);color:var(--text);font-family:var(--font);font-size:14.5px;line-height:1.55}
h1,h2,h3,h4{margin:0;line-height:1.3;font-weight:650}
a{color:var(--accent)}
button{font:inherit;color:inherit}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:6px}
::selection{background:rgba(100,143,240,.28)}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
.skip{position:absolute;inset-inline-start:12px;top:-60px;z-index:100;background:var(--elev);color:var(--text);padding:8px 14px;border-radius:0 0 10px 10px;text-decoration:none;border:1px solid var(--line);transition:top .15s}
.skip:focus{top:0}
.icon{width:17px;height:17px;flex:none;display:inline-block;vertical-align:-3px}
/* ---------- top bar ---------- */
.topbar{position:sticky;top:0;z-index:50;background:rgba(16,20,28,.92);backdrop-filter:blur(12px);border-bottom:1px solid var(--line)}
.topbar-in{box-sizing:border-box;max-width:1560px;margin:0 auto;display:flex;align-items:center;gap:12px;padding:9px 20px;min-height:64px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px;min-width:0}
.brand-mark{width:38px;height:38px;border-radius:11px;background:linear-gradient(145deg,#1d2a42,#121927);display:grid;place-items:center;box-shadow:inset 0 1px 0 rgba(255,255,255,.08),0 4px 12px -6px rgba(0,0,0,.6);border:1px solid rgba(100,143,240,.32);flex:none}
.brand-mark .naab-logo{width:24px;height:18px;display:block}
.brand-name{font-weight:700;font-size:15px;letter-spacing:.2px;white-space:nowrap}
.brand-sub{font-size:11px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:340px}
.top-actions{margin-inline-start:auto;display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.inline{display:inline-flex;margin:0}
.btn{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);background:var(--card);border-radius:9px;padding:6px 10px;font-size:12.5px;font-weight:600;color:#dbe3ee;cursor:pointer;text-decoration:none;transition:background .15s,border-color .15s,transform .1s;white-space:nowrap}
.btn:hover{background:var(--elev);border-color:#3d4b5e}
.btn:active{transform:translateY(1px)}
.btn-primary{background:#4168c8;border-color:#4168c8;color:#fff}
.btn-primary:hover{background:#3a5fb8;border-color:#3a5fb8}
.btn-quiet{border-color:transparent;background:transparent;color:var(--muted)}
.btn-quiet:hover{background:var(--elev);color:var(--text)}
#copy-report.ok{color:var(--good);border-color:var(--good-line)}
#copy-report.copy-failed{color:#ffb3b8;border-color:var(--crit-line)}
/* ---------- shell ---------- */
.shell{max-width:1560px;margin:0 auto;display:grid;grid-template-columns:264px minmax(0,1fr);gap:18px;padding:18px 20px 42px;align-items:start}
.shell>*{min-width:0}
.sidebar{position:sticky;top:73px;max-height:calc(100vh - 91px);overflow:auto;background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:12px;box-shadow:var(--shadow);scrollbar-width:thin}
.side-title{font-size:10.5px;letter-spacing:.12em;text-transform:uppercase;color:var(--dim);font-weight:700;padding:4px 8px 8px}
.nav{display:flex;flex-direction:column;gap:2px}
.nav a{display:flex;align-items:center;gap:9px;padding:7px 9px;border-radius:9px;color:#c3ccda;text-decoration:none;font-size:13px;font-weight:500;transition:background .12s,color .12s}
.nav a:hover{background:var(--elev);color:var(--text)}
.nav a.active{background:var(--accent-soft);color:#cfdcff;font-weight:700}
.nav a .icon{color:#8996a8;width:16px;height:16px}
.nav a.active .icon{color:#a8c0ff}
.nav-sep{border-top:1px solid var(--line-soft);margin:8px 4px;padding-top:6px}
.nav-dot{margin-inline-start:auto;width:7px;height:7px;border-radius:50%;background:#5d6a7d;flex:none}
.nav-dot.critical{background:var(--crit)}
.nav-dot.warning{background:var(--warn)}
.nav-dot.good{background:var(--good)}
.side-foot{border-top:1px solid var(--line-soft);margin-top:10px;padding:10px 8px 2px;font-size:11px;color:var(--dim);display:flex;flex-direction:column;gap:3px}
.main{min-width:0}
/* ---------- hero ---------- */
.hero{position:relative;overflow:hidden;border-radius:16px;padding:22px 24px 20px;background:linear-gradient(135deg,#1a2436 0%,#161e2c 55%,#192231 100%);color:var(--text);border:1px solid #34445a;box-shadow:var(--shadow)}
.hero:before{content:"";position:absolute;inset-inline-start:0;top:0;bottom:0;width:3px;background:linear-gradient(180deg,var(--accent),var(--accent-2));opacity:.85}
.hero h1,.hero-h1{font-size:23px;font-weight:700;letter-spacing:.2px;display:flex;align-items:center;gap:9px}
.hero-meta{margin-top:6px;font-size:12.5px;color:var(--muted);display:flex;gap:14px;flex-wrap:wrap}
.hero-meta span{display:inline-flex;align-items:center;gap:5px}
.hero-meta .icon{width:14px;height:14px}
.hero-note{margin-top:8px;font-size:11.5px;color:var(--dim);max-width:900px}
.stats{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:9px;margin-top:16px}
.stat{background:rgba(255,255,255,.035);border:1px solid #344154;border-radius:11px;padding:9px 12px}
.stat b{display:block;font-size:21px;line-height:1.2;font-variant-numeric:tabular-nums}
.stat span{font-size:11px;color:var(--muted);display:flex;align-items:center;gap:5px}
.stat i{width:6px;height:6px;border-radius:50%;background:#8090a5;font-style:normal}
.stat.good i{background:var(--good)}.stat.warning i{background:var(--warn)}.stat.critical i{background:var(--crit)}.stat.unknown i{background:#8090a5}
/* ---------- toolbar ---------- */
.toolbar{position:sticky;top:65px;z-index:30;display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:10px 2px;margin-top:14px;background:rgba(16,20,28,.94);backdrop-filter:blur(8px);border-bottom:1px solid var(--line)}
.search:focus-within{outline:2px solid var(--accent);outline-offset:2px}
.search{flex:1 1 240px;display:flex;align-items:center;gap:8px;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:7px 11px;min-width:190px}
.search .icon{color:#8a99ad}
.search input{border:0;outline:0;flex:1;font:inherit;font-size:13.5px;background:transparent;color:var(--text);min-width:0}
.search input::placeholder{color:#8a99ad}
.toggle{display:inline-flex;align-items:center;gap:6px;font-size:12.5px;color:#c3ccda;background:var(--card);border:1px solid var(--line);border-radius:9px;padding:7px 10px;cursor:pointer;user-select:none}
.toggle input{margin:0;accent-color:var(--accent)}
.result-count{font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}
/* ---------- sections ---------- */
.section{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);margin-top:16px;box-shadow:var(--shadow);overflow:hidden;scroll-margin-top:126px}
.section-head{border-bottom:1px solid var(--line);background:#1d2634;transition:border-color .15s}
.sec-heading{margin:0;font-size:inherit;font-weight:inherit;line-height:inherit}
.section-toggle{width:100%;display:flex;align-items:center;gap:11px;padding:14px 18px;border:0;background:transparent;text-align:start;color:inherit;transition:background .15s}
button.section-toggle{cursor:pointer}
.section-toggle:hover{background:rgba(100,143,240,.06)}
.section-toggle:focus-visible{outline-offset:-2px}
.sec-icon{width:34px;height:34px;border-radius:10px;background:var(--accent-soft);color:#a9c1ff;display:grid;place-items:center;flex:none;border:1px solid var(--accent-line)}
.sec-icon .icon{width:18px;height:18px}
.sec-title{font-size:15.5px;font-weight:700;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.head-meta{margin-inline-start:auto;display:flex;gap:5px;align-items:center;flex-wrap:wrap}
.sec-chevron{display:inline-flex;align-items:center;justify-content:center;width:24px;height:24px;border-radius:7px;color:var(--muted);flex:none;transition:transform .18s ease,color .15s}
.sec-chevron .icon{width:16px;height:16px;vertical-align:0}
.section-toggle[aria-expanded="true"] .sec-chevron{transform:rotate(180deg);color:var(--text)}
.has-js .section.is-collapsed .section-head{border-bottom-color:transparent}
.has-js .section.is-collapsed .section-body{display:none}
html:not(.has-js) #toggle-sections,html:not(.has-js) #expand-all,html:not(.has-js) .js-only{display:none}
/* No-JS: sections stay expanded under plain headings (the toggle button
   is created by JS), and JS-only password toggles / strength meters on
   auth and settings pages are hidden instead of sitting there dead. */
html:not(.has-js) .sec-chevron{display:none}
html:not(.has-js) .pw-toggle,html:not(.has-js) .strength{display:none}
@media screen{[hidden]{display:none!important}}
.print-head .section-head-static{display:flex;align-items:center;gap:11px;padding:12px 16px}
.count-pill{font-size:11px;font-weight:700;border-radius:999px;padding:2px 8px;border:1px solid var(--line);color:var(--muted);background:var(--bg-2);white-space:nowrap}
.count-pill.critical{color:#ffb3b8;background:var(--crit-bg);border-color:var(--crit-line)}
.count-pill.warning{color:#f3cd8a;background:var(--warn-bg);border-color:var(--warn-line)}
.metric-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:9px;padding:14px 18px 4px}
.metric{position:relative;background:var(--bg-2);border:1px solid var(--line-soft);border-radius:10px;padding:10px 11px;min-width:0;border-inline-start:2px solid #4b5a70}
.metric[data-status="good"]{border-inline-start-color:var(--good)}
.metric[data-status="warning"]{border-inline-start-color:var(--warn)}
.metric[data-status="critical"]{border-inline-start-color:var(--crit)}
.metric-label{display:block;font-size:10.8px;color:var(--muted);letter-spacing:.03em;text-transform:uppercase;font-weight:650;margin-bottom:3px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.metric-value{display:block;font-size:15px;font-weight:650;font-variant-numeric:tabular-nums;word-break:break-word;unicode-bidi:plaintext;line-height:1.35}
.metric-progress{display:flex;align-items:center;gap:6px;margin-top:5px}
.metric-progress progress{width:100%;height:5px}
.group{padding:13px 18px 6px}
.group+.group{border-top:1px dashed var(--line-soft)}
.group h3,.group h2{font-size:11px;text-transform:uppercase;letter-spacing:.1em;color:var(--dim);margin:2px 0 6px;font-weight:700}
.group-note{unicode-bidi:plaintext;font-size:11.5px;color:var(--muted);margin:2px 0 8px;display:flex;gap:6px;align-items:flex-start}
.group-note .icon{width:13px;height:13px;margin-top:2px;color:var(--dim)}
/* ---------- key/value tables ---------- */
table.kv{width:100%;border-collapse:collapse;font-size:13.4px}
table.kv th,table.kv td{padding:8px 9px;text-align:start;vertical-align:top;border-bottom:1px solid var(--line-soft)}
table.kv tr:last-child th,table.kv tr:last-child td{border-bottom:0}
table.kv th{font-weight:600;width:31%;color:#d7dfeb;font-size:12.9px}
table.kv td{color:#dfe6f0}
.k-desc{display:block;font-weight:400;font-size:11.4px;color:var(--muted);margin-top:2px;line-height:1.45}
.vline{display:flex;align-items:flex-start;gap:7px;flex-wrap:wrap}
.val{font-variant-numeric:tabular-nums;word-break:break-word;unicode-bidi:plaintext;font-weight:500}
.v-null{color:var(--dim);font-weight:400}
.copy{border:1px solid transparent;background:transparent;color:#7f8fa5;padding:1px;border-radius:6px;cursor:pointer;display:inline-flex;align-items:center;justify-content:center;min-width:24px;min-height:24px;line-height:1}
.copy:hover{color:#bcd0ff;background:var(--accent-soft);border-color:var(--accent-line)}
.copy .icon{width:13px;height:13px}
.copy.ok{color:var(--good)}
.meta-line{display:block;font-size:11.2px;color:var(--dim);margin-top:3px}
.rec{margin-top:6px;font-size:11.8px;color:#f0cd92;background:var(--warn-bg);border:1px solid var(--warn-line);padding:5px 8px;border-radius:7px;display:flex;gap:6px;align-items:flex-start}
.rec .icon{width:13px;height:13px;margin-top:2px;flex:none}
progress{width:min(210px,100%);height:7px;border:0;border-radius:999px;appearance:none;-webkit-appearance:none;background:#2a3545;vertical-align:middle}
progress::-webkit-progress-bar{background:#2a3545;border-radius:999px}
progress::-webkit-progress-value{background:linear-gradient(90deg,#5b84e8,#46b8c5);border-radius:999px}
progress::-moz-progress-bar{background:#5b84e8;border-radius:999px}
.pct{font-size:11.5px;color:var(--muted);font-variant-numeric:tabular-nums}
/* ---------- badges ---------- */
.badge{display:inline-flex;align-items:center;gap:5px;padding:2px 8px;border-radius:999px;font-size:11.3px;font-weight:700;white-space:nowrap;border:1px solid transparent;line-height:1.7}
.badge::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor;flex:none}
.badge.good{color:#7fe0b4;background:var(--good-bg);border-color:var(--good-line)}
.badge.warning{color:#f3cd8a;background:var(--warn-bg);border-color:var(--warn-line)}
.badge.critical{color:#ffb3b8;background:var(--crit-bg);border-color:var(--crit-line)}
.badge.info{color:#b9ccff;background:var(--info-bg);border-color:var(--info-line)}
.badge.unknown{color:#c0cad8;background:var(--unk-bg);border-color:var(--unk-line)}
/* ---------- details ---------- */
details.det{margin-top:5px}
details.det>summary{display:inline-flex;align-items:center;gap:5px;cursor:pointer;font-size:11.6px;color:#a9c1ff;font-weight:600;list-style:none;padding:5px 2px}
details.det>summary::-webkit-details-marker{display:none}
details.det>summary .icon{width:12px;height:12px;transition:transform .15s}
details.det[open]>summary .icon{transform:rotate(180deg)}
.det-body{margin-top:6px;border:1px solid var(--line);border-radius:8px;background:var(--bg-2);padding:7px 9px;font-size:11.8px}
.det-row{display:flex;flex-wrap:wrap;gap:8px;padding:2px 0;border-bottom:1px dotted var(--line-soft)}
.det-row:last-child{border-bottom:0}
.det-row b{font-weight:600;color:#b7c2d2;flex:none;min-width:110px}
.det-row span{word-break:break-word;unicode-bidi:plaintext;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.2px}
/* ---------- data tables ---------- */
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:10px;margin-top:6px;-webkit-overflow-scrolling:touch}
table.grid{width:100%;border-collapse:collapse;font-size:12.4px;min-width:520px}
table.grid thead th{background:#18212d;color:#b9c6d8;text-align:start;padding:7px 10px;border-bottom:1px solid var(--line);font-weight:700;font-size:11px;letter-spacing:.04em;white-space:nowrap}
table.grid td{padding:7px 10px;border-bottom:1px solid var(--line-soft);vertical-align:top;unicode-bidi:plaintext;word-break:break-word}
table.grid tbody tr:last-child td{border-bottom:0}
table.grid tbody tr:hover{background:rgba(100,143,240,.06)}
table.grid .badge{font-size:10.8px}
table.grid .rec{margin-top:5px;max-width:380px}
table.grid details.det{margin-top:4px;max-width:380px}
.ini-name{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.6px;font-weight:700;unicode-bidi:plaintext}
.ini-desc{display:block;font-size:10.8px;color:var(--muted);margin-top:2px;max-width:360px;font-weight:400;line-height:1.45}
.overridden{font-size:10px;color:#f3cd8a;background:var(--warn-bg);border:1px solid var(--warn-line);border-radius:5px;padding:0 4px;margin-inline-start:5px;white-space:nowrap}
.empty{color:var(--muted);font-size:12.5px;padding:10px 2px}
/* ---------- notes ---------- */
.notes{display:flex;gap:8px;align-items:flex-start;padding:10px 18px;background:#171f2b;border-top:1px solid var(--line);font-size:11.6px;color:var(--muted)}
.notes .icon{width:14px;height:14px;color:var(--dim);margin-top:1px}
.notes p{margin:0}
/* ---------- print header ---------- */
.print-head{display:none}
.progress-line{display:flex;align-items:center;gap:7px;margin-top:5px;flex-wrap:wrap}
.code-label{font-size:12.5px;margin:10px 0 4px}
.print-view .print-head{display:block;padding:4px 2px;margin-bottom:8px}
.print-shell{display:block!important;max-width:none;padding:0}
.layout-noscript{margin-top:12px;padding:9px 12px;border-radius:9px;background:var(--warn-bg);border:1px solid var(--warn-line);font-size:12px;color:#f3cd8a}
/* ---------- auth ---------- */
.auth-body{min-height:100vh;display:grid;place-items:center;padding:22px;background:radial-gradient(900px 500px at 18% -10%,#1c2a45 0%,#10141c 58%,#0c1017 100%)}
.auth-wrap{width:100%;max-width:470px}
.auth-card{background:var(--card);border-radius:16px;padding:26px;box-shadow:0 40px 80px -40px rgba(0,0,0,.85);border:1px solid var(--line)}
.auth-brand{display:flex;align-items:center;gap:11px;margin-bottom:18px}
.auth-brand .brand-mark{width:42px;height:42px}
.auth-brand h1{font-size:17px}
.auth-brand p{margin:2px 0 0;font-size:11.5px;color:var(--muted)}
.auth-card h2{font-size:19px;margin-bottom:4px}
.auth-sub{font-size:12.5px;color:var(--muted);margin:0 0 16px}
.field{margin-bottom:12px}
.field label{display:block;font-size:12px;font-weight:700;margin-bottom:5px;color:#cbd5e3}
.field input[type=password],.field input[type=text],.field input[type=number],.field select,.field textarea{width:100%;padding:10px 12px;border:1px solid #3a4556;border-radius:10px;font:inherit;font-size:14px;background:#141b26;color:var(--text)}
.field textarea{min-height:88px;resize:vertical;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;line-height:1.6}
.field textarea[dir="ltr"],.field input[type=number]{direction:ltr;text-align:start}
.field select{appearance:none;background-image:none}
.field select option{background:#141b26;color:var(--text)}
.field input::placeholder,.field textarea::placeholder{color:#8a99ad}
.field input:focus,.field select:focus,.field textarea:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(100,143,240,.16)}
.pw-wrap{position:relative;display:flex;align-items:center}
.pw-wrap input{padding-inline-end:64px}
.pw-toggle{position:absolute;inset-inline-end:6px;border:1px solid transparent;background:transparent;color:var(--muted);font-size:11.5px;font-weight:700;border-radius:7px;padding:5px 8px;cursor:pointer}
.pw-toggle:hover{color:var(--text);background:var(--elev)}
.field-hint{font-size:11.5px;color:var(--dim);margin:-4px 0 12px}
.field-row{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.strength{display:flex;align-items:center;gap:8px;margin:2px 0 10px}
.strength-track{flex:1;height:5px;border-radius:999px;background:#2a3545;overflow:hidden}
.strength-track i{display:block;height:100%;width:0;background:var(--crit);border-radius:999px;transition:width .2s,background .2s}
.strength.score-1 .strength-track i{width:25%;background:var(--crit)}
.strength.score-2 .strength-track i{width:50%;background:var(--warn)}
.strength.score-3 .strength-track i{width:75%;background:var(--warn)}
.strength.score-4 .strength-track i{width:100%;background:var(--good)}
.strength-text{font-size:11px;color:var(--muted);min-width:64px;text-align:end}
.auth-btn{width:100%;justify-content:center;padding:10px 14px;font-size:14px;border-radius:10px}
.alert{display:flex;gap:8px;align-items:flex-start;font-size:12.5px;border-radius:9px;padding:9px 11px;margin-bottom:14px;border:1px solid}
.alert.error{background:var(--crit-bg);border-color:var(--crit-line);color:#ffc2c6}
.alert.warn{background:var(--warn-bg);border-color:var(--warn-line);color:#f6d49a}
.alert.info{background:var(--info-bg);border-color:var(--info-line);color:#c4d4ff}
.alert.ok{background:var(--good-bg);border-color:var(--good-line);color:#a8ecc9}
.alert .icon{width:15px;height:15px;margin-top:1px;flex:none}
.auth-foot{margin-top:14px;font-size:11.5px;color:var(--muted);line-height:1.6}
.auth-notes{margin-top:12px;font-size:11.5px;color:var(--muted);line-height:1.7}
.auth-notes li{margin-bottom:4px}
.auth-notes ul{padding-inline-start:18px;margin:6px 0}
.recovery{margin-top:14px;border-top:1px solid var(--line-soft);padding-top:10px;font-size:11.8px;color:var(--muted)}
.recovery summary{cursor:pointer;color:#a9c1ff;font-weight:600;font-size:12px}
.recovery ol{margin:8px 0 0;padding-inline-start:18px;line-height:1.7}
.recovery code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#dbe6f7;background:var(--bg-2);padding:1px 5px;border-radius:4px;unicode-bidi:plaintext}
/* ---------- settings ---------- */
.settings-shell{max-width:980px;margin:0 auto;padding:26px 20px 50px}
.settings-head{margin-bottom:16px}
.settings-head h1{font-size:24px;display:flex;align-items:center;gap:9px}
.settings-sub{color:var(--muted);font-size:13px;margin:5px 0 0;max-width:760px}
.settings-card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:18px 18px 6px;margin-top:14px;box-shadow:var(--shadow)}
.settings-card h2{font-size:15px;display:flex;align-items:center;gap:8px;margin-bottom:3px}
.settings-card .card-desc{font-size:12px;color:var(--muted);margin:0 0 13px}
.settings-card .field:last-child{margin-bottom:14px}
.settings-grid{display:grid;grid-template-columns:1fr 1fr;gap:0 16px}
.settings-actions{display:flex;justify-content:flex-end;gap:8px;padding:2px 0 16px}
.switch{display:flex;align-items:flex-start;gap:10px;padding:9px 0;border-bottom:1px solid var(--line-soft)}
.switch:last-of-type{border-bottom:0}
.switch input{margin:4px 0 0;width:16px;height:16px;accent-color:var(--accent);flex:none}
.switch label{font-size:13px;font-weight:600;color:#dbe3ee;cursor:pointer}
.switch .switch-help{display:block;font-size:11.5px;color:var(--muted);font-weight:400;margin-top:2px;line-height:1.5}
.note-box{margin:10px 0 12px;padding:9px 11px;border:1px solid var(--warn-line);background:var(--warn-bg);border-radius:8px;font-size:11.8px;color:#f3cd8a;display:flex;gap:7px;align-items:flex-start}
.note-box .icon{width:14px;height:14px;margin-top:1px;flex:none}
.storage-list{display:grid;grid-template-columns:180px minmax(0,1fr);gap:4px 12px;font-size:12.5px;margin:0 0 14px}
.storage-list dt{color:var(--muted)}
.storage-list dd{margin:0;word-break:break-word;unicode-bidi:plaintext}
.settings-card .btn{margin-bottom:14px}
/* ---------- footer ---------- */
.page-foot{max-width:1560px;margin:0 auto;padding:8px 20px 26px;color:var(--dim);font-size:11.5px;display:flex;gap:12px;justify-content:space-between;align-items:center;flex-wrap:wrap}
.page-foot a,.auth-foot a{color:var(--muted);text-decoration:none;border-bottom:1px dotted rgba(161,172,189,.35);transition:color .15s,border-color .15s}
.page-foot a:hover,.auth-foot a:hover{color:var(--accent);border-bottom-color:var(--accent)}
.foot-links{display:inline-flex;align-items:center;gap:10px;flex-wrap:wrap}
/* ---------- responsive ---------- */
/* Icon-only topbar from 1240px down: with labelled buttons the topbar
   wraps to two rows well above the single-column shell breakpoint
   (around 1121-1170px) and would cover the sticky toolbar. */
@media (max-width:1240px){
  .brand-sub{display:none}
  .top-actions{gap:6px}
  .top-actions .btn{padding:8px}
  .top-actions .btn .lbl{display:none}
}
@media (max-width:1120px){
  .shell{grid-template-columns:minmax(0,1fr);padding:14px 14px 30px;gap:10px}
  .sidebar{position:static;max-height:none;padding:9px;overflow:visible}
  .side-title{display:none}
  .nav{flex-direction:row;overflow-x:auto;gap:4px;padding-bottom:2px;scrollbar-width:thin}
  .nav a{white-space:nowrap;padding:6px 9px;font-size:12px}
  .nav-sep{border:0;margin:0;padding:0;display:contents}
  .nav-dot{display:none}
  .side-foot{display:none}
  .hero{border-radius:14px;padding:18px}
  .hero h1,.hero-h1{font-size:20px}
  .toolbar{top:65px}
}
@media (max-width:860px){
  .stats{grid-template-columns:repeat(3,minmax(0,1fr))}
  .metric-grid{grid-template-columns:repeat(2,minmax(0,1fr));padding:12px 14px 2px}
  .stat b{font-size:19px}
  .topbar-in{padding:8px 12px;gap:8px;min-height:58px}
  .toolbar{top:59px}
  /* The sticky toolbar wraps to two rows at this width; anchor jumps
     must clear topbar + wrapped toolbar, not just the topbar. */
  html{scroll-padding-top:170px}
  .section{scroll-margin-top:170px}
  .top-actions{gap:4px}
  .btn{padding:6px 8px;font-size:12px}
  table.kv th{width:38%}
  .section-toggle{padding:12px 14px}
  .group{padding:11px 14px 4px}
  .notes{padding:9px 14px}
  .settings-grid{grid-template-columns:1fr}
  .field-row{grid-template-columns:1fr}
  .settings-shell{padding:18px 14px 36px}
}
@media (max-width:620px){
  body{font-size:14px}
  table.kv thead{display:none}
  .stats{grid-template-columns:repeat(2,minmax(0,1fr))}
  .stat:last-child{grid-column:span 2}
  .hero{padding:15px}
  .hero h1,.hero-h1{font-size:18px}
  .hero-meta{font-size:11.5px;gap:9px}
  .section{margin-top:12px;border-radius:13px}
  table.kv,table.kv tbody,table.kv tr,table.kv th,table.kv td{display:block;width:100%}
  table.kv th{border-bottom:0;padding-bottom:0;font-size:12.4px}
  table.kv td{padding-top:3px;border-bottom:1px solid var(--line-soft)}
  table.kv tr{padding:7px 0}
  .toolbar{position:static}
  html{scroll-padding-top:106px}
  .section{scroll-margin-top:106px}
  .auth-card{padding:20px}
  .storage-list{grid-template-columns:1fr;gap:0}
  .storage-list dd{margin-bottom:7px}
}
@media (max-width:345px){.stats{grid-template-columns:1fr}.stat:last-child{grid-column:auto}.metric-grid{grid-template-columns:1fr}}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}*{transition:none!important;animation:none!important}}
/* ---------- Windows forced colors (High Contrast) ---------- */
@media (forced-colors:active){
  .field input:focus,.field select:focus,.field textarea:focus{outline:2px solid Highlight;outline-offset:1px}
  .search:focus-within{outline:2px solid Highlight}
  .strength-track i{background:Highlight}
  progress::-webkit-progress-value{background:Highlight}
  .badge::before{background:currentColor;forced-color-adjust:none}
}
/* ---------- print ---------- */
@media print{
  @page{margin:12mm}
  :root{color-scheme:light;--bg:#fff;--bg-2:#fff;--card:#fff;--elev:#fff;--line:#c9d4e3;--line-soft:#e2e8f0;--text:#111;--muted:#444;--dim:#555;--shadow:none}
  html,body{background:#fff!important;color:#111!important;font-size:11px}
  .topbar,.sidebar,.toolbar,.no-print,.page-foot,.skip,.sec-chevron,#no-results,.btn{display:none!important}
  .section-body{display:block!important}
  /* Defensive rescue: even if a print engine mishandles the beforeprint
     expansion, filtered-out rows/sections still print in full. */
  section.section,[data-group]{display:block!important}
  tr.row{display:table-row!important}
  details>*{display:block!important}
  .shell{display:block;max-width:none;padding:0}
  /* Sections/groups are far taller than a page: breaking inside them is
     required (avoiding it strands heading-only pages and doubles the
     page count). Keep only small units unbroken. */
  .section{box-shadow:none;border:1px solid #c9d4e3;margin-top:8px;background:#fff!important;color:#111!important}
  .hero{break-inside:avoid;box-shadow:none;border:1px solid #c9d4e3;margin-top:8px;background:#fff!important;color:#111!important}
  .section-head,.group h3,.group h2{break-after:avoid}
  table tr,.metric,.stat{break-inside:avoid}
  .hero:before{display:none}
  .hero-meta,.hero-note,.hero h1,.hero-h1{color:#111!important}
  .stats{margin-top:8px}
  .stat{background:#fff!important;border:1px solid #c9d4e3}
  .stat b,.stat span{color:#000!important}
  .stat i{background:#666!important}
  .print-head{display:block;margin-bottom:10px}
  .print-head h1{font-size:18px}
  .print-head p{font-size:11px;color:#333;margin:3px 0}
  a{color:#000;text-decoration:none}
  .copy,.badge::before{display:none}
  details{display:block}
  details>summary{display:none}
  details>.det-body{display:block!important;background:#fff!important;color:#111!important}
  .table-wrap{overflow:visible}
  .section-head,.notes,.det-body,table.grid thead th{background:#fff!important;color:#111!important}
  .det-row b,.alert,.note-box,.layout-noscript{color:#111!important;background:#fff!important;border-color:#999!important}
  .field input,.field select,.field textarea{background:#fff!important;color:#111!important}
  .metric{background:#fff!important;border-color:#ccc!important}
  .metric-label,.metric-value{color:#111!important}
  table.grid td,table.kv td,table.kv th{border-color:#ddd!important;color:#111!important}
  .sec-icon,.count-pill{border-color:#ccc!important;background:#fff!important;color:#111!important}
  .badge{color:#111!important;background:#fff!important;border-color:#999!important}
  .rec,.overridden{color:#111!important;background:#fff!important;border-color:#999!important}
}
CSS;
}

/* ============================================================================
 *  RENDERER — HTML, CSS and presentation helpers
 * ==========================================================================*/

function naab_label($key, $fallback = null)
{
    if ($key === null || $key === '') {
        return '';
    }
    static $dict = null;
    if ($dict === null) {
        $dict = naab_dictionary();
    }
    if (isset($dict[$key]) && is_string($dict[$key])) {
        return $dict[$key];
    }
    return $fallback !== null ? (string) $fallback : (string) $key;
}

function naab_recommendation_text($rec)
{
    if (!$rec) {
        return null;
    }
    $parts = explode('|', $rec, 2);
    $key = $parts[0];
    $arg = isset($parts[1]) ? $parts[1] : '';
    $text = naab_label($key);
    if ($arg !== '') {
        $text = str_replace('{value}', $arg, $text);
    }
    return $text;
}

function naab_icon($name, $class = 'icon')
{
    static $icons = [];
    if ($icons === []) {
    $icons = [
        'grid' => '<rect x="3" y="3" width="7" height="7" rx="1.6"/><rect x="14" y="3" width="7" height="7" rx="1.6"/><rect x="3" y="14" width="7" height="7" rx="1.6"/><rect x="14" y="14" width="7" height="7" rx="1.6"/>',
        'cpu' => '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9.5" y="9.5" width="5" height="5" rx="1"/><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/>',
        'server' => '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
        'memory' => '<rect x="3" y="7" width="18" height="10" rx="2"/><path d="M7 10v4M11 10v4M15 10v4M5 17v2M9 17v2M15 17v2M19 17v2"/>',
        'disk' => '<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
        'network' => '<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="2" y="16" width="6" height="5" rx="1"/><rect x="16" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M12 12H5v4M12 12h7v4"/>',
        'globe' => '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 3.8 6 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-6-3.8-9S9.5 5.7 12 3z"/>',
        'code' => '<path d="M9 18l-6-6 6-6M15 6l6 6-6 6"/>',
        'layers' => '<path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 13l9 5 9-5"/>',
        'sliders' => '<path d="M4 6h8M18 6h2M4 12h3M13 12h7M4 18h10M20 18h0"/><circle cx="15" cy="6" r="2.2"/><circle cx="10" cy="12" r="2.2"/><circle cx="17" cy="18" r="2.2"/>',
        'package' => '<path d="M21 8l-9-5-9 5v8l9 5 9-5V8z"/><path d="M3 8l9 5 9-5M12 13v8"/>',
        'database' => '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
        'bolt' => '<path d="M13 2L4 14h7l-1 8 9-12h-7l1-8z"/>',
        'shield' => '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z"/><path d="M9 12l2 2 4-4"/>',
        'lock' => '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 018 0v3"/>',
        'clock' => '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
        'terminal' => '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M13 15h4"/>',
        'copy' => '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a1 1 0 01-1-1V4a1 1 0 011-1h10a1 1 0 011 1v1"/>',
        'search' => '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.6-3.6"/>',
        'refresh' => '<path d="M21 12a9 9 0 11-2.6-6.4M21 4v5h-5"/>',
        'download' => '<path d="M12 3v12M7 10l5 5 5-5M4 21h16"/>',
        'print' => '<path d="M6 9V3h12v6M6 18H4a1 1 0 01-1-1v-6a1 1 0 011-1h16a1 1 0 011 1v6a1 1 0 01-1 1h-2"/><rect x="6" y="14" width="12" height="7" rx="1"/>',
        'logout' => '<path d="M15 3h4a2 2 0 012 2v14a2 2 0 01-2 2h-4M10 17l5-5-5-5M15 12H3"/>',
        'chevron' => '<path d="M6 9l6 6 6-6"/>',
        'check' => '<path d="M20 6L9 17l-5-5"/>',
        'alert' => '<path d="M12 3l10 18H2L12 3z"/><path d="M12 9v5M12 17h.01"/>',
        'info' => '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
        'x' => '<path d="M18 6L6 18M6 6l12 12"/>',
        'filter' => '<path d="M3 5h18l-7 8v6l-4 2v-8L3 5z"/>',
        'key' => '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 3h4v4"/>',
        'puzzle' => '<path d="M4 4h7v7H4zM13 4h7v4h-4v4h-3zM13 10h7v10h-7zM4 13h7v7H4z"/>',
    ];
    }
    $body = isset($icons[$name]) ? $icons[$name] : $icons['info'];
    return '<svg class="' . naab_e($class) . '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">' . $body . '</svg>';
}

function naab_brand_path()
{
    return 'M718.00,831.00C810.85,827.02 872.65,811.82 918.19,781.77C927.91,775.36 933.45,770.69 944.51,759.58C961.06,742.95 969.66,731.28 978.45,713.50C990.79,688.56 995.98,666.11 995.99,637.68C996.00,610.56 991.01,587.94 980.07,565.50C961.38,527.19 927.23,498.67 881.21,482.94C874.45,480.63 869.06,478.33 869.22,477.83C869.39,477.33 874.14,474.93 879.77,472.50C932.52,449.78 965.19,410.58 973.13,360.50C974.88,349.46 974.62,327.59 972.59,315.50C966.24,277.56 943.17,242.90 910.00,221.45C872.07,196.93 834.19,185.25 775.00,179.83C759.69,178.43 643.81,177.85 642.49,179.17C641.92,179.75 627.76,232.08 605.46,316.00C598.26,343.10 595.80,352.34 583.44,398.62C577.70,420.14 573.00,438.03 573.00,438.37C573.00,438.72 540.61,439.00 501.03,439.00L429.05,439.00L427.38,435.75C426.46,433.96 420.22,422.82 413.51,411.00C406.80,399.18 380.91,353.50 355.97,309.50C331.03,265.50 305.63,220.72 299.53,210.00L288.42,190.50L227.46,190.24C159.67,189.95 155.62,190.24 143.21,196.29C139.46,198.12 133.70,202.27 129.57,206.13C118.04,216.90 113.75,226.71 109.01,253.10C107.29,262.67 98.06,314.60 88.50,368.50C46.24,606.61 40.55,638.66 33.94,675.67L26.94,714.84L28.45,722.08C31.03,734.48 37.29,745.95 46.64,755.42C57.32,766.24 68.89,773.06 91.69,781.97C120.62,793.27 137.05,806.84 141.40,823.03C142.21,826.04 142.90,827.91 142.93,827.19C142.97,826.47 150.00,786.42 158.55,738.19C178.26,627.08 177.86,629.32 185.05,586.50C188.38,566.70 191.33,549.71 191.62,548.75C192.10,547.10 196.52,547.00 266.02,547.00L339.90,547.00L343.33,553.25C349.77,565.01 383.75,626.47 408.71,671.50C422.42,696.25 444.85,736.75 458.55,761.50C478.54,797.61 484.46,807.51 488.52,811.60C498.17,821.34 511.28,827.98 527.50,831.35C531.70,832.22 696.57,831.92 718.00,831.00ZM665.50,722.51C646.19,720.95 623.00,715.29 623.00,712.12C623.00,711.67 623.41,709.99 623.90,708.40C624.40,706.80 625.57,702.12 626.49,698.00C628.12,690.76 630.50,680.67 636.95,653.75C644.19,623.51 646.33,614.61 649.99,599.50C652.12,590.70 654.81,579.45 655.96,574.50C657.12,569.55 659.40,560.23 661.03,553.78C662.66,547.33 664.00,541.82 664.00,541.53C664.00,541.24 678.29,541.00 695.75,541.01C748.01,541.03 771.59,544.80 796.60,557.13C815.54,566.47 828.24,578.83 836.05,595.50C841.53,607.18 843.45,616.92 843.36,632.50C843.06,684.95 807.79,716.48 742.14,722.98C728.62,724.31 684.56,724.05 665.50,722.51ZM520.88,629.87C520.06,628.57 515.22,617.72 510.14,605.76C505.06,593.81 497.32,576.14 492.95,566.51C488.58,556.88 485.00,548.55 485.00,548.00C485.00,547.36 495.32,547.00 514.00,547.00C540.85,547.00 543.00,547.13 543.00,548.73C543.00,549.69 539.80,562.40 535.88,576.98C531.97,591.57 527.33,609.97 525.57,617.87C522.54,631.55 522.32,632.13 520.88,629.87ZM208.86,438.52C208.60,438.26 210.07,426.22 212.13,411.77C214.19,397.32 217.49,373.80 219.46,359.50C221.43,345.20 223.49,330.57 224.04,327.00C224.59,323.43 225.41,317.80 225.86,314.50L226.69,308.50L232.39,320.35C235.52,326.87 243.41,344.65 249.92,359.85C262.12,388.34 271.06,408.46 279.91,427.35C282.71,433.32 285.00,438.39 285.00,438.60C285.00,439.17 209.43,439.09 208.86,438.52ZM687.00,436.24C687.00,435.66 690.63,421.76 695.06,405.34C699.49,388.93 708.08,357.05 714.15,334.50C720.22,311.95 725.76,291.48 726.46,289.00L727.73,284.50L740.12,284.64C754.61,284.80 768.99,287.45 782.15,292.40C794.51,297.04 801.39,301.39 810.15,310.11C818.53,318.46 823.43,327.09 826.56,339.00C828.92,347.96 828.92,367.24 826.57,375.98C818.28,406.78 791.76,426.39 748.00,434.10C734.62,436.46 687.00,438.13 687.00,436.24Z';
}

function naab_logo_svg($idSuffix = 'brand')
{
    $gradId = 'naab-grad-' . preg_replace('/[^a-z0-9_-]/i', '', (string) $idSuffix);
    return '<svg class="naab-logo" viewBox="18 170 988 672" xmlns="http://www.w3.org/2000/svg" aria-hidden="true" focusable="false">'
        . '<defs><linearGradient id="' . $gradId . '" x1="0%" y1="0%" x2="100%" y2="100%">'
        . '<stop offset="0%" stop-color="#92b4ff"/>'
        . '<stop offset="55%" stop-color="#648ff0"/>'
        . '<stop offset="100%" stop-color="#46b8c5"/>'
        . '</linearGradient></defs>'
        . '<path fill="url(#' . $gradId . ')" fill-rule="evenodd" d="' . naab_brand_path() . '"/>'
        . '</svg>';
}

function naab_favicon_data_uri()
{
    static $uri = null;
    if ($uri === null) {
        $svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">'
            . '<defs><linearGradient id="g" x1="0%" y1="0%" x2="100%" y2="100%">'
            . '<stop offset="0%" stop-color="#92b4ff"/>'
            . '<stop offset="55%" stop-color="#648ff0"/>'
            . '<stop offset="100%" stop-color="#46b8c5"/>'
            . '</linearGradient></defs>'
            . '<rect width="1024" height="1024" rx="220" fill="#10141c"/>'
            . '<rect x="24" y="24" width="976" height="976" rx="196" fill="#151b26" stroke="#303b4a" stroke-width="24"/>'
            . '<g transform="translate(512 512) scale(0.76) translate(-512 -506)">'
            . '<path fill="url(#g)" fill-rule="evenodd" d="' . naab_brand_path() . '"/>'
            . '</g></svg>';
        $uri = 'data:image/svg+xml,' . rawurlencode($svg);
    }
    return $uri;
}

function naab_csrf_field($csrf)
{
    return '<input type="hidden" name="csrf" value="' . naab_e($csrf) . '">';
}

function naab_hidden_fields($csrf, $action)
{
    return '<input type="hidden" name="action" value="' . naab_e($action) . '">' . naab_csrf_field($csrf);
}

/**
 * Show/hide toggle for one password field. The accessible name is unique
 * per field ("Show: Create password") and changes with state, so no
 * aria-pressed is used (name-change and pressed state would be redundant).
 * data-aria-show/hide carry the full names for the JS toggle update; the
 * visible text stays the short Show/Hide.
 */
function naab_pw_toggle($fieldId, $fieldLabelKey)
{
    $fieldLabel = naab_label($fieldLabelKey);
    $showName = naab_label('ui.show_password') . ': ' . $fieldLabel;
    $hideName = naab_label('ui.hide_password') . ': ' . $fieldLabel;
    return '<button type="button" class="pw-toggle" aria-controls="' . naab_e($fieldId) . '"'
        . ' aria-label="' . naab_e($showName) . '"'
        . ' data-toggle-password="' . naab_e($fieldId) . '"'
        . ' data-label-show="' . naab_e(naab_label('ui.show_password')) . '"'
        . ' data-label-hide="' . naab_e(naab_label('ui.hide_password')) . '"'
        . ' data-aria-show="' . naab_e($showName) . '"'
        . ' data-aria-hide="' . naab_e($hideName) . '">'
        . naab_e(naab_label('ui.show_password')) . '</button>';
}

/** Strength meter markup: a real meter for AT, updated by JS. */
function naab_strength_meter($fieldId)
{
    return '<div class="strength" id="strength-' . naab_e($fieldId) . '" role="meter"'
        . ' aria-label="' . naab_e(naab_label('ui.password_strength')) . '"'
        . ' aria-valuemin="0" aria-valuemax="4" aria-valuenow="0"'
        . ' data-strength-for="' . naab_e($fieldId) . '"'
        . ' data-label-weak="' . naab_e(naab_label('setup.strength_weak')) . '"'
        . ' data-label-fair="' . naab_e(naab_label('setup.strength_fair')) . '"'
        . ' data-label-good="' . naab_e(naab_label('setup.strength_good')) . '"'
        . ' data-label-strong="' . naab_e(naab_label('setup.strength_strong')) . '">'
        . '<span class="strength-track"><i></i></span><span class="strength-text" aria-live="polite"></span></div>';
}

function naab_badge($status)
{
    $map = [
        NStatus::GOOD => 'good', NStatus::WARNING => 'warning', NStatus::CRITICAL => 'critical',
        NStatus::INFO => 'info', NStatus::UNKNOWN => 'unknown',
    ];
    $cls = isset($map[$status]) ? $map[$status] : 'unknown';
    return '<span class="badge ' . $cls . '">' . naab_e(naab_label('status.' . $cls)) . '</span>';
}

function naab_item_search_text(array $item)
{
    $bits = [naab_label($item['label']), (string) $item['value']];
    if ($item['desc']) {
        $bits[] = naab_label($item['desc']);
    }
    if ($item['source']) {
        $bits[] = $item['source'];
    }
    if ($item['rec']) {
        $bits[] = naab_recommendation_text($item['rec']);
    }
    foreach ($item['details'] as $detail) {
        $bits[] = naab_label($detail['label']) . ' ' . $detail['value'];
    }
    return naab_e(naab_lower(implode(' ', $bits)));
}

function naab_render_item_extras(array $item, $print = false)
{
    $html = '';
    if (!empty($item['rec'])) {
        $text = naab_recommendation_text($item['rec']);
        if ($text) {
            $html .= '<div class="rec">' . naab_icon('alert') . '<span>' . naab_e($text) . '</span></div>';
        }
    }
    if (!empty($item['details'])) {
        $html .= '<details class="det"' . ($print ? ' open' : '') . '><summary>' . naab_icon('chevron') . naab_e(naab_label('ui.details')) . '</summary><div class="det-body">';
        foreach ($item['details'] as $detail) {
            $html .= '<div class="det-row"><b>' . naab_e(naab_label($detail['label'])) . '</b><span>' . naab_e($detail['value']) . '</span></div>';
        }
        $html .= '</div></details>';
    }
    return $html;
}

function naab_render_item_row(array $item, $print = false)
{
    $status = $item['status'];
    $html = '<tr class="row" data-status="' . naab_e($status) . '" data-search="' . naab_item_search_text($item) . '">';
    $html .= '<th scope="row">' . naab_e(naab_label($item['label']));
    if (!empty($item['desc'])) {
        $html .= '<span class="k-desc">' . naab_e(naab_label($item['desc'])) . '</span>';
    }
    $html .= '</th>';

    $html .= '<td><div class="vline">';
    if ($item['value'] === null || $item['value'] === '') {
        $html .= '<span class="val v-null">— ' . naab_e(naab_label('ui.unknown')) . '</span>';
    } else {
        $html .= '<span class="val">' . naab_e($item['value']) . '</span>';
        if (!$print) {
            $html .= '<button type="button" class="copy js-copy js-only" data-copy="' . naab_e($item['value']) . '" data-fail="' . naab_e(naab_label('ui.copy_failed')) . '" data-copied="' . naab_e(naab_label('ui.copied')) . '" aria-label="' . naab_e(naab_label('ui.copy')) . ': ' . naab_e(naab_label($item['label'])) . '" title="' . naab_e(naab_label('ui.copy')) . '">' . naab_icon('copy') . '</button>';
        }
    }
    $html .= '</div>';

    if ($item['progress'] !== null) {
        $pct = (float) $item['progress'];
        $html .= '<div class="progress-line"><progress value="' . naab_e((string) $pct) . '" max="100" aria-label="' . naab_e(naab_label($item['label'])) . '"></progress><span class="pct">' . naab_e((string) $pct) . '%</span></div>';
    }

    if (!empty($item['source'])) {
        $html .= '<span class="meta-line">' . naab_e(naab_label('ui.source')) . ': ' . naab_e($item['source']) . '</span>';
    }
    $html .= naab_render_item_extras($item, $print);
    $html .= '</td>';
    $html .= '<td>' . naab_badge($status) . '</td>';
    $html .= '</tr>';
    return $html;
}

function naab_render_group(array $group, $print = false)
{
    $html = '<div class="group" data-group>';
    $html .= '<h3>' . naab_e(naab_label($group['label'])) . '</h3>';
    if (!empty($group['note'])) {
        $html .= '<div class="group-note">' . naab_icon('info') . '<span>' . naab_e(naab_label($group['note'])) . '</span></div>';
    }

    if (!empty($group['columns'])) {
        $html .= '<div class="table-wrap" tabindex="0" role="region" aria-label="' . naab_e(naab_label($group['label'])) . '">';
        $html .= '<table class="grid"><thead><tr>';
        foreach ($group['columns'] as $col) {
            $html .= '<th scope="col">' . naab_e(naab_label($col)) . '</th>';
        }
        $html .= '<th scope="col">' . naab_e(naab_label('ui.status')) . '</th>';
        $html .= '</tr></thead><tbody>';
        foreach ($group['items'] as $item) {
            $rowCells = isset($item['cells']) && is_array($item['cells']) ? $item['cells'] : [];
            $searchParts = [isset($item['search']) ? $item['search'] : '', implode(' ', $rowCells)];
            if (!empty($item['desc'])) {
                $searchParts[] = naab_label($item['desc']);
            }
            if (!empty($item['rec'])) {
                $searchParts[] = naab_recommendation_text($item['rec']);
            }
            if (!empty($item['details']) && is_array($item['details'])) {
                foreach ($item['details'] as $detail) {
                    $searchParts[] = naab_label($detail['label']) . ' ' . $detail['value'];
                }
            }
            $searchBase = implode(' ', $searchParts);
            $html .= '<tr class="row" data-status="' . naab_e($item['status']) . '" data-search="' . naab_e(naab_lower($searchBase)) . '">';
            $isIni = (isset($group['type']) && $group['type'] === 'ini');
            foreach ($rowCells as $i => $cell) {
                $html .= '<td>';
                if ($isIni && $i === 0) {
                    $html .= '<span class="ini-name">' . naab_e($cell) . '</span>';
                    if (!empty($item['overridden'])) {
                        $html .= '<span class="overridden" title="' . naab_e(naab_label('ini.overridden')) . '">' . naab_e(naab_label('ini.overridden')) . '</span>';
                    }
                    if (!empty($item['desc'])) {
                        $html .= '<span class="ini-desc">' . naab_e(naab_label($item['desc'])) . '</span>';
                    }
                } else {
                    $html .= naab_e($cell);
                }
                if ($i === 0) {
                    $html .= naab_render_item_extras($item, $print);
                }
                $html .= '</td>';
            }
            $html .= '<td>' . naab_badge($item['status']) . '</td>';
            $html .= '</tr>';
        }
        $html .= '</tbody></table></div>';
    } elseif (!empty($group['items'])) {
        $html .= '<table class="kv"><thead><tr><th scope="col">' . naab_e(naab_label('ui.item')) . '</th><th scope="col">' . naab_e(naab_label('ui.value')) . '</th><th scope="col">' . naab_e(naab_label('ui.status')) . '</th></tr></thead><tbody>';
        foreach ($group['items'] as $item) {
            $html .= naab_render_item_row($item, $print);
        }
        $html .= '</tbody></table>';
    } else {
        $html .= '<p class="empty">' . naab_e(naab_label('ui.not_available')) . '</p>';
    }

    $html .= '</div>';
    return $html;
}

function naab_section_counts(array $section)
{
    $counts = ['good' => 0, 'warning' => 0, 'critical' => 0, 'unknown' => 0, 'info' => 0, 'total' => 0];
    foreach ($section['groups'] as $group) {
        if (empty($group['items'])) {
            continue;
        }
        foreach ($group['items'] as $entry) {
            if (array_key_exists('counted', $entry) && !$entry['counted']) {
                continue;
            }
            $s = isset($entry['status']) ? $entry['status'] : NStatus::UNKNOWN;
            if (!isset($counts[$s])) {
                $s = NStatus::UNKNOWN;
            }
            $counts[$s]++;
            $counts['total']++;
        }
    }
    return $counts;
}

function naab_nav_dot(array $counts)
{
    if ($counts['critical'] > 0) {
        return 'critical';
    }
    if ($counts['warning'] > 0) {
        return 'warning';
    }
    if ($counts['good'] > 0) {
        return 'good';
    }
    return '';
}

function naab_render_section(array $section, $print = false)
{
    $counts = naab_section_counts($section);
    $secId = naab_e($section['id']);
    $isDefaultOpen = $print || $section['id'] === 'overview';
    $cls = 'section' . ($isDefaultOpen ? '' : ' is-collapsed');
    $html = '<section class="' . $cls . '" id="sec-' . $secId . '" aria-labelledby="h-' . $secId . '">';

    $metaHtml = '<span class="head-meta">';
    if ($counts['critical'] > 0) {
        $metaHtml .= '<span class="count-pill critical">' . $counts['critical'] . ' ' . naab_e(naab_label('ui.critical')) . '</span>';
    }
    if ($counts['warning'] > 0) {
        $metaHtml .= '<span class="count-pill warning">' . $counts['warning'] . ' ' . naab_e(naab_label('ui.warning')) . '</span>';
    }
    $metaHtml .= '<span class="count-pill">' . $counts['total'] . '</span>';
    $metaHtml .= '</span>';

    if ($print) {
        $html .= '<div class="section-head section-head-static"><span class="sec-icon">' . naab_icon($section['icon']) . '</span>';
        $html .= '<h2 id="h-' . $secId . '" class="sec-title">' . naab_e(naab_label($section['label'])) . '</h2>';
        $html .= $metaHtml . '</div>';
    } else {
        // No-JS: a plain heading, nothing dead-focusable. The dashboard
        // script upgrades this span into the toggle <button> (with
        // aria-expanded/aria-controls) when it runs.
        $html .= '<div class="section-head"><h2 id="h-' . $secId . '" class="sec-heading">';
        $html .= '<span class="section-toggle section-toggle-static" data-section-toggle>';
        $html .= '<span class="sec-icon">' . naab_icon($section['icon']) . '</span>';
        $html .= '<span class="sec-title">' . naab_e(naab_label($section['label'])) . '</span>';
        $html .= $metaHtml;
        $html .= '<span class="sec-chevron" aria-hidden="true">' . naab_icon('chevron') . '</span>';
        $html .= '</span></h2></div>';
    }

    $html .= '<div class="section-body" id="sec-body-' . $secId . '">';

    if (!empty($section['metrics'])) {
        $html .= '<div class="metric-grid">';
        foreach ($section['metrics'] as $metric) {
            $status = isset($metric['status']) ? $metric['status'] : NStatus::INFO;
            $html .= '<div class="metric" data-status="' . naab_e($status) . '">';
            $html .= '<span class="metric-label">' . naab_e(naab_label($metric['label'])) . '</span>';
            $html .= '<span class="metric-value' . ($metric['value'] === null || $metric['value'] === '' ? ' v-null' : '') . '">' . naab_e($metric['value'] !== null && $metric['value'] !== '' ? $metric['value'] : '— ' . naab_label('ui.unknown')) . '</span>';
            if ($metric['progress'] !== null) {
                $html .= '<span class="metric-progress"><progress value="' . naab_e((string) (float) $metric['progress']) . '" max="100" aria-label="' . naab_e(naab_label($metric['label'])) . '"></progress><span class="pct">' . naab_e((string) $metric['progress']) . '%</span></span>';
            }
            $html .= '</div>';
        }
        $html .= '</div>';
    }

    foreach ($section['groups'] as $group) {
        $html .= naab_render_group($group, $print);
    }

    if (!empty($section['notes'])) {
        $html .= '<div class="notes">' . naab_icon('info') . '<div>';
        foreach ($section['notes'] as $note) {
            $html .= '<p>' . naab_e(naab_label($note)) . '</p>';
        }
        $html .= '</div></div>';
    }

    $html .= '</div></section>';
    return $html;
}

function naab_render_document_head($title, $nonce, $extraClass = '', $withJsFlag = true)
{
    $html = '<!doctype html><html lang="en" dir="ltr"><head>';
    $html .= '<meta charset="utf-8">';
    $html .= '<meta name="viewport" content="width=device-width, initial-scale=1">';
    $html .= '<meta name="robots" content="noindex,nofollow,noarchive">';
    $html .= '<meta name="color-scheme" content="dark">';
    $html .= '<meta name="theme-color" content="#10141c">';
    $html .= '<meta name="application-name" content="NaaB SysCheck">';
    $html .= '<meta name="author" content="NaaB Tech">';
    $html .= '<link rel="icon" type="image/svg+xml" href="' . naab_e(naab_favicon_data_uri()) . '">';
    $html .= '<title>' . naab_e($title) . '</title>';
    $html .= '<style nonce="' . naab_e($nonce) . '">' . naab_css() . '</style>';
    if ($withJsFlag) {
        $html .= '<script nonce="' . naab_e($nonce) . '">document.documentElement.classList.add(\'has-js\');</script>';
    }
    $html .= '</head><body class="' . naab_e($extraClass) . '">';
    return $html;
}

function naab_render_footer_brand()
{
    return naab_e(naab_label('ui.footer'))
        . ' · <a href="https://naabtech.ir" target="_blank" rel="noopener noreferrer">NaaB Tech</a>'
        . ' · <a href="https://github.com/NaaBTech/naab-syscheck" target="_blank" rel="noopener noreferrer">GitHub</a>';
}

function naab_render_actions($csrf)
{
    $self = naab_self_url();
    $html = '<div class="top-actions">';

    $html .= '<a class="btn" href="' . naab_e($self . '?view=settings') . '" title="' . naab_e(naab_label('ui.settings')) . '" aria-label="' . naab_e(naab_label('ui.settings')) . '">' . naab_icon('sliders') . '<span class="lbl">' . naab_e(naab_label('ui.settings')) . '</span></a>';

    $html .= '<form class="inline" method="post" action="' . naab_e($self . '?action=refresh') . '">' . naab_hidden_fields($csrf, 'refresh');
    $html .= '<button class="btn" type="submit" title="' . naab_e(naab_label('ui.refresh')) . '" aria-label="' . naab_e(naab_label('ui.refresh')) . '">' . naab_icon('refresh') . '<span class="lbl">' . naab_e(naab_label('ui.refresh')) . '</span></button></form>';

    $html .= '<button class="btn js-only" type="button" id="copy-report" data-copied="' . naab_e(naab_label('ui.copied')) . '" data-failed="' . naab_e(naab_label('ui.copy_failed')) . '" title="' . naab_e(naab_label('ui.copy_report')) . '" aria-label="' . naab_e(naab_label('ui.copy_report')) . '">' . naab_icon('copy') . '<span class="lbl">' . naab_e(naab_label('ui.copy_report')) . '</span></button>';

    $html .= '<form class="inline" method="post" action="' . naab_e($self . '?action=export') . '">' . naab_hidden_fields($csrf, 'export');
    $html .= '<button class="btn" type="submit" title="' . naab_e(naab_label('ui.export_json')) . '" aria-label="' . naab_e(naab_label('ui.export_json')) . '">' . naab_icon('download') . '<span class="lbl">' . naab_e(naab_label('ui.export_json')) . '</span></button></form>';

    $html .= '<form class="inline" method="post" action="' . naab_e($self . '?action=export_shareable') . '">' . naab_hidden_fields($csrf, 'export_shareable');
    $html .= '<button class="btn" type="submit" title="' . naab_e(naab_label('ui.export_shareable')) . '" aria-label="' . naab_e(naab_label('ui.export_shareable')) . '">' . naab_icon('download') . '<span class="lbl">' . naab_e(naab_label('ui.export_shareable')) . '</span></button></form>';

    $html .= '<a class="btn" href="' . naab_e($self . '?action=print') . '" target="_blank" rel="noopener noreferrer" title="' . naab_e(naab_label('ui.print')) . '" aria-label="' . naab_e(naab_label('ui.print')) . '">' . naab_icon('print') . '<span class="lbl">' . naab_e(naab_label('ui.print')) . '</span></a>';

    $html .= '<form class="inline" method="post" action="' . naab_e($self . '?action=logout') . '" data-confirm="' . naab_e(naab_label('ui.logout_confirm')) . '">' . naab_hidden_fields($csrf, 'logout');
    $html .= '<button class="btn btn-quiet" type="submit" title="' . naab_e(naab_label('ui.logout')) . '" aria-label="' . naab_e(naab_label('ui.logout')) . '">' . naab_icon('logout') . '<span class="lbl">' . naab_e(naab_label('ui.logout')) . '</span></button></form>';
    $html .= '</div>';
    return $html;
}

function naab_render_dashboard(array $report, $csrf, $nonce, $print = false)
{
    $summary = $report['summary'];
    $env = $report['environment'];

    $html = naab_render_document_head('NaaB SysCheck — ' . naab_label($print ? 'ui.report' : 'ui.dashboard'), $nonce, $print ? 'print-view' : '', !$print);

    if (!$print) {
        $html .= '<a class="skip" href="#main">' . naab_e(naab_label('ui.skip')) . '</a>';
        $html .= '<header class="topbar"><div class="topbar-in">';
        $html .= '<div class="brand"><span class="brand-mark">' . naab_logo_svg('topbar') . '</span><div><div class="brand-name">' . naab_e(naab_label('app.name')) . '</div><div class="brand-sub">' . naab_e(naab_label('app.tagline')) . '</div></div></div>';
        $html .= naab_render_actions($csrf);
        $html .= '</div></header>';
    } else {
        $html .= '<div class="shell print-shell">';
        $html .= '<div class="print-head"><h1>' . naab_e(naab_label('app.name')) . '</h1><p>' . naab_e(naab_label('app.tagline')) . ' · v' . naab_e($report['app_version']) . ' · ' . naab_e(naab_label('ui.generated_at')) . ' ' . naab_e(date('Y-m-d H:i:s T', $report['generated_at'])) . '</p></div>';
    }

    if (!$print) {
        $html .= '<div class="shell">';
        $html .= '<aside class="sidebar" aria-label="' . naab_e(naab_label('ui.nav')) . '">';
        $html .= '<div class="side-title">' . naab_e(naab_label('ui.nav')) . '</div><nav class="nav">';
        foreach ($report['sections'] as $section) {
            $counts = naab_section_counts($section);
            $dot = naab_nav_dot($counts);
            $html .= '<a href="#sec-' . naab_e($section['id']) . '">' . naab_icon($section['icon']) . '<span>' . naab_e(naab_label($section['label'])) . '</span>';
            if ($dot !== '') {
                $html .= '<span class="nav-dot ' . $dot . '" aria-hidden="true"></span>';
                $srParts = [];
                if ($counts['critical'] > 0) {
                    $srParts[] = $counts['critical'] . ' ' . naab_label('ui.critical');
                }
                if ($counts['warning'] > 0) {
                    $srParts[] = $counts['warning'] . ' ' . naab_label('ui.warning');
                }
                $html .= '<span class="sr-only"> (' . naab_e(implode(', ', $srParts)) . ')</span>';
            }
            $html .= '</a>';
        }
        $html .= '<div class="nav-sep"></div>';
        $html .= '<a href="' . naab_e(naab_self_url() . '?view=settings') . '">' . naab_icon('sliders') . '<span>' . naab_e(naab_label('ui.settings')) . '</span></a>';
        $html .= '</nav>';
        $html .= '<div class="side-foot"><span>' . naab_e(naab_label('ui.generated_at')) . '</span><span>' . naab_e(date('Y-m-d H:i:s T', $report['generated_at'])) . '</span><span>v' . naab_e($report['app_version']) . '</span></div>';
        $html .= '</aside>';
    }

    $html .= '<main class="main" id="main" tabindex="-1">';

    if (!$print && NaabStore::isTemporary()) {
        $html .= '<div class="alert error" role="alert">' . naab_icon('alert') . '<span>' . naab_e(naab_label('ui.tmp_storage_banner')) . '</span></div>';
    }

    $html .= '<div class="hero">';
    // The server print view already has its own <h1> in .print-head; the
    // hero title must not become a second top-level heading there.
    $heroTag = $print ? 'span' : 'h1';
    $heroClassAttr = $print ? ' class="hero-h1"' : '';
    $html .= '<' . $heroTag . $heroClassAttr . '>' . naab_icon('grid') . naab_e(naab_label('ui.dashboard')) . '</' . $heroTag . '>';
    $html .= '<div class="hero-meta">';
    $html .= '<span>' . naab_icon('server') . naab_e($env['hostname'] !== null ? $env['hostname'] : naab_label('ui.unknown')) . '</span>';
    $html .= '<span>' . naab_icon('clock') . naab_e($report['generated_iso']) . '</span>';
    $html .= '<span>' . naab_icon('code') . 'PHP ' . naab_e(defined('PHP_VERSION') ? PHP_VERSION : '') . '</span>';
    $envContainerLabel = $env['container'] !== null
        ? naab_label('env.' . $env['container'], $env['container'])
        : naab_label('env.none_detected');
    $html .= '<span>' . naab_icon('layers') . naab_e(naab_label('ui.environment')) . ': ' . naab_e($envContainerLabel) . '</span>';
    $html .= '</div>';
    $html .= '<div class="hero-note">' . naab_e(naab_label('ui.snapshot_note')) . '</div>';
    $html .= '<div class="stats">';
    $statDefs = [
        ['good', 'ui.good_checks'],
        ['warning', 'ui.warning_checks'],
        ['critical', 'ui.critical_checks'],
        ['unknown', 'ui.unknown_checks'],
        ['total', 'ui.total_checks'],
    ];
    foreach ($statDefs as $def) {
        $count = isset($summary[$def[0]]) ? $summary[$def[0]] : 0;
        $html .= '<div class="stat ' . ($def[0] === 'total' ? '' : $def[0]) . '"><b>' . naab_e((string) $count) . '</b><span><i></i>' . naab_e(naab_label($def[1])) . '</span></div>';
    }
    $html .= '</div>';
    $uniqueChecks = isset($summary['unique_checks']) ? (int) $summary['unique_checks'] : (int) $summary['total'];
    $uniqueFindings = isset($summary['unique_findings']) ? (int) $summary['unique_findings'] : 0;
    $html .= '<div class="hero-note">' . naab_e(naab_label('ui.count_scope')) . ' <b>' . naab_e((string) $uniqueChecks) . '</b> ' . naab_e(naab_label('ui.unique_checks')) . ' · <b>' . naab_e((string) $uniqueFindings) . '</b> ' . naab_e(naab_label('ui.actionable_findings')) . '</div>';
    $html .= '</div>';

    if (!$print) {
        $html .= '<div class="toolbar">';
        $html .= '<label class="search js-only">' . naab_icon('search') . '<span class="sr-only">' . naab_e(naab_label('ui.search')) . '</span><input id="diagnostic-search" type="search" autocomplete="off" placeholder="' . naab_e(naab_label('ui.search_placeholder')) . '" aria-keyshortcuts="/"></label>';
        $html .= '<label class="toggle js-only"><input type="checkbox" id="issues-only">' . naab_e(naab_label('ui.issues_only')) . '</label>';
        $html .= '<button type="button" class="btn" id="toggle-sections" data-label-expand="' . naab_e(naab_label('ui.expand_sections')) . '" data-label-collapse="' . naab_e(naab_label('ui.collapse_sections')) . '">' . naab_icon('layers') . '<span>' . naab_e(naab_label('ui.expand_sections')) . '</span></button>';
        $html .= '<button type="button" class="btn" id="expand-all" data-label-expand="' . naab_e(naab_label('ui.expand_all')) . '" data-label-collapse="' . naab_e(naab_label('ui.collapse_all')) . '">' . naab_icon('chevron') . '<span>' . naab_e(naab_label('ui.expand_all')) . '</span></button>';
        $html .= '<span class="result-count" id="result-count" aria-live="polite" data-results-label="' . naab_e(naab_label('ui.results')) . '"></span>';
        $html .= '<span class="sr-only" id="copy-feedback" role="status" aria-live="polite"></span>';
        $html .= '</div>';
        $html .= '<div id="no-results" class="empty" hidden>' . naab_e(naab_label('ui.no_results')) . '</div>';
    }

    foreach ($report['sections'] as $section) {
        $html .= naab_render_section($section, $print);
    }

    if (!empty($report['collector_errors'])) {
        $html .= '<section class="section" id="sec-collector_errors" aria-labelledby="h-collector_errors"><div class="group"><h2 id="h-collector_errors">' . naab_e(naab_label('ui.collector_errors')) . '</h2><p class="empty">' . naab_e(naab_label('note.collector_errors')) . '</p></div></section>';
    }

    $html .= '</main>';

    if (!$print) {
        $html .= '</div>';
        $html .= '<footer class="page-foot"><span>' . naab_render_footer_brand() . '</span><span>' . naab_e(naab_label('ui.snapshot')) . ' · v' . naab_e($report['app_version']) . '</span></footer>';
    } else {
        $html .= '</div>';
    }

    if (!$print) {
        $html .= '<script nonce="' . naab_e($nonce) . '">' . naab_js() . '</script>';
    }
    $html .= '</body></html>';
    return $html;
}

/* ---------------------------------------------------------------------------
 * Authentication / setup / error pages
 * -------------------------------------------------------------------------*/

function naab_render_auth_layout($title, $nonce, $contentHtml)
{
    $html = naab_render_document_head($title, $nonce, 'auth-body', true);
    $html .= '<a class="skip" href="#main">' . naab_e(naab_label('ui.skip')) . '</a>';
    $html .= '<main class="auth-wrap" id="main" tabindex="-1">';
    $html .= '<div class="auth-card">';
    $html .= '<div class="auth-brand"><span class="brand-mark">' . naab_logo_svg('auth') . '</span><div><h1>' . naab_e(naab_label('app.name')) . '</h1><p>' . naab_e(naab_label('app.tagline')) . '</p></div></div>';
    $html .= $contentHtml;
    $html .= '</div>';
    $html .= '<p class="auth-foot">' . naab_render_footer_brand() . '</p>';
    $html .= '</main>';
    $html .= '<script nonce="' . naab_e($nonce) . '">' . naab_auth_js() . '</script>';
    $html .= '</body></html>';
    return $html;
}

function naab_http_warning_html()
{
    if (naab_is_https()) {
        return '';
    }
    // Suppress only for a genuinely local client: the resolved client IP
    // (trusted-proxy aware) is loopback AND no forwarding headers are
    // present. REMOTE_ADDR loopback alone is also true behind a local
    // reverse proxy serving remote users over plain HTTP, and a
    // SERVER_NAME of "localhost" proves nothing about the client.
    $forwarded = false;
    foreach (['HTTP_X_FORWARDED_FOR', 'HTTP_X_FORWARDED_PROTO', 'HTTP_X_FORWARDED_SSL', 'HTTP_FORWARDED', 'HTTP_X_REAL_IP'] as $header) {
        if (!empty($_SERVER[$header])) {
            $forwarded = true;
            break;
        }
    }
    if (!$forwarded && naab_ip_in_list(naab_client_ip(), ['127.0.0.0/8', '::1'])) {
        return '';
    }
    return '<div class="alert error" role="alert">' . naab_icon('alert') . '<span>' . naab_e(naab_label('ui.http_warning')) . '</span></div>';
}

function naab_render_login($csrf, $nonce, $errorKey = null, $lockedSeconds = 0)
{
    $content = naab_http_warning_html();
    $hasLoginError = $lockedSeconds > 0 || $errorKey !== null;
    if ($lockedSeconds > 0) {
        $content .= '<div class="alert error" id="login-error" role="alert" tabindex="-1" data-focus>' . naab_icon('lock') . '<span>' . naab_e(naab_label('ui.login_locked')) . ' ' . (int) $lockedSeconds . ' ' . naab_e(naab_label('ui.login_locked_wait')) . '</span></div>';
    } elseif ($errorKey !== null) {
        $content .= '<div class="alert error" id="login-error" role="alert" tabindex="-1" data-focus>' . naab_icon('alert') . '<span>' . naab_e(naab_label($errorKey)) . '</span></div>';
    }
    $content .= '<h2>' . naab_e(naab_label('ui.login')) . '</h2><p class="auth-sub">' . naab_e(naab_label('ui.login_hint')) . '</p>';
    $content .= '<form method="post" action="' . naab_e(naab_self_url() . '?action=login') . '" autocomplete="off">';
    $content .= naab_hidden_fields($csrf, 'login');
    $content .= '<div class="field"><label for="pw">' . naab_e(naab_label('ui.password')) . '</label>';
    // On error the alert (role=alert) must not be skipped: no autofocus,
    // and the field is programmatically associated with the message.
    $pwAttrs = $hasLoginError ? ' aria-invalid="true" aria-describedby="login-error"' : ' autofocus';
    $content .= '<div class="pw-wrap"><input id="pw" name="password" type="password" required' . $pwAttrs . ' maxlength="1024" autocomplete="current-password" spellcheck="false">';
    $content .= naab_pw_toggle('pw', 'ui.password') . '</div></div>';
    $content .= '<button class="btn btn-primary auth-btn" type="submit">' . naab_icon('lock') . naab_e(naab_label('ui.sign_in')) . '</button>';
    $content .= '</form>';
    $content .= '<details class="recovery"><summary>' . naab_e(naab_label('login.recovery_title')) . '</summary>';
    $content .= '<p>' . naab_e(naab_label('login.recovery_body')) . '</p><ol>';
    $content .= '<li>' . naab_e(naab_label('login.recovery_step_1')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('login.recovery_step_2')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('login.recovery_step_3')) . '</li>';
    $content .= '</ol><p>' . naab_e(naab_label('login.recovery_note')) . '</p></details>';
    return naab_render_auth_layout(naab_label('ui.login'), $nonce, $content);
}

function naab_render_setup($csrf, $nonce, $errorKey = null)
{
    $content = naab_http_warning_html();
    if ($errorKey !== null) {
        $content .= '<div class="alert error" role="alert" tabindex="-1" data-focus>' . naab_icon('alert') . '<span>' . naab_e(naab_label($errorKey)) . '</span></div>';
    }
    $content .= '<h2>' . naab_e(naab_label('setup.welcome')) . '</h2>';
    $content .= '<p class="auth-sub">' . naab_e(naab_label('setup.intro')) . '</p>';
    $content .= '<form method="post" action="' . naab_e(naab_self_url() . '?action=setup') . '" autocomplete="off">';
    $content .= naab_hidden_fields($csrf, 'setup');
    $content .= '<div class="field"><label for="setup-pw">' . naab_e(naab_label('setup.create_password')) . '</label>';
    // Autofocus only with no error, consistent with login: an error alert
    // (focused via data-focus) must not be skipped.
    $setupPwAttrs = $errorKey === null ? ' autofocus' : '';
    $content .= '<div class="pw-wrap"><input id="setup-pw" name="password" type="password" required' . $setupPwAttrs . ' minlength="12" maxlength="1024" autocomplete="new-password" spellcheck="false" aria-describedby="setup-pw-hint strength-setup-pw">';
    $content .= naab_pw_toggle('setup-pw', 'setup.create_password') . '</div>';
    $content .= '<p class="field-hint" id="setup-pw-hint">' . naab_e(naab_label('setup.password_hint')) . '</p>';
    $content .= naab_strength_meter('setup-pw') . '</div>';
    $content .= '<div class="field"><label for="setup-pw2">' . naab_e(naab_label('setup.confirm_password')) . '</label>';
    $content .= '<div class="pw-wrap"><input id="setup-pw2" name="password_confirm" type="password" required minlength="12" maxlength="1024" autocomplete="new-password" spellcheck="false">';
    $content .= naab_pw_toggle('setup-pw2', 'setup.confirm_password') . '</div></div>';
    $content .= '<button class="btn btn-primary auth-btn" type="submit">' . naab_icon('shield') . naab_e(naab_label('setup.submit')) . '</button>';
    $content .= '</form>';
    $content .= '<p class="auth-foot">' . naab_e(naab_label('setup.once_note')) . '</p>';
    $content .= '<p class="auth-foot">' . naab_e(naab_label('setup.deploy_note')) . '</p>';
    $content .= '<details class="recovery"><summary>' . naab_e(naab_label('login.recovery_title')) . '</summary>';
    $content .= '<p>' . naab_e(naab_label('login.recovery_body')) . '</p><ol>';
    $content .= '<li>' . naab_e(naab_label('login.recovery_step_1')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('login.recovery_step_2')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('login.recovery_step_3')) . '</li>';
    $content .= '</ol><p>' . naab_e(naab_label('login.recovery_note')) . '</p></details>';
    return naab_render_auth_layout(naab_label('setup.welcome'), $nonce, $content);
}

function naab_render_settings($csrf, $nonce, array $settings, array $messages = [])
{
    $self = naab_self_url();
    $html = naab_render_document_head(naab_label('settings.title') . ' — ' . naab_label('app.name'), $nonce, '', true);
    $html .= '<a class="skip" href="#main">' . naab_e(naab_label('ui.skip')) . '</a>';
    $html .= '<header class="topbar"><div class="topbar-in">';
    $html .= '<div class="brand"><span class="brand-mark">' . naab_logo_svg('settings') . '</span><div><div class="brand-name">' . naab_e(naab_label('app.name')) . '</div><div class="brand-sub">' . naab_e(naab_label('app.tagline')) . '</div></div></div>';
    $html .= '<div class="top-actions">';
    $html .= '<a class="btn" href="' . naab_e($self) . '" title="' . naab_e(naab_label('ui.dashboard')) . '" aria-label="' . naab_e(naab_label('ui.dashboard')) . '">' . naab_icon('grid') . '<span class="lbl">' . naab_e(naab_label('ui.dashboard')) . '</span></a>';
    $html .= '<form class="inline" method="post" action="' . naab_e($self . '?action=logout') . '" data-confirm="' . naab_e(naab_label('ui.logout_confirm')) . '">' . naab_hidden_fields($csrf, 'logout');
    $html .= '<button class="btn btn-quiet" type="submit" title="' . naab_e(naab_label('ui.logout')) . '" aria-label="' . naab_e(naab_label('ui.logout')) . '">' . naab_icon('logout') . '<span class="lbl">' . naab_e(naab_label('ui.logout')) . '</span></button></form>';
    $html .= '</div></div></header>';

    $html .= '<main class="settings-shell" id="main" tabindex="-1">';
    $html .= '<div class="settings-head"><h1>' . naab_icon('sliders') . naab_e(naab_label('settings.title')) . '</h1><p class="settings-sub">' . naab_e(naab_label('settings.subtitle')) . '</p></div>';

    foreach ($messages as $message) {
        $type = isset($message['type']) && in_array($message['type'], ['ok', 'error', 'warn', 'info'], true) ? $message['type'] : 'info';
        $icon = $type === 'ok' ? 'check' : ($type === 'error' ? 'alert' : 'info');
        $text = naab_label($message['text']);
        if (!empty($message['extra'])) {
            $text .= ' ' . $message['extra'];
        }
        $roleAttr = $type === 'error' ? ' role="alert" tabindex="-1" data-focus' : ($type === 'ok' ? ' role="status"' : '');
        $html .= '<div class="alert ' . $type . '"' . $roleAttr . '>' . naab_icon($icon) . '<span>' . naab_e($text) . '</span></div>';
    }

    $html .= '<form method="post" action="' . naab_e($self . '?action=save_settings') . '" autocomplete="off">';
    $html .= naab_hidden_fields($csrf, 'save_settings');

    $html .= '<section class="settings-card"><h2>' . naab_icon('globe') . naab_e(naab_label('settings.general')) . '</h2>';
    $html .= '<p class="card-desc">' . naab_e(naab_label('settings.general_desc')) . '</p>';
    $html .= '<div class="field"><label for="set-timeout">' . naab_e(naab_label('settings.session_timeout')) . '</label>';
    $html .= '<input id="set-timeout" name="session_idle_timeout" type="number" min="300" max="86400" step="60" aria-describedby="hint-timeout" value="' . naab_e((string) $settings['session_idle_timeout']) . '">';
    $html .= '<p class="field-hint" id="hint-timeout">' . naab_e(naab_label('settings.session_timeout_help')) . '</p></div>';
    $html .= '</section>';

    $html .= '<section class="settings-card"><h2>' . naab_icon('server') . naab_e(naab_label('settings.diagnostics')) . '</h2>';
    $html .= '<p class="card-desc">' . naab_e(naab_label('settings.diagnostics_desc')) . '</p>';
    $html .= '<div class="switch"><input id="set-probes" name="command_probes" type="checkbox" value="1"' . ($settings['command_probes'] ? ' checked' : '') . '>';
    $html .= '<label for="set-probes">' . naab_e(naab_label('settings.command_probes')) . '<span class="switch-help">' . naab_e(naab_label('settings.command_probes_help')) . '</span></label></div>';
    $html .= '<div class="switch"><input id="set-paths" name="show_sensitive_paths" type="checkbox" value="1"' . ($settings['show_sensitive_paths'] ? ' checked' : '') . '>';
    $html .= '<label for="set-paths">' . naab_e(naab_label('settings.sensitive_paths')) . '<span class="switch-help">' . naab_e(naab_label('settings.sensitive_paths_help')) . '</span></label></div>';
    if ($settings['command_probes']) {
        $html .= '<div class="note-box">' . naab_icon('alert') . '<span>' . naab_e(naab_label('settings.probes_warning')) . '</span></div>';
    }
    if ($settings['show_sensitive_paths']) {
        $html .= '<div class="note-box">' . naab_icon('alert') . '<span>' . naab_e(naab_label('settings.sensitive_paths_warning')) . '</span></div>';
    }
    $html .= '</section>';

    $html .= '<section class="settings-card"><h2>' . naab_icon('lock') . naab_e(naab_label('settings.access')) . '</h2>';
    $html .= '<p class="card-desc">' . naab_e(naab_label('settings.access_desc')) . '</p>';
    $html .= '<div class="field"><label for="set-ips">' . naab_e(naab_label('settings.allowed_ips')) . '</label>';
    $html .= '<textarea id="set-ips" name="allowed_ips" dir="ltr" spellcheck="false" aria-describedby="hint-ips" placeholder="203.0.113.7&#10;10.0.0.0/8">' . naab_e(implode("\n", (array) $settings['allowed_ips'])) . '</textarea>';
    $html .= '<p class="field-hint" id="hint-ips">' . naab_e(naab_label('settings.allowed_ips_help')) . '</p></div>';
    $html .= '<div class="field"><label for="set-proxies">' . naab_e(naab_label('settings.trusted_proxies')) . '</label>';
    $html .= '<textarea id="set-proxies" name="trusted_proxies" dir="ltr" spellcheck="false" aria-describedby="hint-proxies" placeholder="127.0.0.1">' . naab_e(implode("\n", (array) $settings['trusted_proxies'])) . '</textarea>';
    $html .= '<p class="field-hint" id="hint-proxies">' . naab_e(naab_label('settings.trusted_proxies_help')) . '</p></div>';
    $html .= '<p class="field-hint">' . naab_e(naab_label('settings.current_ip')) . ': <strong>' . naab_e(naab_client_ip() !== '' ? naab_client_ip() : naab_label('ui.unknown')) . '</strong></p>';
    if (!empty($settings['allowed_ips']) && !naab_ip_in_list(naab_client_ip(), (array) $settings['allowed_ips'])) {
        $html .= '<div class="note-box">' . naab_icon('alert') . '<span>' . naab_e(naab_label('settings.ip_lockout_warning')) . '</span></div>';
    }
    $html .= '</section>';

    $html .= '<section class="settings-card">';
    $html .= '<div class="field"><label for="set-confirm-pw">' . naab_e(naab_label('settings.current_password')) . '</label>';
    $html .= '<div class="pw-wrap"><input id="set-confirm-pw" name="current_password" type="password" maxlength="1024" autocomplete="current-password" spellcheck="false" aria-describedby="hint-stepup">';
    $html .= naab_pw_toggle('set-confirm-pw', 'settings.current_password_stepup') . '</div>';
    $html .= '<p class="field-hint" id="hint-stepup">' . naab_e(naab_label('settings.stepup_hint')) . '</p></div>';
    $html .= '</section>';

    $html .= '<div class="settings-actions"><button class="btn btn-primary" type="submit">' . naab_icon('check') . naab_e(naab_label('settings.save')) . '</button></div>';
    $html .= '</form>';

    $html .= '<section class="settings-card"><h2>' . naab_icon('key') . naab_e(naab_label('settings.security')) . '</h2>';
    $html .= '<p class="card-desc">' . naab_e(naab_label('settings.security_desc')) . '</p>';
    $html .= '<form method="post" action="' . naab_e($self . '?action=change_password') . '" autocomplete="off">';
    $html .= naab_hidden_fields($csrf, 'change_password');
    $html .= '<div class="settings-grid">';
    $html .= '<div class="field"><label for="cur-pw">' . naab_e(naab_label('settings.current_password')) . '</label>';
    $html .= '<div class="pw-wrap"><input id="cur-pw" name="current_password" type="password" required maxlength="1024" autocomplete="current-password" spellcheck="false">';
    $html .= naab_pw_toggle('cur-pw', 'settings.current_password_change') . '</div></div>';
    $html .= '<div class="field"><label for="new-pw">' . naab_e(naab_label('settings.new_password')) . '</label>';
    $html .= '<div class="pw-wrap"><input id="new-pw" name="new_password" type="password" required minlength="12" maxlength="1024" autocomplete="new-password" spellcheck="false" aria-describedby="strength-new-pw">';
    $html .= naab_pw_toggle('new-pw', 'settings.new_password') . '</div>';
    $html .= naab_strength_meter('new-pw') . '</div>';
    $html .= '<div class="field"><label for="new-pw2">' . naab_e(naab_label('setup.confirm_password')) . '</label>';
    $html .= '<div class="pw-wrap"><input id="new-pw2" name="new_password_confirm" type="password" required minlength="12" maxlength="1024" autocomplete="new-password" spellcheck="false">';
    $html .= naab_pw_toggle('new-pw2', 'setup.confirm_password') . '</div></div>';
    $html .= '</div>';
    $html .= '<div class="settings-actions"><button class="btn" type="submit">' . naab_icon('key') . naab_e(naab_label('settings.change_password')) . '</button></div>';
    $html .= '</form></section>';

    $html .= '<section class="settings-card"><h2>' . naab_icon('shield') . naab_e(naab_label('settings.storage')) . '</h2>';
    $html .= '<p class="card-desc">' . naab_e(naab_label('settings.storage_desc')) . '</p>';
    $html .= '<dl class="storage-list">';
    $html .= '<dt>' . naab_e(naab_label('settings.storage_path')) . '</dt><dd>' . naab_e((string) NaabStore::dir()) . '</dd>';
    $html .= '<dt>' . naab_e(naab_label('settings.storage_outside')) . '</dt><dd>' . naab_e(NaabStore::isOutsideWebRoot() ? naab_label('ui.yes') : naab_label('ui.no')) . '</dd>';
    $storageMode = NaabStore::fileMode(NaabStore::dir());
    $html .= '<dt>' . naab_e(naab_label('settings.storage_mode')) . '</dt><dd>' . naab_e($storageMode === null || $storageMode === false ? 'n/a' : (string) $storageMode) . '</dd>';
    $html .= '<dt>' . naab_e(naab_label('settings.storage_backend')) . '</dt><dd>' . naab_e(NaabStore::isTemporary() ? naab_label('settings.storage_temporary') : naab_label('settings.storage_persistent')) . '</dd>';
    $created = NaabStore::createdAt();
    $html .= '<dt>' . naab_e(naab_label('settings.installed_at')) . '</dt><dd>' . naab_e($created ? date('Y-m-d H:i:s', $created) : naab_label('ui.unknown')) . '</dd>';
    $html .= '</dl>';
    if (NaabStore::isTemporary()) {
        $html .= '<div class="note-box">' . naab_icon('alert') . '<span>' . naab_e(naab_label('settings.storage_tmp_notice')) . '</span></div>';
    }
    $html .= '<p class="field-hint">' . naab_e(naab_label('settings.recovery_hint')) . '</p>';
    $html .= '</section>';

    $html .= '</main>';
    $html .= '<script nonce="' . naab_e($nonce) . '">' . naab_auth_js() . '</script>';
    $html .= '</body></html>';
    return $html;
}

function naab_render_storage_error($nonce)
{
    $content = '<h2>' . naab_e(naab_label('storage.title')) . '</h2>';
    $content .= '<div class="alert error" role="alert">' . naab_icon('alert') . '<span>' . naab_e(naab_label('storage.body')) . '</span></div>';
    $content .= '<p class="auth-sub">' . naab_e(naab_label('storage.explain')) . '</p>';
    $content .= '<div class="auth-notes"><ul>';
    $content .= '<li>' . naab_e(naab_label('storage.fix_home')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('storage.fix_basedir')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('storage.fix_host')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('storage.fix_temp')) . '</li>';
    $content .= '</ul></div>';
    $content .= '<p class="auth-foot">' . naab_e(naab_label('storage.detail')) . '</p>';
    return naab_render_auth_layout(naab_label('storage.title'), $nonce, $content);
}

function naab_render_error_page($titleKey, $messageKey, $nonce, $statusCode = 400)
{
    if (is_int($statusCode) && $statusCode >= 100 && $statusCode <= 599 && function_exists('http_response_code') && !naab_headers_sent()) {
        // Callers also set the status explicitly; setting it here too keeps
        // the parameter honest for any future caller that forgets.
        @http_response_code($statusCode);
    }
    $content = '<div class="alert error" role="alert">' . naab_icon('alert') . '<span>' . naab_e(naab_label($messageKey)) . '</span></div>';
    return naab_render_auth_layout(naab_label($titleKey), $nonce, $content);
}

function naab_self_url()
{
    $script = isset($_SERVER['SCRIPT_NAME']) ? str_replace(["\r", "\n", "\0", "\t"], '', (string) $_SERVER['SCRIPT_NAME']) : '';
    // Normalise Windows-style separators so a backslash-led path can never
    // be interpreted by a browser as a protocol-relative redirect.
    $script = str_replace('\\', '/', $script);
    if ($script === '' || $script[0] !== '/') {
        $script = '/' . basename(isset($_SERVER['SCRIPT_FILENAME']) ? str_replace(["\r", "\n", "\0", "\t"], '', (string) $_SERVER['SCRIPT_FILENAME']) : 'naab-syscheck.php');
    }
    if (strpos($script, '//') === 0) {
        $script = '/' . ltrim($script, '/');
    }
    return $script;
}

/* ============================================================================
 *  CLIENT SCRIPT — no dependencies, no network access
 * ==========================================================================*/

function naab_auth_js()
{
    return <<<'JS'
(function () {
    'use strict';
    var doc = document;
    // Defence in depth, as on the dashboard: if the head flag script was
    // blocked but this script runs, JS-only controls must still appear.
    doc.documentElement.classList.add('has-js');
    function all(selector) {
        return Array.prototype.slice.call(doc.querySelectorAll(selector));
    }
    // Server-rendered form errors (setup/login/settings) take focus so
    // keyboard and screen-reader users land on the alert, not past it.
    var alertToFocus = doc.querySelector('[role="alert"][data-focus]');
    if (alertToFocus && alertToFocus.focus) {
        alertToFocus.focus();
    }
    all('[data-toggle-password]').forEach(function (button) {
        var input = doc.getElementById(button.getAttribute('data-toggle-password'));
        if (!input) { return; }
        button.addEventListener('click', function () {
            var show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            // Name-change model: visible text and the unique accessible
            // name both flip; no aria-pressed (it would be redundant).
            button.textContent = show
                ? (button.getAttribute('data-label-hide') || 'Hide')
                : (button.getAttribute('data-label-show') || 'Show');
            var ariaName = button.getAttribute(show ? 'data-aria-hide' : 'data-aria-show');
            if (ariaName) {
                button.setAttribute('aria-label', ariaName);
            }
        });
    });
    function score(value) {
        if (!value) { return 0; }
        var points = 0;
        if (value.length >= 12) { points++; }
        if (value.length >= 16) { points++; }
        if (/[a-z]/.test(value) && /[A-Z]/.test(value)) { points++; }
        if (/[0-9]/.test(value) || /[^A-Za-z0-9]/.test(value)) { points++; }
        return Math.min(4, Math.max(1, points));
    }
    all('[data-strength-for]').forEach(function (meter) {
        var input = doc.getElementById(meter.getAttribute('data-strength-for'));
        if (!input) { return; }
        var text = meter.querySelector('.strength-text');
        var labels = [
            '',
            meter.getAttribute('data-label-weak') || 'Weak',
            meter.getAttribute('data-label-fair') || 'Fair',
            meter.getAttribute('data-label-good') || 'Good',
            meter.getAttribute('data-label-strong') || 'Strong'
        ];
        function update() {
            var value = input.value || '';
            var level = score(value);
            meter.className = 'strength' + (level ? ' score-' + level : '');
            meter.setAttribute('aria-valuenow', String(level));
            if (level) {
                meter.setAttribute('aria-valuetext', labels[level]);
            } else {
                meter.removeAttribute('aria-valuetext');
            }
            if (text) { text.textContent = level ? labels[level] : ''; }
        }
        input.addEventListener('input', update);
        input.addEventListener('change', update);
        update();
    });
    // Same confirmation contract as the dashboard script: forms carrying
    // data-confirm (e.g. settings-page logout) must ask before submitting.
    all('form[data-confirm]').forEach(function (form) {
        form.addEventListener('submit', function (event) {
            if (!window.confirm(form.getAttribute('data-confirm'))) {
                event.preventDefault();
            }
        });
    });
})();
JS;
}


function naab_js()
{
    return <<<'JS'
(function () {
    'use strict';
    var doc = document;
    // Defence in depth for the collapse gating: if the inline head script
    // was blocked but this main script runs, sections must still become
    // collapsible (their toggles are wired below). Without any JS, the
    // sections simply stay expanded and readable.
    doc.documentElement.classList.add('has-js');
    function all(selector, root) {
        return Array.prototype.slice.call((root || doc).querySelectorAll(selector));
    }
    function lower(value) {
        return (value || '').toString().toLowerCase();
    }

    /* ---------------- clipboard ---------------- */
    function legacyCopy(text) {
        var previouslyFocused = doc.activeElement;
        var area = doc.createElement('textarea');
        area.value = text;
        area.setAttribute('readonly', 'readonly');
        area.style.position = 'fixed';
        area.style.top = '-1000px';
        area.style.opacity = '0';
        doc.body.appendChild(area);
        try { area.focus(); } catch (e) { /* focus is best-effort */ }
        area.select();
        try {
            // iOS Safari ignores select() alone for the copy command.
            area.setSelectionRange(0, text.length);
        } catch (e) { /* selection range is best-effort */ }
        var ok = false;
        try {
            ok = doc.execCommand('copy');
        } catch (e) {
            ok = false;
        }
        doc.body.removeChild(area);
        if (previouslyFocused && previouslyFocused !== area && doc.contains(previouslyFocused) && previouslyFocused.focus) {
            previouslyFocused.focus();
        }
        return ok;
    }
    function legacyPromise(text) {
        return new Promise(function (resolve, reject) {
            legacyCopy(text) ? resolve() : reject(new Error('copy_failed'));
        });
    }
    function withTimeout(promise, ms) {
        return new Promise(function (resolve, reject) {
            var timer = window.setTimeout(function () { reject(new Error('copy_timeout')); }, ms);
            promise.then(function (value) {
                window.clearTimeout(timer);
                resolve(value);
            }, function (error) {
                window.clearTimeout(timer);
                reject(error);
            });
        });
    }
    function copyText(text) {
        if (navigator.clipboard && window.isSecureContext) {
            var pending;
            try {
                pending = navigator.clipboard.writeText(text);
            } catch (e) {
                pending = Promise.reject(e);
            }
            // A background tab can leave the clipboard promise pending forever.
            return withTimeout(pending, 1500).catch(function () {
                return legacyPromise(text);
            });
        }
        return legacyPromise(text);
    }
    function makeCheckIcon() {
        var svg = doc.createElementNS('http://www.w3.org/2000/svg', 'svg');
        svg.setAttribute('class', 'icon');
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '2.2');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        svg.setAttribute('aria-hidden', 'true');
        var path = doc.createElementNS('http://www.w3.org/2000/svg', 'path');
        path.setAttribute('d', 'M20 6L9 17l-5-5');
        svg.appendChild(path);
        return svg;
    }
    function flashIcon(button) {
        var prevTimer = Number(button.getAttribute('data-copy-timer') || 0);
        if (prevTimer) {
            window.clearTimeout(prevTimer);
        }
        // Keep the original DOM nodes (never serialized HTML) and restore
        // them afterwards; no innerHTML sink is involved.
        var originals = button._naabOriginals || null;
        if (!originals) {
            originals = Array.prototype.slice.call(button.childNodes);
            button._naabOriginals = originals;
        }
        button.classList.add('ok');
        button.textContent = '';
        button.appendChild(makeCheckIcon());
        var timer = window.setTimeout(function () {
            button.textContent = '';
            originals.forEach(function (node) { button.appendChild(node); });
            button.removeAttribute('data-copy-timer');
            button.classList.remove('ok');
        }, 1400);
        button.setAttribute('data-copy-timer', String(timer));
    }

    function announceCopy(message) {
        var feedback = doc.getElementById('copy-feedback');
        if (!feedback) {
            return;
        }
        // Clear first, then set on the next frame: re-setting the same
        // text ("Copied" twice in a row) is otherwise not re-announced.
        feedback.textContent = '';
        var set = function () { feedback.textContent = message; };
        if (window.requestAnimationFrame) {
            window.requestAnimationFrame(function () { window.setTimeout(set, 30); });
        } else {
            window.setTimeout(set, 30);
        }
    }

    doc.addEventListener('click', function (event) {
        var button = event.target.closest ? event.target.closest('.js-copy') : null;
        if (!button) {
            return;
        }
        var text = button.getAttribute('data-copy') || '';
        copyText(text).then(function () {
            flashIcon(button);
            if (button._naabOrigTitle) {
                button.title = button._naabOrigTitle;
            }
            announceCopy(button.getAttribute('data-copied') || 'Copied');
        }).catch(function () {
            if (!button._naabOrigTitle) {
                button._naabOrigTitle = button.title;
            }
            button.title = button.getAttribute('data-fail') || 'copy failed';
            announceCopy(button.getAttribute('data-fail') || 'copy failed');
        });
    });

    /* ---------------- full report copy ---------------- */
    function buildReportText() {
        var lines = [];
        lines.push(doc.title);
        var meta = doc.querySelector('.hero-meta');
        if (meta) {
            lines.push(meta.textContent.replace(/\s+/g, ' ').trim());
        }
        all('section.section').forEach(function (section) {
            if (section.hidden) {
                return;
            }
            var heading = section.querySelector('.sec-title') || section.querySelector('h2');
            lines.push('', '## ' + (heading ? heading.textContent.trim() : ''));
            all('.group', section).forEach(function (group) {
                if (group.hidden) {
                    return;
                }
                var groupHeading = group.querySelector('h3');
                lines.push('### ' + (groupHeading ? groupHeading.textContent.trim() : ''));
                all('tr.row', group).forEach(function (row) {
                    if (row.hidden) {
                        return;
                    }
                    var cells = all('th,td', row).map(function (cell) {
                        return cell.textContent.replace(/\s+/g, ' ').trim();
                    }).filter(function (value) {
                        return value !== '';
                    });
                    if (cells.length) {
                        lines.push('- ' + cells.join(' | '));
                    }
                });
            });
        });
        return lines.join('\n');
    }

    var reportButton = doc.getElementById('copy-report');
    if (reportButton) {
        reportButton.addEventListener('click', function () {
            var label = reportButton.querySelector('.lbl');
            var copied = reportButton.getAttribute('data-copied') || 'Copied';
            var prevTimer = Number(reportButton.getAttribute('data-copy-timer') || 0);
            if (prevTimer) {
                window.clearTimeout(prevTimer);
            }
            var original = reportButton.getAttribute('data-original-label');
            if (label && original === null) {
                original = label.textContent;
                reportButton.setAttribute('data-original-label', original);
            }
            // In the icon-only topbar tier the label is display:none, so
            // swapping its text gives no visible feedback; flash the icon
            // (success) or a failure tint instead, like per-value copy.
            var labelHidden = !label || window.getComputedStyle(label).display === 'none';
            function restore(text) {
                if (!label) { return; }
                label.textContent = text;
                var timer = window.setTimeout(function () {
                    label.textContent = original || '';
                    reportButton.removeAttribute('data-original-label');
                    reportButton.removeAttribute('data-copy-timer');
                }, 1600);
                reportButton.setAttribute('data-copy-timer', String(timer));
            }
            copyText(buildReportText()).then(function () {
                restore(copied);
                if (labelHidden) {
                    flashIcon(reportButton);
                }
                announceCopy(copied);
            }).catch(function () {
                var failed = reportButton.getAttribute('data-failed') || 'Copy failed';
                restore(failed);
                if (labelHidden) {
                    reportButton.classList.add('copy-failed');
                    window.setTimeout(function () {
                        reportButton.classList.remove('copy-failed');
                    }, 1600);
                }
                announceCopy(failed);
            });
        });
    }

    /* ---------------- collapsible sections & search / filter ---------------- */
    var search = doc.getElementById('diagnostic-search');
    var issues = doc.getElementById('issues-only');
    var counter = doc.getElementById('result-count');
    var noResults = doc.getElementById('no-results');
    var sectionsBtn = doc.getElementById('toggle-sections');
    var rows = all('tr.row');
    var groups = all('[data-group]');
    var sections = all('section.section');
    var preFilterOpen = null;

    function isSectionOpen(section) {
        return !section.classList.contains('is-collapsed');
    }

    function setSectionOpen(section, open) {
        section.classList.toggle('is-collapsed', !open);
        var btn = section.querySelector('.section-toggle');
        if (btn) {
            btn.setAttribute('aria-expanded', open ? 'true' : 'false');
        }
    }

    function syncSectionsButton() {
        if (!sectionsBtn || !sections.length) {
            return;
        }
        var allOpen = sections.every(isSectionOpen);
        sectionsBtn.setAttribute('aria-pressed', allOpen ? 'true' : 'false');
        var label = sectionsBtn.querySelector('span');
        if (label) {
            label.textContent = allOpen
                ? (sectionsBtn.getAttribute('data-label-collapse') || 'Collapse all sections')
                : (sectionsBtn.getAttribute('data-label-expand') || 'Expand all sections');
        }
    }

    // Upgrade the server-rendered static headings into toggle buttons.
    // Without JS there is no button at all (nothing dead-focusable) and
    // sections stay expanded; with JS the button carries the expanded
    // state and controls the section body.
    sections.forEach(function (section) {
        var placeholder = section.querySelector('[data-section-toggle]');
        if (!placeholder || !placeholder.parentNode) {
            return;
        }
        var button = doc.createElement('button');
        button.type = 'button';
        button.className = 'section-toggle';
        button.setAttribute('aria-expanded', isSectionOpen(section) ? 'true' : 'false');
        if (section.id && section.id.indexOf('sec-') === 0) {
            button.setAttribute('aria-controls', 'sec-body-' + section.id.slice(4));
        }
        while (placeholder.firstChild) {
            button.appendChild(placeholder.firstChild);
        }
        placeholder.parentNode.replaceChild(button, placeholder);
    });

    sections.forEach(function (section) {
        var toggle = section.querySelector('.section-toggle');
        if (toggle) {
            toggle.addEventListener('click', function () {
                setSectionOpen(section, !isSectionOpen(section));
                if (preFilterOpen !== null) {
                    // A manual toggle made while filtering must survive the
                    // filter being cleared, not be overwritten by the
                    // pre-filter snapshot.
                    var idx = sections.indexOf(section);
                    if (idx >= 0 && idx < preFilterOpen.length) {
                        preFilterOpen[idx] = isSectionOpen(section);
                    }
                }
                syncSectionsButton();
            });
        }
    });

    if (sectionsBtn) {
        sectionsBtn.addEventListener('click', function () {
            var targetOpen = !sections.every(isSectionOpen);
            sections.forEach(function (section) {
                setSectionOpen(section, targetOpen);
            });
            if (preFilterOpen !== null) {
                // Like manual toggles, an expand/collapse-all made while
                // filtering must survive the filter being cleared instead
                // of being silently undone by the snapshot restore.
                for (var i = 0; i < preFilterOpen.length; i++) {
                    preFilterOpen[i] = targetOpen;
                }
            }
            syncSectionsButton();
        });
        syncSectionsButton();
    }

    if (window.location.hash && window.location.hash.indexOf('#sec-') === 0) {
        var initialTarget = doc.getElementById(window.location.hash.slice(1));
        if (initialTarget) {
            initialTarget.hidden = false;
            setSectionOpen(initialTarget, true);
            syncSectionsButton();
        }
    }

    all('.nav a[href^="#sec-"]').forEach(function (link) {
        link.addEventListener('click', function () {
            var id = link.getAttribute('href').slice(1);
            var target = doc.getElementById(id);
            if (target) {
                // Jumping to a section is an explicit request to see it:
                // clear any active filter (which may have hidden it) first.
                if ((search && search.value.trim() !== '') || (issues && issues.checked)) {
                    if (search) {
                        search.value = '';
                    }
                    if (issues) {
                        issues.checked = false;
                    }
                    applyFilter();
                }
                target.hidden = false;
                setSectionOpen(target, true);
                syncSectionsButton();
            }
            all('.nav a.active').forEach(function (active) {
                active.classList.remove('active');
                active.removeAttribute('aria-current');
            });
            link.classList.add('active');
            link.setAttribute('aria-current', 'true');
        });
    });

    function applyFilter() {
        var query = lower(search ? search.value.trim() : '');
        var onlyIssues = !!(issues && issues.checked);
        var filterActive = !!(query || onlyIssues);
        if (filterActive && preFilterOpen === null) {
            preFilterOpen = sections.map(isSectionOpen);
        }
        var visible = 0;
        rows.forEach(function (row) {
            var haystack = lower(row.getAttribute('data-search'));
            var status = row.getAttribute('data-status');
            var matchesQuery = !query || haystack.indexOf(query) !== -1;
            var matchesIssues = !onlyIssues || status === 'warning' || status === 'critical';
            var show = matchesQuery && matchesIssues;
            row.hidden = !show;
            if (show) {
                visible++;
            }
        });
        var anyVisible = false;
        groups.forEach(function (group) {
            var hasRow = group.querySelector('tr.row:not([hidden])');
            // Only an active filter may hide groups/sections. Clearing the
            // filter must always make everything visible again.
            group.hidden = filterActive && !hasRow;
            if (hasRow) {
                anyVisible = true;
            }
        });
        sections.forEach(function (section, index) {
            var hasRow = section.querySelector('tr.row:not([hidden])');
            // Row-less sections (e.g. the collector-errors notice) have no
            // row that can match, so an active filter hides them too;
            // leaving one visible next to "no results" would contradict it.
            section.hidden = filterActive && !hasRow;
            if (filterActive && hasRow) {
                anyVisible = true;
                setSectionOpen(section, true);
            } else if (!filterActive && preFilterOpen !== null && index < preFilterOpen.length) {
                setSectionOpen(section, preFilterOpen[index]);
            }
        });
        if (!filterActive) {
            preFilterOpen = null;
        }
        syncSectionsButton();
        if (counter) {
            counter.textContent = filterActive
                ? String(visible) + ' ' + (counter.getAttribute('data-results-label') || 'results')
                : '';
        }
        if (noResults) {
            noResults.hidden = anyVisible || !filterActive;
        }
    }
    var filterTimer = null;
    function scheduleFilter() {
        window.clearTimeout(filterTimer);
        filterTimer = window.setTimeout(applyFilter, 110);
    }
    if (search) {
        search.addEventListener('input', scheduleFilter);
        search.addEventListener('search', scheduleFilter);
    }
    if (issues) {
        issues.addEventListener('change', applyFilter);
    }

    /* ---------------- expand / collapse ---------------- */
    var expandButton = doc.getElementById('expand-all');
    var expanded = false;
    function syncExpandButton() {
        if (!expandButton) {
            return;
        }
        var details = all('details.det');
        expanded = details.length > 0 && details.every(function (detail) { return detail.open; });
        expandButton.setAttribute('aria-pressed', expanded ? 'true' : 'false');
        var label = expandButton.querySelector('span');
        if (label) {
            label.textContent = expanded
                ? (expandButton.getAttribute('data-label-collapse') || 'Collapse all')
                : (expandButton.getAttribute('data-label-expand') || 'Expand all');
        }
    }
    if (expandButton) {
        // Derive the target from the ACTUAL details state, so manual
        // toggles can never desync the button (first click always works).
        expandButton.addEventListener('click', function () {
            var details = all('details.det');
            expanded = !(details.length > 0 && details.every(function (detail) { return detail.open; }));
            details.forEach(function (detail) {
                detail.open = expanded;
            });
            syncExpandButton();
        });
        all('details.det').forEach(function (detail) {
            detail.addEventListener('toggle', syncExpandButton);
        });
        syncExpandButton();
    }

    /* ---------------- navigation highlight ---------------- */
    if ('IntersectionObserver' in window && sections.length) {
        var links = {};
        all('.nav a').forEach(function (link) {
            var id = link.getAttribute('href');
            if (id && id.charAt(0) === '#') {
                links[id.slice(1)] = link;
            }
        });
        var observer = new IntersectionObserver(function (entries) {
            entries.forEach(function (entry) {
                if (!entry.isIntersecting) {
                    return;
                }
                all('.nav a.active').forEach(function (active) {
                    active.classList.remove('active');
                    active.removeAttribute('aria-current');
                });
                var link = links[entry.target.id];
                if (link) {
                    link.classList.add('active');
                    link.setAttribute('aria-current', 'true');
                }
            });
        }, { rootMargin: '-45% 0px -50% 0px', threshold: 0 });
        sections.forEach(function (section) { observer.observe(section); });
    }

    /* ---------------- confirmations ---------------- */
    all('form[data-confirm]').forEach(function (form) {
        form.addEventListener('submit', function (event) {
            if (!window.confirm(form.getAttribute('data-confirm'))) {
                event.preventDefault();
            }
        });
    });

    /* ---------------- print helper ---------------- */
    var printSnapshot = null;
    window.addEventListener('beforeprint', function () {
        if (printSnapshot) {
            return; // double-fire without afterprint: keep the original snapshot
        }
        // Snapshot the dashboard state so printing (which expands
        // everything) does not permanently change it or desync the
        // expand/collapse-all button label.
        printSnapshot = {
            sectionsOpen: sections.map(isSectionOpen),
            sectionsHidden: sections.map(function (section) { return section.hidden; }),
            groupsHidden: groups.map(function (group) { return group.hidden; }),
            rowsHidden: rows.map(function (row) { return row.hidden; }),
            detailsOpen: all('details.det').map(function (detail) { return detail.open; }),
            expanded: expanded
        };
        sections.forEach(function (section) {
            section.hidden = false;
            setSectionOpen(section, true);
        });
        groups.forEach(function (group) { group.hidden = false; });
        rows.forEach(function (row) { row.hidden = false; });
        all('details.det').forEach(function (detail) { detail.open = true; });
        syncSectionsButton();
    });
    window.addEventListener('afterprint', function () {
        if (!printSnapshot) {
            return;
        }
        sections.forEach(function (section, index) {
            section.hidden = printSnapshot.sectionsHidden[index];
            setSectionOpen(section, printSnapshot.sectionsOpen[index]);
        });
        groups.forEach(function (group, index) { group.hidden = printSnapshot.groupsHidden[index]; });
        rows.forEach(function (row, index) { row.hidden = printSnapshot.rowsHidden[index]; });
        all('details.det').forEach(function (detail, index) { detail.open = printSnapshot.detailsOpen[index]; });
        expanded = printSnapshot.expanded;
        printSnapshot = null;
        syncExpandButton();
        syncSectionsButton();
    });

    /* ---------------- keyboard shortcut ---------------- */
    doc.addEventListener('keydown', function (event) {
        if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey) {
            return;
        }
        var tag = (event.target && event.target.tagName ? event.target.tagName : '').toLowerCase();
        if (tag === 'input' || tag === 'textarea' || tag === 'select' || (event.target && event.target.isContentEditable)) {
            return;
        }
        if (search) {
            event.preventDefault();
            search.focus();
        }
    });
})();
JS;
}

/* ============================================================================
 *  BOOTSTRAP — routing, authentication gates and output
 * ==========================================================================*/

function naab_error_handler($errno, $errstr, $errfile, $errline)
{
    if (!(error_reporting() & $errno)) {
        return false;
    }
    $suppressed = E_NOTICE | E_USER_NOTICE | E_WARNING | E_USER_WARNING | E_DEPRECATED | E_USER_DEPRECATED;
    if ($errno & $suppressed) {
        naab_log_error('NaaB SysCheck runtime: ' . $errstr);
        return true;
    }
    return false;
}

function naab_redirect($url)
{
    if (!naab_headers_sent() && function_exists('header')) {
        header('Location: ' . $url, true, 303);
    }
    exit;
}

function naab_json_header($filename)
{
    header('Content-Type: application/json; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . $filename . '"');
    header('X-Content-Type-Options: nosniff');
}

function naab_cli_entry()
{
    $args = isset($GLOBALS['argv']) && is_array($GLOBALS['argv']) ? $GLOBALS['argv'] : [];
    foreach ($args as $idx => $arg) {
        if ($arg === '--storage') {
            $diag = NaabStore::diagnostics();
            echo 'execution context: ' . $diag['context'] . ' (' . $diag['sapi'] . ')' . PHP_EOL;
            echo 'effective user: ' . $diag['effective_user'] . PHP_EOL;
            echo 'document root: ' . ($diag['document_root'] !== null ? $diag['document_root'] : 'unknown') . PHP_EOL;
            if (!$diag['available']) {
                echo 'storage backend: unavailable (' . (string) $diag['error'] . ')' . PHP_EOL;
                echo 'candidates:' . PHP_EOL;
                foreach ($diag['candidates'] as $candidate) {
                    echo '  ' . $candidate['path'] . '  [' . $candidate['kind'] . ', ' . $candidate['source'] . ']  ' . $candidate['result'] . PHP_EOL;
                }
                echo 'note: this is the ' . $diag['context'] . ' execution context only; a web server may run as a different user.' . PHP_EOL;
                exit(1);
            }
            echo 'storage backend: ' . $diag['kind'] . ($diag['kind'] === 'temporary' ? ' (may be cleared by the operating system)' : '') . PHP_EOL;
            echo 'storage source: ' . $diag['source'] . PHP_EOL;
            echo 'data directory: ' . $diag['dir'] . PHP_EOL;
            echo 'status: ' . (NaabStore::isInitialized() ? 'initialized' : 'not initialized') . PHP_EOL;
            echo 'outside web root: ' . ($diag['outside_root'] ? 'yes' : 'no') . PHP_EOL;
            echo 'directory mode: ' . ($diag['mode'] !== null ? (string) $diag['mode'] : 'n/a (Windows ACLs are not exposed by PHP)') . PHP_EOL;
            echo 'candidates:' . PHP_EOL;
            foreach ($diag['candidates'] as $candidate) {
                echo '  ' . $candidate['path'] . '  [' . $candidate['kind'] . ', ' . $candidate['source'] . ']  ' . $candidate['result'] . PHP_EOL;
            }
            echo 'note: this is the ' . $diag['context'] . ' execution context only; a web server may run as a different user.' . PHP_EOL;
            exit(0);
        }
        if ($arg === '--diff') {
            $paths = array_slice($args, $idx + 1, 2);
            if (count($paths) !== 2) {
                fwrite(STDERR, 'Usage: php naab-syscheck.php --diff OLD.json NEW.json' . PHP_EOL);
                exit(1);
            }
            $reports = [];
            foreach ($paths as $path) {
                if (!is_string($path) || $path === '' || !is_file($path)) {
                    fwrite(STDERR, 'Error: report file missing or larger than 10 MB: ' . (string) $path . PHP_EOL);
                    exit(1);
                }
                $size = @filesize($path);
                if ($size === false || $size > 10 * 1024 * 1024) {
                    fwrite(STDERR, 'Error: report file missing or larger than 10 MB: ' . $path . PHP_EOL);
                    exit(1);
                }
                $raw = @file_get_contents($path);
                $decoded = is_string($raw) ? json_decode($raw, true) : null;
                if (!is_array($decoded) || !isset($decoded['schema'])
                    || strpos((string) $decoded['schema'], 'naab-syscheck.report/') !== 0
                    || !isset($decoded['sections']) || !is_array($decoded['sections'])) {
                    fwrite(STDERR, 'Error: not a NaaB SysCheck report JSON: ' . $path . PHP_EOL);
                    exit(1);
                }
                $reports[] = $decoded;
            }
            $json = json_encode(naab_diff_reports($reports[0], $reports[1]),
                JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
            if (!is_string($json)) {
                fwrite(STDERR, 'Error: failed to encode diff' . PHP_EOL);
                exit(1);
            }
            echo $json, PHP_EOL;
            exit(0);
        }
        if ($arg === '--report' || $arg === '--report-shareable') {
            try {
                if (NaabStore::init()) {
                    $GLOBALS['NAAB_CONFIG'] = naab_config_with_settings((array) $GLOBALS['NAAB_SYSCHECK_CONFIG'], NaabStore::settings());
                }
                $report = naab_build_report();
                if ($arg === '--report-shareable') {
                    $report = naab_redact_report_for_sharing($report);
                }
                $json = json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
            } catch (Throwable $e) {
                fwrite(STDERR, 'Error: failed to build JSON report' . PHP_EOL);
                exit(1);
            }
            if (!is_string($json)) {
                fwrite(STDERR, 'Error: failed to encode JSON report' . PHP_EOL);
                exit(1);
            }
            echo $json, PHP_EOL;
            exit(0);
        }
    }
    fwrite(STDERR, 'NaaB SysCheck ' . NAAB_SYSCHECK_VERSION . PHP_EOL);
    fwrite(STDERR, 'Upload this single file and open it in a browser to create your password.' . PHP_EOL);
    fwrite(STDERR, '  php naab-syscheck.php --report    Print a diagnostic JSON report (local CLI)' . PHP_EOL);
    fwrite(STDERR, '  php naab-syscheck.php --report-shareable  Print a redacted shareable JSON report' . PHP_EOL);
    fwrite(STDERR, '  php naab-syscheck.php --diff OLD.json NEW.json  Compare two exported reports' . PHP_EOL);
    fwrite(STDERR, '  php naab-syscheck.php --storage   Show the private data directory and status' . PHP_EOL);
    exit(1);
}

/**
 * Same-origin check for POSTs when the browser sends Origin. The CSRF token
 * is the primary defence; this additionally defeats cookie-tossing from a
 * sibling subdomain (SameSite=Lax still sends cookies on same-site POSTs).
 * Absent Origin (older browsers, some proxies) is allowed: token still applies.
 */
function naab_origin_ok()
{
    $origin = isset($_SERVER['HTTP_ORIGIN']) ? trim((string) $_SERVER['HTTP_ORIGIN']) : '';
    if ($origin === '') {
        return true;
    }
    $host = isset($_SERVER['HTTP_HOST']) ? strtolower(trim((string) $_SERVER['HTTP_HOST'])) : '';
    if ($host === '' || strtolower($origin) === 'null') {
        return false;
    }
    $scheme = strtolower((string) parse_url($origin, PHP_URL_SCHEME));
    if (!in_array($scheme, ['http', 'https'], true)) {
        return false;
    }
    // On an HTTPS request, reject http:// Origins (cross-scheme downgrade).
    if (naab_is_https() && $scheme !== 'https') {
        return false;
    }
    $originHost = parse_url($origin, PHP_URL_HOST);
    if (!is_string($originHost) || $originHost === '') {
        return false;
    }
    $originPort = parse_url($origin, PHP_URL_PORT);
    $originAuthority = strtolower($originHost) . ($originPort !== null ? ':' . $originPort : '');
    if ($originAuthority === $host) {
        return true;
    }
    // Default-port spellings: Origin omits :80/:443, Host may include them.
    $defaultPort = $scheme === 'https' ? 443 : 80;
    return $originPort === null && $host === strtolower($originHost) . ':' . $defaultPort;
}

function naab_dispatch(array $config, $nonce)
{
    // Only GET/HEAD (read) and POST (state changes) exist here. Anything
    // else is refused before storage, session or routing, so e.g. an
    // authenticated PUT ?action=print can never reach the report. HEAD
    // follows the GET paths; the server strips the body.
    $requestMethod = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string) $_SERVER['REQUEST_METHOD']) : 'GET';
    if (!in_array($requestMethod, ['GET', 'HEAD', 'POST'], true)) {
        if (naab_is_https()) {
            naab_send_hsts_header();
        }
        http_response_code(405);
        header('Allow: GET, HEAD, POST');
        echo naab_render_error_page('ui.access_denied', 'ui.csrf_error', $nonce, 405);
        return;
    }

    // Private storage is mandatory. The document root is never used, but a
    // verified private directory under the system temporary directory is an
    // acceptable last resort (see NaabStore::candidateBases()).
    if (!NaabStore::init()) {
        naab_log_error('NaaB SysCheck storage unavailable: ' . NaabStore::error());
        // Persisted settings are unreachable in this state, so HSTS here
        // can only use the file-level trusted proxies (already loaded).
        if (naab_is_https()) {
            naab_send_hsts_header();
        }
        http_response_code(500);
        echo naab_render_storage_error($nonce);
        return;
    }
    if (NaabStore::stateExists() && !NaabStore::isInitialized()) {
        naab_log_error('NaaB SysCheck state rejected: ' . NaabStore::error());
        if (naab_is_https()) {
            naab_send_hsts_header();
        }
        http_response_code(500);
        echo naab_render_storage_error($nonce);
        return;
    }

    // Persisted settings override file defaults. Load them before starting the
    // session so HTTPS detection can use the configured trusted proxies.
    $config = naab_config_with_settings((array) $GLOBALS['NAAB_SYSCHECK_CONFIG'], NaabStore::settings());
    $GLOBALS['NAAB_CONFIG'] = $config;

    // HSTS is decided only now, with persisted trusted proxies applied, so
    // X-Forwarded-Proto from a Settings-configured proxy is honoured.
    if (naab_is_https()) {
        naab_send_hsts_header();
    }

    // The IP allowlist gate runs before any session is created: a denied
    // client receives no session cookie and consumes no session storage.
    $allowedIps = (array) $config['allowed_ips'];
    if ($allowedIps && !naab_ip_in_list(naab_client_ip(), $allowedIps)) {
        http_response_code(403);
        echo naab_render_error_page('ui.access_denied', 'ui.ip_denied', $nonce, 403);
        return;
    }

    if (!NaabSession::start($config)) {
        http_response_code(500);
        echo naab_render_error_page('ui.access_denied', 'ui.session_error', $nonce, 500);
        return;
    }

    $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string) $_SERVER['REQUEST_METHOD']) : 'GET';
    $action = naab_get('action');

    if (!NaabStore::isInitialized()) {
        if ($method === 'POST') {
            if (!naab_origin_ok()) {
                http_response_code(403);
                echo naab_render_error_page('ui.access_denied', 'ui.csrf_error', $nonce, 403);
                return;
            }
            if (naab_post('action') === null || !naab_csrf_valid(naab_post('csrf'))) {
                http_response_code(403);
                echo naab_render_error_page('ui.access_denied', 'ui.csrf_error', $nonce, 403);
                return;
            }
            if (naab_post('action') === 'setup') {
                naab_handle_setup($nonce);
                return;
            }
            http_response_code(400);
            echo naab_render_error_page('ui.access_denied', 'setup.err_unavailable', $nonce, 400);
            return;
        }
        echo naab_render_setup(naab_csrf_token(), $nonce);
        return;
    }

    if ($method === 'POST') {
        if (!naab_origin_ok()) {
            http_response_code(403);
            echo naab_render_error_page('ui.access_denied', 'ui.csrf_error', $nonce, 403);
            return;
        }
        $postAction = naab_post('action');
        if ($postAction === null) {
            http_response_code(400);
            echo naab_render_error_page('ui.access_denied', 'ui.csrf_error', $nonce, 400);
            return;
        }
        if (!naab_csrf_valid(naab_post('csrf'))) {
            http_response_code(403);
            echo naab_render_error_page('ui.access_denied', 'ui.csrf_error', $nonce, 403);
            return;
        }
        if ($postAction === 'login') {
            naab_handle_login($config, $nonce);
            return;
        }
        if ($postAction === 'logout') {
            NaabAuth::logout();
            naab_redirect(naab_self_url());
        }
        if ($postAction === 'refresh') {
            if (!NaabAuth::isAuthenticated()) {
                echo naab_render_login(naab_csrf_token(), $nonce);
                return;
            }
            naab_redirect(naab_self_url());
        }
        if ($postAction === 'export' || $postAction === 'export_shareable') {
            naab_handle_export($nonce, $postAction === 'export_shareable');
            return;
        }
        if ($postAction === 'save_settings') {
            naab_handle_settings($nonce);
            return;
        }
        if ($postAction === 'change_password') {
            naab_handle_change_password($nonce);
            return;
        }
        if ($postAction === 'setup') {
            http_response_code(400);
            echo naab_render_error_page('ui.access_denied', 'setup.err_unavailable', $nonce, 400);
            return;
        }
        http_response_code(400);
        echo naab_render_error_page('ui.access_denied', 'ui.csrf_error', $nonce, 400);
        return;
    }

    if ($action === 'export') {
        http_response_code(405);
        header('Allow: POST');
        echo naab_render_error_page('ui.access_denied', 'ui.csrf_error', $nonce, 405);
        return;
    }

    if ($action === 'print') {
        if (!NaabAuth::isAuthenticated()) {
            echo naab_render_login(naab_csrf_token(), $nonce);
            return;
        }
        $report = naab_build_report();
        echo naab_render_dashboard($report, naab_csrf_token(), $nonce, true);
        return;
    }

    if (naab_get('view') === 'settings') {
        if (!NaabAuth::isAuthenticated()) {
            echo naab_render_login(naab_csrf_token(), $nonce);
            return;
        }
        $messages = [];
        if (isset($_SESSION['naab_flash']) && is_array($_SESSION['naab_flash'])) {
            $messages[] = $_SESSION['naab_flash'];
            unset($_SESSION['naab_flash']);
        }
        echo naab_render_settings(naab_csrf_token(), $nonce, naab_settings_view($config), $messages);
        return;
    }

    if (NaabAuth::isAuthenticated()) {
        $report = naab_build_report();
        echo naab_render_dashboard($report, naab_csrf_token(), $nonce, false);
        return;
    }

    echo naab_render_login(naab_csrf_token(), $nonce);
}

/** Settings values exposed to the Settings view. */
function naab_settings_view(array $config)
{
    return [
        'session_idle_timeout' => (int) $config['session_idle_timeout'],
        'command_probes'       => (bool) $config['command_probes'],
        'show_sensitive_paths' => (bool) $config['show_sensitive_paths'],
        'allowed_ips'          => (array) $config['allowed_ips'],
        'trusted_proxies'      => (array) $config['trusted_proxies'],
    ];
}

function naab_handle_setup($nonce)
{
    if (NaabStore::isInitialized()) {
        http_response_code(400);
        echo naab_render_error_page('ui.access_denied', 'setup.err_unavailable', $nonce, 400);
        return;
    }
    $throttle = new NaabThrottle('setup-' . NaabStore::installId(), 10, 300);
    $lockSeconds = $throttle->remainingLockSeconds();
    if ($lockSeconds > 0) {
        http_response_code(429);
        header('Retry-After: ' . $lockSeconds);
        echo naab_render_setup(naab_csrf_token(), $nonce, 'setup.err_locked');
        return;
    }
    $password = naab_post('password');
    $confirm  = naab_post('password_confirm');
    if (!is_string($password) || !is_string($confirm)) {
        $throttle->registerFailure();
        echo naab_render_setup(naab_csrf_token(), $nonce, 'setup.err_length');
        return;
    }
    $length = naab_text_length($password);
    if ($length < 12 || strlen($password) > 1024 || strpos($password, "\0") !== false) {
        $throttle->registerFailure();
        echo naab_render_setup(naab_csrf_token(), $nonce, 'setup.err_length');
        return;
    }
    if (!hash_equals($password, $confirm)) {
        $throttle->registerFailure();
        echo naab_render_setup(naab_csrf_token(), $nonce, 'setup.err_mismatch');
        return;
    }

    $hash = password_hash($password, PASSWORD_DEFAULT);
    if (!is_string($hash) || !NaabStore::initialize($hash)) {
        // A concurrent request may have completed setup first. Never overwrite
        // an existing installation; send the visitor to the login page instead.
        if (NaabStore::isInitialized()) {
            naab_redirect(naab_self_url());
        }
        $throttle->registerFailure();
        echo naab_render_setup(naab_csrf_token(), $nonce, 'setup.err_storage');
        return;
    }

    $throttle->clear();
    if (!naab_session_regenerate()) {
        // The installation exists; send the visitor to login on a fresh
        // session instead of continuing on the pre-setup session ID.
        $_SESSION = [];
        naab_redirect(naab_self_url());
    }
    $_SESSION['naab_auth'] = true;
    $_SESSION['naab_auth_version'] = NaabStore::authVersion();
    $_SESSION['naab_created'] = time();
    $_SESSION['naab_last'] = time();
    $_SESSION['naab_fails'] = 0;
    naab_csrf_rotate();
    naab_redirect(naab_self_url());
}

function naab_handle_login(array $config, $nonce)
{
    if (NaabAuth::isAuthenticated()) {
        naab_redirect(naab_self_url());
    }
    $throttle = new NaabThrottle(NaabStore::installId(), (int) $config['login_max_attempts'], (int) $config['login_lockout_seconds']);

    $lockSeconds = $throttle->remainingLockSeconds();
    if ($lockSeconds > 0) {
        http_response_code(429);
        header('Retry-After: ' . $lockSeconds);
        echo naab_render_login(naab_csrf_token(), $nonce, null, $lockSeconds);
        return;
    }

    $password = naab_post('password');
    if (!is_string($password) || $password === '') {
        // No guess was made: do not count empty submissions against the
        // throttle buckets (they would let an attacker farm the
        // install-wide lockout at zero cost).
        echo naab_render_login(naab_csrf_token(), $nonce, 'ui.login_missing');
        return;
    }

    // Count the attempt atomically before the expensive verification so
    // parallel requests cannot all slip past the lock check together. The
    // reservation itself decides: a burst member beyond the budget (or
    // arriving while already locked) is refused without verification.
    $reservedFails = $throttle->reserveAttempt();
    if ($throttle->reserveAttemptExhausted()) {
        $lockSeconds = $throttle->remainingLockSeconds();
        if ($lockSeconds <= 0) {
            $lockSeconds = (int) $config['login_lockout_seconds'];
        }
        http_response_code(429);
        header('Retry-After: ' . $lockSeconds);
        echo naab_render_login(naab_csrf_token(), $nonce, null, $lockSeconds);
        return;
    }
    if (!NaabAuth::login($password)) {
        $throttle->penaltyDelay($reservedFails);
        $lockSeconds = $throttle->remainingLockSeconds();
        if ($lockSeconds > 0) {
            http_response_code(429);
            header('Retry-After: ' . $lockSeconds);
            echo naab_render_login(naab_csrf_token(), $nonce, null, $lockSeconds);
            return;
        }
        echo naab_render_login(naab_csrf_token(), $nonce, 'ui.login_error');
        return;
    }

    $throttle->clear();
    naab_redirect(naab_self_url());
}

function naab_handle_settings($nonce)
{
    if (!NaabAuth::isAuthenticated()) {
        echo naab_render_login(naab_csrf_token(), $nonce);
        return;
    }
    $input = isset($_POST['settings']) && is_array($_POST['settings']) ? $_POST['settings'] : $_POST;
    $base = naab_settings_view((array) $GLOBALS['NAAB_CONFIG']);
    $timeoutStr = trim(naab_input_string($input, 'session_idle_timeout'));
    $rawTimeout = ctype_digit($timeoutStr) ? (int) $timeoutStr : 0;
    $messages = [];
    if ($rawTimeout < 300 || $rawTimeout > 86400) {
        $messages[] = ['type' => 'error', 'text' => 'settings.err_timeout'];
        echo naab_render_settings(naab_csrf_token(), $nonce, $base, $messages);
        return;
    }

    list($settings, $bad) = naab_settings_from_post($input, $base);
    if ($bad) {
        $messages[] = ['type' => 'error', 'text' => 'settings.err_ip', 'extra' => implode(', ', $bad)];
        echo naab_render_settings(naab_csrf_token(), $nonce, naab_settings_view($settings), $messages);
        return;
    }

    $stored = naab_settings_view($settings);
    // Step-up authentication: widening network trust or enabling probes /
    // full-path display must not be possible from a bare hijacked session.
    $sensitiveChange = (!empty($stored['command_probes']) && empty($base['command_probes']))
        || (!empty($stored['show_sensitive_paths']) && empty($base['show_sensitive_paths']))
        || array_values($stored['allowed_ips']) !== array_values((array) $base['allowed_ips'])
        || array_values($stored['trusted_proxies']) !== array_values((array) $base['trusted_proxies'])
        || (int) $stored['session_idle_timeout'] > (int) $base['session_idle_timeout'];
    if ($sensitiveChange) {
        $currentPw = naab_post('current_password');
        if (!is_string($currentPw) || $currentPw === '') {
            $messages[] = ['type' => 'error', 'text' => 'settings.err_reauth'];
            echo naab_render_settings(naab_csrf_token(), $nonce, $stored, $messages);
            return;
        }
        $throttle = new NaabThrottle(
            NaabStore::installId(),
            (int) naab_config('login_max_attempts', 5),
            (int) naab_config('login_lockout_seconds', 300)
        );
        if ($throttle->remainingLockSeconds() > 0) {
            http_response_code(429);
            header('Retry-After: ' . $throttle->remainingLockSeconds());
            $messages[] = ['type' => 'error', 'text' => 'settings.err_locked'];
            echo naab_render_settings(naab_csrf_token(), $nonce, $stored, $messages);
            return;
        }
        $reservedFails = $throttle->reserveAttempt();
        if ($throttle->reserveAttemptExhausted()) {
            $lockSeconds = $throttle->remainingLockSeconds();
            http_response_code(429);
            header('Retry-After: ' . ($lockSeconds > 0 ? $lockSeconds : (int) naab_config('login_lockout_seconds', 300)));
            $messages[] = ['type' => 'error', 'text' => 'settings.err_locked'];
            echo naab_render_settings(naab_csrf_token(), $nonce, $stored, $messages);
            return;
        }
        $pwHash = NaabStore::passwordHash();
        if (!is_string($pwHash) || strlen($currentPw) > 4096 || !password_verify($currentPw, $pwHash)) {
            $throttle->penaltyDelay($reservedFails);
            $lockSeconds = $throttle->remainingLockSeconds();
            if ($lockSeconds > 0) {
                http_response_code(429);
                header('Retry-After: ' . $lockSeconds);
                $messages[] = ['type' => 'error', 'text' => 'settings.err_locked'];
            } else {
                $messages[] = ['type' => 'error', 'text' => 'settings.err_reauth'];
            }
            echo naab_render_settings(naab_csrf_token(), $nonce, $stored, $messages);
            return;
        }
        $throttle->clear();
    }
    // Never persist a configuration that would lock this client out on the
    // next request (the allowlist gate runs before the Settings page).
    if ($stored['allowed_ips']) {
        $proposedIp = naab_client_ip_from_list($stored['trusted_proxies']);
        if (!naab_ip_in_list($proposedIp, $stored['allowed_ips'])) {
            $messages[] = ['type' => 'error', 'text' => 'settings.err_lockout'];
            echo naab_render_settings(naab_csrf_token(), $nonce, $stored, $messages);
            return;
        }
    }
    if (!NaabStore::updateSettings($stored)) {
        $messages[] = ['type' => 'error', 'text' => 'settings.err_save'];
        echo naab_render_settings(naab_csrf_token(), $nonce, $stored, $messages);
        return;
    }

    $_SESSION['naab_flash'] = ['type' => 'ok', 'text' => 'settings.saved'];
    naab_redirect(naab_self_url() . '?view=settings');
}

function naab_handle_change_password($nonce)
{
    if (!NaabAuth::isAuthenticated()) {
        echo naab_render_login(naab_csrf_token(), $nonce);
        return;
    }
    $current = naab_post('current_password');
    $new     = naab_post('new_password');
    $confirm = naab_post('new_password_confirm');
    $settings = naab_settings_view((array) $GLOBALS['NAAB_CONFIG']);
    $messages = [];

    // The current-password verification is a guessing oracle for anyone
    // holding a session; throttle it exactly like login.
    $throttle = new NaabThrottle(
        NaabStore::installId(),
        (int) naab_config('login_max_attempts', 5),
        (int) naab_config('login_lockout_seconds', 300)
    );
    if ($throttle->remainingLockSeconds() > 0) {
        http_response_code(429);
        header('Retry-After: ' . $throttle->remainingLockSeconds());
        $messages[] = ['type' => 'error', 'text' => 'settings.err_locked'];
        echo naab_render_settings(naab_csrf_token(), $nonce, $settings, $messages);
        return;
    }

    $length = is_string($new) ? naab_text_length($new) : 0;
    if (!is_string($new) || $length < 12 || strlen((string) $new) > 1024 || strpos((string) $new, "\0") !== false) {
        $messages[] = ['type' => 'error', 'text' => 'settings.err_password_length'];
    } elseif (!is_string($confirm) || !hash_equals($new, $confirm)) {
        $messages[] = ['type' => 'error', 'text' => 'settings.err_password_mismatch'];
    } else {
        $reservedFails = $throttle->reserveAttempt();
        if ($throttle->reserveAttemptExhausted()) {
            $lockSeconds = $throttle->remainingLockSeconds();
            http_response_code(429);
            header('Retry-After: ' . ($lockSeconds > 0 ? $lockSeconds : (int) naab_config('login_lockout_seconds', 300)));
            $messages[] = ['type' => 'error', 'text' => 'settings.err_locked'];
        } else {
            $changeResult = NaabAuth::changePasswordDetailed(is_string($current) ? $current : '', $new);
            if ($changeResult === 'saved_session_failed') {
                // The password already changed; only the session upgrade
                // failed. Never report this as a wrong current password.
                $throttle->clear();
                echo naab_render_login(naab_csrf_token(), $nonce, 'settings.err_password_changed_relogin');
                return;
            }
            if ($changeResult !== 'ok') {
                $throttle->penaltyDelay($reservedFails);
                if ($changeResult === 'save_failed') {
                    $errorKey = 'settings.err_save';
                } else {
                    $lockSeconds = $throttle->remainingLockSeconds();
                    if ($lockSeconds > 0) {
                        http_response_code(429);
                        header('Retry-After: ' . $lockSeconds);
                        $errorKey = 'settings.err_locked';
                    } else {
                        $errorKey = 'settings.err_current';
                    }
                }
                $messages[] = ['type' => 'error', 'text' => $errorKey];
            } else {
                $throttle->clear();
            }
        }
    }

    if ($messages) {
        echo naab_render_settings(naab_csrf_token(), $nonce, $settings, $messages);
        return;
    }

    $_SESSION['naab_flash'] = ['type' => 'ok', 'text' => 'settings.password_changed'];
    naab_redirect(naab_self_url() . '?view=settings');
}

function naab_handle_export($nonce, $shareable = false)
{
    if (!NaabAuth::isAuthenticated()) {
        http_response_code(401);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo json_encode(['error' => 'unauthorized'], JSON_UNESCAPED_UNICODE);
        return;
    }
    $report = naab_build_report();
    if ($shareable) {
        $report = naab_redact_report_for_sharing($report);
    }
    $json = json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    if ($json === false) {
        http_response_code(500);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['error' => 'report_encoding_failed']);
        return;
    }
    naab_json_header('naab-syscheck-' . ($shareable ? 'shareable-' : '') . date('Ymd-His') . '.json');
    $outputHandler = naab_safe_ini_get('output_handler');
    if (!naab_ini_bool(naab_safe_ini_get('zlib.output_compression'))
        && (!is_string($outputHandler) || trim($outputHandler) === '')) {
        // A gzhandler output_handler would compress the body while this
        // header claimed the uncompressed length.
        header('Content-Length: ' . strlen($json));
    }
    echo $json;
}

/** Functions the tool cannot operate without at all (fail closed, plainly). */
function naab_prerequisites_missing()
{
    foreach (['json_encode', 'json_decode', 'password_hash', 'password_verify', 'password_get_info', 'random_bytes', 'hash', 'hash_equals'] as $fn) {
        if (!function_exists($fn)) {
            return true;
        }
    }
    return false;
}

function naab_bootstrap(array $rawConfig)
{
    if (defined('NAAB_SYSCHECK_NO_BOOT') && NAAB_SYSCHECK_NO_BOOT) {
        $GLOBALS['NAAB_CONFIG'] = naab_config_load($rawConfig);
        return;
    }

    if (naab_prerequisites_missing()) {
        $message = 'NaaB SysCheck requires PHP functions that are disabled by this server configuration (json, password hashing, random_bytes).';
        if (PHP_SAPI === 'cli') {
            fwrite(STDERR, 'Error: ' . $message . PHP_EOL);
        } else {
            if (function_exists('http_response_code')) {
                @http_response_code(500);
            }
            if (function_exists('header')) {
                @header('Content-Type: text/plain; charset=utf-8');
                @header('X-Content-Type-Options: nosniff');
                if (naab_is_https()) {
                    naab_send_hsts_header();
                }
            }
            echo $message;
        }
        exit(1);
    }

    $config = naab_config_load($rawConfig);
    $GLOBALS['NAAB_CONFIG'] = $config;

    if (PHP_SAPI === 'cli') {
        try {
            naab_cli_entry();
        } catch (Throwable $e) {
            fwrite(STDERR, 'Error: NaaB SysCheck failed (' . $e->getMessage() . ')' . PHP_EOL);
            exit(1);
        }
        return;
    }

    $nonce = '';
    try {
        $nonce = naab_nonce();
        // HSTS is deferred (null): HTTPS detection must first apply the
        // persisted trusted proxies, which happens in naab_dispatch().
        naab_send_security_headers($nonce, null);
        if (function_exists('ob_start')) {
            ob_start();
        }
        if (function_exists('set_error_handler')) {
            set_error_handler('naab_error_handler');
        }
        naab_dispatch($config, $nonce);
    } catch (Throwable $e) {
        naab_log_error('NaaB SysCheck failure: ' . $e->getMessage());
        if (function_exists('ob_get_level') && ob_get_level() > 0 && function_exists('ob_clean')) {
            ob_clean();
        }
        if (!naab_headers_sent() && function_exists('http_response_code')) {
            @http_response_code(500);
        }
        echo naab_render_error_page('ui.access_denied', 'ui.session_error', $nonce, 500);
    }
    if (function_exists('restore_error_handler')) {
        restore_error_handler();
    }
    if (function_exists('ob_get_level') && ob_get_level() > 0 && function_exists('ob_end_flush')) {
        ob_end_flush();
    }
}

naab_bootstrap($NAAB_SYSCHECK_CONFIG);

