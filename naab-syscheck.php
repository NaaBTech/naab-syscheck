<?php
/**
 * ============================================================================
 *  NaaB SysCheck v1.2.0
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
 *  language              string   'en' (English, default, LTR) or 'fa' (RTL).
 *  allowed_ips           array    Optional IPv4/IPv6 addresses or CIDR ranges.
 *  trusted_proxies       array    Proxies whose X-Forwarded-* headers are trusted.
 *  command_probes        bool     Allow allow-listed read-only version probes.
 *  show_sensitive_paths  bool     Show full filesystem paths in reports.
 *  session_idle_timeout  int      Seconds before an idle session is dropped.
 *  login_max_attempts    int      Failed logins before temporary lockout.
 *  login_lockout_seconds int      Lockout duration in seconds.
 *
 *  ---------------------------------------------------------------------------
 *  CLI (local maintenance only)
 *  ---------------------------------------------------------------------------
 *  php naab-syscheck.php --report    Print a diagnostic JSON report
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
 *  LICENSE: MIT. Provided as-is, without warranty.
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

/* ============================================================================
 *  CORE: configuration helpers, formatting, filesystem, safety utilities
 * ==========================================================================*/

if (!defined('NAAB_SYSCHECK_VERSION')) {
    define('NAAB_SYSCHECK_VERSION', '1.2.0');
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
        'language'              => 'en',
        'command_probes'        => false,
        'show_sensitive_paths'  => false,
        'session_idle_timeout'  => 1800,
        'login_max_attempts'    => 5,
        'login_lockout_seconds' => 300,
    ];

    $config = array_merge($defaults, $raw);

    $config['allowed_ips']          = is_array($config['allowed_ips']) ? array_values($config['allowed_ips']) : [];
    $config['trusted_proxies']      = is_array($config['trusted_proxies']) ? array_values($config['trusted_proxies']) : [];
    $config['language']             = in_array($config['language'], ['fa', 'en'], true) ? $config['language'] : 'en';
    $config['command_probes']       = (bool) $config['command_probes'];
    $config['show_sensitive_paths'] = (bool) $config['show_sensitive_paths'];
    $config['session_idle_timeout'] = max(60, (int) $config['session_idle_timeout']);
    $config['login_max_attempts']   = max(3, min(20, (int) $config['login_max_attempts']));
    $config['login_lockout_seconds'] = max(30, min(86400, (int) $config['login_lockout_seconds']));

    return $config;
}

function naab_config($key, $default = null)
{
    return array_key_exists($key, $GLOBALS['NAAB_CONFIG']) ? $GLOBALS['NAAB_CONFIG'][$key] : $default;
}

/** Merge persisted settings (from private storage) over file defaults. */
function naab_config_with_settings(array $raw, array $settings)
{
    $allowed = ['language', 'allowed_ips', 'trusted_proxies', 'command_probes', 'show_sensitive_paths', 'session_idle_timeout'];
    foreach ($allowed as $key) {
        if (array_key_exists($key, $settings)) {
            $raw[$key] = $settings[$key];
        }
    }
    return naab_config_load($raw);
}

/** Validate and normalise settings submitted from the Settings page. */
function naab_settings_from_post(array $input, array $base)
{
    $settings = $base;
    $settings['language'] = isset($input['language']) && in_array($input['language'], ['fa', 'en'], true)
        ? $input['language'] : $base['language'];
    $timeout = isset($input['session_idle_timeout']) ? (int) $input['session_idle_timeout'] : (int) $base['session_idle_timeout'];
    $settings['session_idle_timeout'] = max(300, min(86400, $timeout));
    $settings['command_probes'] = !empty($input['command_probes']);
    $settings['show_sensitive_paths'] = !empty($input['show_sensitive_paths']);

    list($ips, $badIps) = naab_parse_ip_list(isset($input['allowed_ips']) ? (string) $input['allowed_ips'] : '');
    list($proxies, $badProxies) = naab_parse_ip_list(isset($input['trusted_proxies']) ? (string) $input['trusted_proxies'] : '');
    $settings['allowed_ips'] = $ips;
    $settings['trusted_proxies'] = $proxies;

    return [$settings, array_merge($badIps, $badProxies)];
}

/** Parse newline/comma separated IPs and CIDR ranges. */
function naab_parse_ip_list($text)
{
    $valid = [];
    $invalid = [];
    $parts = preg_split('/[\s,]+/', trim((string) $text));
    foreach ((array) $parts as $part) {
        $part = trim($part);
        if ($part === '') {
            continue;
        }
        $check = strpos($part, '/') !== false ? explode('/', $part, 2)[0] : $part;
        if (filter_var($check, FILTER_VALIDATE_IP) === false) {
            $invalid[] = naab_truncate($part, 60);
            continue;
        }
        if (strpos($part, '/') !== false) {
            $bitsRaw = explode('/', $part, 2)[1];
            if (!ctype_digit($bitsRaw)) {
                $invalid[] = naab_truncate($part, 60);
                continue;
            }
            $bits = (int) $bitsRaw;
            $max = strpos($check, ':') !== false ? 128 : 32;
            if ($bits < 0 || $bits > $max) {
                $invalid[] = naab_truncate($part, 60);
                continue;
            }
        }
        if (!in_array($part, $valid, true)) {
            $valid[] = $part;
        }
    }
    return [$valid, $invalid];
}

/** Persist the visitor's language choice and return it. */
function naab_set_language($lang)
{
    if (!in_array($lang, ['fa', 'en'], true)) {
        return false;
    }
    $_SESSION['naab_lang'] = $lang;
    $GLOBALS['NAAB_LANG'] = $lang;
    if (!headers_sent()) {
        setcookie('NAAB_LANG', $lang, [
            'expires'  => time() + 31536000,
            'path'     => '/',
            'secure'   => naab_is_https(),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }
    return true;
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
    $lang = isset($GLOBALS['NAAB_LANG']) ? $GLOBALS['NAAB_LANG'] : 'en';
    $cacheKey = $lang . '|' . $key;
    if (isset($cache[$cacheKey])) {
        return $cache[$cacheKey];
    }
    $dict = naab_dictionary();
    $index = $lang === 'fa' ? 0 : 1;
    $out = null;
    if (isset($dict[$key]) && isset($dict[$key][$index])) {
        $out = $dict[$key][$index];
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

function naab_ini_bool($value)
{
    if (is_bool($value)) {
        return $value;
    }
    if ($value === null) {
        return null;
    }
    $v = strtolower(trim((string) $value));
    if (in_array($v, ['1', 'on', 'yes', 'true'], true)) {
        return true;
    }
    if (in_array($v, ['0', 'off', 'no', 'false', 'none', ''], true)) {
        return false;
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
    if (!preg_match('/^(-?\d+(?:\.\d+)?)\s*([KMGTP]?)B?$/i', $v, $m)) {
        return null;
    }
    $number = (float) $m[1];
    $unit   = strtoupper($m[2]);
    $map    = ['' => 1, 'K' => 1024, 'M' => 1048576, 'G' => 1073741824, 'T' => 1099511627776, 'P' => 1125899906842624];
    return (int) round($number * $map[$unit]);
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

function naab_percent($part, $total, $decimals = 1)
{
    if (!is_numeric($part) || !is_numeric($total)) {
        return null;
    }
    $total = (float) $total;
    if ($total <= 0) {
        return null;
    }
    $value = ((float) $part / $total) * 100;
    if ($value < 0) {
        $value = 0;
    }
    if ($value > 100) {
        $value = 100;
    }
    return number_format($value, $decimals, '.', '');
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
    if ($days === 0 && $minutes > 0) {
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
    if (function_exists('mb_substr')) {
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
    foreach (['pass', 'secret', 'token', 'apikey', 'api_key', 'private', 'credential', 'cookie', 'auth', 'salt', 'dsn', 'pwd'] as $needle) {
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
    $value = preg_replace('/[\x00-\x1F\x7F]+/', ' ', (string) $value);
    $value = trim(preg_replace('/\s+/', ' ', $value));
    if ($value === '') {
        return null;
    }
    return naab_truncate($value, $max);
}

/**
 * Render an error_reporting() bitmask as named E_* constants.
 * Always derived from the actual mask and the constants of this PHP build.
 */
function naab_error_reporting_text($value)
{
    $mask = (int) $value;
    $bits = [];
    foreach ([
        'E_ERROR', 'E_WARNING', 'E_PARSE', 'E_NOTICE',
        'E_CORE_ERROR', 'E_CORE_WARNING', 'E_COMPILE_ERROR', 'E_COMPILE_WARNING',
        'E_USER_ERROR', 'E_USER_WARNING', 'E_USER_NOTICE', 'E_STRICT',
        'E_RECOVERABLE_ERROR', 'E_DEPRECATED', 'E_USER_DEPRECATED',
    ] as $name) {
        // E_STRICT is deprecated as of PHP 8.4; reading the constant warns.
        if ($name === 'E_STRICT' && defined('PHP_VERSION_ID') && PHP_VERSION_ID >= 80400) {
            continue;
        }
        if (defined($name)) {
            $bits[$name] = (int) constant($name);
        }
    }
    if ($mask === 0) {
        return naab_t('ui.none');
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
            $proto = strtolower(trim(explode(',', (string) $_SERVER['HTTP_X_FORWARDED_PROTO'])[0]));
            return ['https' => $proto === 'https', 'source' => 'trusted_proxy'];
        }
        return ['https' => strtolower((string) $_SERVER['HTTP_X_FORWARDED_SSL']) === 'on', 'source' => 'trusted_proxy'];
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
    $value = preg_replace("/'nonce-[^']*'/i", "'nonce-<redacted>'", $value);
    return preg_replace('/nonce-[^\s;\'"]+/i', 'nonce-<redacted>', $value);
}

/** Resolve the mount point, device and filesystem type for a path. */
function naab_mount_info($path)
{
    $out = ['mount' => null, 'device' => null, 'fs' => null];
    if (!is_string($path) || $path === '' || DIRECTORY_SEPARATOR === '\\') {
        return $out;
    }
    $mounts = naab_read_file('/proc/mounts', 131072);
    if ($mounts === null) {
        return $out;
    }
    $real = @realpath($path);
    if ($real === false) {
        $real = $path;
    }
    $bestLen = -1;
    foreach (preg_split('/\r?\n/', $mounts) as $line) {
        $parts = preg_split('/\s+/', trim($line));
        if (count($parts) < 3) {
            continue;
        }
        $mountPoint = str_replace('\\040', ' ', $parts[1]);
        if ($mountPoint === '') {
            continue;
        }
        $prefix = rtrim($mountPoint, '/') . '/';
        if ($real === $mountPoint || strpos($real . '/', $prefix) === 0) {
            if (strlen($mountPoint) > $bestLen) {
                $bestLen = strlen($mountPoint);
                $out['mount'] = $mountPoint;
                $out['device'] = $parts[0];
                $out['fs'] = naab_safe_version($parts[2]);
            }
        }
    }
    return $out;
}

/** Effective PHP upload temporary directory (explicit or default). */
function naab_upload_tmp_info()
{
    $configured = @ini_get('upload_tmp_dir');
    $explicit = is_string($configured) && trim($configured) !== '';
    $path = $explicit ? trim($configured) : (function_exists('sys_get_temp_dir') ? @sys_get_temp_dir() : null);
    return [
        'explicit' => $explicit,
        'path' => $path !== null && $path !== '' ? $path : null,
        'writable' => $path !== null && $path !== '' ? @is_writable($path) : null,
    ];
}

/** Effective local filesystem session.save_path, or null for non-file handlers. */
function naab_session_save_path()
{
    $handler = strtolower(trim((string) @ini_get('session.save_handler')));
    if ($handler !== '' && $handler !== 'files') {
        return null;
    }
    $path = @ini_get('session.save_path');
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

/* ---------------------------------------------------------------------------
 * Filesystem (read-only, bounded) helpers
 * -------------------------------------------------------------------------*/

function naab_read_file($path, $maxBytes = 65536)
{
    if (!is_string($path) || $path === '' || !@is_file($path) || !@is_readable($path)) {
        return null;
    }
    $size = @filesize($path);
    if ($size !== false && $size > $maxBytes * 8) {
        return null; // refuse unexpectedly large pseudo/regular files
    }
    $data = @file_get_contents($path, false, null, 0, $maxBytes);
    if ($data === false) {
        return null;
    }
    return $data;
}

function naab_list_dir($path, $max = 200)
{
    if (!is_string($path) || $path === '' || !@is_dir($path) || !@is_readable($path)) {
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
    if (!function_exists('fileowner') || !@file_exists($path)) {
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
    if (!@file_exists($path)) {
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

function naab_trusted_proxy($ip)
{
    $list = (array) naab_config('trusted_proxies', []);
    return $list && naab_ip_in_list($ip, $list);
}

function naab_is_https()
{
    $context = naab_https_context();
    return !empty($context['https']);
}

function naab_ip_in_cidr($ip, $cidr)
{
    if (strpos($cidr, '/') === false) {
        return $ip === $cidr;
    }
    list($subnet, $bitsRaw) = explode('/', $cidr, 2);
    if (!ctype_digit($bitsRaw)) {
        return false;
    }
    $bits = (int) $bitsRaw;
    $ipBin  = @inet_pton($ip);
    $netBin = @inet_pton($subnet);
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
    $remote = isset($_SERVER['REMOTE_ADDR']) ? trim((string) $_SERVER['REMOTE_ADDR']) : '';
    if ($remote === '' || filter_var($remote, FILTER_VALIDATE_IP) === false) {
        return '';
    }
    if (!naab_trusted_proxy($remote) || empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        return $remote;
    }
    // Walk right-to-left once through the X-Forwarded-For chain while each hop
    // is a trusted proxy, stopping at the first untrusted client address.
    $parts = array_map('trim', explode(',', (string) $_SERVER['HTTP_X_FORWARDED_FOR']));
    $guard = 0;
    while ($parts && $guard < 10) {
        $guard++;
        $candidate = array_pop($parts);
        if ($candidate === '' || filter_var($candidate, FILTER_VALIDATE_IP) === false) {
            break;
        }
        $remote = $candidate;
        if (!naab_trusted_proxy($remote)) {
            break;
        }
    }
    return $remote;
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
        if (session_status() === PHP_SESSION_ACTIVE) {
            return true;
        }
        if (!function_exists('session_start')) {
            self::$error = 'session_extension_unavailable';
            return false;
        }
        if (headers_sent()) {
            self::$error = 'headers_already_sent';
            return false;
        }

        $secure = naab_is_https();
        $name = 'NAABSYSCHECK';
        $hadSessionCookie = isset($_COOKIE[$name]) && is_string($_COOKIE[$name]);
        if (preg_match('/^[A-Za-z0-9]{1,32}$/', $name)) {
            @session_name($name);
        }
        $params = [
            'lifetime' => 0,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $secure,
            'httponly' => true,
            'samesite' => 'Lax',
        ];
        if (PHP_VERSION_ID >= 70300) {
            @session_set_cookie_params($params);
        } else {
            @session_set_cookie_params(0, '/; samesite=Lax', '', $secure, true);
        }

        @ini_set('session.use_strict_mode', '1');
        @ini_set('session.use_only_cookies', '1');
        @ini_set('session.use_trans_sid', '0');
        @ini_set('session.cookie_httponly', '1');
        @ini_set('session.cookie_secure', $secure ? '1' : '0');
        @ini_set('session.cookie_samesite', 'Lax');
        // PHP 8.4 deprecated changing these settings and now defaults to a
        // 32-character hexadecimal session ID. Keep the longer ID only where
        // it is still supported without deprecation.
        if (PHP_VERSION_ID < 80400) {
            @ini_set('session.sid_length', '48');
            @ini_set('session.sid_bits_per_character', '6');
        }

        if (!@session_start()) {
            self::$error = 'session_start_failed';
            return false;
        }

        $ua = isset($_SERVER['HTTP_USER_AGENT']) ? substr((string) $_SERVER['HTTP_USER_AGENT'], 0, 255) : '';
        $uaHash = hash('sha256', $ua);
        if (!isset($_SESSION['naab_ua'])) {
            $_SESSION['naab_ua'] = $uaHash;
            if (!isset($_SESSION['naab_created'])) {
                $_SESSION['naab_created'] = time();
                // A brand-new session already has a fresh ID. Only rotate an
                // ID supplied by the client, which is the fixation case.
                if ($hadSessionCookie) {
                    @session_regenerate_id(true);
                }
            }
        } elseif (!hash_equals((string) $_SESSION['naab_ua'], $uaHash)) {
            // Bind the session to the client's user agent. A mismatch means an
            // unexpected client: drop privileges rather than continue.
            $_SESSION = [];
            @session_regenerate_id(true);
            $_SESSION['naab_ua'] = $uaHash;
            $_SESSION['naab_created'] = time();
        }

        return true;
    }

    public static function age()
    {
        if (!isset($_SESSION['naab_created'])) {
            return 0;
        }
        return time() - (int) $_SESSION['naab_created'];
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

function naab_send_security_headers($nonce, $isHttps)
{
    if (headers_sent()) {
        return;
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
    private $file;
    private $maxAttempts;
    private $lockoutSeconds;

    public function __construct($seed, $maxAttempts = 5, $lockoutSeconds = 300)
    {
        $this->maxAttempts = (int) $maxAttempts;
        $this->lockoutSeconds = (int) $lockoutSeconds;
        $dir = NaabStore::dir();
        $ip = naab_client_ip();
        if ($dir && $ip !== '') {
            $key = hash('sha256', $seed . '|' . $ip);
            $this->file = rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . '.throttle-' . substr($key, 0, 32) . '.json';
        } else {
            $this->file = null;
        }
    }

    public function remainingLockSeconds()
    {
        $state = $this->read();
        $until = isset($state['until']) ? (int) $state['until'] : 0;
        $left = $until - time();
        return $left > 0 ? $left : 0;
    }

    public function attempts()
    {
        $state = $this->read();
        return isset($state['fails']) ? (int) $state['fails'] : 0;
    }

    public function registerFailure()
    {
        $now = time();
        $fp = null;
        if ($this->file) {
            $fp = @fopen($this->file, 'c+');
            if ($fp) {
                @chmod($this->file, 0600);
                @flock($fp, LOCK_EX);
            }
        }
        $state = $this->read($fp);
        $last = isset($state['last']) ? (int) $state['last'] : 0;
        $until = isset($state['until']) ? (int) $state['until'] : 0;
        $decayWindow = max($this->lockoutSeconds * 2, 3600);
        if ($last > 0 && ($now - $last) > $decayWindow && $until <= $now) {
            $state['fails'] = 0;
            $state['until'] = 0;
        }
        $fails = (isset($state['fails']) ? (int) $state['fails'] : 0) + 1;
        $state['fails'] = $fails;
        $state['last'] = $now;
        if ($fails >= $this->maxAttempts) {
            $over = $fails - $this->maxAttempts;
            $state['until'] = $now + min($this->lockoutSeconds * (1 + $over), 86400);
        }
        $this->write($state, $fp);
        if (is_resource($fp)) {
            @flock($fp, LOCK_UN);
            @fclose($fp);
        }
        $_SESSION['naab_fails'] = $fails;
        $_SESSION['naab_until'] = isset($state['until']) ? (int) $state['until'] : 0;
        $_SESSION['naab_fails_last'] = $now;
        // Small increasing delay to slow automated guessing.
        $delayMs = min(200 * $fails, 1500);
        usleep($delayMs * 1000);
        return $fails;
    }

    public function clear()
    {
        $_SESSION['naab_fails'] = 0;
        $_SESSION['naab_until'] = 0;
        $_SESSION['naab_fails_last'] = 0;
        if ($this->file) {
            @unlink($this->file);
        }
    }

    private function read($fp = null)
    {
        $state = ['fails' => 0, 'until' => 0, 'last' => 0];
        if (isset($_SESSION['naab_fails'])) {
            $state['fails'] = (int) $_SESSION['naab_fails'];
        }
        if (isset($_SESSION['naab_until'])) {
            $state['until'] = (int) $_SESSION['naab_until'];
        }
        if (isset($_SESSION['naab_fails_last'])) {
            $state['last'] = (int) $_SESSION['naab_fails_last'];
        }
        $raw = false;
        if (is_resource($fp)) {
            @rewind($fp);
            $raw = @fread($fp, 2048);
        } elseif ($this->file && @is_file($this->file)) {
            $raw = @file_get_contents($this->file, false, null, 0, 2048);
        }
        if (is_string($raw) && $raw !== '') {
            $decoded = json_decode($raw, true);
            if (is_array($decoded)) {
                $state['fails'] = max($state['fails'], isset($decoded['fails']) ? (int) $decoded['fails'] : 0);
                $state['until'] = max($state['until'], isset($decoded['until']) ? (int) $decoded['until'] : 0);
                $state['last']  = max($state['last'], isset($decoded['last']) ? (int) $decoded['last'] : 0);
            }
        }
        return $state;
    }

    private function write(array $state, $fp = null)
    {
        if (!$this->file) {
            return;
        }
        $json = json_encode([
            'fails' => (int) $state['fails'],
            'until' => (int) $state['until'],
            'last'  => isset($state['last']) ? (int) $state['last'] : time(),
        ]);
        if (!is_string($json)) {
            return;
        }
        if (is_resource($fp)) {
            @rewind($fp);
            @ftruncate($fp, 0);
            @fwrite($fp, $json);
            @fflush($fp);
            return;
        }
        @file_put_contents($this->file, $json, LOCK_EX);
        @chmod($this->file, 0600);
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
            if (session_status() === PHP_SESSION_ACTIVE) {
                @session_regenerate_id(true);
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
            if (session_status() === PHP_SESSION_ACTIVE) {
                @session_regenerate_id(true);
            }
            naab_csrf_rotate();
            return false;
        }
        $_SESSION['naab_last'] = time();
        return true;
    }

    public static function login($password)
    {
        if (!is_string($password) || $password === '') {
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
        @session_regenerate_id(true);
        $_SESSION['naab_auth'] = true;
        $_SESSION['naab_auth_version'] = NaabStore::authVersion();
        $_SESSION['naab_last'] = time();
        $_SESSION['naab_fails'] = 0;
        naab_csrf_rotate();
        return true;
    }

    /** Change the administrator password after verifying the current one. */
    public static function changePassword($current, $new)
    {
        if (!is_string($current) || !is_string($new) || $new === '') {
            return false;
        }
        $hash = NaabStore::passwordHash();
        if (!is_string($hash) || !password_verify($current, $hash)) {
            return false;
        }
        $newHash = password_hash($new, PASSWORD_DEFAULT);
        if (!is_string($newHash) || !NaabStore::savePasswordHash($newHash, true, $hash)) {
            return false;
        }
        @session_regenerate_id(true);
        $_SESSION['naab_auth'] = true;
        $_SESSION['naab_auth_version'] = NaabStore::authVersion();
        $_SESSION['naab_last'] = time();
        naab_csrf_rotate();
        return true;
    }

    public static function logout()
    {
        $_SESSION = [];
        if (session_status() === PHP_SESSION_ACTIVE) {
            @session_destroy();
        }
    }
}

/* ---------------------------------------------------------------------------
 * Bounded command execution (allow-listed, shell disabled, short timeout)
 * -------------------------------------------------------------------------*/

function naab_run_command(array $command, $timeoutMs = 800, $maxOutput = 4096)
{
    if (!naab_config('command_probes', false)) {
        return ['ok' => false, 'reason' => 'disabled', 'stdout' => '', 'stderr' => '', 'exit' => null];
    }
    if (!function_exists('proc_open')) {
        return ['ok' => false, 'reason' => 'proc_open_unavailable', 'stdout' => '', 'stderr' => '', 'exit' => null];
    }
    if (!$command) {
        return ['ok' => false, 'reason' => 'empty_command', 'stdout' => '', 'stderr' => '', 'exit' => null];
    }

    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $options = ['suppress_errors' => true];
    if (DIRECTORY_SEPARATOR === '\\') {
        $options['bypass_shell'] = true;
    }

    $pipes = [];
    $process = @proc_open($command, $descriptors, $pipes, null, null, $options);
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
            if (isset($pipes[$fd]) && is_resource($pipes[$fd]) && !feof($pipes[$fd])) {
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
        $write = null;
        $except = null;
        $ready = @stream_select($read, $write, $except, 0, 50000);
        if ($ready === false) {
            break;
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

    $exit = null;
    if ($timedOut) {
        @proc_terminate($process, 9);
    }
    foreach ([1, 2] as $fd) {
        if (isset($pipes[$fd]) && is_resource($pipes[$fd])) {
            @fclose($pipes[$fd]);
        }
    }
    $status = @proc_close($process);
    $exit = is_int($status) ? $status : null;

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

        $docRoot = self::documentRoot();
        $candidates = self::candidateBases($docRoot);
        $report = [];
        if (!$candidates) {
            self::$error = 'home_not_found';
            self::$candidates = $report;
            return false;
        }

        foreach ($candidates as $candidate) {
            $reason = null;
            $result = self::prepare($candidate['path'], $docRoot, $reason);
            $report[] = [
                'path'   => $candidate['path'],
                'kind'   => $candidate['kind'],
                'source' => $candidate['source'],
                'result' => $result !== null ? 'selected' : $reason,
            ];
            if ($result !== null) {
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
            self::$error = $reason;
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

    /** Where the selected backend came from, for diagnostics and notices. */
    public static function source()
    {
        return self::init() ? self::$source : null;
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
            'mode'           => $ok ? self::fileMode(self::$dir) : null,
            'outside_root'   => $ok ? !self::isWithin(self::$dir, self::documentRoot()) : null,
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
        if (!@is_file($path)) {
            return null;
        }
        $raw = self::readLocked($path);
        if ($raw === false) {
            self::$error = 'state_unreadable';
            return null;
        }
        $data = json_decode($raw, true);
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
        return @is_file(self::$dir . DIRECTORY_SEPARATOR . 'state.json');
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
        if (!@file_exists($path)) {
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
        return !self::isWithin(self::$dir, self::documentRoot());
    }

    public static function stateFilePath()
    {
        return self::dir() !== null ? self::$dir . DIRECTORY_SEPARATOR . 'state.json' : null;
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
        $info = password_get_info($hash);
        return isset($info['algoName']) && $info['algoName'] !== 'unknown';
    }

    /**
     * Validate one candidate root and prepare the installation directory below
     * it. Returns ['base' => ..., 'dir' => ..., 'key' => ...] or null with the
     * rejection reason written to $reason.
     */
    private static function prepare($base, $docRoot, &$reason)
    {
        $baseReal = @realpath($base);
        if ($baseReal === false || !@is_dir($baseReal)) {
            $reason = 'not_a_directory';
            return null;
        }
        if (!@is_writable($baseReal)) {
            $reason = 'not_writable';
            return null;
        }
        if (self::isWithin($baseReal, $docRoot)) {
            $reason = 'inside_web_root';
            return null;
        }

        $candidate = rtrim($baseReal, '/\\') . DIRECTORY_SEPARATOR . '.naab-syscheck';
        if (@is_link($candidate)) {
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
            if (@is_link($candidate)) {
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
        if (self::isWithin($real, $docRoot)) {
            $reason = 'inside_web_root';
            return null;
        }
        if (!@is_writable($real)) {
            $reason = 'not_writable';
            return null;
        }
        @chmod($real, 0700);
        clearstatcache(true, $real);
        if (!self::permissionsPrivate($real, true)) {
            $reason = 'permissions_not_restrictive';
            return null;
        }
        $probe = self::writeProbe($real);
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
        $key = substr(hash('sha256', str_replace('\\', '/', __FILE__)), 0, 16);
        $dir = rtrim($real, '/\\') . DIRECTORY_SEPARATOR . $key;
        if (@is_link($dir)) {
            $reason = 'symlink_rejected';
            return null;
        }
        if (!@file_exists($dir)) {
            @mkdir($dir, 0700);
            clearstatcache(true, $dir);
            if (@is_link($dir)) {
                $reason = 'symlink_rejected';
                return null;
            }
            if (!@is_dir($dir)) {
                $reason = 'create_failed';
                return null;
            }
        }
        $dirReal = @realpath($dir);
        if ($dirReal === false || !@is_dir($dirReal) || !@is_writable($dirReal)) {
            $reason = 'create_failed';
            return null;
        }
        if (self::isWithin($dirReal, $docRoot)) {
            $reason = 'inside_web_root';
            return null;
        }
        @chmod($dirReal, 0700);
        clearstatcache(true, $dirReal);
        if (!self::permissionsPrivate($dirReal, true)) {
            $reason = 'permissions_not_restrictive';
            return null;
        }
        $probe = self::writeProbe($dirReal);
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
        $raw = @file_get_contents($path, false, null, 0, 65536);
        $state = is_string($raw) ? json_decode($raw, true) : null;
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
        $json = json_encode($state, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($json === false) {
            self::$error = 'state_encode_failed';
            return false;
        }

        $tmp = self::$dir . DIRECTORY_SEPARATOR . '.state-' . bin2hex(random_bytes(6)) . '.tmp';
        $ok = @file_put_contents($tmp, $json, LOCK_EX) === strlen($json);
        if ($ok) {
            @chmod($tmp, 0600);
            if (!@rename($tmp, $path)) {
                // Windows cannot always replace an existing file with rename();
                // fall back to a locked in-place write. Readers take a shared lock.
                $ok = @file_put_contents($path, $json, LOCK_EX) === strlen($json);
                @unlink($tmp);
            }
        } else {
            @unlink($tmp);
        }
        if ($ok) {
            @chmod($path, 0600);
        } else {
            self::$error = 'state_write_failed';
        }
        return $ok;
    }

    private static function readLocked($path)
    {
        $lock = self::acquireLock('.lock', LOCK_SH);
        if ($lock) {
            $raw = @file_get_contents($path, false, null, 0, 65536);
            self::releaseLock($lock);
            return $raw;
        }
        return @file_get_contents($path, false, null, 0, 65536);
    }

    private static function acquireLock($name, $mode = LOCK_EX)
    {
        if (!self::$ready) {
            return false;
        }
        $path = self::$dir . DIRECTORY_SEPARATOR . $name;
        $fp = @fopen($path, 'c');
        if (!$fp) {
            return false;
        }
        @chmod($path, 0600);
        if (!@flock($fp, $mode)) {
            @fclose($fp);
            return false;
        }
        return $fp;
    }

    private static function releaseLock($fp)
    {
        if (is_resource($fp)) {
            @flock($fp, LOCK_UN);
            @fclose($fp);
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
        $push = function ($path, $kind, $source, $keepUnresolved = false) use (&$list) {
            if (!is_string($path) || $path === '') {
                return;
            }
            $real = @realpath($path);
            if ($real === false || !@is_dir($real)) {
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
            $list[] = ['path' => $real, 'kind' => $kind, 'source' => $source];
        };

        // 1. Administrator-pinned location (fully validated like any other).
        if (defined('NAAB_SYSCHECK_DATA_DIR')) {
            $push(constant('NAAB_SYSCHECK_DATA_DIR'), 'persistent', 'configured (NAAB_SYSCHECK_DATA_DIR)', true);
        }

        // 2. Effective execution user's home directory. Environment variables
        //    first (fast, honours hosting overrides), then the POSIX passwd
        //    entry for the effective UID. get_current_user() is deliberately
        //    NOT used: it reports the owner of the script file, not the user
        //    PHP-FPM runs as.
        foreach (['HOME', 'USERPROFILE'] as $name) {
            $push(getenv($name), 'persistent', 'home directory (' . $name . ')');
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
            $value = getenv($name);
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
        if (!empty($_SERVER['DOCUMENT_ROOT'])) {
            $real = @realpath((string) $_SERVER['DOCUMENT_ROOT']);
            if ($real !== false) {
                return $real;
            }
        }
        if (PHP_SAPI !== 'cli' && !empty($_SERVER['SCRIPT_FILENAME'])) {
            $real = @realpath(dirname((string) $_SERVER['SCRIPT_FILENAME']));
            if ($real !== false) {
                return $real;
            }
        }
        return null;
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
        $perms = @fileperms($path);
        if ($perms === false) {
            return false;
        }
        $mode = $perms & 0777;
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
        $owner = @fileowner($path);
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
    if (!$available) {
        $status = NStatus::UNKNOWN;
    } elseif ($value === null) {
        $status = NStatus::UNKNOWN;
    }
    $availability = isset($extra['availability']) ? (string) $extra['availability'] : ($available ? 'available' : 'not_available');
    if ($value === null && $availability === 'available') {
        $availability = 'unknown';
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
        $v = trim($v);
        $len = strlen($v);
        if ($len >= 2 && ($v[0] === '"' || $v[0] === "'") && $v[$len - 1] === $v[0]) {
            $v = substr($v, 1, -1);
        }
        $out[trim($k)] = $v;
    }
    return $out;
}

function naab_detect_container()
{
    $evidence = [];
    $type = null;

    if (@file_exists('/.dockerenv')) {
        $evidence[] = 'docker_marker';
        $type = 'docker';
    }
    if (@file_exists('/run/.containerenv')) {
        $evidence[] = 'podman_marker';
        $type = $type ? $type : 'podman';
    }
    $containerEnv = naab_getenv('container');
    if (is_string($containerEnv) && $containerEnv !== '') {
        $evidence[] = 'container_env';
        if ($type === null) {
            $type = strtolower($containerEnv);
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

    return [
        'type'     => $type,
        'evidence' => array_values(array_unique($evidence)),
        'isolated' => $type !== null,
    ];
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
    $cpuInfo = naab_read_file('/proc/cpuinfo', 131072);
    if ($cpuInfo !== null && preg_match('/^flags\s*:.*\bhypervisor\b/mi', $cpuInfo)) {
        $os['virt_evidence'][] = 'cpuinfo_hypervisor_flag';
    }
    $dmiProduct = naab_read_file('/sys/class/dmi/id/product_name', 512);
    $dmiVendor  = naab_read_file('/sys/class/dmi/id/sys_vendor', 512);
    if ($dmiProduct !== null) {
        $os['virt_evidence'][] = 'dmi_product_name';
        $os['dmi_product'] = naab_safe_version(trim($dmiProduct));
    }
    if ($dmiVendor !== null) {
        $os['virt_evidence'][] = 'dmi_sys_vendor';
        $os['dmi_vendor'] = naab_safe_version(trim($dmiVendor));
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

    $cpuInfo = naab_read_file('/proc/cpuinfo', 131072);
    if ($cpuInfo !== null) {
        $h['source'][] = '/proc/cpuinfo';
        $h['cpu_source'] = '/proc/cpuinfo';
        $processors = preg_split('/\r?\n\r?\n/', trim($cpuInfo));
        $physical = [];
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
                    $vendor = 'ARM ' . $fields['cpu implementer'];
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
            $socket = isset($fields['physical id']) ? $fields['physical id'] : '0';
            $core   = isset($fields['core id']) ? $fields['core id'] : (isset($fields['processor']) ? $fields['processor'] : (string) $logical);
            $physical[$socket . ':' . $core] = true;
        }
        $h['logical_cores'] = $logical > 0 ? $logical : null;
        $h['physical_cores'] = $physical ? count($physical) : null;
        $h['cpu_vendor'] = $vendor !== null ? naab_safe_text($vendor, 80) : null;
        $h['cpu_model']  = $model !== null ? naab_safe_text($model, 200) : null;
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

    // Container CPU quota (cgroup v2 then v1).
    $cpuMax = naab_read_file('/sys/fs/cgroup/cpu.max', 128);
    if ($cpuMax !== null) {
        $parts = preg_split('/\s+/', trim($cpuMax));
        if (count($parts) >= 2 && strtolower($parts[0]) !== 'max' && is_numeric($parts[0]) && is_numeric($parts[1]) && (float) $parts[1] > 0) {
            $h['quota_cores'] = round(((float) $parts[0]) / ((float) $parts[1]), 2);
            $h['quota_raw'] = trim($cpuMax);
            $h['source'][] = '/sys/fs/cgroup/cpu.max';
        }
    }
    if ($h['quota_cores'] === null) {
        $quota  = naab_read_file('/sys/fs/cgroup/cpu/cpu.cfs_quota_us', 64);
        $period = naab_read_file('/sys/fs/cgroup/cpu/cpu.cfs_period_us', 64);
        if ($quota !== null && $period !== null && is_numeric(trim($quota)) && is_numeric(trim($period))) {
            $q = (float) trim($quota);
            $p = (float) trim($period);
            if ($q > 0 && $p > 0) {
                $h['quota_cores'] = round($q / $p, 2);
                $h['quota_raw'] = trim($quota) . ' / ' . trim($period);
                $h['source'][] = '/sys/fs/cgroup/cpu';
            }
        }
    }

    $h['container'] = naab_detect_container();

    // GPU / motherboard / BIOS: only reliable, non-invasive sources.
    $gpuVendorFile = naab_read_file('/sys/class/drm/card0/device/vendor', 64);
    $gpuDeviceFile = naab_read_file('/sys/class/drm/card0/device/device', 64);
    if ($gpuVendorFile !== null) {
        $h['gpu_vendor'] = naab_safe_version(trim($gpuVendorFile));
        $h['source'][] = '/sys/class/drm';
        if ($gpuDeviceFile !== null) {
            $h['gpu'] = naab_t('ui.pci_device') . ' ' . naab_safe_version(trim($gpuDeviceFile));
        } else {
            $h['gpu'] = $h['gpu_vendor'];
        }
    }

    $boardVendor = naab_read_file('/sys/class/dmi/id/board_vendor', 256);
    $boardName   = naab_read_file('/sys/class/dmi/id/board_name', 256);
    $bios        = naab_read_file('/sys/class/dmi/id/bios_version', 256);
    if ($boardVendor !== null) {
        $h['board_vendor'] = naab_safe_version(trim($boardVendor));
    }
    if ($boardName !== null) {
        $h['board_name'] = naab_safe_version(trim($boardName));
    }
    if ($bios !== null) {
        $h['bios_version'] = naab_safe_version(trim($bios));
    }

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
        'cgroup_current' => null,
        'cgroup_source'  => null,
        'cgroup_swap'    => null,
        'php_usage'      => function_exists('memory_get_usage') ? memory_get_usage(true) : null,
        'php_peak'       => function_exists('memory_get_peak_usage') ? memory_get_peak_usage(true) : null,
        'php_limit'      => naab_parse_bytes(ini_get('memory_limit')),
        'php_limit_raw'  => ini_get('memory_limit'),
        'notes'          => [],
    ];

    $memInfo = naab_read_file('/proc/meminfo', 65536);
    if ($memInfo !== null) {
        $values = [];
        foreach (preg_split('/\r?\n/', $memInfo) as $line) {
            if (preg_match('/^([A-Za-z0-9_()]+):\s+(\d+)\s*kB/i', trim($line), $mm)) {
                $values[$mm[1]] = (int) $mm[2] * 1024;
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

    // cgroup v2
    $v2max = naab_read_file('/sys/fs/cgroup/memory.max', 64);
    $v2cur = naab_read_file('/sys/fs/cgroup/memory.current', 64);
    if ($v2max !== null) {
        $max = trim($v2max);
        if (strtolower($max) !== 'max' && ctype_digit($max)) {
            $m['cgroup_limit'] = (int) $max;
            $m['cgroup_source'] = '/sys/fs/cgroup/memory.max';
            $m['container_type'] = 'cgroup_v2';
        }
        if ($v2cur !== null && ctype_digit(trim($v2cur))) {
            $m['cgroup_current'] = (int) trim($v2cur);
        }
    }
    // cgroup v1
    if ($m['cgroup_limit'] === null) {
        $v1max = naab_read_file('/sys/fs/cgroup/memory/memory.limit_in_bytes', 64);
        $v1cur = naab_read_file('/sys/fs/cgroup/memory/memory.usage_in_bytes', 64);
        if ($v1max !== null && ctype_digit(trim($v1max))) {
            $limit = (int) trim($v1max);
            // Values at/above ~2^62 mean "unlimited" in cgroup v1.
            if ($limit > 0 && $limit < 4611686018427387904) {
                $m['cgroup_limit'] = $limit;
                $m['cgroup_source'] = '/sys/fs/cgroup/memory/memory.limit_in_bytes';
                $m['container_type'] = 'cgroup_v1';
            }
        }
        if ($v1cur !== null && ctype_digit(trim($v1cur))) {
            $m['cgroup_current'] = (int) trim($v1cur);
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
        if (strpos($path, ';') !== false) {
            $path = trim(explode(';', $path)[0]);
        }
        if ($path === '') {
            return;
        }
        $real = @realpath($path);
        $mount = naab_mount_info($path);
        $totalSpace = function_exists('disk_total_space') ? @disk_total_space($path) : false;
        $freeSpace  = function_exists('disk_free_space') ? @disk_free_space($path) : false;
        $paths[] = [
            'key'      => $key,
            'path'     => $path,
            'real'     => $real !== false ? $real : $path,
            'kind'     => $kind,
            'total'    => $totalSpace === false ? null : $totalSpace,
            'free'     => $freeSpace === false ? null : $freeSpace,
            'readable' => @is_readable($path),
            'writable' => @is_writable($path),
            'exists'   => @file_exists($path),
            'mount'    => $mount['mount'],
            'device'   => $mount['device'],
            'fs'       => $mount['fs'],
        ];
    };

    $appDir = __DIR__;
    $script = isset($_SERVER['SCRIPT_FILENAME']) ? $_SERVER['SCRIPT_FILENAME'] : '';
    $docRoot = isset($_SERVER['DOCUMENT_ROOT']) ? $_SERVER['DOCUMENT_ROOT'] : '';
    $uploadTmp = ini_get('upload_tmp_dir');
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
    $n = [
        'server_addr'   => naab_safe_text(naab_server('SERVER_ADDR'), 60),
        'server_name'   => naab_safe_text(naab_server('SERVER_NAME')),
        'request_host'  => naab_safe_text(naab_server('HTTP_HOST')),
        'server_port'   => naab_server('SERVER_PORT'),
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
        'sockets'       => extension_loaded('sockets'),
        'ipv4'          => null,
        'ipv6'          => null,
        'source'        => [],
    ];

    if ($n['https_source'] === 'trusted_proxy' && $n['https']) {
        $n['scheme'] = 'https';
    } elseif (isset($_SERVER['REQUEST_SCHEME'])) {
        $n['scheme'] = naab_safe_text($_SERVER['REQUEST_SCHEME'], 20);
    } else {
        $n['scheme'] = $n['https'] ? 'https' : 'http';
    }

    if (function_exists('gethostname')) {
        $n['hostname'] = naab_safe_version(@gethostname());
    }

    if (!empty($n['server_addr']) && filter_var($n['server_addr'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $n['ipv4'] = $n['server_addr'];
    }
    if (!empty($n['server_addr']) && filter_var($n['server_addr'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $n['ipv6'] = $n['server_addr'];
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
    if (function_exists('net_get_interfaces')) {
        $raw = @net_get_interfaces();
        if (is_array($raw)) {
            $n['interface_source'] = 'net_get_interfaces()';
            $n['source'][] = 'net_get_interfaces()';
            foreach ($raw as $name => $entry) {
                if (!preg_match('/^[A-Za-z0-9_.:@-]{1,32}$/', (string) $name)) {
                    continue;
                }
                $addresses = [];
                if (isset($entry['unicast']) && is_array($entry['unicast'])) {
                    foreach ($entry['unicast'] as $unicast) {
                        if (!isset($unicast['address']) || filter_var($unicast['address'], FILTER_VALIDATE_IP) === false) {
                            continue;
                        }
                        $address = $unicast['address'];
                        if (isset($unicast['prefix']) && is_numeric($unicast['prefix'])) {
                            $address .= '/' . (int) $unicast['prefix'];
                        }
                        $addresses[] = $address;
                    }
                }
                $interfaceMap[(string) $name] = [
                    'name'      => (string) $name,
                    'state'     => isset($entry['up']) ? (!empty($entry['up']) ? 'up' : 'down') : null,
                    'addresses' => $addresses,
                    'mac'       => null,
                    'mtu'       => null,
                    'loopback'  => (string) $name === 'lo' || stripos((string) $name, 'loopback') !== false,
                ];
            }
        }
    }
    $ifaces = naab_list_dir('/sys/class/net', 20);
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
            $mac = naab_read_file('/sys/class/net/' . $iface . '/address', 64);
            $mtu = naab_read_file('/sys/class/net/' . $iface . '/mtu', 32);
            if (!isset($interfaceMap[$iface])) {
                $interfaceMap[$iface] = [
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
            if ($mac !== null && trim($mac) !== '00:00:00:00:00:00') {
                $interfaceMap[$iface]['mac'] = naab_safe_text(trim($mac), 30);
            }
            if ($mtu !== null && ctype_digit(trim($mtu))) {
                $interfaceMap[$iface]['mtu'] = (int) trim($mtu);
            }
        }
    }
    ksort($interfaceMap);
    $n['interfaces'] = array_values($interfaceMap);

    // Derive a visible IPv4/IPv6 address from the interface list only when the
    // web server did not provide SERVER_ADDR. Never invent addresses.
    if ($n['ipv4'] === null || $n['ipv6'] === null) {
        foreach ($n['interfaces'] as $iface) {
            foreach ($iface['addresses'] as $address) {
                $ip = explode('/', $address, 2)[0];
                if ($n['ipv4'] === null && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                    $n['ipv4'] = $ip;
                }
                if ($n['ipv6'] === null && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                    $n['ipv6'] = $ip;
                }
            }
        }
    }

    $resolv = naab_read_file('/etc/resolv.conf', 8192);
    if ($resolv !== null) {
        $n['source'][] = '/etc/resolv.conf';
        foreach (preg_split('/\r?\n/', $resolv) as $line) {
            if (preg_match('/^\s*nameserver\s+(\S+)/i', $line, $m)) {
                if (filter_var($m[1], FILTER_VALIDATE_IP) !== false) {
                    $n['dns'][] = $m[1];
                }
                if (count($n['dns']) >= 5) {
                    break;
                }
            }
        }
    }

    return $n;
}

/* ============================================================================
 *  TRANSLATIONS — embedded, no external service required.
 *  Format: 'key' => ['Persian', 'English'].
 *  English is the default interface language; Persian is a full RTL option.
 * ==========================================================================*/

function naab_dictionary()
{
    static $dict = null;
    if ($dict !== null) {
        return $dict;
    }
    $dict = [
        /* ---- application / navigation ---------------------------------- */
        'app.name' => ['NaaB SysCheck', 'NaaB SysCheck'],
        'app.tagline' => ['ابزار حرفه‌ای بررسی و عیب‌یابی سرور و هاست', 'Professional server & hosting environment diagnostics'],
        'ui.dashboard' => ['داشبورد', 'Dashboard'],
        'ui.overview' => ['نمای کلی', 'Overview'],
        'ui.nav' => ['بخش‌ها', 'Sections'],
        'ui.language' => ['زبان', 'Language'],
        'ui.language_fa' => ['فارسی', 'Persian'],
        'ui.language_en' => ['English', 'English'],
        'ui.sign_in' => ['ورود', 'Sign in'],
        'ui.login' => ['ورود به داشبورد', 'Sign in to the dashboard'],
        'ui.login_hint' => ['برای مشاهده اطلاعات سرور، رمز عبور را وارد کنید.', 'Enter the password to view server diagnostics.'],
        'ui.password' => ['رمز عبور', 'Password'],
        'ui.logout' => ['خروج', 'Log out'],
        'ui.search' => ['جستجو', 'Search'],
        'ui.search_placeholder' => ['جستجو در همه بخش‌ها…', 'Search all diagnostics…'],
        'ui.refresh' => ['بروزرسانی اطلاعات', 'Refresh system information'],
        'ui.export_json' => ['خروجی JSON', 'Export JSON'],
        'ui.print' => ['چاپ گزارش', 'Print report'],
        'ui.copy_report' => ['کپی گزارش کامل', 'Copy full report'],
        'ui.copy' => ['کپی', 'Copy'],
        'ui.copied' => ['کپی شد', 'Copied'],
        'ui.copy_failed' => ['کپی ناموفق بود', 'Copy failed'],
        'ui.expand_all' => ['باز کردن همه جزئیات', 'Expand all details'],
        'ui.collapse_all' => ['بستن همه جزئیات', 'Collapse all details'],
        'ui.good' => ['سالم', 'Good'],
        'ui.warning' => ['هشدار', 'Warning'],
        'ui.critical' => ['بحرانی', 'Critical'],
        'ui.info' => ['اطلاعات', 'Information'],
        'ui.unknown' => ['نامشخص', 'Unknown'],
        'ui.total_checks' => ['کل بررسی‌ها', 'Total checks'],
        'ui.unique_checks' => ['بررسی‌های یکتا', 'Unique checks'],
        'ui.actionable_findings' => ['یافته‌های قابل اقدام', 'Actionable findings'],
        'ui.count_scope' => ['شمارش‌ها فقط بررسی‌های یکتا را شامل می‌شوند؛ نمایش تکراری یک یافته در چند بخش دوباره شمرده نمی‌شود.', 'Counts cover unique checks only; a finding repeated in another section is not counted again.'],
        'ui.not_observable' => ['قابل مشاهده نیست', 'Not observable'],
        'ui.unlimited' => ['نامحدود', 'Unlimited'],
        'ini.samesite_default' => ['تنظیم نشده — مرورگر پیش‌فرض خود را اعمال می‌کند', 'Not configured — the browser applies its own default'],
        'ui.good_checks' => ['بررسی‌های سالم', 'Good checks'],
        'ui.warning_checks' => ['هشدارها', 'Warnings'],
        'ui.critical_checks' => ['موارد بحرانی', 'Critical checks'],
        'ui.unknown_checks' => ['نامشخص', 'Unknown checks'],
        'ui.summary' => ['خلاصه وضعیت', 'Diagnostic summary'],
        'ui.snapshot' => ['تصویر لحظه‌ای', 'Snapshot'],
        'ui.snapshot_note' => ['این اطلاعات وضعیت سرور را فقط در لحظه اجرای این درخواست نشان می‌دهد و پایش پیوسته نیست.', 'This information reflects the server only at the moment of this request. It is not continuous monitoring.'],
        'ui.generated_at' => ['زمان تولید گزارش', 'Report generated at'],
        'ui.source' => ['منبع', 'Source'],
        'ui.recommendation' => ['توصیه', 'Recommendation'],
        'ui.details' => ['جزئیات', 'Details'],
        'ui.status' => ['وضعیت', 'Status'],
        'ui.value' => ['مقدار', 'Value'],
        'ui.close' => ['بستن', 'Close'],
        'ui.issues_only' => ['فقط موارد نیازمند توجه', 'Only items needing attention'],
        'ui.no_results' => ['موردی با این جستجو یافت نشد.', 'No diagnostics match this search.'],
        'ui.setup_title' => ['تنظیم اولیه لازم است', 'Initial configuration required'],
        'ui.setup_body' => ['رمز عبور هنوز تنظیم نشده است. تا زمانی که یک هش امن در فایل قرار نگیرد، هیچ اطلاعات تشخیصی نمایش داده نمی‌شود.', 'No password has been configured. Until a secure password hash is set in the file, no diagnostic information is exposed.'],
        'ui.setup_cmd' => ['هش رمز را با دستور زیر بسازید و در بخش password_hash قرار دهید:', 'Generate a password hash with the command below and place it in password_hash:'],
        'ui.setup_cli' => ['همچنین می‌توانید در خط فرمان اجرا کنید:', 'You can also run the built-in helper from the command line:'],
        'ui.login_error' => ['رمز عبور نادرست است.', 'Incorrect password.'],
        'ui.login_missing' => ['رمز عبور را وارد کنید.', 'Enter the password.'],
        'ui.login_locked' => ['تلاش‌های ناموفق زیاد بوده است. ورود موقتاً قفل شده است.', 'Too many failed attempts. Sign-in is temporarily locked.'],
        'ui.login_locked_wait' => ['ثانیه دیگر دوباره تلاش کنید.', 'seconds until you can try again.'],
        'ui.csrf_error' => ['توکن امنیتی معتبر نیست. صفحه را دوباره بارگذاری کنید.', 'The security token is invalid. Reload the page.'],
        'ui.session_error' => ['نشست امن قابل ایجاد نیست، بنابراین ورود ممکن نیست. تنظیمات session در PHP را بررسی کنید.', 'A secure session could not be started, so sign-in is not possible. Check the PHP session configuration.'],
        'ui.ip_denied' => ['دسترسی از این نشانی IP مجاز نیست.', 'Access from this IP address is not allowed.'],
        'ui.access_denied' => ['دسترسی مجاز نیست.', 'Access denied.'],
        'ui.print_note' => ['گزارش تشخیصی — تصویر لحظه‌ای، نه پایش پیوسته', 'Diagnostic report — a point-in-time snapshot, not continuous monitoring'],
        'ui.footer' => ['NaaB SysCheck — بررسی محیط سرور. پس از پایان کار فایل را حذف کنید.', 'NaaB SysCheck — server environment inspection. Delete the file when you are done.'],
        'ui.hidden_path' => ['••• (مسیر پنهان)', '••• (path hidden)'],
        'ui.redacted' => ['••• (محرمانه)', '••• (redacted)'],
        'ui.none' => ['هیچ', 'None'],
        'ui.on' => ['روشن', 'On'],
        'ui.off' => ['خاموش', 'Off'],
        'ui.yes' => ['بله', 'Yes'],
        'ui.no' => ['خیر', 'No'],
        'ui.available' => ['در دسترس', 'Available'],
        'ui.not_available' => ['در دسترس نیست', 'Not available'],
        'ui.detected' => ['شناسایی شد', 'Detected'],
        'ui.not_detected' => ['شناسایی نشد', 'Not detected'],
        'ui.not_applicable' => ['قابل اعمال نیست', 'Not applicable'],
        'ui.not_configured' => ['پیکربندی نشده', 'Not configured'],
        'ui.not_supported' => ['پشتیبانی نمی‌شود', 'Not supported'],
        'ui.not_observed' => ['قابل مشاهده نیست', 'Not observable'],
        'ui.binary_present' => ['فایل اجرایی موجود است', 'Binary present'],
        'ui.restricted' => ['محدود شده', 'Restricted'],
        'ui.pci_device' => ['شناسه دستگاه PCI', 'PCI device'],
        'ui.logout_confirm' => ['از حساب خارج می‌شوید؟', 'Sign out?'],
        'ui.skip' => ['پرش به محتوای اصلی', 'Skip to main content'],
        'ui.menu' => ['منو', 'Menu'],
        'ui.environment' => ['محیط اجرا', 'Environment'],
        'ui.report' => ['گزارش', 'Report'],
        'ui.settings' => ['تنظیمات', 'Settings'],
        'ui.show_password' => ['نمایش', 'Show'],
        'ui.hide_password' => ['پنهان', 'Hide'],
        'ui.back_dashboard' => ['بازگشت به داشبورد', 'Back to dashboard'],

        /* ---- first-run setup ------------------------------------------- */
        'setup.welcome' => ['به NaaB SysCheck خوش آمدید', 'Welcome to NaaB SysCheck'],
        'setup.intro' => ['ابزار بررسی سرور تقریباً آماده است. برای محافظت از اطلاعات سرور یک رمز عبور بسازید.', 'Your server diagnostics tool is almost ready. Create a password to protect your server information.'],
        'setup.create_password' => ['ساخت رمز عبور', 'Create password'],
        'setup.confirm_password' => ['تکرار رمز عبور', 'Confirm password'],
        'setup.password_hint' => ['حداقل ۱۲ کاراکتر. عبارت‌های طولانی و چندکلمه‌ای توصیه می‌شوند.', 'At least 12 characters. Long passphrases are recommended.'],
        'setup.submit' => ['تکمیل نصب', 'Complete setup'],
        'setup.once_note' => ['این نصب فقط یک‌بار انجام می‌شود. رمز به‌صورت خودکار هش و در فضای خصوصی ذخیره می‌شود؛ هرگز آن را نمی‌بینید.', 'Setup runs only once. Your password is hashed and stored in private storage automatically; you never handle the hash.'],
        'setup.err_length' => ['رمز عبور باید حداقل ۱۲ کاراکتر باشد.', 'The password must be at least 12 characters long.'],
        'setup.err_mismatch' => ['رمز عبور و تکرار آن یکسان نیستند.', 'The passwords do not match.'],
        'setup.err_storage' => ['ذخیره‌سازی امن رمز ممکن نشد. مجوزهای پوشه خصوصی را بررسی کنید.', 'The password could not be stored securely. Check the private storage permissions.'],
        'setup.err_unavailable' => ['این نصب دیگر در دسترس نیست.', 'This setup is no longer available.'],
        'setup.err_locked' => ['تلاش‌های ناموفق زیاد بوده است. چند دقیقه صبر کنید و صفحه را دوباره بارگذاری کنید.', 'Too many setup attempts. Wait a few minutes and reload this page.'],
        'setup.deploy_note' => ['اگر این فایل از اینترنت در دسترس است، همین حالا نصب را کامل کنید. در صورت امکان تا پایان نصب دسترسی به فایل را در سطح وب‌سرور محدود کنید.', 'If this file is reachable from the internet, complete setup now. If possible, restrict access to the file at the web-server level until setup is finished.'],
        'setup.strength_weak' => ['ضعیف', 'Weak'],
        'setup.strength_fair' => ['متوسط', 'Fair'],
        'setup.strength_good' => ['خوب', 'Good'],
        'setup.strength_strong' => ['قوی', 'Strong'],

        /* ---- password recovery ---------------------------------------- */
        'login.recovery_title' => ['رمز عبور را فراموش کرده‌اید؟', 'Forgot your password?'],
        'login.recovery_body' => ['این ابزار حساب کاربری یا ایمیل ندارد. برای بازنشانی، داده‌های محلی احراز هویت را حذف کنید:', 'There is no account or email system. To reset, remove the local authentication data:'],
        'login.recovery_step_1' => ['در کنترل‌پنل هاست، File Manager را باز کنید و نمایش فایل‌های مخفی را فعال کنید.', 'Open File Manager in your hosting control panel and enable hidden files.'],
        'login.recovery_step_2' => ['پوشه .naab-syscheck را در پوشه خانه حساب کاربری حذف کنید.', 'Delete the .naab-syscheck folder in your account home directory.'],
        'login.recovery_step_3' => ['صفحه را دوباره بارگذاری کنید و رمز جدید بسازید.', 'Reload this page and create a new password.'],
        'login.recovery_note' => ['این کار فقط احراز هویت و تنظیمات محلی همین ابزار را بازنشانی می‌کند و به فایل‌های دیگر سرور دست نمی‌زند.', 'This resets only this tool’s local authentication and settings; no other server files are touched.'],

        /* ---- settings -------------------------------------------------- */
        'settings.title' => ['تنظیمات', 'Settings'],
        'settings.subtitle' => ['گزینه‌های این نصب را مدیریت کنید. بیشتر کاربران فقط به رمز عبور و زبان نیاز دارند.', 'Manage this installation. Most users only need the password and language.'],
        'settings.general' => ['عمومی', 'General'],
        'settings.general_desc' => ['زبان پیش‌فرض و مدت نشست.', 'Default language and session lifetime.'],
        'settings.language' => ['زبان پیش‌فرض', 'Default language'],
        'settings.language_help' => ['برای بازدیدکنندگانی که هنوز زبانی انتخاب نکرده‌اند. انتخاب شما در این مرورگر نیز ذخیره می‌شود.', 'Used for visitors who have not chosen a language. Your own choice is also remembered in this browser.'],
        'settings.session_timeout' => ['پایان نشست غیرفعال (ثانیه)', 'Idle session timeout (seconds)'],
        'settings.session_timeout_help' => ['بین ۳۰۰ و ۸۶۴۰۰ ثانیه. پس از این مدت باید دوباره وارد شوید.', 'Between 300 and 86400 seconds. You will need to sign in again after this period.'],
        'settings.diagnostics' => ['جمع‌آوری اطلاعات', 'Diagnostic collection'],
        'settings.diagnostics_desc' => ['همه بررسی‌ها فقط خواندنی هستند. این گزینه‌ها فقط دامنه جمع‌آوری را تغییر می‌دهند.', 'All checks are read-only. These options only change what is collected.'],
        'settings.command_probes' => ['بررسی نسخه نرم‌افزارها', 'Software version probes'],
        'settings.command_probes_help' => ['اجرای تعداد محدودی دستور نسخه با فهرست ثابت و زمان‌بندی کوتاه. به‌طور پیش‌فرض خاموش است.', 'Runs a small, fixed allowlist of read-only version commands with short timeouts. Off by default.'],
        'settings.probes_warning' => ['با فعال بودن این گزینه، PHP می‌تواند فایل‌های اجرایی محدودی را اجرا کند. فقط در صورت نیاز و با شناخت سرور فعال کنید.', 'With this enabled, PHP may execute a limited set of binaries. Enable only if needed and if you understand the server.'],
        'settings.sensitive_paths' => ['نمایش مسیرهای کامل', 'Show full filesystem paths'],
        'settings.sensitive_paths_help' => ['مسیرها به‌طور پیش‌فرض پنهان می‌شوند. با فعال کردن این گزینه، مسیر ریشه اسناد، فایل PHP، فایل‌های INI، مسیر include، پوشه خانه و پوشه‌های موقت در داشبورد و خروجی JSON نمایش داده می‌شوند. گزارش را فقط با افراد مورد اعتماد به اشتراک بگذارید.', 'Paths are masked by default. Enabling this shows the document root, PHP script, INI files, include path, home directory and temporary directories in the dashboard and JSON export. Share such reports only with people you trust.'],
        'settings.sensitive_paths_warning' => ['مسیرهای کامل در گزارش فعال است. پیش از ارسال گزارش به بیرون، این گزینه را خاموش کنید.', 'Full filesystem paths are enabled in reports. Turn this off before sharing a report externally.'],
        'settings.access' => ['دسترسی', 'Access'],
        'settings.access_desc' => ['محدود کردن دسترسی و پیکربندی پروکسی معکوس.', 'Restrict access and configure reverse proxies.'],
        'settings.allowed_ips' => ['فهرست IPهای مجاز', 'Allowed IP addresses'],
        'settings.allowed_ips_help' => ['هر خط یک IPv4/IPv6 یا CIDR. خالی = همه می‌توانند صفحه ورود را ببینند (ورود همچنان لازم است).', 'One IPv4/IPv6 address or CIDR per line. Empty = anyone may reach the login page (sign-in is still required).'],
        'settings.trusted_proxies' => ['پروکسی‌های مورد اعتماد', 'Trusted proxies'],
        'settings.trusted_proxies_help' => ['فقط در صورت قرار داشتن پشت پروکسی یا متعادل‌کننده باری که کنترلش می‌کنید. خالی = هدرهای Forwarded نادیده گرفته می‌شوند.', 'Only if you are behind a proxy or load balancer you control. Empty = Forwarded headers are ignored.'],
        'settings.current_ip' => ['IP فعلی شما', 'Your current IP'],
        'settings.ip_lockout_warning' => ['IP فعلی شما در فهرست مجاز نیست. با ذخیره این فهرست، دسترسی شما قطع می‌شود.', 'Your current IP is not in the allowlist. Saving it will lock you out.'],
        'settings.save' => ['ذخیره تنظیمات', 'Save settings'],
        'settings.saved' => ['تنظیمات ذخیره شد.', 'Settings saved.'],
        'settings.security' => ['رمز عبور', 'Password'],
        'settings.security_desc' => ['رمز عبور این نصب را تغییر دهید. حداقل ۱۲ کاراکتر.', 'Change this installation’s password. Minimum 12 characters.'],
        'settings.current_password' => ['رمز فعلی', 'Current password'],
        'settings.new_password' => ['رمز جدید', 'New password'],
        'settings.change_password' => ['تغییر رمز عبور', 'Change password'],
        'settings.password_changed' => ['رمز عبور تغییر کرد.', 'Password changed.'],
        'settings.err_current' => ['رمز فعلی نادرست است.', 'The current password is incorrect.'],
        'settings.err_password_mismatch' => ['رمز جدید و تکرار آن یکسان نیستند.', 'The new password and confirmation do not match.'],
        'settings.err_password_length' => ['رمز جدید باید حداقل ۱۲ کاراکتر باشد.', 'The new password must be at least 12 characters long.'],
        'settings.err_save' => ['تنظیمات ذخیره نشد. مجوزهای ذخیره‌سازی خصوصی را بررسی کنید.', 'Settings could not be saved. Check the private storage permissions.'],
        'settings.err_ip' => ['این مقادیر IP معتبر نیستند:', 'These IP values are not valid:'],
        'settings.err_timeout' => ['مهلت نشست باید بین ۳۰۰ و ۸۶۴۰۰ ثانیه باشد.', 'The session timeout must be between 300 and 86400 seconds.'],
        'settings.storage' => ['ذخیره‌سازی خصوصی', 'Private storage'],
        'settings.storage_desc' => ['رمز و تنظیمات در پوشه‌ای خارج از ریشه وب نگهداری می‌شوند.', 'Your password hash and settings live in a directory outside the web root.'],
        'settings.storage_path' => ['مسیر داده', 'Data directory'],
        'settings.storage_outside' => ['خارج از ریشه وب', 'Outside web root'],
        'settings.storage_mode' => ['مجوز پوشه', 'Directory mode'],
        'settings.storage_backend' => ['نوع ذخیره‌سازی', 'Storage backend'],
        'settings.storage_persistent' => ['پایدار', 'Persistent'],
        'settings.storage_temporary' => ['موقت (پوشه temp سیستم)', 'Temporary (system temp directory)'],
        'settings.storage_tmp_notice' => ['این نصب از پوشه موقت سیستم استفاده می‌کند زیرا پوشه خانه حساب قابل نوشتن نیست. رمز و تنظیمات با مجوز 0700/0600 محافظت می‌شوند، اما سرویس پاک‌سازی فایل‌های موقت، تعمیرات هاست یا راه‌اندازی مجدد سرور ممکن است این پوشه را حذف کند. در آن صورت صفحه ایجاد رمز دوباره نمایش داده می‌شود و باید رمز تازه‌ای تعیین کنید.', 'This installation uses the system temporary directory because the account home directory is not writable. Your password hash and settings stay protected by 0700/0600 permissions, but temporary-file cleanup, host maintenance or a server restart may remove this directory. If that happens the setup page appears again and you will need to create a password.'],
        'settings.installed_at' => ['زمان نصب', 'Installed at'],
        'settings.recovery_hint' => ['برای بازنشانی رمز، پوشه .naab-syscheck نمایش‌داده‌شده در بالا را حذف کنید و صفحه را دوباره بارگذاری کنید. فایل‌های دیگر سرور دست‌نخورده می‌مانند.', 'To reset the password, delete the .naab-syscheck folder shown above and reload this page. Other server files are untouched.'],

        /* ---- storage failure ------------------------------------------ */
        'storage.title' => ['ذخیره‌سازی خصوصی در دسترس نیست', 'Private storage is unavailable'],
        'storage.body' => ['NaaB SysCheck نتوانست یک پوشه خصوصی و قابل نوشتن خارج از ریشه وب ایجاد کند، بنابراین برای جلوگیری از افشای اطلاعات متوقف شد.', 'NaaB SysCheck could not create a private, writable directory outside the web root, so it stopped to avoid exposing information.'],
        'storage.explain' => ['رمز عبور و تنظیمات هرگز در پوشه عمومی ذخیره نمی‌شوند. یکی از موارد زیر را بررسی کنید:', 'Passwords and settings are never stored in a public folder. Check one of the following:'],
        'storage.fix_home' => ['اطمینان حاصل کنید PHP می‌تواند در پوشه خانه حساب (خارج از public_html) بنویسد.', 'Make sure PHP can write to your account home directory (outside public_html).'],
        'storage.fix_basedir' => ['اگر open_basedir فعال است، پوشه خانه را مجاز کنید.', 'If open_basedir is enabled, allow the account home directory.'],
        'storage.fix_host' => ['اگر مشکل ادامه داشت، از پشتیبانی هاست بخواهید نوشتن در پوشه خانه را فعال کند.', 'If it persists, ask your host to allow writing to the account home directory.'],
        'storage.fix_temp' => ['پوشه موقت سیستم (مثلاً /tmp) باید برای کاربر اجرای PHP قابل نوشتن و خارج از ریشه وب باشد.', 'The system temporary directory (for example /tmp) must be writable by the PHP user and outside the web root.'],
        'storage.detail' => ['هیچ اطلاعات تشخیصی تا زمان حل این مشکل نمایش داده نمی‌شود. برای عیب‌یابی محلی می‌توانید در خط فرمان php naab-syscheck.php --storage را اجرا کنید.', 'No diagnostics are shown until this is resolved. For local troubleshooting you can run php naab-syscheck.php --storage from the command line.'],

        'status.good' => ['سالم', 'Good'],
        'status.warning' => ['هشدار', 'Warning'],
        'status.critical' => ['بحرانی', 'Critical'],
        'status.info' => ['اطلاعات', 'Information'],
        'status.unknown' => ['نامشخص', 'Unknown'],

        'unit.second_short' => ['ثانیه', 's'],
        'unit.minute' => ['دقیقه', 'min'],
        'unit.hour' => ['ساعت', 'h'],
        'unit.day' => ['روز', 'd'],
        'unit.cores' => ['هسته', 'cores'],
        'unit.flags' => ['قابلیت', 'flags'],
        'unit.values' => ['مقدار', 'values'],
        'unit.seconds' => ['ثانیه', 'seconds'],
        'unit.hours' => ['ساعت', 'hours'],
        'unit.minutes' => ['دقیقه', 'minutes'],
        'unit.entries' => ['ورودی', 'entries'],

        /* ---- sections --------------------------------------------------- */
        'section.overview' => ['نمای کلی', 'Overview'],
        'section.hardware' => ['سخت‌افزار', 'Hardware'],
        'section.os' => ['سیستم‌عامل', 'Operating system'],
        'section.memory' => ['حافظه', 'Memory'],
        'section.storage' => ['فضای ذخیره‌سازی', 'Storage'],
        'section.network' => ['شبکه', 'Network'],
        'section.web' => ['وب‌سرور', 'Web server'],
        'section.php_runtime' => ['محیط اجرای PHP', 'PHP runtime'],
        'section.php_extensions' => ['افزونه‌های PHP', 'PHP extensions'],
        'section.php_config' => ['تنظیمات PHP', 'PHP configuration'],
        'section.software' => ['نرم‌افزارها و سرویس‌ها', 'Software & services'],
        'section.database' => ['درایورهای پایگاه داده', 'Database drivers'],
        'section.cache' => ['کش و کارایی', 'Cache & performance'],
        'section.security' => ['امنیت', 'Security'],
        'section.permissions' => ['دسترسی‌ها', 'Permissions'],
        'section.datetime' => ['تاریخ و زمان', 'Date & time'],
        'section.advanced' => ['اطلاعات پیشرفته', 'Advanced information'],

        /* ---- groups ----------------------------------------------------- */
        'group.overview_metrics' => ['شاخص‌های کلیدی', 'Key metrics'],
        'group.overview_environment' => ['محیط سرور', 'Server environment'],
        'group.cpu' => ['پردازنده', 'Processor'],
        'group.cpu_limits' => ['محدودیت‌ها و بار پردازنده', 'CPU limits & load'],
        'group.gpu' => ['کارت گرافیک', 'Graphics'],
        'group.board' => ['مادربرد', 'Motherboard'],
        'group.virtualization' => ['مجازی‌سازی', 'Virtualization'],
        'group.os_identity' => ['شناسه سیستم‌عامل', 'OS identity'],
        'group.kernel' => ['هسته و معماری', 'Kernel & architecture'],
        'group.os_time' => ['زمان اجرا', 'Runtime'],
        'group.container' => ['کانتینر', 'Container'],
        'group.memory_host' => ['حافظه میزبان', 'Host memory'],
        'group.memory_swap' => ['فضای Swap', 'Swap'],
        'group.memory_cgroup' => ['سهمیه حافظه کانتینر', 'Container memory limit'],
        'group.memory_php' => ['حافظه PHP', 'PHP memory'],
        'group.storage_primary' => ['فضای اصلی', 'Primary volume'],
        'group.storage_paths' => ['مسیرهای مرتبط', 'Related paths'],
        'group.storage_status' => ['وضعیت دسترسی', 'Access status'],
        'group.network_server' => ['شبکه سرور', 'Server network'],
        'group.network_client' => ['کلاینت درخواست', 'Request client'],
        'group.network_interfaces' => ['اینترفیس‌های شبکه', 'Network interfaces'],
        'group.network_dns' => ['DNS', 'DNS'],
        'group.network_extensions' => ['قابلیت‌های شبکه PHP', 'PHP network capabilities'],
        'group.web_server' => ['وب‌سرور و اجرا', 'Web server & execution'],
        'group.web_headers' => ['هدرهای امنیتی پاسخ', 'Response security headers'],
        'group.web_modules' => ['ماژول‌های وب‌سرور', 'Web server modules'],
        'group.php_core' => ['هسته PHP', 'PHP core'],
        'group.php_config_files' => ['فایل‌های تنظیمات و مسیرها', 'Configuration files & paths'],
        'group.php_limits' => ['محدودیت‌های اجرا', 'Execution limits'],
        'group.php_flags' => ['پرچم‌های پیکربندی', 'Configuration flags'],
        'group.php_process' => ['پردازش جاری PHP', 'Current PHP process'],
        'group.php_inventory' => ['موجودی محیط', 'Environment inventory'],
        'group.ext_summary' => ['خلاصه افزونه‌ها', 'Extension summary'],
        'group.ext_meta' => ['نسخه کتابخانه‌های وابسته', 'Library versions'],
        'group.ini_table' => ['جدول دستورالعمل‌های PHP', 'PHP directives'],
        'group.sw_languages' => ['زبان‌های برنامه‌نویسی', 'Programming languages'],
        'group.sw_web_servers' => ['وب‌سرورها', 'Web servers'],
        'group.sw_databases' => ['نرم‌افزارهای پایگاه داده', 'Database software'],
        'group.sw_cache' => ['نرم‌افزارهای کش', 'Cache software'],
        'group.sw_dev_tools' => ['ابزارهای توسعه', 'Development tools'],
        'group.sw_utilities' => ['ابزارهای سیستمی', 'Server utilities'],
        'group.sw_media' => ['ابزارهای رسانه', 'Media tools'],
        'group.sw_containers' => ['کانتینر و مجازی‌سازی', 'Containers & virtualization'],
        'group.sw_system' => ['مدیریت سیستم', 'System management'],
        'group.sw_policy' => ['سیاست اجرای دستورات', 'Command execution policy'],
        'group.db_drivers' => ['درایورهای موجود', 'Available drivers'],
        'group.db_pdo' => ['PDO', 'PDO'],
        'group.opcache' => ['OPcache', 'OPcache'],
        'group.apcu' => ['APCu', 'APCu'],
        'group.realpath' => ['کش مسیر واقعی', 'Realpath cache'],
        'group.php_security' => ['امنیت PHP', 'PHP security'],
        'group.web_security' => ['امنیت وب', 'Web security'],
        'group.os_security' => ['امنیت سیستم‌عامل', 'Operating system security'],
        'group.security_alert' => ['هشدار امنیتی', 'Security alert'],
        'group.permissions_table' => ['دسترسی مسیرها', 'Path permissions'],
        'group.permissions_meta' => ['اطلاعات تکمیلی', 'Additional information'],
        'group.time_now' => ['زمان فعلی', 'Current time'],
        'group.time_sync' => ['همگام‌سازی زمان', 'Time synchronization'],
        'group.adv_config' => ['پیکربندی و فرآیند', 'Configuration & process'],
        'group.adv_env' => ['متغیرهای محیطی (مجاز)', 'Environment variables (allow-listed)'],
        'group.adv_server' => ['متغیرهای سرور (مجاز)', 'Server variables (allow-listed)'],
        'group.adv_rlimits' => ['محدودیت منابع فرآیند', 'Process resource limits'],
        'group.adv_constants' => ['ثابت‌های PHP', 'PHP constants'],

        'extcat.core' => ['هسته و زمان اجرا', 'Core & runtime'],
        'extcat.database' => ['پایگاه داده', 'Database'],
        'extcat.security' => ['امنیت و رمزنگاری', 'Security & encryption'],
        'extcat.network' => ['شبکه', 'Networking'],
        'extcat.image' => ['تصویر و رسانه', 'Image & media'],
        'extcat.xml' => ['XML و پردازش اسناد', 'XML & document processing'],
        'extcat.performance' => ['کارایی و کش', 'Performance & cache'],
        'extcat.text' => ['متن و بومی‌سازی', 'Text & localization'],
        'extcat.archive' => ['آرشیو و فشرده‌سازی', 'Archive & compression'],
        'extcat.system' => ['سیستم و فرآیند', 'System & process'],
        'extcat.other' => ['سایر افزونه‌ها', 'Other extensions'],

        /* ---- overview / hardware labels -------------------------------- */
        'overview.os' => ['سیستم‌عامل', 'Operating system'],
        'overview.hostname' => ['نام میزبان', 'Server hostname'],
        'overview.cpu_model' => ['مدل پردازنده', 'CPU model'],
        'overview.cpu_cores' => ['هسته‌های CPU قابل مشاهده', 'Visible CPU cores'],
        'overview.ram_total' => ['کل حافظه', 'Total RAM'],
        'overview.ram_available' => ['حافظه در دسترس', 'Available RAM'],
        'overview.ram_usage' => ['مصرف حافظه', 'RAM usage'],
        'overview.disk_total' => ['کل فضای دیسک', 'Total disk space'],
        'overview.disk_used' => ['فضای مصرف‌شده', 'Used disk space'],
        'overview.disk_free' => ['فضای آزاد', 'Free disk space'],
        'overview.php_version' => ['نسخه PHP', 'PHP version'],
        'overview.php_sapi' => ['SAPI در PHP', 'PHP SAPI'],
        'overview.web_server' => ['وب‌سرور', 'Web server'],
        'overview.uptime' => ['مدت روشن بودن سیستم', 'System uptime'],
        'overview.server_time' => ['زمان سرور', 'Server time'],
        'overview.timezone' => ['منطقه زمانی', 'Timezone'],
        'overview.architecture' => ['معماری', 'Architecture'],
        'overview.environment' => ['نوع محیط', 'Environment type'],
        'overview.os_family' => ['خانواده سیستم‌عامل', 'OS family'],
        'overview.kernel' => ['هسته', 'Kernel'],
        'overview.container' => ['کانتینر', 'Container'],
        'overview.virtualization' => ['مجازی‌سازی', 'Virtualization'],
        'overview.cpu_quota' => ['سهمیه CPU', 'CPU quota'],
        'overview.php_memory_limit' => ['محدودیت حافظه PHP', 'PHP memory limit'],
        'overview.disk_filesystem' => ['فایل‌سیستم', 'Filesystem'],

        'hw.cpu_vendor' => ['سازنده پردازنده', 'CPU manufacturer'],
        'hw.cpu_model' => ['مدل پردازنده', 'CPU model'],
        'hw.cpu_arch' => ['معماری پردازنده', 'CPU architecture'],
        'hw.cores_physical' => ['هسته‌های فیزیکی', 'Physical cores'],
        'hw.cores_logical' => ['پردازنده‌های منطقی', 'Logical processors'],
        'hw.cpu_frequency' => ['فرکانس پردازنده', 'CPU frequency'],
        'hw.cpu_threads' => ['تردهای پردازنده', 'CPU threads'],
        'hw.cpu_flags' => ['قابلیت‌های پردازنده', 'CPU flags'],
        'hw.load_average' => ['میانگین بار سیستم', 'Load average'],
        'hw.cpu_quota' => ['سهمیه CPU کانتینر', 'Container CPU quota'],
        'hw.cpu_available' => ['CPUهای منطقی قابل مشاهده', 'Visible logical CPUs'],
        'hw.gpu_model' => ['مدل کارت گرافیک', 'GPU model'],
        'hw.gpu_vendor' => ['سازنده کارت گرافیک', 'GPU vendor'],
        'hw.gpu_available' => ['وضعیت کارت گرافیک', 'GPU availability'],
        'hw.board_vendor' => ['سازنده مادربرد', 'Motherboard vendor'],
        'hw.board_name' => ['مدل مادربرد', 'Motherboard model'],
        'hw.bios' => ['نسخه BIOS', 'BIOS version'],
        'hw.hypervisor' => ['هایپروایزر', 'Hypervisor'],
        'hw.container_type' => ['نوع کانتینر', 'Container type'],

        'os.family' => ['خانواده سیستم‌عامل', 'OS family'],
        'os.name' => ['نام سیستم‌عامل', 'OS name'],
        'os.distro' => ['توزیع لینوکس', 'Linux distribution'],
        'os.version' => ['نسخه توزیع', 'Distribution version'],
        'os.architecture' => ['معماری سیستم‌عامل', 'OS architecture'],
        'os.hostname' => ['نام میزبان', 'Hostname'],
        'os.wsl' => ['زیرسیستم ویندوز برای لینوکس', 'Windows Subsystem for Linux'],
        'os.kernel_name' => ['نام هسته', 'Kernel name'],
        'os.kernel_release' => ['نسخه هسته', 'Kernel release'],
        'os.kernel_version' => ['ساخت هسته', 'Kernel version'],
        'os.system_type' => ['نوع سیستم', 'System type'],
        'os.uptime' => ['مدت روشن بودن', 'Uptime'],
        'os.boot_time' => ['زمان بوت', 'Boot time'],
        'os.container_type' => ['نوع کانتینر', 'Container type'],
        'os.docker' => ['داکر', 'Docker'],
        'os.podman' => ['پادمان', 'Podman'],
        'os.lxc' => ['LXC', 'LXC'],
        'os.kubernetes' => ['کوبرنتیز', 'Kubernetes'],
        'os.container_evidence' => ['نشانه‌های شناسایی', 'Detection evidence'],
        'os.virtualization' => ['مجازی‌سازی', 'Virtualization'],
        'os.virt_evidence' => ['نشانه‌های مجازی‌سازی', 'Virtualization evidence'],
        'os.dmi_product' => ['محصول DMI', 'DMI product'],
        'os.dmi_vendor' => ['سازنده DMI', 'DMI vendor'],

        'mem.total' => ['کل حافظه فیزیکی', 'Total physical memory'],
        'mem.free' => ['حافظه آزاد', 'Free memory'],
        'mem.available' => ['حافظه در دسترس', 'Available memory'],
        'mem.used' => ['حافظه مصرف‌شده', 'Used memory'],
        'mem.buffers' => ['Buffers', 'Buffers'],
        'mem.cached' => ['Cached', 'Cached'],
        'mem.usage' => ['درصد مصرف', 'Usage'],
        'mem.swap_total' => ['کل Swap', 'Swap total'],
        'mem.swap_used' => ['Swap مصرف‌شده', 'Swap used'],
        'mem.swap_free' => ['Swap آزاد', 'Swap free'],
        'mem.swap_usage' => ['درصد Swap', 'Swap usage'],
        'mem.cgroup_limit' => ['حد حافظه کانتینر', 'Container memory limit'],
        'mem.cgroup_current' => ['مصرف فعلی کانتینر', 'Container current usage'],
        'mem.cgroup_usage' => ['درصد مصرف کانتینر', 'Container usage'],
        'mem.php_usage' => ['حافظه مصرفی PHP', 'PHP memory usage'],
        'mem.php_peak' => ['اوج حافظه PHP', 'PHP peak memory'],
        'mem.php_limit' => ['محدودیت حافظه PHP', 'PHP memory limit'],
        'mem.php_usage_percent' => ['نسبت به محدودیت PHP', 'Of PHP limit'],

        'storage.total' => ['کل فضای دیسک', 'Total disk space'],
        'storage.used' => ['فضای مصرف‌شده', 'Used disk space'],
        'storage.free' => ['فضای آزاد', 'Free disk space'],
        'storage.usage' => ['درصد مصرف', 'Usage'],
        'storage.filesystem' => ['نوع فایل‌سیستم', 'Filesystem type'],
        'storage.app_dir' => ['پوشه برنامه', 'Application directory'],
        'storage.script' => ['فایل اسکریپت', 'Script file'],
        'storage.doc_root' => ['ریشه اسناد', 'Document root'],
        'storage.sys_temp' => ['پوشه موقت سیستم', 'System temporary directory'],
        'storage.upload_tmp' => ['پوشه موقت آپلود', 'Upload temporary directory'],
        'storage.session_path' => ['مسیر ذخیره نشست', 'Session storage path'],
        'storage.free_short' => ['آزاد', 'free'],
        'storage.readable' => ['قابل خواندن', 'Readable'],
        'storage.writable' => ['قابل نوشتن', 'Writable'],
        'storage.session_storage' => ['ذخیره‌سازی نشست', 'Session storage'],

        'net.server_ip' => ['IP سرور', 'Server IP'],
        'net.hostname' => ['نام میزبان', 'Hostname'],
        'net.server_name' => ['نام سرور', 'Server name'],
        'net.server_port' => ['پورت سرور', 'Server port'],
        'net.protocol' => ['پروتکل HTTP', 'HTTP protocol'],
        'net.scheme' => ['طرح درخواست', 'Request scheme'],
        'net.https' => ['HTTPS', 'HTTPS'],
        'net.ipv4' => ['IPv4', 'IPv4'],
        'net.ipv6' => ['IPv6', 'IPv6'],
        'net.client_ip' => ['IP کلاینت', 'Client IP'],
        'net.interfaces' => ['اینترفیس‌ها', 'Interfaces'],
        'net.dns_resolvers' => ['DNS Resolverها', 'DNS resolvers'],
        'net.curl' => ['cURL', 'cURL'],
        'net.openssl' => ['OpenSSL', 'OpenSSL'],
        'net.sockets' => ['Sockets', 'Sockets'],

        'web.software' => ['نرم‌افزار سرور', 'Server software'],
        'web.type' => ['نوع وب‌سرور', 'Web server type'],
        'web.sapi' => ['رابط سرور (SAPI)', 'Server API'],
        'web.protocol' => ['پروتکل', 'Protocol'],
        'web.https' => ['HTTPS', 'HTTPS'],
        'web.gateway' => ['رابط دروازه', 'Gateway interface'],
        'web.apache_version' => ['نسخه Apache', 'Apache version'],
        'web.mpm' => ['MPM آپاچی', 'Apache MPM'],
        'web.h_x_frame' => ['X-Frame-Options', 'X-Frame-Options'],
        'web.h_content_type' => ['X-Content-Type-Options', 'X-Content-Type-Options'],
        'web.h_referrer' => ['Referrer-Policy', 'Referrer-Policy'],
        'web.h_csp' => ['Content-Security-Policy', 'Content-Security-Policy'],
        'web.h_hsts' => ['Strict-Transport-Security', 'Strict-Transport-Security'],
        'web.h_permissions' => ['Permissions-Policy', 'Permissions-Policy'],
        'web.h_powered_by' => ['X-Powered-By', 'X-Powered-By'],
        'web.h_server' => ['هدر Server', 'Server header'],
        'web.modules' => ['تعداد ماژول‌ها', 'Module count'],

        'php.version' => ['نسخه PHP', 'PHP version'],
        'php.version_id' => ['شناسه نسخه PHP', 'PHP version ID'],
        'php.sapi' => ['SAPI', 'PHP SAPI'],
        'php.zend_version' => ['نسخه Zend Engine', 'Zend Engine version'],
        'php.zend_extension' => ['نسخه افزونه Zend', 'Zend extension version'],
        'php.architecture' => ['معماری PHP', 'PHP architecture'],
        'php.int_size' => ['اندازه Integer', 'Integer size'],
        'php.os' => ['سیستم‌عامل PHP', 'PHP OS'],
        'php.os_family' => ['خانواده سیستم‌عامل PHP', 'PHP OS family'],
        'php.thread_safe' => ['Thread Safety', 'Thread safety'],
        'php.debug_build' => ['نسخه Debug', 'Debug build'],
        'php.ini_file' => ['فایل php.ini', 'Loaded php.ini'],
        'php.ini_scanned' => ['فایل‌های INI اضافی', 'Additional INI files'],
        'php.include_path' => ['مسیر Include', 'Include path'],
        'php.timezone' => ['منطقه زمانی PHP', 'PHP timezone'],
        'php.current_time' => ['زمان فعلی PHP', 'PHP current time'],
        'php.binary' => ['مسیر باینری PHP', 'PHP binary'],
        'php.memory_limit' => ['memory_limit', 'memory_limit'],
        'php.upload_max' => ['upload_max_filesize', 'upload_max_filesize'],
        'php.post_max' => ['post_max_size', 'post_max_size'],
        'php.max_exec' => ['max_execution_time', 'max_execution_time'],
        'php.max_input_time' => ['max_input_time', 'max_input_time'],
        'php.max_input_vars' => ['max_input_vars', 'max_input_vars'],
        'php.max_file_uploads' => ['max_file_uploads', 'max_file_uploads'],
        'php.output_buffering' => ['output_buffering', 'output_buffering'],
        'php.socket_timeout' => ['default_socket_timeout', 'default_socket_timeout'],
        'php.zlib_compression' => ['zlib.output_compression', 'zlib.output_compression'],
        'php.file_uploads' => ['file_uploads', 'file_uploads'],
        'php.short_open_tag' => ['short_open_tag', 'short_open_tag'],
        'php.allow_url_fopen' => ['allow_url_fopen', 'allow_url_fopen'],
        'php.allow_url_include' => ['allow_url_include', 'allow_url_include'],
        'php.disabled_functions' => ['توابع غیرفعال', 'Disabled functions'],
        'php.open_basedir' => ['open_basedir', 'open_basedir'],
        'php.error_reporting' => ['error_reporting', 'error_reporting'],
        'php.log_errors' => ['log_errors', 'log_errors'],
        'php.display_errors' => ['display_errors', 'display_errors'],
        'php.session_support' => ['پشتیبانی نشست', 'Session support'],
        'php.opcache_available' => ['OPcache', 'OPcache'],
        'php.memory_usage' => ['مصرف حافظه فعلی', 'Current memory usage'],
        'php.memory_peak' => ['اوج مصرف حافظه', 'Peak memory usage'],
        'php.memory_of_limit' => ['نسبت به محدودیت', 'Of memory limit'],
        'php.pid' => ['شناسه فرآیند', 'Process ID'],
        'php.current_user' => ['کاربر جاری', 'Current user'],
        'php.process_user' => ['کاربر فرآیند', 'Process user'],
        'php.cpu_time' => ['زمان پردازنده', 'CPU time'],
        'php.gc_enabled' => ['Garbage Collection', 'Garbage collection'],
        'php.realpath_size' => ['اندازه کش realpath', 'Realpath cache size'],
        'php.realpath_ttl' => ['TTL کش realpath', 'Realpath cache TTL'],
        'php.loaded_extensions' => ['افزونه‌های بارگذاری‌شده', 'Loaded extensions'],
        'php.zend_extensions' => ['افزونه‌های Zend', 'Zend extensions'],
        'php.php_binary' => ['مسیر PHP', 'PHP binary'],
        'php.sys_temp' => ['پوشه موقت سیستم', 'System temp directory'],
        'php.upload_tmp' => ['پوشه موقت آپلود', 'Upload temp directory'],

        'ext.total' => ['کل افزونه‌ها', 'Total extensions'],
        'ext.name' => ['افزونه', 'Extension'],
        'ext.version' => ['نسخه', 'Version'],
        'ext.type' => ['نوع', 'Type'],
        'ext.functions' => ['تعداد توابع', 'Functions'],
        'ext.type_zend' => ['Zend', 'Zend'],
        'ext.type_php' => ['PHP', 'PHP'],
        'ext.none' => ['هیچ افزونه‌ای شناسایی نشد', 'No extensions detected'],
        'ext.openssl_version' => ['نسخه OpenSSL', 'OpenSSL version'],
        'ext.icu_version' => ['نسخه ICU', 'ICU version'],
        'ext.libxml_version' => ['نسخه libxml', 'libxml version'],
        'ext.libzip_version' => ['نسخه libzip', 'libzip version'],
        'ext.sodium_version' => ['نسخه Sodium', 'Sodium version'],
        'ext.pdo_drivers' => ['درایورهای PDO', 'PDO drivers'],

        'ini.directive' => ['دستورالعمل', 'Directive'],
        'ini.current' => ['مقدار فعلی', 'Current value'],
        'ini.master' => ['مقدار اصلی', 'Master value'],
        'ini.recommended' => ['مقدار پیشنهادی', 'Recommended'],

        'sw.name' => ['نرم‌افزار', 'Software'],
        'sw.binary' => ['مسیر اجرایی', 'Binary'],
        'sw.version' => ['نسخه', 'Version'],
        'sw.languages' => ['زبان‌های برنامه‌نویسی', 'Programming languages'],
        'sw.web_servers' => ['وب‌سرورها', 'Web servers'],
        'sw.databases' => ['پایگاه داده', 'Database software'],
        'sw.cache' => ['کش', 'Cache software'],
        'sw.dev_tools' => ['ابزارهای توسعه', 'Development tools'],
        'sw.utilities' => ['ابزارهای سرور', 'Server utilities'],
        'sw.media' => ['ابزارهای رسانه', 'Media tools'],
        'sw.containers' => ['کانتینرها', 'Containers'],
        'sw.system' => ['مدیریت سیستم', 'System management'],
        'sw.policy' => ['سیاست اجرا', 'Execution policy'],
        'sw.probes_enabled' => ['اجرای بررسی نسخه', 'Version probes'],
        'sw.probe_capability' => ['قابلیت اجرای دستور', 'Command capability'],
        'sw.php_cli' => ['PHP CLI', 'PHP CLI'],
        'sw.python3' => ['Python 3', 'Python 3'],
        'sw.python' => ['Python', 'Python'],
        'sw.node' => ['Node.js', 'Node.js'],
        'sw.perl' => ['Perl', 'Perl'],
        'sw.ruby' => ['Ruby', 'Ruby'],
        'sw.composer' => ['Composer', 'Composer'],
        'sw.git' => ['Git', 'Git'],
        'sw.npm' => ['npm', 'npm'],
        'sw.npx' => ['npx', 'npx'],
        'sw.curl' => ['cURL', 'cURL'],
        'sw.wget' => ['Wget', 'Wget'],
        'sw.zip' => ['Zip', 'Zip'],
        'sw.unzip' => ['Unzip', 'Unzip'],
        'sw.tar' => ['Tar', 'Tar'],
        'sw.rsync' => ['Rsync', 'Rsync'],
        'sw.imagemagick' => ['ImageMagick', 'ImageMagick'],
        'sw.ffmpeg' => ['FFmpeg', 'FFmpeg'],
        'sw.docker' => ['Docker', 'Docker'],
        'sw.podman' => ['Podman', 'Podman'],
        'sw.lxc' => ['LXC', 'LXC'],
        'sw.systemctl' => ['systemctl', 'systemctl'],
        'sw.crontab' => ['cron', 'cron'],
        'sw.apt' => ['APT', 'APT'],
        'sw.dnf' => ['DNF', 'DNF'],
        'sw.yum' => ['YUM', 'YUM'],
        'sw.apk' => ['APK', 'APK'],
        'sw.pacman' => ['Pacman', 'Pacman'],
        'sw.mysql' => ['کلاینت MySQL / MariaDB', 'MySQL / MariaDB client'],
        'sw.psql' => ['PostgreSQL', 'PostgreSQL'],
        'sw.sqlite3' => ['SQLite', 'SQLite'],
        'sw.redis' => ['Redis', 'Redis'],
        'sw.memcached' => ['Memcached', 'Memcached'],
        'sw.nginx' => ['Nginx', 'Nginx'],
        'sw.apache' => ['Apache', 'Apache'],
        'sw.litespeed' => ['LiteSpeed', 'LiteSpeed'],
        'sw.php_fpm' => ['PHP-FPM', 'PHP-FPM'],

        'db.driver' => ['درایور', 'Driver'],
        'db.client_version' => ['نسخه کتابخانه کلاینت', 'Client library version'],
        'db.pdo_drivers' => ['درایورهای موجود PDO', 'Available PDO drivers'],
        'db.connection_tested' => ['اتصال آزمایش شده؟', 'Connection tested?'],

        'cache.opcache_enabled' => ['وضعیت OPcache', 'OPcache status'],
        'cache.opcache_hit_rate' => ['نرخ Hit', 'Hit rate'],
        'cache.opcache_hits' => ['تعداد Hit', 'Hits'],
        'cache.opcache_misses' => ['تعداد Miss', 'Misses'],
        'cache.opcache_scripts' => ['اسکریپت‌های کش‌شده', 'Cached scripts'],
        'cache.opcache_used_memory' => ['حافظه مصرف‌شده', 'Used memory'],
        'cache.opcache_free_memory' => ['حافظه آزاد', 'Free memory'],
        'cache.opcache_wasted' => ['حافظه تلف‌شده', 'Wasted memory'],
        'cache.opcache_restart_pending' => ['ری‌استارت در انتظار', 'Restart pending'],
        'cache.opcache_jit' => ['JIT', 'JIT'],
        'cache.opcache_note' => ['وضعیت OPcache', 'OPcache note'],
        'cache.opcache_available' => ['دسترس‌پذیری OPcache', 'OPcache availability'],
        'cache.apcu_enabled' => ['وضعیت APCu', 'APCu status'],
        'cache.apcu_version' => ['نسخه APCu', 'APCu version'],
        'cache.realpath_enabled' => ['وضعیت کش', 'Cache status'],
        'cache.realpath_size' => ['اندازه کش', 'Cache size'],
        'cache.realpath_entries' => ['تعداد ورودی‌ها', 'Entries'],

        'sec.display_errors' => ['display_errors', 'display_errors'],
        'sec.display_startup_errors' => ['display_startup_errors', 'display_startup_errors'],
        'sec.expose_php' => ['expose_php', 'expose_php'],
        'sec.allow_url_include' => ['allow_url_include', 'allow_url_include'],
        'sec.disable_functions' => ['disable_functions', 'disable_functions'],
        'sec.open_basedir' => ['open_basedir', 'open_basedir'],
        'sec.session_use_strict_mode' => ['session.use_strict_mode', 'session.use_strict_mode'],
        'sec.session_use_only_cookies' => ['session.use_only_cookies', 'session.use_only_cookies'],
        'sec.session_use_trans_sid' => ['session.use_trans_sid', 'session.use_trans_sid'],
        'sec.session_cookie_secure' => ['session.cookie_secure', 'session.cookie_secure'],
        'sec.session_cookie_httponly' => ['session.cookie_httponly', 'session.cookie_httponly'],
        'sec.session_cookie_samesite' => ['session.cookie_samesite', 'session.cookie_samesite'],
        'sec.https' => ['HTTPS', 'HTTPS'],
        'sec.powered_by' => ['X-Powered-By', 'X-Powered-By'],
        'sec.selinux' => ['SELinux', 'SELinux'],
        'sec.apparmor' => ['AppArmor', 'AppArmor'],
        'sec.container_isolation' => ['جداسازی کانتینر', 'Container isolation'],
        'sec.php_user' => ['کاربر اجرای PHP', 'PHP process user'],
        'sec.shadow_readable' => ['خواندن /etc/shadow', '/etc/shadow readable'],
        'sec.passwd_readable' => ['خواندن /etc/passwd', '/etc/passwd readable'],
        'sec.process_label' => ['ویژگی امنیتی فرآیند (/proc/self/attr/current)', 'Process security attribute (/proc/self/attr/current)'],
        'sec.https_source' => ['منبع تشخیص HTTPS', 'HTTPS detection source'],
        'sec.https_source_none' => ['درخواست HTTP مستقیم', 'Direct HTTP request'],
        'sec.https_source_direct' => ['درخواست HTTPS مستقیم', 'Direct HTTPS request'],
        'sec.https_source_trusted_proxy' => ['پروکسی معکوس مورد اعتماد', 'Trusted reverse proxy'],
        'sec.https_source_untrusted_forwarded_ignored' => ['هدر Forwarded از منبع نامعتبر نادیده گرفته شد', 'Forwarded header ignored (source is not a trusted proxy)'],
        'sec.running_as_root' => ['اجرا با کاربر root', 'Running as root'],
        'sec.selinux_enforcing' => ['فعال (Enforcing)', 'Enforcing'],
        'sec.selinux_permissive' => ['مجاز (Permissive)', 'Permissive'],
        'sec.selinux_present' => ['حاضر', 'Present'],
        'sec.apparmor_enabled' => ['فعال (Enabled)', 'Enabled'],
        'sec.apparmor_disabled' => ['غیرفعال (Disabled)', 'Disabled'],

        'perm.item' => ['مورد', 'Item'],
        'perm.path' => ['مسیر', 'Path'],
        'perm.readable' => ['خواندن', 'Read'],
        'perm.writable' => ['نوشتن', 'Write'],
        'perm.executable' => ['اجرا', 'Execute'],
        'perm.owner' => ['مالک', 'Owner'],
        'perm.group' => ['گروه', 'Group'],
        'perm.mode' => ['مجوزها', 'Mode'],
        'perm.script' => ['فایل اسکریپت', 'Script file'],
        'perm.script_dir' => ['پوشه اسکریپت', 'Script directory'],
        'perm.doc_root' => ['ریشه اسناد', 'Document root'],
        'perm.sys_temp' => ['پوشه موقت سیستم', 'System temp'],
        'perm.upload_tmp' => ['پوشه موقت آپلود', 'Upload temp'],
        'perm.session_path' => ['مسیر نشست', 'Session path'],
        'perm.ini_file' => ['فایل PHP INI', 'PHP INI file'],
        'perm.paths_hidden' => ['مسیرها پنهان شده‌اند', 'Paths hidden'],

        'time.server_time' => ['زمان سرور', 'Server time'],
        'time.utc' => ['زمان UTC', 'UTC time'],
        'time.offset' => ['اختلاف با UTC', 'UTC offset'],
        'time.dst' => ['ساعت تابستانی', 'Daylight saving'],
        'time.php_timezone' => ['منطقه زمانی PHP', 'PHP timezone'],
        'time.os_timezone' => ['منطقه زمانی سیستم‌عامل', 'OS timezone'],
        'time.synchronized' => ['وضعیت همگام‌سازی', 'Synchronization status'],
        'time.timesyncd' => ['systemd-timesyncd', 'systemd-timesyncd'],
        'time.chrony' => ['Chrony', 'Chrony'],
        'time.ntp' => ['NTP', 'NTP'],
        'time.clocksource' => ['منبع ساعت', 'Clock source'],
        'time.sync_provider' => ['ارائه‌دهنده همگام‌سازی', 'Synchronization provider'],
        'time.sync_reason' => ['مبنای تشخیص', 'Detection basis'],
        'time.chrony_tracking' => ['خروجی chronyc tracking', 'chronyc tracking output'],
        'time.chrony_running' => ['در حال اجرا و همگام', 'Running and synchronized'],
        'time.chrony_not_synced' => ['در حال اجرا؛ همگام نیست', 'Running; not synchronized'],
        'time.chrony_installed_not_queried' => ['نصب شده؛ وضعیت اجرا بررسی نشد', 'Installed; run state not queried'],
        'time.timesyncd_configured_no_marker' => ['پیکربندی شده؛ نشانگر همگام‌سازی موجود نیست', 'Configured; synchronization marker absent'],
        'time.timesyncd_synced' => ['پیکربندی شده و همگام', 'Configured and synchronized'],
        'time.timesyncd_unsynced' => ['پیکربندی شده؛ همگام نیست', 'Configured; not synchronized'],
        'time.timesyncd_marker_only' => ['فقط نشانگر موجود است؛ پیکربندی شناسایی نشد', 'Marker present only; configuration not detected'],
        'time.reason.no_provider_evidence' => ['هیچ شاهد قابل خواندن از Chrony یا systemd-timesyncd وجود ندارد.', 'No readable Chrony or systemd-timesyncd evidence exists.'],
        'time.reason.chrony_tracking_synced' => ['chronyc tracking وضعیت Leap را Normal گزارش کرد.', 'chronyc tracking reported Leap status Normal.'],
        'time.reason.chrony_tracking_not_synced' => ['chronyc tracking همگام‌سازی را تأیید نکرد.', 'chronyc tracking did not confirm synchronization.'],
        'time.reason.timesyncd_marker_synced' => ['نشانگر systemd-timesyncd مقدار 1 دارد.', 'The systemd-timesyncd marker contains 1.'],
        'time.reason.timesyncd_marker_unsynced' => ['نشانگر systemd-timesyncd مقدار 1 ندارد.', 'The systemd-timesyncd marker does not contain 1.'],
        'time.reason.chrony_state_not_queried' => ['Chrony نصب شده اما بررسی نسخه/وضعیت خاموش است یا اجرا نشد؛ وضعیت همگام‌سازی نامشخص است.', 'Chrony is installed but probing is disabled or did not run; synchronization is unknown.'],

        'adv.ini_loaded' => ['فایل INI بارگذاری‌شده', 'Loaded INI file'],
        'adv.ini_scanned' => ['INIهای اسکن‌شده', 'Scanned INI files'],
        'adv.config_path' => ['مسیر پیکربندی', 'Config path'],
        'adv.scan_dir' => ['پوشه اسکن', 'Scan directory'],
        'adv.include_path' => ['مسیر Include', 'Include path'],
        'adv.uid' => ['UID', 'UID'],
        'adv.gid' => ['GID', 'GID'],
        'adv.internal_functions' => ['توابع داخلی', 'Internal functions'],
        'adv.declared_classes' => ['کلاس‌های تعریف‌شده', 'Declared classes'],
        'adv.included_files' => ['فایل‌های شامل‌شده', 'Included files'],
        'adv.env_total' => ['تعداد کل متغیرهای محیطی', 'Total environment variables'],
        'adv.server_total' => ['تعداد کل متغیرهای سرور', 'Total server variables'],
        'adv.constants' => ['ثابت‌های PHP', 'PHP constants'],
        'adv.constants_paths_masked' => ['مسیرها پنهان شده‌اند', 'Paths masked'],

        /* ---- environment / dynamic values ------------------------------ */
        'env.none_detected' => ['هیچ نشانه کانتینری شناسایی نشد', 'No container indicators detected'],
        'env.none_container' => ['هیچ نشانه کانتینری شناسایی نشد', 'No container indicators detected'],
        'env.none_virt' => ['هیچ نشانه مجازی‌سازی شناسایی نشد', 'No virtualization indicators detected'],
        'env.docker' => ['داکر (Docker)', 'Docker'],
        'env.podman' => ['پادمان (Podman)', 'Podman'],
        'env.lxc' => ['LXC', 'LXC'],
        'env.kubernetes' => ['کوبرنتیز (Kubernetes)', 'Kubernetes'],
        'env.container' => ['کانتینر', 'Container'],

        'details.path' => ['مسیر', 'Path'],
        'details.percent_used' => ['درصد مصرف', 'Percent used'],
        'details.readable' => ['قابل خواندن', 'Readable'],
        'details.writable' => ['قابل نوشتن', 'Writable'],
        'details.flags' => ['قابلیت‌ها', 'Flags'],
        'details.evidence' => ['نشانه‌ها', 'Evidence'],
        'details.modules' => ['ماژول‌ها', 'Modules'],

        /* ---- descriptions ---------------------------------------------- */
        'desc.cpu_cores_visible' => ['تعداد پردازنده‌های منطقی قابل مشاهده برای این محیط اجرا؛ ممکن است کمتر از هسته‌های فیزیکی میزبان باشد.', 'Logical processors visible to this execution environment; may be fewer than the host physical cores.'],
        'desc.cpu_cores_guest' => ['تعداد CPUهای منطقی قابل مشاهده برای این مهمان/کانتینر. این عدد توپولوژی کامل میزبان فیزیکی را نشان نمی‌دهد.', 'Logical CPUs visible to this guest/container. This is not the complete physical host topology.'],
        'desc.host_ram_not_visible' => ['حافظه فیزیکی میزبان از این محیط قابل خواندن نیست. مقدار نمایش داده نمی‌شود تا با محدودیت کانتینر اشتباه گرفته نشود.', 'Host physical memory is not readable from this environment. No value is shown so it is not confused with a container limit.'],
        'desc.disk_quota_note' => ['ظرفیت فایل‌سیستم لزوماً برابر با سهمیه فضای هاستینگ نیست.', 'Filesystem capacity is not necessarily the hosting account storage quota.'],
        'desc.server_now' => ['زمان خوانده‌شده در لحظه تولید این گزارش.', 'Time read at the moment this report was generated.'],
        'desc.virtualization_evidence' => ['تشخیص بر اساس چند نشانه مستقل انجام می‌شود، نه یک نشانه تنها.', 'Detection is based on multiple independent indicators, not a single one.'],
        'desc.cpu_quota' => ['سهمیه CPU قابل استفاده در کانتینر؛ برابر با CPU فیزیکی میزبان نیست.', 'CPU quota available to the container; not equivalent to host physical CPUs.'],
        'desc.cores_physical' => ['تعداد هسته‌های فیزیکی قابل مشاهده برای مهمان (Guest-visible). این عدد توپولوژی کامل پردازنده میزبان فیزیکی را اثبات نمی‌کند.', 'Guest-visible physical core count. This does not establish the complete physical CPU topology of the host.'],
        'desc.cores_logical' => ['تعداد پردازنده‌های منطقی قابل مشاهده برای مهمان، شامل Hyper-Threading.', 'Guest-visible logical processors, including Hyper-Threading.'],
        'desc.cpu_threads' => ['تعداد تردهای قابل اجرا در این محیط مهمان؛ برابر با تردهای فیزیکی میزبان نیست.', 'Guest-visible executable threads; not the host’s physical thread count.'],
        'desc.cpu_flags' => ['فهرست کامل در بخش جزئیات قابل مشاهده است.', 'The full list is available in Details.'],
        'desc.cpu_flags_unavailable' => ['فهرست قابلیت‌های پردازنده در این سیستم‌عامل در دسترس نیست.', 'CPU flags are not exposed on this operating system.'],
        'desc.load_average' => ['میانگین بار ۱، ۵ و ۱۵ دقیقه؛ فقط برای سیستم‌های یونیکس.', '1, 5 and 15 minute load averages; Unix only.'],
        'desc.cpu_available' => ['پردازنده‌های منطقی گزارش‌شده توسط محیط اجرا؛ این مقدار سهمیه cgroup نیست.', 'Logical processors reported by the execution environment; this is not a cgroup CPU quota.'],
        'desc.gpu_unavailable' => ['اطلاعات GPU از طریق PHP قابل خواندن نیست یا کارت گرافیکی وجود ندارد.', 'GPU information is not readable through PHP, or no GPU is present.'],
        'desc.hypervisor_visibility' => ['نوع هایپروایزر معمولاً فقط با دسترسی سطح سیستم قابل تشخیص است.', 'Hypervisor type usually requires system-level access.'],
        'desc.boot_time_derived' => ['بر اساس uptime و زمان فعلی محاسبه شده است.', 'Derived from uptime and the current time.'],
        'desc.swap_unavailable' => ['اطلاعات Swap در این محیط در دسترس نیست.', 'Swap information is unavailable in this environment.'],
        'desc.php_memory_limit' => ['محدودیت PHP با RAM فیزیکی یا محدودیت کانتینر یکی نیست.', 'The PHP limit is not the same as physical RAM or a container limit.'],
        'desc.fs_capacity_note' => ['این مقدار ظرفیت فایل‌سیستم است، نه سهمیه هاستینگ.', 'This is filesystem capacity, not a hosting quota.'],
        'desc.storage_writable' => ['آزمون نوشتن انجام نمی‌شود؛ وضعیت فقط از روی مجوزهای موجود خوانده می‌شود.', 'No write test is performed; status is read from existing permissions only.'],
        'desc.client_ip' => ['IP کلاینت این درخواست؛ هدرهای ارسالی فقط از پروکسی‌های مورد اعتماد پذیرفته می‌شوند.', 'Client IP of this request; forwarded headers are accepted only from trusted proxies.'],
        'desc.interfaces_unavailable' => ['فهرست اینترفیس‌های شبکه از این محیط در دسترس نیست.', 'Network interfaces are not readable from this environment.'],
        'desc.curl_version' => ['نسخه cURL و کتابخانه SSL آن.', 'cURL and its SSL library versions.'],
        'desc.mpm' => ['تشخیص MPM نیازمند دسترسی به تنظیمات آپاچی است.', 'MPM detection requires access to Apache configuration.'],
        'desc.header_missing_php_only' => ['این هدر در پاسخ فعلی PHP دیده نشد؛ ممکن است وب‌سرور، پروکسی یا CDN آن را اضافه کند.', 'This header was not seen in the current PHP response; the web server, proxy or CDN may still add it.'],
        'desc.headers_php_only' => ['فقط هدرهای شناخته‌شده برای پاسخ PHP نمایش داده می‌شود، نه پاسخ نهایی وب‌سرور یا CDN.', 'Only headers known to the PHP response are shown, not the final web server or CDN response.'],
        'desc.zts' => ['Thread Safety در نسخه‌های ZTS فعال است.', 'Thread safety is enabled in ZTS builds.'],
        'desc.ini_scanned' => ['فایل‌های INI اضافی که PHP از پوشه scan بارگذاری می‌کند.', 'Additional INI files PHP loads from the scan directory.'],
        'desc.process_user' => ['کاربر سیستم‌عاملی که فرآیند PHP با آن اجرا می‌شود.', 'Operating system user running the PHP process.'],
        'desc.opcache_scripts' => ['تعداد اسکریپت‌های کش‌شده؛ فهرست اسکریپت‌ها نمایش داده نمی‌شود.', 'Number of cached scripts; the script list itself is not exposed.'],
        'desc.opcache_disabled' => ['OPcache غیرفعال است؛ بارگذاری اسکریپت‌ها کندتر خواهد بود.', 'OPcache is disabled; script loading will be slower.'],
        'desc.opcache_unavailable' => ['افزونه OPcache در این محیط بارگذاری نشده است.', 'The OPcache extension is not loaded in this environment.'],
        'desc.selinux' => ['وضعیت از فایل‌سیستم SELinux خوانده می‌شود؛ نبود آن به معنی غیرفعال بودن قطعی نیست.', 'Status is read from the SELinux filesystem; absence does not prove it is disabled.'],
        'desc.php_user' => ['کاربری که کد PHP با آن اجرا می‌شود؛ اجرا با root خطرناک است.', 'The user running PHP code; running as root is dangerous.'],
        'desc.shadow' => ['قابل خواندن بودن این فایل برای کاربر وب، یک هشدار جدی است.', 'Readability of this file by the web user is a serious warning.'],
        'desc.running_as_root' => ['فرآیند PHP با دسترسی root اجرا می‌شود. این وضعیت باید اصلاح شود.', 'The PHP process runs with root privileges. This should be fixed.'],
        'desc.paths_hidden' => ['مسیرهای حساس به‌صورت پیش‌فرض پنهان می‌شوند؛ برای نمایش، گزینه show_sensitive_paths را فعال کنید.', 'Sensitive paths are masked by default; enable show_sensitive_paths to display them.'],
        'desc.time_sync' => ['وضعیت همگام‌سازی از ارائه‌دهنده قابل خواندن (Chrony یا systemd-timesyncd) گرفته می‌شود؛ نبود نشانگر systemd به معنی ناهمگام بودن نیست.', 'Synchronization comes from a readable provider (Chrony or systemd-timesyncd); an absent systemd marker does not prove unsynchronized time.'],
        'desc.time_chrony' => ['Chrony نصب‌شده با وضعیت اجرا/همگام‌سازی که در صورت مجاز بودن با chronyc tracking بررسی می‌شود.', 'Installed Chrony with run/sync state, queried through chronyc tracking when permitted.'],
        'desc.env_allowlist' => ['فقط متغیرهای مجاز نمایش داده می‌شوند؛ مقادیر حساس پوشانده می‌شوند.', 'Only allow-listed variables are shown; sensitive values are redacted.'],
        'desc.env_count_only' => ['سایر متغیرها نمایش داده نمی‌شوند تا از افشای اطلاعات جلوگیری شود.', 'Other variables are not shown to prevent information disclosure.'],
        'desc.server_allowlist' => ['فقط زیرمجموعه‌ای از متغیرهای سرور نمایش داده می‌شود.', 'Only a subset of server variables is shown.'],
        'desc.constants' => ['فهرست کامل در بخش جزئیات قابل مشاهده است.', 'The full list is available in Details.'],
        'desc.db_no_connection' => ['هیچ اتصالی به پایگاه داده برقرار نمی‌شود؛ فقط قابلیت‌های نصب‌شده گزارش می‌شوند.', 'No database connection is made; only installed capabilities are reported.'],

        /* ---- recommendations ------------------------------------------- */
        'rec.php_eol' => ['پشتیبانی امنیتی این شاخه PHP در تاریخ {value} پایان یافته یا پایان می‌یابد. ارتقا توصیه می‌شود.', 'Security support for this PHP branch ended or ends on {value}. Upgrading is recommended.'],
        'rec.running_as_root' => ['کاربر فرآیند PHP را به یک کاربر بدون دسترسی root تغییر دهید.', 'Run the PHP process as a non-root user.'],
        'rec.value' => ['مقدار پیشنهادی: {value}', 'Recommended: {value}'],

        /* ---- ini descriptions ------------------------------------------ */
        'ini.desc.memory_limit' => ['حداکثر حافظه‌ای که هر اسکریپت PHP می‌تواند مصرف کند.', 'Maximum memory a PHP script may allocate.'],
        'ini.desc.max_execution_time' => ['حداکثر زمان اجرای یک اسکریپت (ثانیه). صفر یعنی نامحدود.', 'Maximum script execution time in seconds; zero means unlimited.'],
        'ini.desc.max_input_time' => ['حداکثر زمان تجزیه ورودی درخواست (ثانیه).', 'Maximum time to parse request input, in seconds.'],
        'ini.desc.max_input_vars' => ['حداکثر تعداد متغیرهای ورودی پذیرفته‌شده.', 'Maximum number of accepted input variables.'],
        'ini.desc.post_max_size' => ['حداکثر اندازه بدنه درخواست POST.', 'Maximum size of a POST request body.'],
        'ini.desc.upload_max_filesize' => ['حداکثر اندازه هر فایل آپلودی.', 'Maximum size of a single uploaded file.'],
        'ini.desc.max_file_uploads' => ['حداکثر تعداد فایل در هر درخواست.', 'Maximum number of files per request.'],
        'ini.desc.default_socket_timeout' => ['زمان پیش‌فرض انتظار سوکت (ثانیه)؛ مقدار مناسب به بار کاری بستگی دارد و یک آستانه عمومی هشدار نیست.', 'Default socket wait in seconds; the right value is workload-dependent and is not judged against a universal warning threshold.'],
        'ini.desc.output_buffering' => ['فعال بودن بافر خروجی و اندازه آن.', 'Output buffering state and size.'],
        'ini.desc.zlib_output_compression' => ['فشرده‌سازی خروجی با zlib.', 'zlib output compression.'],
        'ini.desc.display_errors' => ['نمایش خطاها به کاربر؛ در محیط عملیاتی باید خاموش باشد.', 'Shows errors to users; should be off in production.'],
        'ini.desc.display_startup_errors' => ['نمایش خطاهای زمان راه‌اندازی؛ در محیط تولید باید خاموش باشد حتی اگر display_errors خاموش باشد.', 'Shows startup errors; it should be off in production even when display_errors is off.'],
        'ini.desc.log_errors' => ['ثبت خطاها در لاگ سرور.', 'Logs errors to the server log.'],
        'ini.desc.error_reporting' => ['سطح خطاهایی که گزارش می‌شوند.', 'Error reporting level.'],
        'ini.desc.short_open_tag' => ['پشتیبانی از تگ کوتاه <?؛ یک ترجیح سازگاری/سبک کدنویسی است و به‌تنهایی آسیب‌پذیری امنیتی نیست.', 'Support for the short <? open tag; a compatibility and coding-style preference, not a security vulnerability by itself.'],
        'ini.desc.file_uploads' => ['اجازه آپلود فایل از طریق HTTP.', 'Allows HTTP file uploads.'],
        'ini.desc.allow_url_fopen' => ['اجازه باز کردن URLها به‌عنوان فایل.', 'Allows URLs to be opened as files.'],
        'ini.desc.allow_url_include' => ['اجازه include از URL راه دور؛ بسیار خطرناک.', 'Allows including remote URLs; highly dangerous.'],
        'ini.desc.expose_php' => ['افزودن هدر X-Powered-By به پاسخ‌ها.', 'Adds the X-Powered-By response header.'],
        'ini.desc.disable_functions' => ['توابع PHP غیرفعال‌شده در سطح سرور.', 'PHP functions disabled at server level.'],
        'ini.desc.open_basedir' => ['محدود کردن دسترسی فایل PHP به مسیرهای مشخص.', 'Restricts PHP file access to specific paths.'],
        'ini.desc.session_auto_start' => ['شروع خودکار نشست در هر درخواست.', 'Starts a session automatically on every request.'],
        'ini.desc.session_use_strict_mode' => ['رد شناسه نشست‌های ساخته‌شده توسط کلاینت.', 'Rejects client-supplied uninitialized session IDs.'],
        'ini.desc.session_use_trans_sid' => ['انتقال شناسه نشست در URL.', 'Passes the session ID in the URL.'],
        'ini.desc.session_use_only_cookies' => ['استفاده فقط از کوکی برای شناسه نشست.', 'Uses cookies only for the session ID.'],
        'ini.desc.session_cookie_secure' => ['ارسال کوکی نشست فقط روی HTTPS. ابتدا HTTPS را فعال کنید؛ روشن کردن آن روی HTTP ساده نشست را می‌شکند.', 'Sends the session cookie only over HTTPS. Enable HTTPS first; turning this on for plain HTTP would break the session.'],
        'ini.desc.session_cookie_httponly' => ['عدم دسترسی جاوااسکریپت به کوکی نشست.', 'Prevents JavaScript from reading the session cookie.'],
        'ini.desc.session_cookie_samesite' => ['محدود کردن ارسال کوکی در درخواست‌های بین‌سایتی.', 'Restricts cross-site cookie sending.'],
        'ini.desc.session_use_cookies' => ['استفاده از کوکی برای نگهداری نشست.', 'Uses cookies to store the session.'],
        'ini.desc.session_gc_maxlifetime' => ['مدت نگهداری نشست‌های غیرفعال (ثانیه).', 'Lifetime of idle sessions in seconds.'],
        'ini.desc.session_save_handler' => ['روش ذخیره‌سازی داده نشست.', 'Session data storage handler.'],
        'ini.desc.date_timezone' => ['منطقه زمانی پیش‌فرض PHP.', 'Default PHP timezone.'],
        'ini.desc.opcache_enable' => ['فعال بودن کش OPcache.', 'Enables the OPcache.'],
        'ini.desc.opcache_enable_cli' => ['فعال بودن OPcache در CLI.', 'Enables OPcache for CLI.'],
        'ini.desc.opcache_memory_consumption' => ['حافظه OPcache بر حسب مگابایت (نه بایت).', 'OPcache memory in megabytes, not bytes.'],
        'ini.desc.opcache_max_accelerated_files' => ['حداکثر تعداد کلید/اسکریپت در جدول هش OPcache؛ یک تعداد است و به KB/MB تبدیل نمی‌شود.', 'Maximum keys/scripts in the OPcache hash table; a count, never converted to KB/MB.'],
        'ini.desc.realpath_cache_size' => ['حجم کش مسیرهای واقعی.', 'Realpath cache size.'],
        'ini.desc.realpath_cache_ttl' => ['مدت اعتبار کش مسیرهای واقعی.', 'Realpath cache lifetime.'],
        'ini.desc.zend_assertions' => ['سطح فعال بودن assert؛ مقدار -1 آن را غیرفعال می‌کند.', 'Assertion level; -1 disables them.'],
        'ini.desc.upload_tmp_dir' => ['پوشه موقت فایل‌های آپلودی.', 'Temporary directory for uploaded files.'],
        'ini.desc.sys_temp_dir' => ['پوشه موقت پیش‌فرض PHP.', 'Default PHP temporary directory.'],

        /* ---- notes / limitations --------------------------------------- */
        'note.overview_snapshot' => ['همه مقادیر در زمان همین درخواست جمع‌آوری شده‌اند. وضعیت «نامشخص» یعنی اطلاعات قابل خواندن نبوده است، نه اینکه قابلیت غیرفعال باشد.', 'All values were collected during this request. “Unknown” means the value could not be read, not that a capability is disabled.'],
        'note.cpu_visibility' => ['در کانتینر یا هاست اشتراکی، تعداد CPU قابل مشاهده ممکن است فقط سهمیه اختصاص‌یافته باشد.', 'In containers or shared hosting, the visible CPU count may be only the allocated quota.'],
        'note.cpu_container' => ['محدودیت‌های cgroup و میانگین بار ممکن است به میزبان فیزیکی اشاره کنند یا نکنند.', 'cgroup limits and load average may or may not reflect the physical host.'],
        'note.gpu_limits' => ['اطلاعات GPU معمولاً بدون دسترسی سطح سیستم در دسترس نیست.', 'GPU details usually require system-level access.'],
        'note.dmi_limits' => ['اطلاعات DMI/BIOS معمولاً فقط با دسترسی root خواندنی است.', 'DMI/BIOS data is usually readable only with root access.'],
        'note.virt_multi_indicator' => ['برای جلوگیری از نتیجه‌گیری نادرست، چند نشانه مستقل بررسی می‌شود.', 'Multiple independent indicators are checked to avoid incorrect conclusions.'],
        'note.hardware_limits' => ['برخی مشخصات سخت‌افزاری در محیط‌های مجازی و اشتراکی قابل دسترسی نیستند و با وضعیت «نامشخص» گزارش می‌شوند.', 'Some hardware details are unavailable in virtualized and shared environments and are reported as Unknown.'],
        'note.container_detection' => ['تشخیص کانتینر بر پایه نشانه‌های استاندارد است و ممکن است در محیط‌های سفارشی ناقص باشد.', 'Container detection relies on standard indicators and may be incomplete in custom environments.'],
        'note.os_visibility' => ['برخی مقادیر سیستم‌عامل بدون دسترسی سطح سیستم قابل خواندن نیستند.', 'Some OS values require system-level access.'],
        'note.memory_host_source' => ['مقادیر از /proc/meminfo خوانده شده‌اند و به حافظه قابل مشاهده در این محیط اشاره دارند.', 'Values are read from /proc/meminfo and refer to memory visible in this environment.'],
        'note.memory_host_hidden' => ['حافظه میزبان از این محیط قابل خواندن نیست؛ هیچ مقداری حدس زده نمی‌شود.', 'Host memory is not readable from this environment; no value is guessed.'],
        'note.cgroup_memory' => ['محدودیت کانتینر با RAM میزبان و محدودیت PHP متفاوت است.', 'The container limit differs from host RAM and the PHP memory limit.'],
        'note.php_memory_limit' => ['محدودیت حافظه PHP فقط سقف مصرف اسکریپت است.', 'The PHP memory limit is only the script allocation ceiling.'],
        'note.memory_three_layers' => ['حافظه میزبان، سهمیه کانتینر و محدودیت PHP سه مفهوم جدا هستند و با هم یکی نمی‌شوند.', 'Host memory, container quota and the PHP limit are separate concepts and are not merged.'],
        'note.storage_quota' => ['ظرفیت فایل‌سیستم با سهمیه فضای حساب هاستینگ یکسان نیست.', 'Filesystem capacity differs from an account storage quota.'],
        'note.no_temp_write' => ['در این بررسی هیچ فایل آزمایشی ساخته نشد. مجوزها فقط خوانده شده‌اند و آزمون نوشتن انجام نشده است؛ نوشتن در ذخیره‌سازی خصوصی NaaB مراحل اعتبارسنجی جداگانه خود را دارد.', 'No temporary test file was created during this diagnostic check. Permissions were inspected read-only and no write test was performed; NaaB private storage uses its own separate write validation.'],
        'note.interfaces' => ['اطلاعات اینترفیس‌ها از منابع محلی خوانده می‌شود و شامل IPهای محرمانه یا اسکن شبکه نیست.', 'Interface data comes from local resources and includes no network scanning.'],
        'note.no_scanning' => ['هیچ اسکن پورت، اسکن شبکه یا درخواست خارجی انجام نمی‌شود.', 'No port scanning, network scanning or external requests are performed.'],
        'note.header_visibility' => ['headers_list() فقط هدرهای شناخته‌شده برای پاسخ PHP را نشان می‌دهد؛ هدرهای نهایی وب‌سرور، پروکسی یا CDN ممکن است متفاوت باشند.', 'headers_list() shows only headers known to the PHP response; final headers from the web server, proxy or CDN may differ.'],
        'note.web_detection' => ['نوع وب‌سرور از هدرها و SAPI تشخیص داده می‌شود و ممکن است پشت پروکسی ناقص باشد.', 'The web server type is inferred from headers and SAPI and may be incomplete behind a proxy.'],
        'note.php_runtime' => ['اطلاعات از توابع استاندارد PHP خوانده می‌شود؛ phpinfo() استفاده نمی‌شود.', 'Information comes from standard PHP functions; phpinfo() is not used.'],
        'note.ext_dynamic' => ['فهرست افزونه‌ها به‌صورت پویا خوانده می‌شود و به فهرست از پیش تعریف‌شده محدود نیست.', 'Extensions are read dynamically and are not limited to a predefined list.'],
        'note.ini_source' => ['مقادیر از ini_get_all() خوانده شده‌اند. ستون «مقدار اصلی» مقدار سراسری و ستون «مقدار فعلی» مقدار مؤثر برای این درخواست است.', 'Values are read with ini_get_all(). “Master” is the global value; “Current” is the effective value for this request.'],
        'note.ini_recommendation_limits' => ['مقادیر پیشنهادی عمومی هستند؛ مقدار درست به بار کاری و معماری استقرار شما بستگی دارد.', 'Recommendations are generic; correct values depend on your workload and deployment.'],
        'note.command_probes_on' => ['بررسی نسخه فقط با فهرست ثابت و مجاز اجرا می‌شود؛ خروجی محدود و زمان‌دار است.', 'Version probes run only from a fixed allowlist, with bounded output and timeouts.'],
        'note.command_probes_off' => ['اجرای دستور سیستم غیرفعال است؛ نسخه‌ها فقط وقتی گزارش می‌شوند که از مسیرهای ثابت خوانده شوند.', 'Command probes are disabled; versions are reported only when read from fixed paths.'],
        'note.command_policy_short' => ['فهرست ثابت، بدون shell، بدون ورودی کاربر، با زمان‌بندی کوتاه.', 'Fixed allowlist, no shell, no user input, short timeout.'],
        'note.software_limits' => ['وجود فایل اجرایی به معنی فعال بودن سرویس نیست. وضعیت سرویس‌ها بررسی نمی‌شود.', 'A binary being present does not mean the service is running. Service state is not checked.'],
        'note.db_no_connection' => ['هیچ اتصالی به پایگاه داده برقرار نمی‌شود و اعتبارنامه‌ای جستجو نمی‌شود.', 'No database connection is made and no credentials are searched for.'],
        'note.db_security' => ['این بخش فقط قابلیت‌های نصب‌شده PHP را نشان می‌دهد، نه وضعیت امنیتی سرور پایگاه داده.', 'This section shows installed PHP capabilities, not the database server security posture.'],
        'note.cache_measurement' => ['این مقادیر یک نمونه لحظه‌ای هستند؛ OPcache و کش‌ها با بار ترافیک تغییر می‌کنند.', 'These are point-in-time samples; OPcache and caches change with traffic.'],
        'note.security_readonly' => ['هیچ تنظیم امنیتی تغییر داده نمی‌شود. توصیه‌ها عمومی هستند.', 'No security setting is modified. Recommendations are general.'],
        'note.os_security' => ['نبود نشانه، به معنی نبود کامل محافظت نیست؛ فقط شواهد قابل خواندن گزارش می‌شوند.', 'Absence of evidence does not prove absence of protection; only readable evidence is reported.'],
        'note.security_evidence' => ['برای هر مورد فقط شواهد قابل خواندن گزارش می‌شود و ادعای قطعی درباره فایروال یا ماژول‌های دیگر مطرح نمی‌شود.', 'Only readable evidence is reported; no definitive claim is made about firewalls or other modules.'],
        'note.permissions_readonly' => ['بررسی‌ها فقط خواندنی هستند و هیچ فایل آزمایشی ساخته نمی‌شود.', 'Checks are read-only and no test file is created.'],
        'note.permissions_limits' => ['مالک و مجوزها ممکن است در هاست اشتراکی یا کانتینر قابل خواندن نباشند.', 'Ownership and mode may not be readable on shared hosting or in containers.'],
        'note.time_no_external' => ['هیچ اتصالی به سرویس زمان خارجی برقرار نمی‌شود.', 'No external time service is contacted.'],
        'note.time_accuracy' => ['دقت زمان بدون همگام‌سازی معتبر قابل تأیید نیست.', 'Clock accuracy cannot be confirmed without valid synchronization.'],
        'note.env_redaction' => ['متغیرهای محیطی به‌صورت کامل نمایش داده نمی‌شوند؛ مقادیر حساس پوشانده می‌شوند.', 'Environment variables are not dumped; sensitive values are redacted.'],
        'note.rlimits' => ['محدودیت‌های soft/hard فرآیند از posix_getrlimit() خوانده شده‌اند.', 'Soft/hard process limits come from posix_getrlimit().'],
        'note.advanced_limits' => ['این بخش برای عیب‌یابی پیشرفته است؛ مقادیر حساس پوشانده می‌شوند.', 'This section is for advanced troubleshooting; sensitive values are redacted.'],
        'note.overview_snapshot_short' => ['تصویر لحظه‌ای', 'Point-in-time snapshot'],
        'ui.item' => ['مورد', 'Item'],
        'ini.overridden' => ['بازنویسی محلی', 'Locally overridden'],
        'setup.step_config' => ['هش ساخته‌شده را در بخش $NAAB_SYSCHECK_CONFIG و کلید password_hash جای‌گذاری کنید (با علامت نقل‌قول تک).', 'Place the generated hash in $NAAB_SYSCHECK_CONFIG under the password_hash key (keep the single quotes).'],
        'setup.step_optional' => ['در صورت نیاز allowed_ips، trusted_proxies و command_probes را تنظیم کنید.', 'Optionally configure allowed_ips, trusted_proxies and command_probes.'],
        'setup.step_delete' => ['پس از پایان بررسی، فایل را از سرور حذف کنید.', 'Delete the file from the server when you have finished inspecting.'],
        'setup.no_diagnostics' => ['تا زمان تنظیم رمز، هیچ اطلاعات تشخیصی، محیطی یا سیستمی نمایش داده نمی‌شود.', 'Until a password is configured, no diagnostic, environment or system information is displayed.'],
        'note.collector_errors' => ['یک یا چند Collector با خطا مواجه شد. سایر بخش‌ها همچنان نمایش داده می‌شوند.', 'One or more collectors encountered an error. The remaining sections are still shown.'],
        'desc.https_proxy' => ['وضعیت HTTPS از متغیرهای درخواست و فقط در صورت وجود پروکسی مورد اعتماد از هدرهای ارسالی خوانده می‌شود.', 'HTTPS status is read from request variables and, only behind a trusted proxy, from forwarded headers.'],
        'desc.cookie_secure_http' => ['این درخواست روی HTTP ساده است، بنابراین Secure برای همین نشست الزامی نیست. وقتی سایت روی HTTPS ارائه می‌شود، session.cookie_secure را روشن کنید.', 'This request is plain HTTP, so Secure is not required for this session. Enable session.cookie_secure when the site is served over HTTPS.'],
        'desc.powered_by' => ['هدر X-Powered-By نسخه PHP را افشا می‌کند؛ غیرفعال کردن expose_php توصیه می‌شود.', 'The X-Powered-By header discloses the PHP version; disabling expose_php is recommended.'],
        'php_eol_soon' => ['پایان پشتیبانی امنیتی نزدیک است.', 'Security support ends soon.'],
        'php_eol_passed' => ['پشتیبانی امنیتی این نسخه پایان یافته است.', 'Security support for this version has ended.'],
        'php_supported' => ['این شاخه PHP در حال دریافت به‌روزرسانی امنیتی است.', 'This PHP branch is receiving security updates.'],
        'php_security_only' => ['این شاخه PHP فقط اصلاحات امنیتی دریافت می‌کند و دیگر پشتیبانی کامل ندارد.', 'This PHP branch receives security fixes only and no longer has full support.'],
        'php_lifecycle_not_in_reference' => ['این نسخه در جدول مرجع داخلی نیست؛ وضعیت پشتیبانی ناشناخته است. جدول را به‌روزرسانی کنید.', 'This version is not in the internal lifecycle reference; support status is unknown. Update the reference table.'],
        'cgroup_limit_without_usage' => ['محدودیت کانتینر خوانده شد اما مصرف فعلی در دسترس نیست.', 'The container limit was read but current usage is unavailable.'],
        'ini_usage_note' => ['ستون «مقدار اصلی» مقدار سراسری و ستون «مقدار فعلی» مقدار مؤثر این درخواست است.', '“Master” is the global value; “Current” is the effective value for this request.'],

        /* ---- accuracy corrections -------------------------------------- */
        'ini.type' => ['نوع', 'Type'],
        'sw.state' => ['وضعیت', 'State'],
        'group.permissions_risk' => ['مسیرهای قابل نوشتن حساس', 'Writable sensitive paths'],
        'details.mount_point' => ['نقطه اتصال', 'Mount point'],
        'date.timezone' => ['date.timezone', 'date.timezone'],
        'opcache.enable' => ['opcache.enable', 'opcache.enable'],
        'opcache.enable_cli' => ['opcache.enable_cli', 'opcache.enable_cli'],
        'opcache.interned_strings_buffer' => ['opcache.interned_strings_buffer', 'opcache.interned_strings_buffer'],
        'opcache.max_accelerated_files' => ['opcache.max_accelerated_files', 'opcache.max_accelerated_files'],
        'opcache.max_wasted_percentage' => ['opcache.max_wasted_percentage', 'opcache.max_wasted_percentage'],
        'opcache.memory_consumption' => ['opcache.memory_consumption', 'opcache.memory_consumption'],
        'opcache.revalidate_freq' => ['opcache.revalidate_freq', 'opcache.revalidate_freq'],
        'session.auto_start' => ['session.auto_start', 'session.auto_start'],
        'session.cookie_httponly' => ['session.cookie_httponly', 'session.cookie_httponly'],
        'session.cookie_samesite' => ['session.cookie_samesite', 'session.cookie_samesite'],
        'session.cookie_secure' => ['session.cookie_secure', 'session.cookie_secure'],
        'session.gc_divisor' => ['session.gc_divisor', 'session.gc_divisor'],
        'session.gc_maxlifetime' => ['session.gc_maxlifetime', 'session.gc_maxlifetime'],
        'session.gc_probability' => ['session.gc_probability', 'session.gc_probability'],
        'session.save_handler' => ['session.save_handler', 'session.save_handler'],
        'session.save_path' => ['session.save_path', 'session.save_path'],
        'session.use_only_cookies' => ['session.use_only_cookies', 'session.use_only_cookies'],
        'session.use_strict_mode' => ['session.use_strict_mode', 'session.use_strict_mode'],
        'session.use_trans_sid' => ['session.use_trans_sid', 'session.use_trans_sid'],
        'zend.assertions' => ['zend.assertions', 'zend.assertions'],
        'zend.exception_ignore_args' => ['zend.exception_ignore_args', 'zend.exception_ignore_args'],
        'zlib.output_compression' => ['zlib.output_compression', 'zlib.output_compression'],
        'ini.type.size' => ['اندازه (بایت)', 'Size (bytes)'],
        'ini.type.size_mb' => ['اندازه (مگابایت)', 'Size (MB)'],
        'ini.type.duration' => ['مدت (ثانیه)', 'Duration (seconds)'],
        'ini.type.count' => ['تعداد', 'Count'],
        'ini.type.integer' => ['عدد صحیح', 'Integer'],
        'ini.type.boolean' => ['بولی', 'Boolean'],
        'ini.type.enum' => ['گزینشی', 'Enum'],
        'ini.type.string' => ['رشته', 'String'],
        'ini.type.info' => ['اطلاعاتی', 'Informational'],
        'ini.raw_value' => ['مقدار خام', 'Raw value'],
        'ini.effective_value' => ['مقدار مؤثر', 'Effective value'],
        'ini.explicitly_configured' => ['مقدار غیرخالی گزارش‌شده توسط PHP (اثبات وجود ورودی در فایل INI نیست)', 'Non-empty value reported by PHP (not proof of an explicit INI file entry)'],
        'ini.runtime_override' => ['تفاوت مقدار محلی و اصلی (override در زمان اجرا)', 'Local/master differ (runtime override)'],
        'ini.type.bitmask' => ['بیت‌ماسک', 'Bitmask'],
        'ini.upload_tmp_default' => ['به‌صراحت تنظیم نشده — استفاده از پوشه موقت پیش‌فرض PHP', 'Not explicitly configured — using PHP default temporary directory'],
        'ini.upload_tmp_unavailable' => ['به‌صراحت تنظیم نشده و پوشه پیش‌فرض قابل تشخیص نیست', 'Not explicitly configured and the default directory could not be determined'],
        'ini.desc.generic' => ['مقدار مؤثر این دستورالعمل PHP برای این درخواست.', 'Effective value of this PHP directive for this request.'],
        'ini.desc.html_errors' => ['قالب‌بندی خطاها در HTML؛ فقط وقتی نمایش خطا فعال باشد اهمیت امنیتی دارد.', 'HTML formatting of errors; only relevant when error display is enabled.'],
        'ini.desc.opcache_interned_strings_buffer' => ['حافظه بافر رشته‌های interned بر حسب مگابایت.', 'Interned strings buffer size in megabytes.'],
        'ini.desc.opcache_revalidate_freq' => ['فاصله بررسی تغییر فایل‌ها بر حسب ثانیه؛ به بار کاری بستگی دارد.', 'File revalidation interval in seconds; workload-dependent.'],
        'ini.desc.opcache_max_wasted_percentage' => ['درصد مجاز حافظه هدررفته OPcache پیش از راه‌اندازی مجدد؛ به بار کاری بستگی دارد.', 'Wasted OPcache memory percentage allowed before a restart; workload-dependent.'],
        'ini.group.limits' => ['محدودیت منابع', 'Resource limits'],
        'ini.group.runtime' => ['پیکربندی اجرا', 'Runtime configuration'],
        'ini.group.files' => ['فایل‌ها و URLها', 'Files and URLs'],
        'ini.group.session' => ['پیکربندی نشست', 'Session configuration'],
        'ini.group.opcache' => ['OPcache و کارایی', 'OPcache and performance'],
        'ini.group.other' => ['سایر تنظیمات', 'Other configuration'],

        'ext.loaded_php' => ['ماژول‌های PHP (یکتا)', 'Unique PHP modules'],
        'ext.loaded_zend' => ['ماژول‌های Zend (یکتا)', 'Unique Zend modules'],
        'ext.count_note' => ['سیاست شمارش', 'Counting policy'],
        'ext.version_unavailable' => ['بارگذاری شده — نسخه در دسترس نیست', 'Loaded — Version unavailable'],
        'ext.raw_php_count' => ['خروجی خام get_loaded_extensions()', 'Raw get_loaded_extensions() count'],
        'ext.raw_zend_count' => ['خروجی خام get_loaded_extensions(true)', 'Raw get_loaded_extensions(true) count'],
        'ext.detected_names' => ['نام‌های شناسایی‌شده', 'Detected names'],
        'ext.desc.dynamic' => ['این افزونه به‌صورت پویا از PHP خوانده شده است.', 'This extension was read dynamically from PHP.'],
        'ext.desc.loaded_no_version' => ['ماژول بارگذاری شده است اما PHP نسخه‌ای برای آن برنمی‌گرداند؛ «در دسترس نیست» به معنی نبودن ماژول نیست.', 'The module is loaded but PHP exposes no version; “unavailable” does not mean the module is absent.'],
        'desc.ext_total' => ['تعداد ماژول‌های یکتا پس از ادغام نام‌های هم‌ارز (مثل ionCube)؛ تعداد خام API در جزئیات آمده است.', 'Unique module count after merging justified aliases (such as ionCube); raw API counts are in the details.'],
        'desc.ext_loaded' => ['تعداد ماژول‌های یکتا که در خروجی get_loaded_extensions() دیده شده‌اند (بدون شمارش دوباره Zend).', 'Unique modules seen in get_loaded_extensions() output (Zend modules not double-counted).'],
        'desc.ext_zend' => ['تعداد ماژول‌های یکتای Zend؛ این‌ها در کل نیز شمرده شده‌اند.', 'Unique Zend modules; these are also included in the total.'],
        'desc.ext_count_policy' => ['کل = ماژول‌های یکتا. نام‌های هم‌ارز یک ماژول یک‌بار شمرده می‌شوند؛ total همیشه برابر PHP + Zend است.', 'Total = unique modules. Aliases of one module are counted once; total always equals PHP + Zend.'],
        'note.ext_library_versions' => ['این مقادیر نسخه کتابخانه‌های پیوندی یا شناسه API هستند، نه نسخه افزونه PHP.', 'These are linked-library versions or API identifiers, not PHP extension versions.'],
        'desc.ext_none' => ['PHP هیچ افزونه‌ای برنگرداند؛ این وضعیت غیرعادی است.', 'PHP returned no extensions; this is unusual.'],

        'sw.state_not_detected' => ['شناسایی نشد', 'Not detected'],
        'sw.state_version' => ['شناسایی شد؛ نسخه خوانده شد', 'Detected; version read'],
        'sw.state_metadata' => ['از اطلاعات درخواست شناسایی شد', 'Detected via request metadata'],
        'sw.state_version_metadata' => ['شناسایی شد؛ نسخه از منبع ثابت', 'Detected; version from fixed source'],
        'sw.state_probe_disabled' => ['فایل اجرایی موجود است؛ بررسی نسخه خاموش است', 'Binary present; version probes are disabled'],
        'sw.state_execution_unavailable' => ['فایل اجرایی موجود است؛ اجرای دستور ممکن نیست', 'Binary present; command execution is unavailable'],
        'sw.state_detected_no_version' => ['شناسایی شد؛ نسخه در دسترس نیست', 'Detected; version unavailable'],
        'sw.state_upstream_eol' => ['نسخه شناسایی شد؛ پشتیبانی بالادستی پایان یافته', 'Detected; upstream support has ended'],
        'sw.state_security_only' => ['شناسایی شد؛ فقط اصلاحات امنیتی', 'Detected; security fixes only'],
        'sw.exit_code' => ['کد خروج', 'Exit code'],
        'sw.raw_banner' => ['خروجی خام نسخه', 'Raw version banner'],
        'sw.product' => ['محصول شناسایی‌شده', 'Identified product'],
        'sw.utility_version' => ['نسخه ابزار/پروتکل کلاینت', 'Client utility/protocol version'],
        'sw.database_server_version' => ['نسخه سرور پایگاه داده', 'Database server version'],
        'sw.request_metadata' => ['اطلاعات درخواست (SERVER_SOFTWARE)', 'Request metadata (SERVER_SOFTWARE)'],
        'sw.probe_reason' => ['دلیل وضعیت بررسی', 'Probe outcome'],
        'sw.skipped_notice' => ['بررسی‌های نرم‌افزاری اجرا نشدند', 'Software probes were not executed'],
        'sw.reason.not_found' => ['فایل اجرایی در مسیرهای مجاز یافت نشد.', 'No executable found in the allowlisted paths.'],
        'sw.reason.probes_disabled' => ['بررسی نسخه عمداً خاموش است.', 'Version probing is intentionally disabled.'],
        'sw.reason.proc_open_unavailable' => ['تابع proc_open در این PHP وجود ندارد.', 'proc_open is not available in this PHP build.'],
        'sw.reason.proc_open_disabled' => ['تابع proc_open با disable_functions غیرفعال شده است.', 'proc_open is disabled by disable_functions.'],
        'sw.reason.request_metadata' => ['نسخه از SERVER_SOFTWARE خوانده شد، نه با اجرای دستور.', 'Version came from SERVER_SOFTWARE, not from executing a command.'],
        'sw.reason.timeout' => ['دستور در محدوده زمان مجاز پاسخ نداد.', 'The command did not finish within the timeout.'],
        'sw.reason.exit_code' => ['دستور با کد خروج غیرصفر پایان یافت؛ نسخه خوانده نشد.', 'The command exited with a non-zero status; no version was read.'],
        'sw.reason.version_not_identified' => ['دستور اجرا شد اما خروجی آن نسخه محصول را مشخص نمی‌کند (فقط نسخه ابزار/پروتکل).', 'The command ran but its output identifies only a utility/protocol version, not the product version.'],
        'sw.reason.version_not_parsed' => ['دستور اجرا شد اما هیچ نسخه‌ای در خروجی یافت نشد.', 'The command ran but no version could be found in its output.'],
        'sw.reason.exec_failed' => ['اجرای دستور ممکن نبود.', 'The command could not be executed.'],
        'sw.reason.spawn_failed' => ['اجرای فرآیند ممکن نشد.', 'Process could not be started.'],
        'sw.reason.exit_nonzero' => ['دستور با خطا پایان یافت.', 'The command exited with an error.'],
        'sw.reason.ok' => ['دستور با موفقیت اجرا شد.', 'The command completed successfully.'],
        'desc.sw_probe_state' => ['وضعیت هر مورد بر اساس وجود فایل اجرایی، فعال بودن بررسی و نتیجه واقعی اجرا تعیین می‌شود.', 'Each state reflects binary presence, whether probing is enabled, and the actual execution result.'],
        'desc.sw_lifecycle_eol' => ['نسخه شناسایی شده است اما شاخه آن دیگر پشتیبانی امنیتی بالادستی دریافت نمی‌کند. این وضعیت با موفقیت تشخیص نسخه یکی نیست.', 'The version was detected, but its branch no longer receives upstream security support. Detection success is not a support guarantee.'],
        'desc.sw_lifecycle_security' => ['این شاخه فقط وصله‌های امنیتی دریافت می‌کند و پشتیبانی کامل/قابلیت‌های جدید ندارد.', 'This branch receives security fixes only; it no longer gets full support or new features.'],
        'rec.upstream_eol' => ['به یک شاخه با پشتیبانی بالادستی ارتقا دهید؛ پشتیبانی توزیع/فروشنده ممکن است متفاوت باشد و به‌طور مستقل بررسی شود.', 'Upgrade to an upstream-supported branch; vendor backports may differ and must be verified independently.'],
        'desc.sw_probes_enabled' => ['اگر خاموش باشد هیچ دستوری اجرا نمی‌شود و نسخه‌ها «بررسی نشده» می‌مانند.', 'When off, no command runs and versions remain unverified.'],
        'desc.sw_capability' => ['وجود proc_open به‌تنهایی به معنی اجرای موفق دستور نیست.', 'proc_open being present does not prove that a command ran successfully.'],
        'desc.sw_disabled_explain' => ['بررسی نسخه نرم‌افزارها عمداً خاموش است؛ فایل‌های اجرایی شناسایی‌شده ممکن است بدون نسخه نمایش داده شوند.', 'Software version probes are intentionally disabled; detected binaries may be shown without a version.'],
        'desc.sw_unavailable_explain' => ['بررسی فعال است اما PHP اجازه اجرای دستور را نمی‌دهد؛ وضعیت در بخش جزئیات هر مورد آمده است.', 'Probing is enabled but PHP cannot execute commands; the reason is shown in each item’s details.'],
        'note.software_probes_on' => ['بررسی نسخه با فهرست ثابت اجرا شد؛ «شناسایی شد» فقط وقتی نسخه واقعاً خوانده شده باشد سبز است.', 'Version probes ran from a fixed allowlist; “Detected” is green only when a version was actually read.'],
        'note.software_probes_off' => ['بررسی نسخه خاموش است؛ نسخه‌های خوانده‌نشده به‌عنوان سالم شمرده نمی‌شوند.', 'Version probes are off; unread versions are not counted as healthy.'],

        'db.extension_loaded' => ['افزونه بارگذاری‌شده', 'Extension loaded'],
        'db.pdo_driver' => ['درایور PDO', 'PDO driver'],
        'db.service_status' => ['وضعیت سرویس', 'Service status'],
        'db.service_unknown' => ['اتصال بررسی نشده', 'Connection not tested'],
        'db.server_version_not_tested' => ['بررسی نشده — هیچ اتصالی انجام نشد', 'Not tested — no connection was made'],
        'desc.db_driver_scope' => ['نصب بودن درایور PHP به معنی در حال اجرا بودن سرور پایگاه داده نیست.', 'A PHP driver being installed does not mean a database server is running.'],
        'desc.db_service_unknown' => ['NaaB SysCheck هیچ اتصال یا پرس‌وجویی به پایگاه داده انجام نمی‌دهد.', 'NaaB SysCheck makes no database connection or query.'],

        'perm.type' => ['نوع', 'Type'],
        'perm.type_dir' => ['پوشه', 'Directory'],
        'perm.type_file' => ['فایل', 'File'],
        'perm.effective_access' => ['دسترسی فرآیند PHP', 'PHP process access'],
        'perm.access_read_write' => ['خواندن و نوشتن', 'Read and write'],
        'perm.access_read' => ['فقط خواندن', 'Read only'],
        'perm.access_write' => ['فقط نوشتن', 'Write only'],
        'perm.access_none' => ['بدون دسترسی', 'No access'],
        'perm.access_unknown' => ['نامشخص', 'Unknown'],
        'perm.process_user' => ['کاربر مؤثر فرآیند', 'Effective process user'],
        'perm.upload_configured' => ['upload_tmp_dir صریح', 'upload_tmp_dir explicit'],
        'desc.perm_writable_risk' => ['کاربر اجرای PHP می‌تواند این مسیر را تغییر دهد. اگر کد برنامه یا ریشه وب قابل نوشتن باشد، اثر یک آسیب‌پذیری افزایش می‌یابد.', 'The PHP user can modify this path. A writable application script or web root increases the impact of a compromise.'],
        'desc.perm_scope' => ['مالکیت و مجوزها فقط خوانده شده‌اند؛ هیچ آزمون نوشتن انجام نشده است.', 'Ownership and mode were inspected read-only; no write test was performed.'],
        'desc.perm_unavailable' => ['این مسیر در محیط فعلی وجود ندارد یا قابل خواندن نیست.', 'This path does not exist or is not readable in the current environment.'],
        'desc.perm_process_user' => ['شناسه مؤثر فرآیند از POSIX خوانده می‌شود؛ get_current_user() مالک فایل اسکریپت است و جایگزین آن نیست.', 'The effective process identity is read from POSIX; get_current_user() is the script file owner, not a substitute.'],
        'rec.perm_writable_risk' => ['مالکیت کد برنامه و ریشه وب را از کاربر اجرای PHP جدا کنید (مثلاً مالکیت root و فقط خواندن برای کاربر وب). هیچ مجوزی به‌صورت خودکار تغییر نکرد.', 'Separate ownership of application code and the web root from the PHP execution user (for example root-owned, read-only for the web user). No permission was changed automatically.'],
        'note.perm_writable_risk' => ['این یافته یک هشدار است، نه یک تغییر خودکار. مجوزها باید توسط مدیر سرور بررسی شوند.', 'This is a warning, not an automatic change. A server administrator should review the permissions.'],

        'storage.mount_point' => ['نقطه اتصال (Mount)', 'Mount point'],
        'storage.shared_with' => ['همان فایل‌سیستم با', 'Same filesystem as'],
        'desc.mount_point' => ['مسیرهایی که نقطه اتصال یکسانی دارند یک فضای ذخیره‌سازی را به اشتراک می‌گذارند.', 'Paths with the same mount point share one storage allocation.'],
        'desc.same_filesystem' => ['این مسیر روی همان فایل‌سیستم (Mount) مسیر اصلی قرار دارد؛ ظرفیت تکراری به معنی دیسک جداگانه نیست.', 'This path is on the same filesystem/mount as the primary path; identical capacity does not mean a separate disk.'],
        'note.storage_shared_fs' => ['ظرفیت یکسان برخی مسیرها طبیعی است: آن‌ها روی یک فایل‌سیستم مشترک قرار دارند و هر کدام سهمیه جداگانه ندارند.', 'Identical capacity for several paths is expected: they share one filesystem and are not separate quotas.'],

        'net.request_host' => ['میزبان درخواست (Host)', 'Request host'],
        'net.loopback' => ['Loopback', 'Loopback'],
        'desc.request_host' => ['مقدار هدر HTTP Host برای همین درخواست؛ با نام میزبان سیستم‌عامل یکی نیست.', 'The HTTP Host header of this request; not the operating-system hostname.'],
        'desc.server_name' => ['مقدار SERVER_NAME وب‌سرور؛ ممکن است یک آدرس IP یا نام پیکربندی‌شده باشد.', 'The web server’s SERVER_NAME value; it may be an IP address or a configured name.'],
        'desc.interface_name_only' => ['نام اینترفیس شناسایی شد اما آدرس آن از PHP قابل خواندن نیست.', 'The interface name was identified but its address is not readable from PHP.'],
        'desc.https_none' => ['این درخواست مستقیماً با HTTP دریافت شده است.', 'This request arrived over plain HTTP.'],
        'desc.https_active' => ['این درخواست با HTTPS ارائه شده است.', 'This request was served over HTTPS.'],
        'desc.https_request_http' => ['این درخواست با HTTP ساده دریافت شد؛ این فقط وضعیت همین درخواست است و ثابت نمی‌کند کل استقرار همیشه HTTP است. برای Secure cookie ابتدا HTTPS را فعال کنید.', 'This request arrived over plain HTTP. That describes this request only and does not prove the deployment is HTTP-only. Enable HTTPS before requiring Secure cookies.'],
        'desc.https_direct' => ['این درخواست مستقیماً با HTTPS دریافت شده است.', 'This request arrived directly over HTTPS.'],
        'desc.https_trusted_proxy' => ['HTTPS بر اساس هدر پروکسی معکوسِ مورد اعتماد تشخیص داده شد.', 'HTTPS was detected from a trusted reverse proxy header.'],
        'desc.https_untrusted_forwarded_ignored' => ['هدر Forwarded از یک منبع غیرمورد اعتماد نادیده گرفته شد؛ درخواست HTTP در نظر گرفته می‌شود.', 'A Forwarded header from an untrusted source was ignored; the request is treated as HTTP.'],

        'hw.host_cores' => ['هسته‌های فیزیکی میزبان', 'Host physical cores'],
        'hw.virtualization' => ['مجازی‌سازی', 'Virtualization'],
        'desc.cpu_model_unavailable' => ['مدل CPU از منابع قابل خواندن (مثلاً /proc/cpuinfo) به‌دست نیامد؛ مقداری ساخته نمی‌شود.', 'The CPU model was not available from readable sources such as /proc/cpuinfo; no value is invented.'],
        'desc.cpu_frequency_source' => ['بیشترین فرکانس نمونه‌برداری‌شده از /proc/cpuinfo در لحظه گزارش؛ فرکانس اسمی تضمین‌شده نیست.', 'Highest frequency sampled from /proc/cpuinfo at report time; not a guaranteed nominal frequency.'],
        'desc.host_cores_unavailable' => ['توپولوژی کامل پردازنده میزبان فیزیکی از داخل ماشین مجازی یا کانتینر قابل اثبات نیست.', 'The complete physical host CPU topology cannot be established from inside a VM or container.'],
        'desc.int_size' => ['PHP_INT_SIZE اندازه Integer را بر حسب بایت می‌دهد؛ تعداد بیت برابر است با PHP_INT_SIZE × 8.', 'PHP_INT_SIZE is the integer size in bytes; the bit count is PHP_INT_SIZE × 8.'],
        'desc.ext_loaded_count' => ['تعداد افزونه‌های برگشتی get_loaded_extensions().', 'Count returned by get_loaded_extensions().'],
        'desc.php_current_binary' => ['فایل اجرایی فرآیند PHP فعلی؛ در FPM این فایل php-fpm است، نه PHP CLI.', 'Executable of the current PHP process; under FPM this is php-fpm, not the PHP CLI.'],
        'desc.php_cli_binary' => ['فایل PHP CLI از مسیر ثابت شناسایی شد؛ اجرا نشد.', 'The PHP CLI binary was found at a fixed path; it was not executed.'],
        'desc.php_cli_binary_unavailable' => ['فایل PHP CLI در مسیرهای ثابت یافت نشد؛ مقداری ساخته نمی‌شود.', 'No PHP CLI binary was found in the fixed paths; no value is invented.'],
        'php.binary_fpm' => ['فایل اجرایی PHP-FPM', 'PHP-FPM executable'],
        'php.binary_apache' => ['ماژول PHP آپاچی', 'PHP Apache module'],
        'php.binary_cli' => ['فایل PHP CLI', 'PHP CLI binary'],
        'php.binary_cgi' => ['فایل اجرایی PHP CGI', 'PHP CGI executable'],
        'php.binary_current' => ['فایل اجرایی PHP فعلی', 'Current PHP executable'],
        'desc.cpu_time_cumulative' => ['زمان پردازنده تجمعی فرآیند worker (کاربر + سیستم) از getrusage()؛ زمان همین درخواست HTTP نیست.', 'Cumulative worker process CPU time (user + system) from getrusage(); not the duration of this HTTP request.'],
        'desc.process_label_source' => ['این مقدار از /proc/self/attr/current خوانده شده است؛ فقط وقتی با یک مکانیزم امنیتی مانند SELinux منطبق باشد، برچسب آن است.', 'Read from /proc/self/attr/current; it is a specific security mechanism label only when it comes from that mechanism.'],
        'desc.process_label_unclassified' => ['مقدار خام ویژگی امنیتی فرآیند؛ به‌عنوان برچسب SELinux یا AppArmor تفسیر نمی‌شود.', 'Raw process security attribute; it is not interpreted as an SELinux or AppArmor label.'],
        'desc.process_label_unavailable' => ['ویژگی امنیتی فرآیند قابل خواندن نبود.', 'The process security attribute could not be read.'],
        'desc.process_label_scope' => ['وضعیت SELinux و AppArmor جداگانه و فقط از رابط‌های هسته قابل خواندن گزارش می‌شود.', 'SELinux and AppArmor are reported separately and only from readable kernel interfaces.'],
        'sec.process_label_class' => ['طبقه‌بندی', 'Classification'],
        'sec.process_label_raw' => ['مقدار خام و طبقه‌بندی‌نشده', 'Raw, unclassified value'],
        'sec.process_label_scope' => ['دامنه', 'Scope'],
        'desc.hsts_not_observable' => ['نبود HSTS در headers_list() ثابت نمی‌کند که پاسخ نهایی وب‌سرور یا CDN نیز آن را ندارد.', 'An absent HSTS entry in headers_list() does not prove the final web server or CDN response lacks it.'],
        'desc.passwd_readable' => ['خواندن /etc/passwd در لینوکس عادی است و به‌تنهایی یک آسیب‌پذیری نیست؛ بررسی /etc/shadow جداگانه انجام می‌شود.', 'Reading /etc/passwd is normal on Linux and is not a vulnerability by itself; /etc/shadow is checked separately.'],
        'lifecycle.stage' => ['مرحله پشتیبانی بالادستی', 'Upstream lifecycle stage'],
        'lifecycle.eol_date' => ['پایان پشتیبانی بالادستی', 'Upstream end of life'],
        'lifecycle.source' => ['منبع اطلاعات چرخه عمر', 'Lifecycle source'],
        'lifecycle.as_of' => ['تاریخ بازبینی اطلاعات', 'Metadata verified on'],
        'lifecycle.scope' => ['دامنه', 'Scope'],
        'lifecycle.upstream_only' => ['فقط پشتیبانی بالادستی؛ پشتیبانی توزیع/vendor جداگانه است.', 'Upstream support only; distribution or vendor support is separate.'],
        'lifecycle.stage_active' => ['پشتیبانی فعال', 'Active support'],
        'lifecycle.stage_security' => ['فقط اصلاحات امنیتی', 'Security fixes only'],
        'lifecycle.stage_eol' => ['پایان پشتیبانی', 'End of life'],
        'lifecycle.stage_unknown' => ['نامشخص', 'Unknown'],
        'lifecycle.stale' => ['اطلاعات چرخه عمر قدیمی است؛ وضعیت پشتیبانی نامشخص گزارش می‌شود.', 'Lifecycle metadata is stale; support status is reported as unknown.'],
        'group.ext_empty' => ['افزونه‌ها', 'Extensions'],
        'ui.collector_failed' => ['جمع‌آوری ناموفق بود', 'Collection failed'],
        'desc.collector_failed' => ['این بخش به‌دلیل خطای زمان اجرا یا محدودیت محیط قابل جمع‌آوری نبود؛ سایر بخش‌ها همچنان نمایش داده می‌شوند.', 'This section could not be collected due to a runtime error or environment restriction; remaining sections are still shown.'],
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
        'as_of' => '2026-11-29',
        'products' => [
            'php' => [
                'source' => 'https://www.php.net/supported-versions.php',
                'label'  => 'PHP',
                'branches' => [
                    '5.6' => ['active_end' => '2017-12-31', 'eol' => '2018-12-31'],
                    '7.0' => ['active_end' => '2018-12-03', 'eol' => '2019-01-10'],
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
                ],
            ],
            'python' => [
                'source' => 'https://devguide.python.org/versions/',
                'label'  => 'Python',
                'branches' => [
                    '3.6'  => ['active_end' => '2021-12-23', 'eol' => '2021-12-23'],
                    '3.7'  => ['active_end' => '2023-06-27', 'eol' => '2023-06-27'],
                    '3.8'  => ['active_end' => '2024-10-07', 'eol' => '2024-10-07'],
                    '3.9'  => ['active_end' => '2025-10-31', 'eol' => '2025-10-31'],
                    '3.10' => ['active_end' => '2026-10-04', 'eol' => '2026-10-04'],
                    '3.11' => ['active_end' => '2027-10-31', 'eol' => '2027-10-31'],
                    '3.12' => ['active_end' => '2028-10-31', 'eol' => '2028-10-31'],
                    '3.13' => ['active_end' => '2029-10-31', 'eol' => '2029-10-31'],
                    '3.14' => ['active_end' => '2030-10-31', 'eol' => '2030-10-31'],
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
                    '20' => ['active_end' => '2024-10-22', 'eol' => '2026-04-30'],
                    '22' => ['active_end' => '2025-10-21', 'eol' => '2027-04-30'],
                    '24' => ['active_end' => '2026-10-20', 'eol' => '2028-04-30'],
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
        return preg_match('/^(\d+)/', $version, $m) ? $m[1] : null;
    }
    return preg_match('/^(\d+\.\d+)/', $version, $m) ? $m[1] : null;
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
    $web = [
        'software'   => naab_safe_version(naab_server('SERVER_SOFTWARE')),
        'sapi'       => PHP_SAPI,
        'type'       => null,
        'mpm'        => null,
        'modules'    => null,
        'https'      => naab_is_https(),
        'protocol'   => naab_safe_version(naab_server('SERVER_PROTOCOL')),
        'headers'    => [],
        'gateway'    => naab_safe_version(naab_server('GATEWAY_INTERFACE')),
        'fcgi'       => false,
        'source'     => [],
        'notes'      => [],
    ];

    $software = strtolower((string) $web['software']);
    $sapi = strtolower((string) PHP_SAPI);

    if (strpos($software, 'apache') !== false || strpos($sapi, 'apache') !== false) {
        $web['type'] = 'Apache';
    } elseif (strpos($software, 'nginx') !== false) {
        $web['type'] = 'Nginx';
    } elseif (strpos($software, 'litespeed') !== false || strpos($software, 'openlitespeed') !== false) {
        $web['type'] = 'LiteSpeed';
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
            $web['modules'] = array_slice(array_values($modules), 0, 200);
        }
    }
    // Apache MPM is visible as a module file name on Debian/RHEL layouts.
    foreach (['/etc/apache2/mods-enabled', '/etc/httpd/mods-enabled', '/etc/apache2/mods-available'] as $mpmDir) {
        $entries = naab_list_dir($mpmDir, 80);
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
            // Never export the per-request CSP nonce; keep the policy shape.
            if ($name === 'content-security-policy') {
                $value = naab_redact_csp_header($value);
            }
            $web['headers'][$name] = $value;
        }
        $web['source'][] = 'headers_list()';
    }

    return $web;
}

function naab_collect_php_runtime()
{
    $ini = function ($name) {
        $v = @ini_get($name);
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
        $winCli = (DIRECTORY_SEPARATOR === '\\' && defined('PHP_BINDIR')) ? PHP_BINDIR . DIRECTORY_SEPARATOR . 'php.exe' : null;
        $posixCli = defined('PHP_BINDIR') ? PHP_BINDIR . '/php' : null;
        foreach ([$winCli, $posixCli, '/usr/bin/php', '/usr/local/bin/php'] as $candidate) {
            if (is_string($candidate) && $candidate !== '' && @is_file($candidate)) {
                $cliCandidate = $candidate;
                break;
            }
        }
    }
    $uploadTmp = naab_upload_tmp_info();
    list($processUser) = naab_process_user();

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
        'error_reporting'    => $ini('error_reporting'),
        'error_reporting_text' => naab_error_reporting_text((int) @ini_get('error_reporting')),
        'log_errors'         => $ini('log_errors'),
        'display_errors'     => $ini('display_errors'),
        'display_startup'    => $ini('display_startup_errors'),
        'file_uploads'       => $ini('file_uploads'),
        'short_open_tag'     => $ini('short_open_tag'),
        'allow_url_fopen'    => $ini('allow_url_fopen'),
        'allow_url_include'  => $ini('allow_url_include'),
        'disabled_functions' => $ini('disable_functions'),
        'open_basedir'       => $ini('open_basedir'),
        'realpath_size'      => $ini('realpath_cache_size'),
        'realpath_ttl'       => $ini('realpath_cache_ttl'),
        'session_enabled'    => function_exists('session_start'),
        'opcache_available'  => function_exists('opcache_get_status'),
        'pid'                => function_exists('getmypid') ? @getmypid() : null,
        'current_user'       => function_exists('get_current_user') ? @get_current_user() : null,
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
        'loaded_extensions'  => function_exists('get_loaded_extensions') ? count(get_loaded_extensions()) : 0,
        'zend_extensions'    => function_exists('get_loaded_extensions') ? count(get_loaded_extensions(true)) : 0,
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

function naab_extension_meta()
{
    $meta = [
        'openssl' => defined('OPENSSL_VERSION_TEXT') ? naab_safe_version(OPENSSL_VERSION_TEXT) : null,
        'intl'    => defined('INTL_ICU_VERSION') ? 'ICU ' . naab_safe_version(INTL_ICU_VERSION) : null,
        'libxml'  => defined('LIBXML_DOTTED_VERSION') ? naab_safe_version(LIBXML_DOTTED_VERSION) : null,
        'sodium'  => defined('SODIUM_LIBRARY_VERSION') ? naab_safe_version(SODIUM_LIBRARY_VERSION) : null,
        'zip'     => class_exists('ZipArchive') && defined('ZipArchive::LIBZIP_VERSION') ? naab_safe_version(ZipArchive::LIBZIP_VERSION) : null,
    ];

    if (function_exists('curl_version')) {
        $cv = @curl_version();
        if (is_array($cv)) {
            $bits = [];
            if (isset($cv['version'])) {
                $bits[] = 'cURL ' . naab_safe_version($cv['version']);
            }
            if (isset($cv['ssl_version'])) {
                $bits[] = naab_safe_version($cv['ssl_version']);
            }
            $meta['curl'] = $bits ? implode(' / ', $bits) : null;
        }
    }
    if (function_exists('gd_info')) {
        $gd = @gd_info();
        if (is_array($gd)) {
            $formats = [];
            foreach (['GIF Read Support', 'GIF Create Support', 'JPEG Support', 'PNG Support', 'WebP Support', 'AVIF Support', 'BMP Support'] as $key) {
                if (!empty($gd[$key])) {
                    $formats[] = str_replace([' Read Support', ' Create Support', ' Support'], '', $key);
                }
            }
            $meta['gd'] = isset($gd['GD Version']) ? naab_safe_version($gd['GD Version']) : null;
            if ($formats) {
                $suffix = implode(', ', array_unique($formats));
                $meta['gd'] = $meta['gd'] !== null ? ($meta['gd'] . ' / ' . $suffix) : $suffix;
            }
        }
    }
    if (class_exists('Imagick') && method_exists('Imagick', 'getVersion')) {
        $iv = @Imagick::getVersion();
        if (is_array($iv) && isset($iv['versionString'])) {
            $meta['imagick'] = naab_safe_version($iv['versionString']);
        }
    }
    if (class_exists('PDO') && method_exists('PDO', 'getAvailableDrivers')) {
        $drivers = @PDO::getAvailableDrivers();
        if (is_array($drivers)) {
            $meta['pdo'] = $drivers ? implode(', ', $drivers) : null;
        }
    }
    if (class_exists('SQLite3') && method_exists('SQLite3', 'version')) {
        $sv = @SQLite3::version();
        if (is_array($sv) && isset($sv['versionString'])) {
            $meta['sqlite3'] = naab_safe_version($sv['versionString']);
        }
    }
    if (class_exists('mysqli') && function_exists('mysqli_get_client_info')) {
        $meta['mysqli'] = naab_safe_version(@mysqli_get_client_info());
    }
    return $meta;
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
    $regular = function_exists('get_loaded_extensions') ? get_loaded_extensions(false) : [];
    $zend = function_exists('get_loaded_extensions') ? get_loaded_extensions(true) : [];
    $categories = naab_extension_categories();
    $modules = [];

    foreach ([['names' => $regular, 'source' => 'get_loaded_extensions()', 'zend' => false],
              ['names' => $zend, 'source' => 'get_loaded_extensions(true)', 'zend' => true]] as $set) {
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
            'version_kind' => 'php_extension',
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
        'total'  => count($list),
        'php_count' => count($list) - $zendModules,
        'zend_count' => $zendModules,
        'raw_regular_count' => count($regular),
        'raw_zend_count'    => count($zend),
    ];
}

function naab_collect_php_config()
{
    $config = ['directives' => [], 'source' => null];
    if (function_exists('ini_get_all')) {
        $all = @ini_get_all(null, true);
        if (is_array($all)) {
            $config['source'] = 'ini_get_all()';
            foreach ($all as $name => $entry) {
                $config['directives'][$name] = [
                    'global' => isset($entry['global_value']) ? $entry['global_value'] : null,
                    'local'  => isset($entry['local_value']) ? $entry['local_value'] : null,
                    'access' => isset($entry['access']) ? (int) $entry['access'] : null,
                ];
            }
        }
    }
    if (!$config['directives']) {
        $names = ['memory_limit', 'max_execution_time', 'max_input_time', 'max_input_vars', 'post_max_size', 'upload_max_filesize', 'max_file_uploads', 'default_socket_timeout', 'output_buffering', 'zlib.output_compression', 'display_errors', 'display_startup_errors', 'log_errors', 'error_reporting', 'short_open_tag', 'file_uploads', 'allow_url_fopen', 'allow_url_include', 'expose_php', 'disable_functions', 'open_basedir', 'session.auto_start', 'session.use_strict_mode', 'session.use_trans_sid', 'session.use_only_cookies', 'session.cookie_secure', 'session.cookie_httponly', 'session.cookie_samesite', 'session.gc_maxlifetime', 'session.save_handler', 'date.timezone', 'opcache.enable', 'opcache.enable_cli', 'opcache.memory_consumption', 'opcache.max_accelerated_files', 'realpath_cache_size', 'realpath_cache_ttl', 'zend.assertions'];
        foreach ($names as $name) {
            $v = @ini_get($name);
            if ($v !== false) {
                $config['directives'][$name] = ['global' => $v, 'local' => $v, 'access' => null];
            }
        }
        $config['source'] = 'ini_get()';
    }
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
            'loaded'  => extension_loaded('mysqli'),
            'version' => function_exists('mysqli_get_client_info') ? naab_safe_version(@mysqli_get_client_info()) : null,
        ],
        'pdo' => [
            'loaded'  => extension_loaded('pdo'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pdo')) : null,
        ],
        'pdo_mysql' => ['loaded' => extension_loaded('pdo_mysql')],
        'pgsql' => [
            'loaded'  => extension_loaded('pgsql'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pgsql')) : null,
        ],
        'pdo_pgsql' => ['loaded' => extension_loaded('pdo_pgsql')],
        'sqlite3' => [
            'loaded'  => extension_loaded('sqlite3'),
            'version' => (class_exists('SQLite3') && method_exists('SQLite3', 'version')) ? (($sv = @SQLite3::version()) && isset($sv['versionString']) ? naab_safe_version($sv['versionString']) : null) : null,
        ],
        'pdo_sqlite' => ['loaded' => extension_loaded('pdo_sqlite')],
        'sqlsrv' => [
            'loaded'  => extension_loaded('sqlsrv'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('sqlsrv')) : null,
        ],
        'pdo_sqlsrv' => ['loaded' => extension_loaded('pdo_sqlsrv')],
        'oci8' => [
            'loaded'  => extension_loaded('oci8'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('oci8')) : null,
        ],
        'mongodb' => [
            'loaded'  => extension_loaded('mongodb'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('mongodb')) : null,
        ],
        'interbase' => ['loaded' => extension_loaded('interbase')],
        'pdo_firebird' => ['loaded' => extension_loaded('pdo_firebird')],
        'odbc' => [
            'loaded'  => extension_loaded('odbc'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('odbc')) : null,
        ],
        'pdo_odbc' => ['loaded' => extension_loaded('pdo_odbc')],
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
    }
    unset($entry);

    return $db;
}

function naab_software_definitions()
{
    // Keep the allowlist explicit; never resolve binaries from user input.
    return [
        'php_cli' => [
            'paths' => ['/usr/bin/php', '/usr/local/bin/php', '/usr/local/php/bin/php', 'C:\\php\\php.exe', 'C:\\xampp\\php\\php.exe'],
            'args'  => ['-v'],
        ],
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
        'crontab' => ['paths' => ['/usr/bin/crontab', '/usr/bin/cron'], 'args' => ['--version']],
        'apt'     => ['paths' => ['/usr/bin/apt', '/usr/bin/apt-get'], 'args' => ['--version']],
        'dnf'     => ['paths' => ['/usr/bin/dnf'], 'args' => ['--version']],
        'yum'     => ['paths' => ['/usr/bin/yum'], 'args' => ['--version']],
        'apk'     => ['paths' => ['/sbin/apk', '/usr/sbin/apk'], 'args' => ['--version']],
        'pacman'  => ['paths' => ['/usr/bin/pacman'], 'args' => ['--version']],
        'mysql'   => ['paths' => ['/usr/bin/mysql', '/usr/local/bin/mysql'], 'args' => ['--version']],
        'psql'    => ['paths' => ['/usr/bin/psql', '/usr/local/bin/psql'], 'args' => ['--version']],
        'redis'   => ['paths' => ['/usr/bin/redis-server', '/usr/local/bin/redis-server'], 'args' => ['--version']],
        'memcached' => ['paths' => ['/usr/bin/memcached', '/usr/local/bin/memcached'], 'args' => ['--version']],
        'sqlite3' => ['paths' => ['/usr/bin/sqlite3', '/usr/local/bin/sqlite3'], 'args' => ['--version']],
        'nginx'   => ['paths' => ['/usr/sbin/nginx', '/usr/bin/nginx'], 'args' => ['-v']],
        'apache'  => ['paths' => ['/usr/sbin/apache2', '/usr/sbin/httpd', '/usr/bin/httpd'], 'args' => ['-v']],
        'litespeed' => ['paths' => ['/usr/local/lsws/bin/lshttpd', '/usr/local/lsws/bin/openlitespeed'], 'args' => ['-v']],
        'php_fpm' => ['paths' => ['/usr/sbin/php-fpm', '/usr/local/sbin/php-fpm'], 'args' => ['-v']],
    ];
}

/** Parse Chrony's tracking output into a synchronization decision. */
function naab_parse_chrony_tracking($output)
{
    if (!is_string($output) || trim($output) === '') {
        return null;
    }
    if (preg_match('/Leap status\s*:\s*(Normal|Not synchronised)/i', $output, $m)) {
        return strtolower($m[1]) === 'normal';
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
    }

    $out['version'] = naab_parse_version_output($text);
    $out['version_kind'] = $out['version'] !== null ? 'utility_version' : null;
    return $out;
}

function naab_collect_software()
{
    $disabled = (string) @ini_get('disable_functions');
    $disabledList = array_filter(array_map('trim', explode(',', strtolower($disabled))));
    $procAvailable = function_exists('proc_open') && !in_array('proc_open', $disabledList, true);
    $software = [
        'items' => [],
        'probes_enabled' => (bool) naab_config('command_probes', false),
        'probe_available' => $procAvailable,
        'probe_reason' => $procAvailable ? 'available' : (function_exists('proc_open') ? 'proc_open_disabled' : 'proc_open_unavailable'),
        'disabled_functions' => $disabled !== '' ? $disabled : null,
    ];

    foreach (naab_software_definitions() as $key => $def) {
        $found = null;
        foreach ($def['paths'] as $candidate) {
            if (@is_file($candidate)) {
                $found = $candidate;
                break;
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
                if ($result['ok']) {
                    $parsed = naab_parse_software_output($key, $result['stdout'], $result['stderr']);
                    $probe['banner'] = $parsed['banner'];
                    $version = $parsed['version'];
                    if ($version !== null) {
                        $versionSource = 'command';
                    } elseif ($parsed['utility_version'] !== null) {
                        $probe['reason'] = 'version_not_identified';
                    } else {
                        $probe['reason'] = 'version_not_parsed';
                    }
                }
            }
        } elseif ($found === null) {
            $probe['reason'] = 'not_found';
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
        ];
    }

    // The current web server is already known from request metadata; it must
    // not disappear from Software just because no version command was run.
    $serverSoftware = isset($_SERVER['SERVER_SOFTWARE']) ? (string) $_SERVER['SERVER_SOFTWARE'] : '';
    if ($serverSoftware !== '') {
        $lower = strtolower($serverSoftware);
        $key = null;
        if (strpos($lower, 'apache') !== false) {
            $key = 'apache';
        } elseif (strpos($lower, 'nginx') !== false) {
            $key = 'nginx';
        } elseif (strpos($lower, 'litespeed') !== false) {
            $key = 'litespeed';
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
        'apcu' => null,
        'realpath' => null,
        'source' => [],
    ];

    if (function_exists('opcache_get_status')) {
        $status = @opcache_get_status(false);
        if (is_array($status)) {
            $conf = function_exists('opcache_get_configuration') ? @opcache_get_configuration() : null;
            $cache['source'][] = 'opcache_get_status(false)';
            $cache['opcache'] = [
                'enabled'        => !empty($status['opcache_enabled']),
                'hit_rate'       => isset($status['opcache_statistics']['opcache_hit_rate']) ? round((float) $status['opcache_statistics']['opcache_hit_rate'], 1) : null,
                'hits'           => isset($status['opcache_statistics']['hits']) ? (int) $status['opcache_statistics']['hits'] : null,
                'misses'         => isset($status['opcache_statistics']['misses']) ? (int) $status['opcache_statistics']['misses'] : null,
                'scripts'        => isset($status['opcache_statistics']['num_cached_scripts']) ? (int) $status['opcache_statistics']['num_cached_scripts'] : null,
                'used_memory'    => isset($status['memory_usage']['used_memory']) ? (int) $status['memory_usage']['used_memory'] : null,
                'free_memory'    => isset($status['memory_usage']['free_memory']) ? (int) $status['memory_usage']['free_memory'] : null,
                'wasted_memory'  => isset($status['memory_usage']['wasted_memory']) ? (int) $status['memory_usage']['wasted_memory'] : null,
                'restart_pending' => !empty($status['restart_pending']),
                'max_files'      => isset($conf['directives']['opcache.max_accelerated_files']) ? $conf['directives']['opcache.max_accelerated_files'] : null,
                'memory_consumption' => isset($conf['directives']['opcache.memory_consumption']) ? $conf['directives']['opcache.memory_consumption'] : null,
                'jit'            => isset($status['jit']['enabled']) ? (bool) $status['jit']['enabled'] : null,
            ];
        } else {
            $cache['opcache'] = ['enabled' => false, 'restricted' => true];
        }
    }

    $cache['apcu'] = [
        'enabled'  => (bool) naab_ini_bool(@ini_get('apc.enabled')),
        'available' => function_exists('apcu_cache_info'),
        'version'  => function_exists('phpversion') ? naab_safe_version(@phpversion('apcu')) : null,
    ];

    if (function_exists('realpath_cache_get') && function_exists('realpath_cache_size')) {
        $entries = @realpath_cache_get();
        $cache['realpath'] = [
            'enabled' => true,
            'size'    => (int) @realpath_cache_size(),
            'entries' => is_array($entries) ? count($entries) : null,
        ];
    } else {
        $cache['realpath'] = ['enabled' => false];
    }

    return $cache;
}

function naab_collect_security()
{
    list($processUser, $processEuid, $processUserSource) = naab_process_user();
    $s = [
        'selinux' => null,
        'apparmor' => null,
        'process_label' => null,
        'shadow_readable' => null,
        'passwd_readable' => null,
        'open_basedir' => ini_get('open_basedir'),
        'https_context' => naab_https_context(),
        'php_user' => $processUser,
        'php_euid' => $processEuid,
        'php_user_source' => $processUserSource,
        'source' => [],
        'container' => naab_detect_container(),
    ];

    $selinuxPath = '/sys/fs/selinux/enforce';
    if (@is_file($selinuxPath)) {
        $value = naab_read_file($selinuxPath, 8);
        if ($value !== null) {
            $trimmed = trim($value);
            $s['selinux'] = $trimmed === '1' ? 'enforcing' : ($trimmed === '0' ? 'permissive' : 'present');
            $s['source'][] = $selinuxPath;
        }
    }

    $apparmorPath = '/sys/module/apparmor/parameters/enabled';
    if (@is_file($apparmorPath)) {
        $value = naab_read_file($apparmorPath, 8);
        if ($value !== null) {
            $s['apparmor'] = strtoupper(trim($value)) === 'Y' ? 'enabled' : 'disabled';
            $s['source'][] = $apparmorPath;
        }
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

    $s['shadow_readable'] = @is_readable('/etc/shadow');
    $s['passwd_readable'] = @is_readable('/etc/passwd');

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
        $exists = @file_exists($path);
        list($owner, $group) = naab_file_owner_group($path);
        $readable = @is_readable($path);
        $writable = @is_writable($path);
        $isDir = $exists ? @is_dir($path) : null;
        $access = 'none';
        if ($readable && $writable) {
            $access = 'read_write';
        } elseif ($readable) {
            $access = 'read';
        } elseif ($writable) {
            $access = 'write';
        }
        $sensitive = in_array($key, ['script', 'script_dir', 'doc_root'], true);
        $out[$key] = [
            'available' => true,
            'path'      => $path,
            'real'      => @realpath($path) ?: null,
            'exists'    => $exists,
            'type'      => $isDir === null ? null : ($isDir ? 'dir' : 'file'),
            'readable'  => $readable,
            'writable'  => $writable,
            'executable' => @is_executable($path),
            'owner'     => $owner,
            'group'     => $group,
            'mode'      => naab_file_mode($path),
            'is_dir'    => $isDir,
            'mount'     => naab_mount_info($path),
            'effective_user' => $processUser,
            'effective_access' => $access,
            'upload_configured' => $key === 'upload_tmp' ? $upload['explicit'] : null,
            'risk'      => $sensitive && $writable,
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
    foreach (['/usr/bin/chronyc', '/usr/local/bin/chronyc', '/sbin/chronyc'] as $candidate) {
        if (@is_file($candidate)) {
            $chronyBin = $candidate;
            break;
        }
    }
    $chronyTracking = null;
    $chronySynced = null;
    if ($chronyBin !== null && naab_config('command_probes', false)) {
        // Fixed binary, fixed arguments, short timeout. No shell, no input.
        $tracking = naab_run_command([$chronyBin, 'tracking'], 700, 2048);
        if ($tracking['ok'] && trim($tracking['stdout']) !== '') {
            $chronyTracking = naab_safe_text(trim($tracking['stdout']), 600);
            $chronySynced = naab_parse_chrony_tracking($chronyTracking);
        }
    }
    $timesyncdMarker = naab_read_file('/run/systemd/timesync/synchronized', 8);
    $markerSynced = is_string($timesyncdMarker) ? trim($timesyncdMarker) === '1' : null;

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
    } elseif ($chronyBin !== null || @is_file('/etc/chrony.conf') || @is_file('/etc/chrony/chrony.conf')) {
        $syncReason = 'chrony_state_not_queried';
    }

    $ntp = [
        'timesyncd_conf' => @is_file('/etc/systemd/timesyncd.conf'),
        'chrony_conf'    => @is_file('/etc/chrony.conf') || @is_file('/etc/chrony/chrony.conf'),
        'chrony_binary'  => $chronyBin,
        'chrony_tracking' => $chronyTracking,
        'chrony_synced'  => $chronySynced,
        'ntp_conf'       => @is_file('/etc/ntp.conf'),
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
    $envTotal = 0;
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
            if (in_array($name, ['DOCUMENT_ROOT', 'SCRIPT_FILENAME'], true)) {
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

    return [
        'env' => $env,
        'env_total' => $envTotal,
        'server' => $server,
        'server_total' => count($_SERVER),
        'rlimits' => $rlimits,
        'constants' => $constValues,
        'php_user' => function_exists('get_current_user') ? @get_current_user() : null,
        'uid' => function_exists('posix_geteuid') ? @posix_geteuid() : null,
        'gid' => function_exists('posix_getegid') ? @posix_getegid() : null,
        'defined_functions' => function_exists('get_defined_functions') ? count(get_defined_functions()['internal']) : null,
        'declared_classes' => function_exists('get_declared_classes') ? count(get_declared_classes()) : null,
        'included_files' => function_exists('get_included_files') ? count(get_included_files()) : null,
        'server_api' => PHP_SAPI,
        'ini_loaded' => function_exists('php_ini_loaded_file') ? (php_ini_loaded_file() ?: null) : null,
        'ini_scanned' => function_exists('php_ini_scanned_files') ? (php_ini_scanned_files() ?: null) : null,
    ];
}

/** Collect everything once. Each collector runs in isolation. */
function naab_collect_all()
{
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
        'software' => 'naab_collect_software',
        'cache'    => 'naab_collect_cache',
        'security' => 'naab_collect_security',
        'permissions' => 'naab_collect_permissions',
        'datetime' => 'naab_collect_datetime',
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
    $sections[] = naab_build_overview($ctx);
    $sections[] = naab_build_hardware($ctx);
    $sections[] = naab_build_os($ctx);
    $sections[] = naab_build_memory($ctx);
    $sections[] = naab_build_storage($ctx);
    $sections[] = naab_build_network($ctx);
    $sections[] = naab_build_web($ctx);
    $sections[] = naab_build_php_runtime($ctx);
    $sections[] = naab_build_extensions($ctx);
    $sections[] = naab_build_php_config($ctx);
    $sections[] = naab_build_software($ctx);
    $sections[] = naab_build_database($ctx);
    $sections[] = naab_build_cache($ctx);
    $sections[] = naab_build_security($ctx);
    $sections[] = naab_build_permissions($ctx);
    $sections[] = naab_build_datetime($ctx);
    $sections[] = naab_build_advanced($ctx);

    $report = [
        'app'          => 'NaaB SysCheck',
        'app_version'  => NAAB_SYSCHECK_VERSION,
        'schema'       => 'naab-syscheck.report/2',
        'schema_version' => 2,
        'generated_at' => time(),
        'generated_iso' => naab_fmt_iso(time()),
        'language'     => $GLOBALS['NAAB_LANG'],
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

function naab_summarize_sections(array $sections)
{
    // Two counters are reported:
    //  - status totals count unique primary checks (references are excluded);
    //  - unique_findings counts distinct warning/critical checks.
    // Presentation-only metadata is never counted.
    $summary = [
        'good' => 0, 'warning' => 0, 'critical' => 0, 'unknown' => 0, 'info' => 0,
        'total' => 0, 'unique_checks' => 0, 'unique_findings' => 0,
        'emitted_total' => 0, 'referenced_items' => 0,
    ];
    $seenChecks = [];
    $seenFindings = [];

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
                $status = isset($item['status']) ? $item['status'] : NStatus::UNKNOWN;
                if (!isset($summary[$status])) {
                    $status = NStatus::UNKNOWN;
                }
                $summary[$status]++;
                $summary['total']++;
                $id = isset($item['id']) ? (string) $item['id'] : '';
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

function naab_php_lifecycle()
{
    $registry = naab_lifecycle_registry();
    return [
        'as_of' => $registry['as_of'],
        'branches' => $registry['products']['php']['branches'],
        'source' => $registry['products']['php']['source'],
    ];
}

function naab_php_version_assessment($version)
{
    $assessment = naab_lifecycle_assess('php', $version);
    if ($assessment['branch'] === null || $assessment['stage'] === 'unknown') {
        return ['status' => NStatus::UNKNOWN, 'note' => null];
    }
    if ($assessment['stage'] === 'eol') {
        return ['status' => NStatus::CRITICAL, 'note' => 'php_eol_passed', 'eol' => $assessment['eol'], 'stage' => 'eol'];
    }
    if ($assessment['stage'] === 'security') {
        return ['status' => NStatus::INFO, 'note' => 'php_security_only', 'eol' => $assessment['eol'], 'stage' => 'security'];
    }
    $months = (strtotime($assessment['eol']) - time()) / 2629800;
    if ($months < 6) {
        return ['status' => NStatus::WARNING, 'note' => 'php_eol_soon', 'eol' => $assessment['eol'], 'stage' => 'active'];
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
    $mounts = naab_read_file('/proc/mounts', 131072);
    if ($mounts === null || !is_string($path)) {
        return null;
    }
    $real = @realpath($path);
    if ($real === false) {
        $real = $path;
    }
    $best = null;
    $bestLen = -1;
    foreach (preg_split('/\r?\n/', $mounts) as $line) {
        $parts = preg_split('/\s+/', trim($line));
        if (count($parts) < 3) {
            continue;
        }
        $mountPoint = str_replace('\\040', ' ', $parts[1]);
        if ($mountPoint === '') {
            continue;
        }
        if ($real === $mountPoint || strpos($real . '/', rtrim($mountPoint, '/') . '/') === 0) {
            if (strlen($mountPoint) > $bestLen) {
                $bestLen = strlen($mountPoint);
                $best = naab_safe_version($parts[2]);
            }
        }
    }
    return $best;
}

/* ---------------------------------------------------------------------------
 * Overview
 * -------------------------------------------------------------------------*/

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

    $items = [
        naab_item('overview.os', $os['name'], NStatus::INFO, ['source' => $os['source'] ? implode(', ', $os['source']) : null]),
        naab_item('overview.hostname', $os['hostname'], NStatus::INFO),
        naab_item('overview.cpu_model', $hw['cpu_model'], NStatus::INFO, ['source' => $hw['source'] ? implode(', ', $hw['source']) : null]),
        naab_item('overview.cpu_cores', $cpuLogical !== null ? (string) $cpuLogical : null, NStatus::INFO, ['desc' => 'desc.cpu_cores_guest']),
        naab_item('overview.ram_total', naab_fmt_bytes($ramTotal), NStatus::INFO, ['desc' => $hostMemoryVisible ? null : 'desc.host_ram_not_visible']),
        naab_item('overview.ram_available', naab_fmt_bytes($ramAvail), NStatus::INFO),
        naab_item(
            'overview.ram_usage',
            ($hostMemoryVisible && $mem['usage_percent'] !== null) ? $mem['usage_percent'] . '%' : null,
            NStatus::INFO,
            ['progress' => $hostMemoryVisible ? naab_progress($mem['usage_percent']) : null]
        ),
        naab_item('overview.disk_total', naab_fmt_bytes($appMount ? $appMount['total'] : null), NStatus::INFO, ['desc' => 'desc.disk_quota_note']),
        naab_item('overview.disk_used', naab_fmt_bytes($appMount ? $appMount['used'] : null), NStatus::INFO),
        naab_item('overview.disk_free', naab_fmt_bytes($appMount ? $appMount['free'] : null), NStatus::INFO),
        naab_item('overview.php_version', $php['version'], $phpAssessment['status'], [
            'desc' => $phpAssessment['note'],
            'rec'  => isset($phpAssessment['eol']) ? 'rec.php_eol|' . $phpAssessment['eol'] : null,
        ]),
        naab_item('overview.php_sapi', $php['sapi'], NStatus::INFO),
        naab_item('overview.web_server', $web['type'] !== null ? $web['type'] : $web['software'], NStatus::INFO),
        naab_item('overview.uptime', naab_fmt_duration($os['uptime']), NStatus::INFO),
        naab_item('overview.server_time', $time['php_time'], NStatus::INFO, ['desc' => 'desc.server_now']),
        naab_item('overview.timezone', $time['php_timezone'], NStatus::INFO),
        naab_item('overview.architecture', $os['architecture'], NStatus::INFO),
        naab_item('overview.environment', naab_environment_label($os['container']), NStatus::INFO, [
            'details' => $os['container']['evidence'] ? [['label' => 'details.evidence', 'value' => implode(', ', $os['container']['evidence'])]] : [],
        ]),
    ];

    // Attach progress bars to disk items.
    $diskPercent = $appMount ? naab_progress($appMount['percent']) : null;
    if ($diskPercent !== null) {
        $items[8]['progress'] = $diskPercent;
    }

    $groups[] = naab_group('group.overview_metrics', $items);
    $groups[] = naab_group('group.overview_environment', [
        naab_item('overview.os_family', $os['family'], NStatus::INFO),
        naab_item('overview.kernel', $os['kernel_name'] !== null ? trim($os['kernel_name'] . ' ' . (string) $os['kernel_release']) : null, NStatus::INFO),
        naab_item('overview.container', naab_environment_label($os['container']), NStatus::INFO),
        naab_item('overview.virtualization', $os['virtualization'] !== null ? naab_t('ui.detected') : naab_t('env.none_virt'), NStatus::INFO, ['desc' => 'desc.virtualization_evidence']),
        naab_item('overview.cpu_quota', $hw['quota_cores'] !== null ? $hw['quota_cores'] . ' ' . naab_t('unit.cores') : null, NStatus::INFO, ['desc' => 'desc.cpu_quota', 'source' => $hw['quota_raw']]),
        naab_item('overview.php_memory_limit', $php['memory_limit'], NStatus::INFO),
        naab_item('overview.disk_filesystem', $appMount ? naab_filesystem_type($appMount['real']) : null, NStatus::INFO, ['source' => '/proc/mounts']),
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
        naab_item('hw.cpu_frequency', $hw['cpu_mhz_max'] !== null ? $hw['cpu_mhz_max'] . ' MHz' : null, NStatus::INFO, ['desc' => 'desc.cpu_frequency_source', 'source' => '/proc/cpuinfo']),
        naab_item('hw.cpu_threads', $hw['logical_cores'] !== null ? (string) $hw['logical_cores'] : null, NStatus::INFO, ['desc' => 'desc.cpu_threads']),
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

    $loadItems = [
        naab_item('hw.load_average', $hw['load'] !== null ? implode(' / ', $hw['load']) : null, NStatus::INFO, ['desc' => 'desc.load_average', 'source' => $hw['load'] !== null ? 'sys_getloadavg()' : null]),
        naab_item('hw.cpu_quota', $hw['quota_cores'] !== null ? $hw['quota_cores'] . ' ' . naab_t('unit.cores') : null, NStatus::INFO, ['desc' => 'desc.cpu_quota', 'source' => $hw['quota_raw']]),
        naab_item('hw.cpu_available', $hw['logical_cores'] !== null ? (string) $hw['logical_cores'] : null, NStatus::INFO, ['desc' => 'desc.cpu_available']),
    ];
    $groups[] = naab_group('group.cpu_limits', $loadItems, 'note.cpu_container');

    $gpuItems = [
        naab_item('hw.gpu_model', $hw['gpu'], NStatus::INFO, ['desc' => $hw['gpu'] === null ? 'desc.gpu_unavailable' : null]),
        naab_item('hw.gpu_vendor', $hw['gpu_vendor'], NStatus::INFO),
        naab_item('hw.gpu_available', $hw['gpu'] !== null ? naab_t('ui.available') : naab_t('ui.unknown'), $hw['gpu'] !== null ? NStatus::INFO : NStatus::UNKNOWN),
    ];
    $groups[] = naab_group('group.gpu', $gpuItems, 'note.gpu_limits');

    $groups[] = naab_group('group.board', [
        naab_item('hw.board_vendor', $hw['board_vendor'], NStatus::INFO),
        naab_item('hw.board_name', $hw['board_name'], NStatus::INFO),
        naab_item('hw.bios', $hw['bios_version'], NStatus::INFO),
    ], 'note.dmi_limits');

    $virtDetected = $osCtx['virtualization'] !== null;
    $groups[] = naab_group('group.virtualization', [
        naab_item('hw.virtualization', $virtDetected ? naab_t('ui.detected') : naab_t('env.none_virt'), NStatus::INFO, [
            'desc' => 'desc.virtualization_evidence',
            'details' => $osCtx['virt_evidence'] ? [['label' => 'details.evidence', 'value' => implode(', ', $osCtx['virt_evidence'])]] : [],
        ]),
        naab_item('hw.hypervisor', null, NStatus::UNKNOWN, ['desc' => 'desc.hypervisor_visibility', 'availability' => 'not_available']),
        naab_item('hw.container_type', $hw['container']['type'] !== null ? naab_environment_label($hw['container']) : naab_t('env.none_container'), NStatus::INFO),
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
        naab_item('os.system_type', $os['architecture'], NStatus::INFO),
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
    $groups[] = naab_group('group.container', [
        naab_item('os.container_type', naab_environment_label($container), NStatus::INFO),
        naab_item('os.docker', $isDocker ? naab_t('ui.detected') : naab_t('ui.not_detected'), NStatus::INFO),
        naab_item('os.podman', $isPodman ? naab_t('ui.detected') : naab_t('ui.not_detected'), NStatus::INFO),
        naab_item('os.lxc', $isLxc ? naab_t('ui.detected') : naab_t('ui.not_detected'), NStatus::INFO),
        naab_item('os.kubernetes', $isKube ? naab_t('ui.detected') : naab_t('ui.not_detected'), NStatus::INFO),
        naab_item('os.container_evidence', $container['evidence'] ? implode(', ', $container['evidence']) : null, NStatus::INFO),
    ], 'note.container_detection');

    $groups[] = naab_group('group.virtualization', [
        naab_item('os.virtualization', $os['virtualization'] !== null ? naab_t('ui.detected') : naab_t('env.none_detected'), NStatus::INFO),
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
    $host = [
        naab_item('mem.total', naab_fmt_bytes($m['total']), NStatus::INFO, ['source' => $hostVisible ? '/proc/meminfo' : null, 'desc' => $hostVisible ? null : 'desc.host_ram_not_visible']),
        naab_item('mem.free', naab_fmt_bytes($m['free']), NStatus::INFO),
        naab_item('mem.available', naab_fmt_bytes($m['available']), NStatus::INFO),
        naab_item('mem.used', naab_fmt_bytes($m['used']), NStatus::INFO),
        naab_item('mem.buffers', naab_fmt_bytes($m['buffers']), NStatus::INFO),
        naab_item('mem.cached', naab_fmt_bytes($m['cached']), NStatus::INFO),
        naab_item('mem.usage', $m['usage_percent'] !== null ? $m['usage_percent'] . '%' : null, NStatus::INFO, ['progress' => naab_progress($m['usage_percent'])]),
    ];
    $groups[] = naab_group('group.memory_host', $host, $hostVisible ? 'note.memory_host_source' : 'note.memory_host_hidden');

    if ($m['swap_total'] !== null) {
        $swapPercent = ($m['swap_total'] > 0 && $m['swap_used'] !== null) ? round(($m['swap_used'] / $m['swap_total']) * 100, 1) : null;
        $groups[] = naab_group('group.memory_swap', [
            naab_item('mem.swap_total', naab_fmt_bytes($m['swap_total']), NStatus::INFO),
            naab_item('mem.swap_used', naab_fmt_bytes($m['swap_used']), NStatus::INFO),
            naab_item('mem.swap_free', naab_fmt_bytes($m['swap_free']), NStatus::INFO),
            naab_item('mem.swap_usage', $swapPercent !== null ? $swapPercent . '%' : null, NStatus::INFO, ['progress' => naab_progress($swapPercent)]),
        ]);
    } else {
        $groups[] = naab_group('group.memory_swap', [
            naab_item('mem.swap_total', null, NStatus::UNKNOWN, ['desc' => 'desc.swap_unavailable']),
        ]);
    }

    $cgroupPercent = null;
    if ($m['cgroup_limit'] !== null && $m['cgroup_current'] !== null && $m['cgroup_limit'] > 0) {
        $cgroupPercent = round(($m['cgroup_current'] / $m['cgroup_limit']) * 100, 1);
    }
    $groups[] = naab_group('group.memory_cgroup', [
        naab_item('mem.cgroup_limit', naab_fmt_bytes($m['cgroup_limit']), NStatus::INFO, ['source' => $m['cgroup_source']]),
        naab_item('mem.cgroup_current', naab_fmt_bytes($m['cgroup_current']), NStatus::INFO, ['source' => $m['cgroup_source']]),
        naab_item('mem.cgroup_usage', $cgroupPercent !== null ? $cgroupPercent . '%' : null, NStatus::INFO, ['progress' => naab_progress($cgroupPercent)]),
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
            naab_item('storage.usage', $primary['percent'] !== null ? $primary['percent'] . '%' : null, NStatus::INFO, ['progress' => naab_progress($primary['percent'])]),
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
            ? naab_fmt_bytes($p['total']) . ' — ' . naab_fmt_bytes($p['free']) . ' ' . naab_t('storage.free_short')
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
                ['label' => 'details.readable', 'value' => $p['readable'] ? naab_t('ui.yes') : naab_t('ui.no')],
                ['label' => 'details.writable', 'value' => $p['writable'] ? naab_t('ui.yes') : naab_t('ui.no')],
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

    $groups[] = naab_group('group.storage_status', [
        naab_item('storage.readable', $primary && $primary['readable'] ? naab_t('ui.yes') : ($primary ? naab_t('ui.no') : null), $primary && $primary['readable'] ? NStatus::GOOD : NStatus::WARNING),
        naab_item('storage.writable', $primary && $primary['writable'] ? naab_t('ui.yes') : ($primary ? naab_t('ui.no') : null), $primary && $primary['writable'] ? NStatus::GOOD : NStatus::WARNING, ['desc' => 'desc.storage_writable']),
        naab_item('storage.session_storage', isset($byKey['session_path']) ? ($byKey['session_path']['writable'] ? naab_t('ui.available') : naab_t('ui.not_available')) : null, NStatus::INFO),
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
        naab_item('net.ipv4', $n['ipv4'], NStatus::INFO),
        naab_item('net.ipv6', $n['ipv6'], NStatus::INFO),
    ]);

    $groups[] = naab_group('group.network_client', [
        naab_item('net.client_ip', $n['client_ip'] !== '' ? $n['client_ip'] : null, NStatus::INFO, ['desc' => 'desc.client_ip', 'availability' => $n['client_ip'] !== '' ? 'available' : 'not_available']),
    ]);

    $ifaceItems = [];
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
        if ($iface['mac'] !== null) {
            $bits[] = $iface['mac'];
        }
        if ($iface['mtu'] !== null) {
            $bits[] = 'MTU ' . $iface['mtu'];
        }
        $desc = null;
        if (!$addresses) {
            $desc = 'desc.interface_name_only';
        }
        $ifaceItems[] = naab_item($iface['name'], $bits ? implode(' · ', $bits) : null, NStatus::INFO, [
            'id' => 'net.iface.' . $iface['name'],
            'desc' => $desc,
            'source' => isset($n['interface_source']) ? $n['interface_source'] : null,
            'availability' => $addresses ? 'available' : 'name_only',
        ]);
    }
    if (!$ifaceItems) {
        $ifaceItems[] = naab_item('net.interfaces', null, NStatus::UNKNOWN, ['desc' => 'desc.interfaces_unavailable', 'availability' => 'not_available']);
    }
    $groups[] = naab_group('group.network_interfaces', $ifaceItems, 'note.interfaces');

    $groups[] = naab_group('group.network_dns', [
        naab_item('net.dns_resolvers', $n['dns'] ? implode(', ', $n['dns']) : null, NStatus::INFO, ['source' => $n['dns'] ? '/etc/resolv.conf' : null]),
    ]);

    $curlVal = $n['curl'] ? trim((string) $n['curl']['version'] . ' ' . (string) $n['curl']['ssl']) : '';
    $groups[] = naab_group('group.network_extensions', [
        naab_item('net.curl', $curlVal !== '' ? $curlVal : null, NStatus::INFO, ['desc' => 'desc.curl_version']),
        naab_item('net.openssl', $n['openssl'], NStatus::INFO),
        naab_item('net.sockets', $n['sockets'] ? naab_t('ui.available') : naab_t('ui.not_available'), $n['sockets'] ? NStatus::GOOD : NStatus::INFO),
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
        $status = $value !== null ? NStatus::INFO : NStatus::UNKNOWN;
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
        $groups[] = naab_group('group.web_modules', [
            naab_item('web.modules', (string) count($w['modules']), NStatus::INFO, [
                'details' => [['label' => 'details.modules', 'value' => implode(', ', array_slice($w['modules'], 0, 60))]],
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
    $v = @ini_get($name);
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
            'type' => 'bytes_min', 'unit' => 'bytes', 'min' => 8388608, 'recommended' => '8M+',
            'desc' => 'ini.desc.post_max_size',
        ],
        'upload_max_filesize' => [
            'type' => 'bytes_min', 'unit' => 'bytes', 'min' => 2097152, 'recommended' => '2M+',
            'desc' => 'ini.desc.upload_max_filesize',
        ],
        'max_file_uploads' => [
            'type' => 'count_min', 'unit' => 'count', 'min' => 5, 'recommended' => '20',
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
            'type' => 'seconds_min', 'unit' => 'seconds', 'min' => 600, 'recommended' => '≥ 1440 seconds',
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
            'type' => 'count_min', 'unit' => 'count', 'min' => 32, 'recommended' => '64+', 'desc' => 'ini.desc.generic',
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
            'file_uploads', 'upload_tmp_dir', 'allow_url_fopen', 'allow_url_include',
            'open_basedir', 'include_path', 'default_mimetype',
        ],
        'ini.group.session' => [
            'session.auto_start', 'session.use_strict_mode', 'session.use_trans_sid',
            'session.use_only_cookies', 'session.cookie_secure', 'session.cookie_httponly',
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
            return naab_t('ui.unlimited') . ' (-1)';
        }
        $display = number_format($seconds, 0, '.', ',') . ' ' . naab_t('unit.seconds');
        if ($seconds >= 60) {
            $hours = intdiv($seconds, 3600);
            $minutes = intdiv($seconds % 3600, 60);
            $parts = [];
            if ($hours > 0) {
                $parts[] = $hours . ' ' . naab_t('unit.hours');
            }
            if ($minutes > 0) {
                $parts[] = $minutes . ' ' . naab_t('unit.minutes');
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
        return is_numeric($raw) ? number_format((float) $raw, 0, '.', ',') . ' ' . naab_t('unit.minutes') : $raw;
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
        if ($bytes < 0) {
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

    $groups[] = naab_group('group.php_config_files', [
        naab_item('php.ini_file', naab_mask_path($p['ini_file']), NStatus::INFO),
        naab_item('php.ini_scanned', $p['ini_scanned'] !== null ? naab_mask_path($p['ini_scanned']) : null, NStatus::INFO, ['desc' => 'desc.ini_scanned']),
        naab_item('php.include_path', $p['include_path'] !== null ? naab_mask_path($p['include_path']) : null, NStatus::INFO),
        naab_item('php.timezone', $p['timezone'], NStatus::INFO),
        naab_item('php.current_time', date('Y-m-d H:i:s'), NStatus::INFO, ['desc' => 'desc.server_now']),
        naab_item($binaryLabel, $p['php_binary'] !== null ? naab_mask_path($p['php_binary']) : null, NStatus::INFO, ['id' => 'php.current_binary', 'desc' => 'desc.php_current_binary', 'source' => 'PHP_BINARY']),
        naab_item('php.binary_cli', $p['php_cli_binary'] !== null ? naab_mask_path($p['php_cli_binary']) : naab_t('ui.not_detected'), NStatus::INFO, [
            'id' => 'php.binary_cli',
            'desc' => $p['php_cli_binary'] !== null ? 'desc.php_cli_binary' : 'desc.php_cli_binary_unavailable',
            'source' => 'PHP_BINDIR / fixed paths',
            'availability' => $p['php_cli_binary'] !== null ? 'available' : 'not_detected',
        ]),
    ]);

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
        naab_item('php.disabled_functions', $p['disabled_functions'] !== null && trim((string) $p['disabled_functions']) !== '' ? naab_truncate($p['disabled_functions'], 300) : naab_t('ui.none'), NStatus::INFO),
        naab_item('php.open_basedir', $p['open_basedir'] !== null && trim((string) $p['open_basedir']) !== '' ? naab_mask_path($p['open_basedir']) : naab_t('ui.not_configured'), NStatus::INFO, [
            'desc' => 'ini.desc.open_basedir',
            'availability' => $p['open_basedir'] !== null && trim((string) $p['open_basedir']) !== '' ? 'available' : 'not_configured',
        ]),
        naab_item('php.error_reporting', $p['error_reporting_text'], NStatus::INFO, [
            'desc' => 'ini.desc.error_reporting',
            'details' => [['label' => 'ini.raw_value', 'value' => (string) $p['error_reporting']]],
            'source' => 'error_reporting()',
        ]),
        naab_item('php.log_errors', naab_fmt_bool(naab_ini_bool($p['log_errors'])), NStatus::INFO),
        naab_item('php.display_errors', naab_fmt_bool(naab_ini_bool($p['display_errors'])), NStatus::INFO),
        naab_item('php.session_support', $p['session_enabled'] ? naab_t('ui.available') : naab_t('ui.not_available'), $p['session_enabled'] ? NStatus::GOOD : NStatus::WARNING),
        naab_item('php.opcache_available', $p['opcache_available'] ? naab_t('ui.available') : naab_t('ui.not_available'), $p['opcache_available'] ? NStatus::GOOD : NStatus::INFO),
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
        naab_item('php.loaded_extensions', (string) $p['loaded_extensions'], NStatus::INFO, ['desc' => 'desc.ext_loaded', 'source' => 'get_loaded_extensions()']),
        naab_item('php.zend_extensions', (string) $p['zend_extensions'], NStatus::INFO, ['desc' => 'desc.ext_zend', 'source' => 'get_loaded_extensions(true)']),
        naab_item('php.php_binary', $p['php_binary'] !== null ? naab_mask_path($p['php_binary']) : null, NStatus::INFO, ['desc' => 'desc.php_current_binary']),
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

    $groups[] = naab_group('group.ext_summary', [
        naab_item('ext.total', (string) $ext['total'], NStatus::INFO, [
            'desc' => 'desc.ext_total',
            'source' => 'canonical module identities',
            'details' => [
                ['label' => 'ext.raw_php_count', 'value' => (string) $ext['raw_regular_count']],
                ['label' => 'ext.raw_zend_count', 'value' => (string) $ext['raw_zend_count']],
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
function naab_ini_assess(array $ctx, $name)
{
    $specs = naab_ini_specs();
    $spec = isset($specs[$name]) ? $specs[$name] : ['type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.generic'];
    $local = naab_ini_get($ctx, $name, 'local');
    $master = naab_ini_get($ctx, $name, 'master');
    $exists = isset($ctx['php_config']['directives'][$name]) || @ini_get($name) !== false;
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
        return [
            'name' => $name, 'spec' => $spec, 'status' => NStatus::UNKNOWN,
            'availability' => 'not_supported', 'display' => naab_t('ui.not_supported'),
            'master_display' => naab_t('ui.not_supported'), 'rec' => null,
            'details' => [], 'raw' => null, 'configured' => false, 'overridden' => false,
            'desc' => $desc, 'unit' => $unit, 'recommended' => $recommended, 'type' => $type,
        ];
    }

    if ($type === 'bool' || $type === 'context_bool' || $type === 'preference_bool') {
        $bool = naab_ini_bool($localRaw);
        $currentDisplay = naab_fmt_bool($bool === null ? false : $bool);
        $masterBool = naab_ini_bool($masterRaw);
        $masterDisplay = naab_fmt_bool($masterBool === null ? false : $masterBool);
        if ($type === 'context_bool' && isset($spec['context']) && $spec['context'] === 'cookie_secure') {
            $desc = naab_is_https() ? 'ini.desc.session_cookie_secure' : 'desc.cookie_secure_http';
        }
        $details[] = ['label' => 'ini.effective_value', 'value' => $currentDisplay];
        $details[] = ['label' => 'ini.explicitly_configured', 'value' => $configured ? naab_t('ui.yes') : naab_t('ui.no')];
    } elseif ($name === 'error_reporting') {
        $currentDisplay = naab_error_reporting_text((int) $localRaw);
        $masterDisplay = naab_error_reporting_text((int) $masterRaw);
        $details[] = ['label' => 'ini.raw_value', 'value' => (string) (int) $localRaw];
        $rec = null;
    } elseif ($name === 'upload_tmp_dir' && $localRaw === '') {
        $upload = naab_upload_tmp_info();
        if ($upload['path'] !== null) {
            $currentDisplay = naab_t('ini.upload_tmp_default') . ': ' . naab_mask_path($upload['path']);
            $details[] = ['label' => 'details.writable', 'value' => $upload['writable'] ? naab_t('ui.yes') : naab_t('ui.no')];
        } else {
            $currentDisplay = naab_t('ini.upload_tmp_unavailable');
        }
        $masterDisplay = $currentDisplay;
        $rec = null;
    } elseif ($name === 'open_basedir' && $localRaw === '') {
        $availability = 'not_configured';
        $currentDisplay = naab_t('ui.not_configured');
        $masterDisplay = naab_t('ui.not_configured');
        $rec = null;
    } elseif ($name === 'session.save_path' && $localRaw === '') {
        $availability = 'not_configured';
        $currentDisplay = naab_t('ui.not_configured');
        $masterDisplay = naab_t('ui.not_configured');
        $rec = null;
    } elseif ($name === 'session.cookie_samesite' && $localRaw === '') {
        $availability = 'not_configured';
        $currentDisplay = naab_t('ini.samesite_default');
        $masterDisplay = $currentDisplay;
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

    if ($currentDisplay !== null && $localRaw !== '' && naab_ini_is_path($name)) {
        $currentDisplay = naab_mask_path($currentDisplay);
    }
    if ($masterDisplay !== null && $masterRaw !== '' && naab_ini_is_path($name)) {
        $masterDisplay = naab_mask_path($masterDisplay);
    }
    $runtimeOverride = $exists && $localRaw !== '' && $masterRaw !== '' && $localRaw !== $masterRaw;
    $details[] = ['label' => 'ini.runtime_override', 'value' => $runtimeOverride ? naab_t('ui.yes') : naab_t('ui.no')];

    $status = naab_ini_status($spec, $localRaw, $ctx);
    if ($localRaw === '' && ($type === 'bool' || $type === 'context_bool' || $type === 'preference_bool')) {
        // An empty boolean directive still has a definite effective value (Off).
        $status = naab_ini_status($spec, '0', $ctx);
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
        'raw' => $localRaw === '' ? null : (naab_ini_is_path($name) ? naab_mask_path($localRaw) : $localRaw), 'configured' => $configured, 'overridden' => $runtimeOverride,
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
                'source'       => 'ini_get_all() / ini_get()',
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

            if ($entry['binary'] === null && !$metadata) {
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
            } elseif ($ran && $entry['version'] !== null) {
                $state = naab_t('sw.state_version');
                $status = NStatus::GOOD;
                $availability = 'detected';
            } elseif ($metadata) {
                $state = naab_t('sw.state_metadata');
                $status = NStatus::INFO;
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
            $items[] = naab_item($labelKey, $valueField, $status, [
                'id'           => 'sw.' . $key,
                'desc'         => $desc,
                'availability' => $availability,
                'rec'          => $lifecycle !== null && $lifecycle['stage'] === 'eol' ? 'rec.upstream_eol' : null,
                'details'      => $details,
                'version_kind' => isset($entry['version_kind']) ? $entry['version_kind'] : null,
                'raw'          => isset($entry['probe']['banner']) ? $entry['probe']['banner'] : null,
                'cells'        => [$label, $binaryCell, $version, $state],
                'search'       => $label . ' ' . $key . ' ' . (string) $version . ' ' . $binaryCell . ' ' . $state . ' ' . (string) $versionSource,
            ]);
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
        $pdoCell = $entry['loaded'] && isset($entry['pdo_driver']) && $entry['pdo_driver'] !== null
            ? $entry['pdo_driver']
            : ($entry['loaded'] ? naab_t('ui.not_applicable') : naab_t('ui.not_available'));
        $versionCell = isset($entry['version']) && $entry['version'] !== null ? $entry['version'] : naab_t('ui.unknown');
        $items[] = naab_item($name, $entry['loaded'] ? naab_t('ui.available') : naab_t('ui.not_available'), $entry['loaded'] ? NStatus::GOOD : NStatus::INFO, [
            'id'           => 'db.' . $key,
            'desc'         => 'desc.db_driver_scope',
            'availability' => $entry['loaded'] ? 'installed' : 'not_installed',
            'cells'        => [
                $name,
                $entry['loaded'] ? naab_t('ui.yes') : naab_t('ui.no'),
                $pdoCell,
                $versionCell,
                naab_t('db.service_unknown'),
            ],
            'search'       => $key . ' ' . $name . ' ' . $pdoCell,
        ]);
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
    $o = $c['opcache'];

    if ($o !== null && isset($o['enabled']) && $o['enabled']) {
        $groups[] = naab_group('group.opcache', [
            naab_item('cache.opcache_enabled', naab_t('ui.on'), NStatus::GOOD, ['source' => 'opcache_get_status(false)']),
            naab_item('cache.opcache_hit_rate', $o['hit_rate'] !== null ? $o['hit_rate'] . '%' : null, NStatus::INFO),
            naab_item('cache.opcache_hits', $o['hits'] !== null ? (string) $o['hits'] : null, NStatus::INFO),
            naab_item('cache.opcache_misses', $o['misses'] !== null ? (string) $o['misses'] : null, NStatus::INFO),
            naab_item('cache.opcache_scripts', $o['scripts'] !== null ? (string) $o['scripts'] : null, NStatus::INFO, ['desc' => 'desc.opcache_scripts']),
            naab_item('cache.opcache_used_memory', naab_fmt_bytes($o['used_memory']), NStatus::INFO),
            naab_item('cache.opcache_free_memory', naab_fmt_bytes($o['free_memory']), NStatus::INFO),
            naab_item('cache.opcache_wasted', naab_fmt_bytes($o['wasted_memory']), NStatus::INFO),
            naab_item('cache.opcache_restart_pending', $o['restart_pending'] ? naab_t('ui.yes') : naab_t('ui.no'), $o['restart_pending'] ? NStatus::WARNING : NStatus::GOOD),
            naab_item('cache.opcache_jit', $o['jit'] === null ? null : naab_fmt_bool($o['jit']), NStatus::INFO),
        ]);
    } elseif ($o !== null) {
        $groups[] = naab_group('group.opcache', [
            naab_item('cache.opcache_enabled', naab_t('ui.off'), NStatus::WARNING, ['desc' => 'desc.opcache_disabled']),
            naab_item('cache.opcache_note', naab_t('ui.restricted'), NStatus::INFO),
        ]);
    } else {
        $groups[] = naab_group('group.opcache', [
            naab_item('cache.opcache_available', naab_t('ui.not_available'), NStatus::INFO, ['desc' => 'desc.opcache_unavailable']),
        ]);
    }

    $groups[] = naab_group('group.apcu', [
        naab_item('cache.apcu_enabled', $c['apcu']['enabled'] ? naab_t('ui.on') : naab_t('ui.off'), NStatus::INFO),
        naab_item('cache.apcu_version', $c['apcu']['version'], NStatus::INFO),
    ]);

    $groups[] = naab_group('group.realpath', [
        naab_item('cache.realpath_enabled', $c['realpath']['enabled'] ? naab_t('ui.on') : naab_t('ui.off'), NStatus::INFO),
        naab_item('cache.realpath_size', $c['realpath']['enabled'] ? naab_fmt_bytes($c['realpath']['size']) : null, NStatus::INFO),
        naab_item('cache.realpath_entries', $c['realpath']['enabled'] && $c['realpath']['entries'] !== null ? (string) $c['realpath']['entries'] : null, NStatus::INFO),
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
        $webItems[] = naab_item($labelKey, $value === null ? naab_t('ui.not_observable') : $value, $value !== null ? NStatus::INFO : NStatus::UNKNOWN, [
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
    $webItems[] = naab_item('sec.powered_by', isset($ctx['web']['headers']['x-powered-by']) ? $ctx['web']['headers']['x-powered-by'] : naab_t('ui.none'), isset($ctx['web']['headers']['x-powered-by']) ? NStatus::WARNING : NStatus::GOOD, [
        'id' => 'sec.powered_by', 'desc' => 'desc.powered_by',
        'reference' => isset($ctx['web']['headers']['x-powered-by']) ? 'web.h_powered_by' : null,
    ]);
    $groups[] = naab_group('group.web_security', $webItems, 'note.header_visibility');

    $selinux = $security['selinux'];
    $apparmor = $security['apparmor'];
    $groups[] = naab_group('group.os_security', [
        naab_item('sec.selinux', $selinux === null ? null : naab_t('sec.selinux_' . $selinux), $selinux === 'enforcing' ? NStatus::GOOD : NStatus::INFO, ['desc' => 'desc.selinux']),
        naab_item('sec.apparmor', $apparmor === null ? null : naab_t('sec.apparmor_' . $apparmor), $apparmor === 'enabled' ? NStatus::GOOD : NStatus::INFO),
        naab_item('sec.container_isolation', $security['container']['isolated'] ? naab_environment_label($security['container']) : naab_t('env.none_detected'), NStatus::INFO),
        naab_item('sec.php_user', $security['php_user'], NStatus::INFO, [
            'id' => 'sec.php_user',
            'desc' => 'desc.php_user',
            'source' => isset($security['php_user_source']) ? $security['php_user_source'] : null,
        ]),
        naab_item('sec.shadow_readable', $security['shadow_readable'] === null ? null : ($security['shadow_readable'] ? naab_t('ui.yes') : naab_t('ui.no')), $security['shadow_readable'] ? NStatus::WARNING : NStatus::GOOD, ['desc' => 'desc.shadow']),
        naab_item('sec.passwd_readable', $security['passwd_readable'] === null ? null : ($security['passwd_readable'] ? naab_t('ui.yes') : naab_t('ui.no')), NStatus::INFO, ['desc' => 'desc.passwd_readable']),
        naab_item('sec.process_label', $security['process_label'] !== null ? $security['process_label'] : naab_t('ui.not_observable'), NStatus::INFO, [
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
    if (isset($ctx['permissions']['paths'])) {
        foreach (['script', 'script_dir', 'doc_root'] as $riskKey) {
            if (!empty($ctx['permissions']['paths'][$riskKey]['risk'])) {
                $riskPaths[] = $riskKey;
            }
        }
    }
    if ($riskPaths) {
        $riskLabels = ['script' => 'perm.script', 'script_dir' => 'perm.script_dir', 'doc_root' => 'perm.doc_root'];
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
        $groups[] = naab_group('group.permissions_risk', $riskItems, 'note.perm_writable_risk');
    }

    $isRoot = (isset($security['php_euid']) && $security['php_euid'] === 0)
        || $security['php_user'] === 'root' || $security['php_user'] === '0';
    if ($isRoot) {
        $groups[] = naab_group('group.security_alert', [
            naab_item('sec.running_as_root', naab_t('ui.yes'), NStatus::CRITICAL, ['desc' => 'desc.running_as_root', 'rec' => 'rec.running_as_root']),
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
        $risk = !empty($p['risk']);
        $status = $risk ? NStatus::WARNING : ($p['readable'] ? NStatus::GOOD : NStatus::WARNING);
        $details = [];
        $details[] = ['label' => 'details.mount_point', 'value' => isset($p['mount']['mount']) && $p['mount']['mount'] !== null ? naab_mask_path($p['mount']['mount']) : naab_t('ui.unknown')];
        if ($key === 'upload_tmp') {
            $details[] = ['label' => 'perm.upload_configured', 'value' => !empty($p['upload_configured']) ? naab_t('ui.yes') : naab_t('ui.no')];
        }
        $maskedPath = naab_mask_path($p['path']);
        $items[] = naab_item($labelKey, naab_t(isset($accessLabels[$p['effective_access']]) ? $accessLabels[$p['effective_access']] : 'perm.access_unknown'), $status, [
            'id'           => 'perm.' . $key,
            'desc'         => $risk ? 'desc.perm_writable_risk' : 'desc.perm_scope',
            'availability' => 'available',
            'rec'          => $risk ? 'rec.perm_writable_risk' : null,
            'details'      => $details,
            'cells'        => [
                $label,
                $maskedPath,
                $p['type'] === 'dir' ? naab_t('perm.type_dir') : ($p['type'] === 'file' ? naab_t('perm.type_file') : naab_t('ui.unknown')),
                $p['readable'] ? naab_t('ui.yes') : naab_t('ui.no'),
                $p['writable'] ? naab_t('ui.yes') : naab_t('ui.no'),
                $p['executable'] ? naab_t('ui.yes') : naab_t('ui.no'),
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
        $chronyValue = $ntp['chrony_synced'] === true ? naab_t('time.chrony_running') : naab_t('time.chrony_not_synced');
        $chronyStatus = $ntp['chrony_synced'] === true ? NStatus::GOOD : NStatus::INFO;
    } elseif ($ntp['chrony_binary'] !== null || $ntp['chrony_conf']) {
        $chronyValue = naab_t('time.chrony_installed_not_queried');
        $chronyStatus = NStatus::INFO;
    } else {
        $chronyValue = naab_t('ui.not_detected');
        $chronyStatus = NStatus::INFO;
    }

    $timesyncdValue = $ntp['timesyncd_conf']
        ? ($ntp['marker_synced'] === null ? naab_t('time.timesyncd_configured_no_marker') : ($ntp['marker_synced'] ? naab_t('time.timesyncd_synced') : naab_t('time.timesyncd_unsynced')))
        : ($ntp['marker_synced'] === null ? naab_t('ui.not_detected') : naab_t('time.timesyncd_marker_only'));

    $groups[] = naab_group('group.time_sync', [
        naab_item('time.synchronized', $syncValue, $syncStatus, [
            'desc' => 'desc.time_sync',
            'source' => $syncSource,
            'availability' => $ntp['synced'] === null ? 'unknown' : 'available',
            'details' => $syncDetails,
        ]),
        naab_item('time.chrony', $chronyValue, $chronyStatus, ['desc' => 'desc.time_chrony', 'availability' => ($ntp['chrony_binary'] !== null || $ntp['chrony_conf']) ? 'available' : 'not_detected']),
        naab_item('time.timesyncd', $timesyncdValue, NStatus::INFO),
        naab_item('time.ntp', $ntp['ntp_conf'] ? naab_t('ui.available') : naab_t('ui.not_detected'), NStatus::INFO),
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
        naab_item('adv.declared_classes', (string) $a['declared_classes'], NStatus::INFO),
        naab_item('adv.included_files', (string) $a['included_files'], NStatus::INFO),
    ]);

    $envItems = [];
    foreach ($a['env'] as $name => $value) {
        $isPath = in_array($name, ['HOME', 'PATH', 'TMPDIR', 'TEMP', 'SHELL'], true);
        $display = $isPath ? naab_mask_path($value) : $value;
        $envItems[] = naab_item($name, $display, NStatus::INFO, ['desc' => 'desc.env_allowlist']);
    }
    $envItems[] = naab_item('adv.env_total', (string) $a['env_total'], NStatus::INFO, ['desc' => 'desc.env_count_only']);
    $groups[] = naab_group('group.adv_env', $envItems, 'note.env_redaction');

    $serverItems = [];
    foreach ($a['server'] as $name => $value) {
        $serverItems[] = naab_item($name, $value, NStatus::INFO);
    }
    $serverItems[] = naab_item('adv.server_total', (string) $a['server_total'], NStatus::INFO, ['desc' => 'desc.server_allowlist']);
    $groups[] = naab_group('group.adv_server', $serverItems);

    if (is_array($a['rlimits'])) {
        $limitItems = [];
        foreach ($a['rlimits'] as $name => $value) {
            if (!is_scalar($value)) {
                continue;
            }
            $limitItems[] = naab_item($name, (string) $value, NStatus::INFO);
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
  --text:#edf1f7;--muted:#a1acbd;--dim:#7f8b9d;
  --accent:#648ff0;--accent-2:#46b8c5;--accent-soft:rgba(100,143,240,.13);--accent-line:rgba(100,143,240,.35);
  --good:#35b982;--good-bg:rgba(53,185,130,.12);--good-line:rgba(53,185,130,.32);
  --warn:#e9ac4b;--warn-bg:rgba(233,172,75,.12);--warn-line:rgba(233,172,75,.32);
  --crit:#e56870;--crit-bg:rgba(229,104,112,.12);--crit-line:rgba(229,104,112,.34);
  --info:#7aa2f7;--info-bg:rgba(100,143,240,.12);--info-line:rgba(100,143,240,.30);
  --unk:#93a1b5;--unk-bg:rgba(147,161,181,.10);--unk-line:rgba(147,161,181,.25);
  --radius:14px;--shadow:0 1px 2px rgba(0,0,0,.25),0 16px 40px -30px rgba(0,0,0,.8);
}
html{-webkit-text-size-adjust:100%;scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);font-family:var(--font);font-size:14.5px;line-height:1.55}
[dir="rtl"] body{font-family:Tahoma,"Segoe UI",Roboto,Arial,sans-serif}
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
.topbar-in{max-width:1560px;margin:0 auto;display:flex;align-items:center;gap:12px;padding:9px 20px;min-height:64px;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px;min-width:0}
.brand-mark{width:38px;height:38px;border-radius:11px;background:linear-gradient(145deg,#2c4370,#182338);display:grid;place-items:center;color:#dfe8ff;box-shadow:inset 0 1px 0 rgba(255,255,255,.08);border:1px solid #3a4d6e;flex:none}
.brand-mark svg{width:21px;height:21px}
.brand-name{font-weight:700;font-size:15px;letter-spacing:.2px;white-space:nowrap}
.brand-sub{font-size:11px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:340px}
.top-actions{margin-inline-start:auto;display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.inline{display:inline-flex;margin:0}
.btn{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);background:var(--card);border-radius:9px;padding:6px 10px;font-size:12.5px;font-weight:600;color:#dbe3ee;cursor:pointer;text-decoration:none;transition:background .15s,border-color .15s,transform .1s;white-space:nowrap}
.btn:hover{background:var(--elev);border-color:#3d4b5e}
.btn:active{transform:translateY(1px)}
.btn-primary{background:#547ee0;border-color:#547ee0;color:#fff}
.btn-primary:hover{background:#4a72cf;border-color:#4a72cf}
.btn-quiet{border-color:transparent;background:transparent;color:var(--muted)}
.btn-quiet:hover{background:var(--elev);color:var(--text)}
.lang{display:inline-flex;border:1px solid var(--line);border-radius:9px;overflow:hidden;background:var(--card)}
.lang a{padding:5px 9px;font-size:12px;font-weight:600;text-decoration:none;color:var(--muted)}
.lang a[aria-current="true"]{background:var(--accent-soft);color:#bcd0ff}
/* ---------- shell ---------- */
.shell{max-width:1560px;margin:0 auto;display:grid;grid-template-columns:264px minmax(0,1fr);gap:18px;padding:18px 20px 42px;align-items:start}
.shell>*{min-width:0}
.sidebar{position:sticky;top:82px;max-height:calc(100vh - 100px);overflow:auto;background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:12px;box-shadow:var(--shadow);scrollbar-width:thin}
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
.hero h1{font-size:23px;font-weight:700;letter-spacing:.2px;display:flex;align-items:center;gap:9px}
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
.toolbar{position:sticky;top:64px;z-index:30;display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:10px 2px;margin-top:14px;background:rgba(16,20,28,.94);backdrop-filter:blur(8px);border-bottom:1px solid var(--line)}
.search{flex:1 1 240px;display:flex;align-items:center;gap:8px;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:7px 11px;min-width:190px}
.search .icon{color:#8a99ad}
.search input{border:0;outline:0;flex:1;font:inherit;font-size:13.5px;background:transparent;color:var(--text);min-width:0}
.toggle{display:inline-flex;align-items:center;gap:6px;font-size:12.5px;color:#c3ccda;background:var(--card);border:1px solid var(--line);border-radius:9px;padding:7px 10px;cursor:pointer;user-select:none}
.toggle input{margin:0;accent-color:var(--accent)}
.result-count{font-size:12px;color:var(--muted);font-variant-numeric:tabular-nums}
/* ---------- sections ---------- */
.section{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);margin-top:16px;box-shadow:var(--shadow);overflow:hidden;scroll-margin-top:126px}
.section-head{display:flex;align-items:center;gap:11px;padding:14px 18px;border-bottom:1px solid var(--line);background:#1d2634}
.sec-icon{width:34px;height:34px;border-radius:10px;background:var(--accent-soft);color:#a9c1ff;display:grid;place-items:center;flex:none;border:1px solid var(--accent-line)}
.sec-icon .icon{width:18px;height:18px}
.section-head h2{font-size:15.5px;font-weight:700;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.head-meta{margin-inline-start:auto;display:flex;gap:5px;align-items:center;flex-wrap:wrap}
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
.group h3{font-size:11px;text-transform:uppercase;letter-spacing:.1em;color:var(--dim);margin:2px 0 6px;font-weight:700}
.group-note{font-size:11.5px;color:var(--muted);margin:2px 0 8px;display:flex;gap:6px;align-items:flex-start}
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
.copy{border:1px solid transparent;background:transparent;color:#7f8fa5;padding:1px;border-radius:6px;cursor:pointer;display:inline-flex;line-height:1}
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
details.det>summary{display:inline-flex;align-items:center;gap:5px;cursor:pointer;font-size:11.6px;color:#a9c1ff;font-weight:600;list-style:none}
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
.auth-lang{display:flex;justify-content:flex-end;margin-bottom:10px}
.auth-lang .lang{background:rgba(255,255,255,.04);border-color:#3a4556}
.auth-lang .lang a{color:var(--muted)}
.auth-lang .lang a[aria-current="true"]{background:var(--accent-soft);color:#d3e0ff}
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
.field input::placeholder,.field textarea::placeholder{color:#6f7c8e}
.field input:focus,.field select:focus,.field textarea:focus{outline:0;border-color:var(--accent);box-shadow:0 0 0 3px rgba(100,143,240,.16)}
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
.page-foot{max-width:1560px;margin:0 auto;padding:4px 20px 26px;color:var(--dim);font-size:11.5px;display:flex;gap:10px;justify-content:space-between;flex-wrap:wrap}
/* ---------- responsive ---------- */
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
  .hero h1{font-size:20px}
  .toolbar{top:60px}
}
@media (max-width:860px){
  .stats{grid-template-columns:repeat(3,minmax(0,1fr))}
  .metric-grid{grid-template-columns:repeat(2,minmax(0,1fr));padding:12px 14px 2px}
  .stat b{font-size:19px}
  .topbar-in{padding:8px 12px;gap:8px;min-height:58px}
  .brand-sub{display:none}
  .top-actions{gap:4px}
  .btn{padding:6px 8px;font-size:12px}
  .btn .lbl{display:none}
  table.kv th{width:38%}
  .section-head{padding:12px 14px}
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
  .hero h1{font-size:18px}
  .hero-meta{font-size:11.5px;gap:9px}
  .section{margin-top:12px;border-radius:13px}
  table.kv,table.kv tbody,table.kv tr,table.kv th,table.kv td{display:block;width:100%}
  table.kv th{border-bottom:0;padding-bottom:0;font-size:12.4px}
  table.kv td{padding-top:3px;border-bottom:1px solid var(--line-soft)}
  table.kv tr{padding:7px 0}
  .toolbar{position:static}
  .section{scroll-margin-top:80px}
  .auth-card{padding:20px}
  .storage-list{grid-template-columns:1fr;gap:0}
  .storage-list dd{margin-bottom:7px}
}
@media (max-width:345px){.stats{grid-template-columns:1fr}.stat:last-child{grid-column:auto}.metric-grid{grid-template-columns:1fr}}
@media (prefers-reduced-motion:reduce){html{scroll-behavior:auto}*{transition:none!important;animation:none!important}}
/* ---------- print ---------- */
@media print{
  :root{color-scheme:light;--bg:#fff;--bg-2:#fff;--card:#fff;--elev:#fff;--line:#c9d4e3;--line-soft:#e2e8f0;--text:#111;--muted:#444;--dim:#555;--shadow:none}
  html,body{background:#fff!important;color:#111!important;font-size:11px}
  .topbar,.sidebar,.toolbar,.no-print,.page-foot,.skip,.auth-lang{display:none!important}
  .shell{display:block;max-width:none;padding:0}
  .section,.hero{break-inside:avoid;box-shadow:none;border:1px solid #c9d4e3;margin-top:8px;background:#fff!important;color:#111!important}
  .hero:before{display:none}
  .hero-meta,.hero-note,.hero h1{color:#111!important}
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
  .group{break-inside:avoid}
  .section-head,.notes,.det-body,table.grid thead th{background:#fff!important;color:#111!important}
  .metric{background:#fff!important;border-color:#ccc!important}
  .metric-label,.metric-value{color:#111!important}
  table.grid td,table.kv td,table.kv th{border-color:#ddd!important;color:#111!important}
  .sec-icon,.count-pill{border-color:#ccc!important;background:#fff!important;color:#111!important}
  .badge{color:#111!important;background:#fff!important;border-color:#999!important}
}
CSS;
}

/* ============================================================================
 *  RENDERER — HTML, CSS and presentation helpers
 * ==========================================================================*/

function naab_label($key)
{
    if ($key === null || $key === '') {
        return '';
    }
    static $dict = null;
    if ($dict === null) {
        $dict = naab_dictionary();
    }
    if (isset($dict[$key])) {
        $lang = isset($GLOBALS['NAAB_LANG']) ? $GLOBALS['NAAB_LANG'] : 'en';
        return isset($dict[$key][$lang === 'fa' ? 0 : 1]) ? $dict[$key][$lang === 'fa' ? 0 : 1] : $dict[$key][1];
    }
    return (string) $key;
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
    ];
    $body = isset($icons[$name]) ? $icons[$name] : $icons['info'];
    return '<svg class="' . naab_e($class) . '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">' . $body . '</svg>';
}

function naab_csrf_field($csrf)
{
    return '<input type="hidden" name="csrf" value="' . naab_e($csrf) . '">';
}

function naab_hidden_fields($csrf, $action)
{
    return '<input type="hidden" name="action" value="' . naab_e($action) . '">' . naab_csrf_field($csrf);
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
        $bits[] = $detail['label'] . ' ' . $detail['value'];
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
            $html .= '<button type="button" class="copy js-copy" data-copy="' . naab_e($item['value']) . '" aria-label="' . naab_e(naab_label('ui.copy')) . ': ' . naab_e(naab_label($item['label'])) . '" title="' . naab_e(naab_label('ui.copy')) . '">' . naab_icon('copy') . '</button>';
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
            $s = isset($entry['status']) ? $entry['status'] : NStatus::INFO;
            if (!isset($counts[$s])) {
                $s = NStatus::INFO;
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
    $html = '<section class="section" id="sec-' . naab_e($section['id']) . '" aria-labelledby="h-' . naab_e($section['id']) . '">';
    $html .= '<div class="section-head"><span class="sec-icon">' . naab_icon($section['icon']) . '</span>';
    $html .= '<h2 id="h-' . naab_e($section['id']) . '">' . naab_e(naab_label($section['label'])) . '</h2>';
    $html .= '<div class="head-meta">';
    if ($counts['critical'] > 0) {
        $html .= '<span class="count-pill critical">' . $counts['critical'] . ' ' . naab_e(naab_label('ui.critical')) . '</span>';
    }
    if ($counts['warning'] > 0) {
        $html .= '<span class="count-pill warning">' . $counts['warning'] . ' ' . naab_e(naab_label('ui.warning')) . '</span>';
    }
    $html .= '<span class="count-pill">' . $counts['total'] . '</span>';
    $html .= '</div></div>';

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

    $html .= '</section>';
    return $html;
}

function naab_render_document_head($title, $nonce, $lang, $extraClass = '')
{
    $dir = $lang === 'fa' ? 'rtl' : 'ltr';
    $html = '<!doctype html><html lang="' . naab_e($lang) . '" dir="' . $dir . '"><head>';
    $html .= '<meta charset="utf-8">';
    $html .= '<meta name="viewport" content="width=device-width, initial-scale=1">';
    $html .= '<meta name="robots" content="noindex,nofollow,noarchive">';
    $html .= '<meta name="color-scheme" content="dark">';
    $html .= '<title>' . naab_e($title) . '</title>';
    $html .= '<style nonce="' . naab_e($nonce) . '">' . naab_css() . '</style>';
    $html .= '</head><body class="' . naab_e($extraClass) . '">';
    return $html;
}

function naab_render_actions($csrf, $lang, $print = false)
{
    $self = naab_self_url();
    $html = '<div class="top-actions">';
    $html .= '<div class="lang" role="group" aria-label="' . naab_e(naab_label('ui.language')) . '">';
    $html .= '<a href="' . naab_e($self . '?lang=fa') . '" aria-current="' . ($lang === 'fa' ? 'true' : 'false') . '">FA</a>';
    $html .= '<a href="' . naab_e($self . '?lang=en') . '" aria-current="' . ($lang === 'en' ? 'true' : 'false') . '">EN</a>';
    $html .= '</div>';

    $html .= '<a class="btn" href="' . naab_e($self . '?view=settings') . '" title="' . naab_e(naab_label('ui.settings')) . '" aria-label="' . naab_e(naab_label('ui.settings')) . '">' . naab_icon('sliders') . '<span class="lbl">' . naab_e(naab_label('ui.settings')) . '</span></a>';

    $html .= '<form class="inline" method="post" action="' . naab_e($self . '?action=refresh') . '">' . naab_hidden_fields($csrf, 'refresh');
    $html .= '<button class="btn" type="submit" title="' . naab_e(naab_label('ui.refresh')) . '" aria-label="' . naab_e(naab_label('ui.refresh')) . '">' . naab_icon('refresh') . '<span class="lbl">' . naab_e(naab_label('ui.refresh')) . '</span></button></form>';

    $html .= '<button class="btn" type="button" id="copy-report" data-copied="' . naab_e(naab_label('ui.copied')) . '" title="' . naab_e(naab_label('ui.copy_report')) . '" aria-label="' . naab_e(naab_label('ui.copy_report')) . '">' . naab_icon('copy') . '<span class="lbl">' . naab_e(naab_label('ui.copy_report')) . '</span></button>';

    $html .= '<form class="inline" method="post" action="' . naab_e($self . '?action=export') . '">' . naab_hidden_fields($csrf, 'export');
    $html .= '<button class="btn" type="submit" title="' . naab_e(naab_label('ui.export_json')) . '" aria-label="' . naab_e(naab_label('ui.export_json')) . '">' . naab_icon('download') . '<span class="lbl">' . naab_e(naab_label('ui.export_json')) . '</span></button></form>';

    $html .= '<a class="btn" href="' . naab_e($self . '?action=print') . '" target="_blank" rel="noopener noreferrer" title="' . naab_e(naab_label('ui.print')) . '" aria-label="' . naab_e(naab_label('ui.print')) . '">' . naab_icon('print') . '<span class="lbl">' . naab_e(naab_label('ui.print')) . '</span></a>';

    $html .= '<form class="inline" method="post" action="' . naab_e($self . '?action=logout') . '" data-confirm="' . naab_e(naab_label('ui.logout_confirm')) . '">' . naab_hidden_fields($csrf, 'logout');
    $html .= '<button class="btn btn-quiet" type="submit" title="' . naab_e(naab_label('ui.logout')) . '" aria-label="' . naab_e(naab_label('ui.logout')) . '">' . naab_icon('logout') . '<span class="lbl">' . naab_e(naab_label('ui.logout')) . '</span></button></form>';
    $html .= '</div>';
    return $html;
}

function naab_render_dashboard(array $report, $csrf, $nonce, $print = false)
{
    $lang = $GLOBALS['NAAB_LANG'];
    $summary = $report['summary'];
    $env = $report['environment'];

    $html = naab_render_document_head('NaaB SysCheck — ' . naab_label($print ? 'ui.report' : 'ui.dashboard'), $nonce, $lang, $print ? 'print-view' : '');

    if (!$print) {
        $html .= '<a class="skip" href="#main">' . naab_e(naab_label('ui.skip')) . '</a>';
        $html .= '<header class="topbar"><div class="topbar-in">';
        $html .= '<div class="brand"><span class="brand-mark">' . naab_icon('shield') . '</span><div><div class="brand-name">' . naab_e(naab_label('app.name')) . '</div><div class="brand-sub">' . naab_e(naab_label('app.tagline')) . '</div></div></div>';
        $html .= naab_render_actions($csrf, $lang);
        $html .= '</div></header>';
    } else {
        $html .= '<main class="shell print-shell">';
        $html .= '<div class="print-head"><h1>' . naab_e(naab_label('app.name')) . '</h1><p>' . naab_e(naab_label('app.tagline')) . '</p></div>';
    }

    if (!$print) {
        $html .= '<div class="shell">';
        $html .= '<aside class="sidebar" aria-label="' . naab_e(naab_label('ui.nav')) . '">';
        $html .= '<div class="side-title">' . naab_e(naab_label('ui.nav')) . '</div><nav class="nav">';
        foreach ($report['sections'] as $section) {
            $counts = naab_section_counts($section);
            $dot = naab_nav_dot($counts);
            $html .= '<a href="#sec-' . naab_e($section['id']) . '">' . naab_icon($section['icon']) . '<span>' . naab_e(naab_label($section['label'])) . '</span>';
            $html .= $dot !== '' ? '<span class="nav-dot ' . $dot . '" aria-hidden="true"></span>' : '';
            $html .= '</a>';
        }
        $html .= '<div class="nav-sep"></div>';
        $html .= '<a href="' . naab_e(naab_self_url() . '?view=settings') . '">' . naab_icon('sliders') . '<span>' . naab_e(naab_label('ui.settings')) . '</span></a>';
        $html .= '</nav>';
        $html .= '<div class="side-foot"><span>' . naab_e(naab_label('ui.generated_at')) . '</span><span>' . naab_e(date('Y-m-d H:i:s', $report['generated_at'])) . '</span><span>v' . naab_e($report['app_version']) . '</span></div>';
        $html .= '</aside>';
    }

    $html .= '<main class="main" id="main">';

    $html .= '<div class="hero">';
    $html .= '<h1>' . naab_icon('grid') . naab_e(naab_label('ui.dashboard')) . '</h1>';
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
        $html .= '<label class="search">' . naab_icon('search') . '<span class="sr-only">' . naab_e(naab_label('ui.search')) . '</span><input id="diagnostic-search" type="search" autocomplete="off" placeholder="' . naab_e(naab_label('ui.search_placeholder')) . '"></label>';
        $html .= '<label class="toggle"><input type="checkbox" id="issues-only">' . naab_e(naab_label('ui.issues_only')) . '</label>';
        $html .= '<button type="button" class="btn" id="expand-all" data-label-expand="' . naab_e(naab_label('ui.expand_all')) . '" data-label-collapse="' . naab_e(naab_label('ui.collapse_all')) . '">' . naab_icon('chevron') . '<span>' . naab_e(naab_label('ui.expand_all')) . '</span></button>';
        $html .= '<span class="result-count" id="result-count" aria-live="polite"></span>';
        $html .= '</div>';
        $html .= '<div id="no-results" class="empty" hidden>' . naab_e(naab_label('ui.no_results')) . '</div>';
    }

    foreach ($report['sections'] as $section) {
        $html .= naab_render_section($section, $print);
    }

    if (!empty($report['collector_errors'])) {
        $html .= '<section class="section"><div class="group"><h3>' . naab_e(naab_label('ui.unknown')) . '</h3><p class="empty">' . naab_e(naab_label('note.collector_errors')) . '</p></div></section>';
    }

    $html .= '</main>';

    if (!$print) {
        $html .= '</div>';
        $html .= '<footer class="page-foot"><span>' . naab_e(naab_label('ui.footer')) . '</span><span>' . naab_e(naab_label('ui.snapshot')) . ' · v' . naab_e($report['app_version']) . '</span></footer>';
    } else {
        $html .= '</main>';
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

function naab_render_auth_layout($title, $nonce, $contentHtml, $lang)
{
    $self = naab_self_url();
    $html = naab_render_document_head($title, $nonce, $lang, 'auth-body');
    $html .= '<div class="auth-wrap">';
    $html .= '<div class="auth-lang"><div class="lang" role="group" aria-label="' . naab_e(naab_label('ui.language')) . '">';
    $html .= '<a href="' . naab_e($self . '?lang=fa') . '" aria-current="' . ($lang === 'fa' ? 'true' : 'false') . '">FA</a>';
    $html .= '<a href="' . naab_e($self . '?lang=en') . '" aria-current="' . ($lang === 'en' ? 'true' : 'false') . '">EN</a>';
    $html .= '</div></div>';
    $html .= '<div class="auth-card">';
    $html .= '<div class="auth-brand"><span class="brand-mark">' . naab_icon('shield') . '</span><div><h1>' . naab_e(naab_label('app.name')) . '</h1><p>' . naab_e(naab_label('app.tagline')) . '</p></div></div>';
    $html .= $contentHtml;
    $html .= '</div>';
    $html .= '<p class="auth-foot">' . naab_e(naab_label('ui.footer')) . '</p>';
    $html .= '</div>';
    $html .= '<script nonce="' . naab_e($nonce) . '">' . naab_auth_js() . '</script>';
    $html .= '</body></html>';
    return $html;
}

function naab_render_login($csrf, $nonce, $errorKey = null, $lockedSeconds = 0)
{
    $lang = $GLOBALS['NAAB_LANG'];
    $content = '';
    if ($lockedSeconds > 0) {
        $content .= '<div class="alert error">' . naab_icon('lock') . '<span>' . naab_e(naab_label('ui.login_locked')) . ' ' . (int) $lockedSeconds . ' ' . naab_e(naab_label('ui.login_locked_wait')) . '</span></div>';
    } elseif ($errorKey !== null) {
        $content .= '<div class="alert error">' . naab_icon('alert') . '<span>' . naab_e(naab_label($errorKey)) . '</span></div>';
    }
    $content .= '<h2>' . naab_e(naab_label('ui.login')) . '</h2><p class="auth-sub">' . naab_e(naab_label('ui.login_hint')) . '</p>';
    $content .= '<form method="post" action="' . naab_e(naab_self_url() . '?action=login') . '" autocomplete="off">';
    $content .= naab_hidden_fields($csrf, 'login');
    $content .= '<div class="field"><label for="pw">' . naab_e(naab_label('ui.password')) . '</label>';
    $content .= '<div class="pw-wrap"><input id="pw" name="password" type="password" required autofocus maxlength="1024" autocomplete="current-password" spellcheck="false">';
    $content .= '<button type="button" class="pw-toggle" data-toggle-password="pw" data-label-show="' . naab_e(naab_label('ui.show_password')) . '" data-label-hide="' . naab_e(naab_label('ui.hide_password')) . '">' . naab_e(naab_label('ui.show_password')) . '</button></div></div>';
    $content .= '<button class="btn btn-primary auth-btn" type="submit">' . naab_icon('lock') . naab_e(naab_label('ui.sign_in')) . '</button>';
    $content .= '</form>';
    $content .= '<details class="recovery"><summary>' . naab_e(naab_label('login.recovery_title')) . '</summary>';
    $content .= '<p>' . naab_e(naab_label('login.recovery_body')) . '</p><ol>';
    $content .= '<li>' . naab_e(naab_label('login.recovery_step_1')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('login.recovery_step_2')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('login.recovery_step_3')) . '</li>';
    $content .= '</ol><p>' . naab_e(naab_label('login.recovery_note')) . '</p></details>';
    return naab_render_auth_layout(naab_label('ui.login'), $nonce, $content, $lang);
}

function naab_render_setup($csrf, $nonce, $errorKey = null)
{
    $lang = $GLOBALS['NAAB_LANG'];
    $content = '';
    if ($errorKey !== null) {
        $content .= '<div class="alert error">' . naab_icon('alert') . '<span>' . naab_e(naab_label($errorKey)) . '</span></div>';
    }
    $content .= '<h2>' . naab_e(naab_label('setup.welcome')) . '</h2>';
    $content .= '<p class="auth-sub">' . naab_e(naab_label('setup.intro')) . '</p>';
    $content .= '<form method="post" action="' . naab_e(naab_self_url() . '?action=setup') . '" autocomplete="off">';
    $content .= naab_hidden_fields($csrf, 'setup');
    $content .= '<div class="field"><label for="setup-pw">' . naab_e(naab_label('setup.create_password')) . '</label>';
    $content .= '<div class="pw-wrap"><input id="setup-pw" name="password" type="password" required minlength="12" maxlength="1024" autocomplete="new-password" spellcheck="false">';
    $content .= '<button type="button" class="pw-toggle" data-toggle-password="setup-pw" data-label-show="' . naab_e(naab_label('ui.show_password')) . '" data-label-hide="' . naab_e(naab_label('ui.hide_password')) . '">' . naab_e(naab_label('ui.show_password')) . '</button></div>';
    $content .= '<p class="field-hint">' . naab_e(naab_label('setup.password_hint')) . '</p>';
    $content .= '<div class="strength" data-strength-for="setup-pw" data-label-weak="' . naab_e(naab_label('setup.strength_weak')) . '" data-label-fair="' . naab_e(naab_label('setup.strength_fair')) . '" data-label-good="' . naab_e(naab_label('setup.strength_good')) . '" data-label-strong="' . naab_e(naab_label('setup.strength_strong')) . '">';
    $content .= '<span class="strength-track"><i></i></span><span class="strength-text"></span></div></div>';
    $content .= '<div class="field"><label for="setup-pw2">' . naab_e(naab_label('setup.confirm_password')) . '</label>';
    $content .= '<div class="pw-wrap"><input id="setup-pw2" name="password_confirm" type="password" required minlength="12" maxlength="1024" autocomplete="new-password" spellcheck="false">';
    $content .= '<button type="button" class="pw-toggle" data-toggle-password="setup-pw2" data-label-show="' . naab_e(naab_label('ui.show_password')) . '" data-label-hide="' . naab_e(naab_label('ui.hide_password')) . '">' . naab_e(naab_label('ui.show_password')) . '</button></div></div>';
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
    return naab_render_auth_layout(naab_label('setup.welcome'), $nonce, $content, $lang);
}

function naab_render_settings($csrf, $nonce, array $settings, array $messages = [])
{
    $lang = $GLOBALS['NAAB_LANG'];
    $self = naab_self_url();
    $html = naab_render_document_head(naab_label('settings.title') . ' — ' . naab_label('app.name'), $nonce, $lang);
    $html .= '<header class="topbar"><div class="topbar-in">';
    $html .= '<div class="brand"><span class="brand-mark">' . naab_icon('shield') . '</span><div><div class="brand-name">' . naab_e(naab_label('app.name')) . '</div><div class="brand-sub">' . naab_e(naab_label('app.tagline')) . '</div></div></div>';
    $html .= '<div class="top-actions">';
    $html .= '<div class="lang" role="group" aria-label="' . naab_e(naab_label('ui.language')) . '">';
    $html .= '<a href="' . naab_e($self . '?view=settings&lang=fa') . '" aria-current="' . ($lang === 'fa' ? 'true' : 'false') . '">FA</a>';
    $html .= '<a href="' . naab_e($self . '?view=settings&lang=en') . '" aria-current="' . ($lang === 'en' ? 'true' : 'false') . '">EN</a>';
    $html .= '</div>';
    $html .= '<a class="btn" href="' . naab_e($self) . '">' . naab_icon('grid') . '<span class="lbl">' . naab_e(naab_label('ui.dashboard')) . '</span></a>';
    $html .= '<form class="inline" method="post" action="' . naab_e($self . '?action=logout') . '" data-confirm="' . naab_e(naab_label('ui.logout_confirm')) . '">' . naab_hidden_fields($csrf, 'logout');
    $html .= '<button class="btn btn-quiet" type="submit">' . naab_icon('logout') . '<span class="lbl">' . naab_e(naab_label('ui.logout')) . '</span></button></form>';
    $html .= '</div></div></header>';

    $html .= '<main class="settings-shell">';
    $html .= '<div class="settings-head"><h1>' . naab_icon('sliders') . naab_e(naab_label('settings.title')) . '</h1><p class="settings-sub">' . naab_e(naab_label('settings.subtitle')) . '</p></div>';

    foreach ($messages as $message) {
        $type = isset($message['type']) && in_array($message['type'], ['ok', 'error', 'warn', 'info'], true) ? $message['type'] : 'info';
        $icon = $type === 'ok' ? 'check' : ($type === 'error' ? 'alert' : 'info');
        $text = naab_label($message['text']);
        if (!empty($message['extra'])) {
            $text .= ' ' . $message['extra'];
        }
        $html .= '<div class="alert ' . $type . '">' . naab_icon($icon) . '<span>' . naab_e($text) . '</span></div>';
    }

    $html .= '<form method="post" action="' . naab_e($self . '?action=save_settings') . '" autocomplete="off">';
    $html .= naab_hidden_fields($csrf, 'save_settings');

    $html .= '<section class="settings-card"><h2>' . naab_icon('globe') . naab_e(naab_label('settings.general')) . '</h2>';
    $html .= '<p class="card-desc">' . naab_e(naab_label('settings.general_desc')) . '</p>';
    $html .= '<div class="settings-grid">';
    $html .= '<div class="field"><label for="set-lang">' . naab_e(naab_label('settings.language')) . '</label><select id="set-lang" name="language">';
    $html .= '<option value="en"' . ($settings['language'] === 'en' ? ' selected' : '') . '>' . naab_e(naab_label('ui.language_en')) . '</option>';
    $html .= '<option value="fa"' . ($settings['language'] === 'fa' ? ' selected' : '') . '>' . naab_e(naab_label('ui.language_fa')) . '</option>';
    $html .= '</select><p class="field-hint">' . naab_e(naab_label('settings.language_help')) . '</p></div>';
    $html .= '<div class="field"><label for="set-timeout">' . naab_e(naab_label('settings.session_timeout')) . '</label>';
    $html .= '<input id="set-timeout" name="session_idle_timeout" type="number" min="300" max="86400" step="60" value="' . naab_e((string) $settings['session_idle_timeout']) . '">';
    $html .= '<p class="field-hint">' . naab_e(naab_label('settings.session_timeout_help')) . '</p></div>';
    $html .= '</div></section>';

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
    $html .= '<textarea id="set-ips" name="allowed_ips" dir="ltr" spellcheck="false" placeholder="203.0.113.7&#10;10.0.0.0/8">' . naab_e(implode("\n", (array) $settings['allowed_ips'])) . '</textarea>';
    $html .= '<p class="field-hint">' . naab_e(naab_label('settings.allowed_ips_help')) . '</p></div>';
    $html .= '<div class="field"><label for="set-proxies">' . naab_e(naab_label('settings.trusted_proxies')) . '</label>';
    $html .= '<textarea id="set-proxies" name="trusted_proxies" dir="ltr" spellcheck="false" placeholder="127.0.0.1">' . naab_e(implode("\n", (array) $settings['trusted_proxies'])) . '</textarea>';
    $html .= '<p class="field-hint">' . naab_e(naab_label('settings.trusted_proxies_help')) . '</p></div>';
    $html .= '<p class="field-hint">' . naab_e(naab_label('settings.current_ip')) . ': <strong>' . naab_e(naab_client_ip() !== '' ? naab_client_ip() : naab_label('ui.unknown')) . '</strong></p>';
    if (!empty($settings['allowed_ips']) && !naab_ip_in_list(naab_client_ip(), (array) $settings['allowed_ips'])) {
        $html .= '<div class="note-box">' . naab_icon('alert') . '<span>' . naab_e(naab_label('settings.ip_lockout_warning')) . '</span></div>';
    }
    $html .= '</section>';

    $html .= '<div class="settings-actions"><button class="btn btn-primary" type="submit">' . naab_icon('check') . naab_e(naab_label('settings.save')) . '</button></div>';
    $html .= '</form>';

    $html .= '<section class="settings-card"><h2>' . naab_icon('key') . naab_e(naab_label('settings.security')) . '</h2>';
    $html .= '<p class="card-desc">' . naab_e(naab_label('settings.security_desc')) . '</p>';
    $html .= '<form method="post" action="' . naab_e($self . '?action=change_password') . '" autocomplete="off">';
    $html .= naab_hidden_fields($csrf, 'change_password');
    $html .= '<div class="settings-grid">';
    $html .= '<div class="field"><label for="cur-pw">' . naab_e(naab_label('settings.current_password')) . '</label><input id="cur-pw" name="current_password" type="password" required maxlength="1024" autocomplete="current-password"></div>';
    $html .= '<div class="field"><label for="new-pw">' . naab_e(naab_label('settings.new_password')) . '</label><input id="new-pw" name="new_password" type="password" required minlength="12" maxlength="1024" autocomplete="new-password">';
    $html .= '<div class="strength" data-strength-for="new-pw" data-label-weak="' . naab_e(naab_label('setup.strength_weak')) . '" data-label-fair="' . naab_e(naab_label('setup.strength_fair')) . '" data-label-good="' . naab_e(naab_label('setup.strength_good')) . '" data-label-strong="' . naab_e(naab_label('setup.strength_strong')) . '"><span class="strength-track"><i></i></span><span class="strength-text"></span></div></div>';
    $html .= '<div class="field"><label for="new-pw2">' . naab_e(naab_label('setup.confirm_password')) . '</label><input id="new-pw2" name="new_password_confirm" type="password" required minlength="12" maxlength="1024" autocomplete="new-password"></div>';
    $html .= '</div>';
    $html .= '<div class="settings-actions"><button class="btn" type="submit">' . naab_icon('key') . naab_e(naab_label('settings.change_password')) . '</button></div>';
    $html .= '</form></section>';

    $html .= '<section class="settings-card"><h2>' . naab_icon('shield') . naab_e(naab_label('settings.storage')) . '</h2>';
    $html .= '<p class="card-desc">' . naab_e(naab_label('settings.storage_desc')) . '</p>';
    $html .= '<dl class="storage-list">';
    $html .= '<dt>' . naab_e(naab_label('settings.storage_path')) . '</dt><dd>' . naab_e((string) NaabStore::dir()) . '</dd>';
    $html .= '<dt>' . naab_e(naab_label('settings.storage_outside')) . '</dt><dd>' . naab_e(NaabStore::isOutsideWebRoot() ? naab_label('ui.yes') : naab_label('ui.no')) . '</dd>';
    $html .= '<dt>' . naab_e(naab_label('settings.storage_mode')) . '</dt><dd>' . naab_e((string) NaabStore::fileMode(NaabStore::dir())) . '</dd>';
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
    $lang = $GLOBALS['NAAB_LANG'];
    $content = '<h2>' . naab_e(naab_label('storage.title')) . '</h2>';
    $content .= '<div class="alert error">' . naab_icon('alert') . '<span>' . naab_e(naab_label('storage.body')) . '</span></div>';
    $content .= '<p class="auth-sub">' . naab_e(naab_label('storage.explain')) . '</p>';
    $content .= '<div class="auth-notes"><ul>';
    $content .= '<li>' . naab_e(naab_label('storage.fix_home')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('storage.fix_basedir')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('storage.fix_host')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('storage.fix_temp')) . '</li>';
    $content .= '</ul></div>';
    $content .= '<p class="auth-foot">' . naab_e(naab_label('storage.detail')) . '</p>';
    return naab_render_auth_layout(naab_label('storage.title'), $nonce, $content, $lang);
}

function naab_render_error_page($titleKey, $messageKey, $nonce, $statusCode = 400)
{
    $lang = $GLOBALS['NAAB_LANG'];
    $content = '<div class="alert error">' . naab_icon('alert') . '<span>' . naab_e(naab_label($messageKey)) . '</span></div>';
    $content .= '<p class="auth-foot">' . naab_e(naab_label('ui.footer')) . '</p>';
    return naab_render_auth_layout(naab_label($titleKey), $nonce, $content, $lang);
}

function naab_self_url()
{
    $script = isset($_SERVER['SCRIPT_NAME']) ? str_replace(["\r", "\n", "\0"], '', (string) $_SERVER['SCRIPT_NAME']) : '';
    if ($script === '' || $script[0] !== '/') {
        $script = '/' . basename(isset($_SERVER['SCRIPT_FILENAME']) ? str_replace(["\r", "\n", "\0"], '', (string) $_SERVER['SCRIPT_FILENAME']) : 'naab-syscheck.php');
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
    function all(selector) {
        return Array.prototype.slice.call(doc.querySelectorAll(selector));
    }
    all('[data-toggle-password]').forEach(function (button) {
        var input = doc.getElementById(button.getAttribute('data-toggle-password'));
        if (!input) { return; }
        button.addEventListener('click', function () {
            var show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            button.textContent = show
                ? (button.getAttribute('data-label-hide') || 'Hide')
                : (button.getAttribute('data-label-show') || 'Show');
            button.setAttribute('aria-pressed', show ? 'true' : 'false');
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
            if (text) { text.textContent = level ? labels[level] : ''; }
        }
        input.addEventListener('input', update);
        update();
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
    function all(selector, root) {
        return Array.prototype.slice.call((root || doc).querySelectorAll(selector));
    }
    function lower(value) {
        return (value || '').toString().toLowerCase();
    }

    /* ---------------- clipboard ---------------- */
    function legacyCopy(text) {
        var area = doc.createElement('textarea');
        area.value = text;
        area.setAttribute('readonly', 'readonly');
        area.style.position = 'fixed';
        area.style.top = '-1000px';
        area.style.opacity = '0';
        doc.body.appendChild(area);
        area.select();
        var ok = false;
        try {
            ok = doc.execCommand('copy');
        } catch (e) {
            ok = false;
        }
        doc.body.removeChild(area);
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
            // A background tab can leave the clipboard promise pending forever.
            return withTimeout(navigator.clipboard.writeText(text), 1500).catch(function () {
                return legacyPromise(text);
            });
        }
        return legacyPromise(text);
    }
    function flashIcon(button) {
        var prevTimer = Number(button.getAttribute('data-copy-timer') || 0);
        if (prevTimer) {
            window.clearTimeout(prevTimer);
        }
        var original = button.getAttribute('data-original-html');
        if (!original) {
            original = button.innerHTML;
            button.setAttribute('data-original-html', original);
        }
        button.classList.add('ok');
        button.innerHTML = '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6L9 17l-5-5"/></svg>';
        var timer = window.setTimeout(function () {
            button.innerHTML = original;
            button.removeAttribute('data-original-html');
            button.removeAttribute('data-copy-timer');
            button.classList.remove('ok');
        }, 1400);
        button.setAttribute('data-copy-timer', String(timer));
    }

    doc.addEventListener('click', function (event) {
        var button = event.target.closest ? event.target.closest('.js-copy') : null;
        if (!button) {
            return;
        }
        var text = button.getAttribute('data-copy') || '';
        copyText(text).then(function () {
            flashIcon(button);
        }).catch(function () {
            button.title = button.getAttribute('data-fail') || 'copy failed';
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
            var heading = section.querySelector('h2');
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
            var original = label ? label.textContent : '';
            copyText(buildReportText()).then(function () {
                if (label) {
                    label.textContent = copied;
                    window.setTimeout(function () { label.textContent = original; }, 1600);
                }
            }).catch(function () {
                if (label) {
                    label.textContent = '!';
                    window.setTimeout(function () { label.textContent = original; }, 1600);
                }
            });
        });
    }

    /* ---------------- search / filter ---------------- */
    var search = doc.getElementById('diagnostic-search');
    var issues = doc.getElementById('issues-only');
    var counter = doc.getElementById('result-count');
    var noResults = doc.getElementById('no-results');
    var rows = all('tr.row');
    var groups = all('[data-group]');
    var sections = all('section.section');

    function applyFilter() {
        var query = lower(search ? search.value.trim() : '');
        var onlyIssues = !!(issues && issues.checked);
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
            group.hidden = !hasRow;
            if (hasRow) {
                anyVisible = true;
            }
        });
        sections.forEach(function (section) {
            var hasRow = section.querySelector('tr.row:not([hidden])');
            section.hidden = !hasRow;
            if (hasRow) {
                anyVisible = true;
            }
        });
        if (counter) {
            counter.textContent = (query || onlyIssues) ? String(visible) : '';
        }
        if (noResults) {
            noResults.hidden = anyVisible || (!query && !onlyIssues);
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
    if (expandButton) {
        expandButton.addEventListener('click', function () {
            expanded = !expanded;
            all('details.det').forEach(function (detail) {
                detail.open = expanded;
            });
            var label = expandButton.querySelector('span');
            if (label) {
                label.textContent = expanded
                    ? (expandButton.getAttribute('data-label-collapse') || 'Collapse all')
                    : (expandButton.getAttribute('data-label-expand') || 'Expand all');
            }
        });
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
                });
                var link = links[entry.target.id];
                if (link) {
                    link.classList.add('active');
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
    window.addEventListener('beforeprint', function () {
        all('details.det').forEach(function (detail) { detail.open = true; });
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
        error_log('NaaB SysCheck runtime: ' . $errstr);
        return true;
    }
    return false;
}

function naab_redirect($url)
{
    if (!headers_sent()) {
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
    foreach ($args as $arg) {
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
            echo 'directory mode: ' . (string) $diag['mode'] . PHP_EOL;
            echo 'candidates:' . PHP_EOL;
            foreach ($diag['candidates'] as $candidate) {
                echo '  ' . $candidate['path'] . '  [' . $candidate['kind'] . ', ' . $candidate['source'] . ']  ' . $candidate['result'] . PHP_EOL;
            }
            echo 'note: this is the ' . $diag['context'] . ' execution context only; a web server may run as a different user.' . PHP_EOL;
            exit(0);
        }
        if ($arg === '--report') {
            $GLOBALS['NAAB_LANG'] = isset($GLOBALS['NAAB_LANG']) ? $GLOBALS['NAAB_LANG'] : 'en';
            if (NaabStore::init()) {
                $GLOBALS['NAAB_CONFIG'] = naab_config_with_settings((array) $GLOBALS['NAAB_SYSCHECK_CONFIG'], NaabStore::settings());
                $GLOBALS['NAAB_LANG'] = $GLOBALS['NAAB_CONFIG']['language'];
            }
            $report = naab_build_report();
            echo json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE), PHP_EOL;
            exit(0);
        }
    }
    fwrite(STDERR, 'NaaB SysCheck ' . NAAB_SYSCHECK_VERSION . PHP_EOL);
    fwrite(STDERR, 'Upload this single file and open it in a browser to create your password.' . PHP_EOL);
    fwrite(STDERR, '  php naab-syscheck.php --report    Print a diagnostic JSON report (local CLI)' . PHP_EOL);
    fwrite(STDERR, '  php naab-syscheck.php --storage   Show the private data directory and status' . PHP_EOL);
    exit(1);
}

function naab_dispatch(array $config, $nonce)
{
    // Private storage is mandatory. The document root is never used, but a
    // verified private directory under the system temporary directory is an
    // acceptable last resort (see NaabStore::candidateBases()).
    if (!NaabStore::init()) {
        error_log('NaaB SysCheck storage unavailable: ' . NaabStore::error());
        http_response_code(500);
        echo naab_render_storage_error($nonce);
        return;
    }
    if (NaabStore::stateExists() && !NaabStore::isInitialized()) {
        error_log('NaaB SysCheck state rejected: ' . NaabStore::error());
        http_response_code(500);
        echo naab_render_storage_error($nonce);
        return;
    }

    // Persisted settings override file defaults. Load them before starting the
    // session so HTTPS detection can use the configured trusted proxies.
    $config = naab_config_with_settings((array) $GLOBALS['NAAB_SYSCHECK_CONFIG'], NaabStore::settings());
    $GLOBALS['NAAB_CONFIG'] = $config;

    if (!NaabSession::start($config)) {
        http_response_code(500);
        echo naab_render_error_page('ui.access_denied', 'ui.session_error', $nonce, 500);
        return;
    }

    // Language: explicit choice > session > long-lived cookie > stored default.
    $requested = naab_get('lang');
    if ($requested !== null && in_array($requested, ['fa', 'en'], true)) {
        naab_set_language($requested);
    } elseif (isset($_SESSION['naab_lang']) && in_array($_SESSION['naab_lang'], ['fa', 'en'], true)) {
        $GLOBALS['NAAB_LANG'] = $_SESSION['naab_lang'];
    } elseif (isset($_COOKIE['NAAB_LANG']) && in_array($_COOKIE['NAAB_LANG'], ['fa', 'en'], true)) {
        naab_set_language($_COOKIE['NAAB_LANG']);
    } else {
        $GLOBALS['NAAB_LANG'] = $config['language'];
    }

    $allowedIps = (array) $config['allowed_ips'];
    if ($allowedIps && !naab_ip_in_list(naab_client_ip(), $allowedIps)) {
        http_response_code(403);
        echo naab_render_error_page('ui.access_denied', 'ui.ip_denied', $nonce, 403);
        return;
    }

    $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string) $_SERVER['REQUEST_METHOD']) : 'GET';
    $action = naab_get('action');

    if (!NaabStore::isInitialized()) {
        if ($method === 'POST') {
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
        if ($postAction === 'export') {
            naab_handle_export($nonce);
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
        'language'             => $config['language'],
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
    $length = function_exists('mb_strlen') ? mb_strlen($password, 'UTF-8') : strlen($password);
    if ($length < 12 || strlen($password) > 1024) {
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
    @session_regenerate_id(true);
    $_SESSION['naab_auth'] = true;
    $_SESSION['naab_auth_version'] = NaabStore::authVersion();
    $_SESSION['naab_last'] = time();
    $_SESSION['naab_fails'] = 0;
    naab_csrf_rotate();
    naab_redirect(naab_self_url() . '?lang=' . $GLOBALS['NAAB_LANG']);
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
        echo naab_render_login(naab_csrf_token(), $nonce, 'ui.login_missing');
        return;
    }

    if (!NaabAuth::login($password)) {
        $throttle->registerFailure();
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
    $timeoutStr = isset($input['session_idle_timeout']) ? trim((string) $input['session_idle_timeout']) : '';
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

    $length = is_string($new) ? (function_exists('mb_strlen') ? mb_strlen($new, 'UTF-8') : strlen($new)) : 0;
    if (!is_string($new) || $length < 12 || strlen((string) $new) > 1024) {
        $messages[] = ['type' => 'error', 'text' => 'settings.err_password_length'];
    } elseif (!is_string($confirm) || !hash_equals($new, $confirm)) {
        $messages[] = ['type' => 'error', 'text' => 'settings.err_password_mismatch'];
    } elseif (!NaabAuth::changePassword((string) $current, $new)) {
        $messages[] = ['type' => 'error', 'text' => 'settings.err_current'];
    }

    if ($messages) {
        echo naab_render_settings(naab_csrf_token(), $nonce, $settings, $messages);
        return;
    }

    $_SESSION['naab_flash'] = ['type' => 'ok', 'text' => 'settings.password_changed'];
    naab_redirect(naab_self_url() . '?view=settings');
}

function naab_handle_export($nonce)
{
    if (!NaabAuth::isAuthenticated()) {
        http_response_code(401);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo json_encode(['error' => 'unauthorized'], JSON_UNESCAPED_UNICODE);
        return;
    }
    $report = naab_build_report();
    $json = json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    if ($json === false) {
        http_response_code(500);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['error' => 'report_encoding_failed']);
        return;
    }
    naab_json_header('naab-syscheck-' . date('Ymd-His') . '.json');
    header('Content-Length: ' . strlen($json));
    echo $json;
}

function naab_bootstrap(array $rawConfig)
{
    if (defined('NAAB_SYSCHECK_NO_BOOT') && NAAB_SYSCHECK_NO_BOOT) {
        $GLOBALS['NAAB_CONFIG'] = naab_config_load($rawConfig);
        $GLOBALS['NAAB_LANG'] = $GLOBALS['NAAB_CONFIG']['language'];
        return;
    }

    $config = naab_config_load($rawConfig);
    $GLOBALS['NAAB_CONFIG'] = $config;
    $GLOBALS['NAAB_LANG'] = $config['language'];

    if (PHP_SAPI === 'cli') {
        naab_cli_entry();
        return;
    }

    $nonce = naab_nonce();
    naab_send_security_headers($nonce, naab_is_https());
    ob_start();
    set_error_handler('naab_error_handler');
    try {
        naab_dispatch($config, $nonce);
    } catch (Throwable $e) {
        error_log('NaaB SysCheck failure: ' . $e->getMessage());
        if (!headers_sent()) {
            http_response_code(500);
        }
        echo naab_render_error_page('ui.access_denied', 'ui.session_error', $nonce, 500);
    }
    restore_error_handler();
    if (ob_get_level() > 0) {
        ob_end_flush();
    }
}

naab_bootstrap($NAAB_SYSCHECK_CONFIG);

