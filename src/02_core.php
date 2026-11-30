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
