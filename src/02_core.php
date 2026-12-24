/* ============================================================================
 *  CORE: configuration helpers, formatting, filesystem, safety utilities
 * ==========================================================================*/

if (!defined('NAAB_SYSCHECK_VERSION')) {
    define('NAAB_SYSCHECK_VERSION', '1.2.2');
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
