<?php
/**
 * NaaB SysCheck — report accuracy and UI regression suite.
 *
 * Builds a fresh report from the current PHP runtime and validates canonical
 * schema invariants, collectors, path masking, redaction, collapsible UI,
 * NaaB branding, and edge cases.
 *
 * Usage: php build.php && php tests/report-regression.php
 * (The suite exercises the built single file; it also verifies that the
 * built file is exactly the concatenation of src/ so a stale build fails.)
 */

error_reporting(E_ALL);
ini_set('display_errors', '1');

define('NAAB_SYSCHECK_NO_BOOT', true);
require __DIR__ . '/../naab-syscheck.php';

$GLOBALS['NAAB_CONFIG'] = naab_config_load($GLOBALS['NAAB_SYSCHECK_CONFIG']);

$pass = 0;
$fail = 0;
$failures = [];

function t_ok($name)
{
    global $pass;
    $pass++;
}

function t_fail($name, $detail = '')
{
    global $fail, $failures;
    $fail++;
    $failures[] = $name . ($detail !== '' ? ' — ' . $detail : '');
    echo "FAIL: $name" . ($detail !== '' ? " ($detail)" : '') . "\n";
}

function t_true($name, $condition, $detail = '')
{
    if ($condition) {
        t_ok($name);
    } else {
        t_fail($name, $detail);
    }
}

function t_same($name, $expected, $actual)
{
    if ($expected === $actual) {
        t_ok($name);
    } else {
        t_fail($name, 'expected ' . var_export($expected, true) . ', got ' . var_export($actual, true));
    }
}

function all_groups($report)
{
    foreach ($report['sections'] as $section) {
        foreach ($section['groups'] as $group) {
            yield $group;
        }
    }
}

function group_list($report)
{
    $out = [];
    foreach (all_groups($report) as $group) {
        $out[] = $group;
    }
    return $out;
}

function find_item($report, $id)
{
    foreach (all_groups($report) as $group) {
        foreach (isset($group['items']) ? $group['items'] : [] as $item) {
            if (isset($item['id']) && $item['id'] === $id) {
                return $item;
            }
        }
    }
    return null;
}

function find_section($report, $id)
{
    foreach ($report['sections'] as $section) {
        if ($section['id'] === $id) {
            return $section;
        }
    }
    return null;
}

/** Count every status-bearing serialized entry exactly once. */
function recount($report, $include_rows = true, $extended = false)
{
    $counts = ['good' => 0, 'warning' => 0, 'critical' => 0, 'unknown' => 0, 'info' => 0, 'total' => 0];
    $ids = [];
    $emitted = 0;
    $referenced = 0;
    foreach (all_groups($report) as $group) {
        foreach (isset($group['items']) ? $group['items'] : [] as $entry) {
            $emitted++;
            if (isset($entry['counted']) && !$entry['counted']) {
                $referenced++;
                continue;
            }
            $status = isset($entry['status']) ? $entry['status'] : 'unknown';
            if (!isset($counts[$status])) {
                $status = 'unknown';
            }
            $counts[$status]++;
            $counts['total']++;
            if (!empty($entry['id'])) {
                $ids[$entry['id']] = true;
            }
        }
        if ($include_rows) {
            foreach (isset($group['rows']) ? $group['rows'] : [] as $entry) {
                $status = isset($entry['status']) ? $entry['status'] : 'unknown';
                if (!isset($counts[$status])) {
                    $status = 'unknown';
                }
                $counts[$status]++;
                $counts['total']++;
            }
        }
    }
    if ($extended) {
        $counts['unique_checks'] = count($ids);
        $counts['unique_findings'] = 0;
        foreach (all_groups($report) as $group) {
            foreach (isset($group['items']) ? $group['items'] : [] as $entry) {
                if (isset($entry['counted']) && !$entry['counted']) {
                    continue;
                }
                if (in_array(isset($entry['status']) ? $entry['status'] : '', ['warning', 'critical'], true)) {
                    $counts['unique_findings']++;
                }
            }
        }
        $counts['emitted_total'] = $emitted;
        $counts['referenced_items'] = $referenced;
    }
    return $counts;
}

function status_sum($summary)
{
    return $summary['good'] + $summary['warning'] + $summary['critical'] + $summary['unknown'] + $summary['info'];
}

/* =========================================================================
 * 1. Fresh report — canonical model, counts and completeness
 * ========================================================================= */
$report = naab_build_report();
$summary = $report['summary'];
$recount = recount($report, false);

t_same('summary is derived from items', $summary, recount($report, false, true));
t_same('summary invariant holds', $summary['total'], status_sum($summary));
$emptyGroups = 0;
foreach (group_list($report) as $group) {
    if (count(isset($group['items']) ? $group['items'] : []) === 0) {
        $emptyGroups++;
    }
}
t_true('no empty diagnostic group', $emptyGroups === 0, 'empty=' . $emptyGroups);
t_true('report has privacy policy', isset($report['privacy']['sensitive_paths_included']));
t_true('CSP nonce marked redacted', !empty($report['privacy']['csp_nonce_redacted']));

$json = json_encode($report, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
$roundTrip = json_decode($json, true);
t_same('summary survives JSON serialization', $summary, recount($roundTrip, false, true));

/* Extensions: one source of truth */
$ext = naab_collect_extensions();
$names = [];
foreach ($ext['list'] as $entry) {
    $names[strtolower($entry['name'])] = true;
}
t_same('unique extension list length equals total', count($names), $ext['total']);
t_same('raw regular count matches get_loaded_extensions()', count(get_loaded_extensions()), $ext['raw_regular_count']);
t_same('raw Zend count matches get_loaded_extensions(true)', count(get_loaded_extensions(true)), $ext['raw_zend_count']);
t_same('canonical PHP + Zend equals total', $ext['total'], $ext['php_count'] + $ext['zend_count']);
t_true('total never exceeds the union of both lists', $ext['total'] <= $ext['raw_regular_count'] + $ext['raw_zend_count']);
$shown = 0;
$extSection = find_section($report, 'php_extensions');
foreach ($extSection['groups'] as $group) {
    foreach ($group['items'] as $item) {
        if (strpos($item['id'], 'ext.') === 0 && $item['cells'] !== null) {
            $shown++;
        }
    }
}
t_same('every extension is shown once', $ext['total'], $shown);
t_same('live report has 17 sections', 17, count($report['sections']));
t_same('INI registry has exactly 54 directives', 54, count(naab_ini_specs()));

/* PHP configuration: required directives and missing handling */
$required = [
    'memory_limit', 'max_execution_time', 'max_input_time', 'max_input_vars', 'post_max_size',
    'upload_max_filesize', 'max_file_uploads', 'default_socket_timeout', 'max_input_nesting_level',
    'output_buffering', 'zlib.output_compression', 'error_reporting', 'log_errors', 'display_errors',
    'display_startup_errors', 'html_errors', 'ignore_repeated_errors', 'ignore_repeated_source',
    'file_uploads', 'upload_tmp_dir', 'sys_temp_dir', 'allow_url_fopen', 'allow_url_include', 'open_basedir',
    'include_path', 'default_mimetype', 'session.auto_start', 'session.use_strict_mode',
    'session.use_trans_sid', 'session.use_only_cookies', 'session.use_cookies', 'session.cookie_secure',
    'session.cookie_httponly', 'session.cookie_samesite', 'session.gc_maxlifetime',
    'session.gc_probability', 'session.gc_divisor', 'session.save_handler', 'session.save_path',
    'opcache.enable', 'opcache.enable_cli', 'opcache.memory_consumption',
    'opcache.max_accelerated_files', 'opcache.interned_strings_buffer', 'opcache.revalidate_freq',
    'realpath_cache_size', 'realpath_cache_ttl', 'expose_php', 'short_open_tag', 'date.timezone',
    'disable_functions', 'zend.assertions', 'zend.exception_ignore_args',
];
foreach ($required as $directive) {
    $item = find_item($report, 'ini.' . $directive);
    t_true('INI directive listed: ' . $directive, $item !== null);
    if ($item !== null) {
        t_true('INI directive has availability: ' . $directive, isset($item['availability']) && $item['availability'] !== '');
    }
}

/* Error-reporting formatter */
t_same('error_reporting 0', 'None', naab_error_reporting_text(0));
t_same('error_reporting E_ALL', 'E_ALL', naab_error_reporting_text(E_ALL));
if (defined('E_NOTICE') && defined('E_DEPRECATED')) {
    t_same('error_reporting E_ALL without notice', 'E_ALL & ~E_NOTICE', naab_error_reporting_text(E_ALL & ~E_NOTICE));
    t_same('error_reporting E_ALL without notice/deprecated', 'E_ALL & ~E_NOTICE & ~E_DEPRECATED',
        naab_error_reporting_text(E_ALL & ~E_NOTICE & ~E_DEPRECATED));
}
t_same('error_reporting combined explicit flags', 'E_ERROR | E_WARNING', naab_error_reporting_text(E_ERROR | E_WARNING));
t_same('error_reporting empty string is unknown, not None', null, naab_error_reporting_text(''));
t_same('error_reporting non-numeric is unknown', null, naab_error_reporting_text('E_ALL'));
t_same('error_reporting -1 string is E_ALL', 'E_ALL', naab_error_reporting_text('-1'));
t_same('error_reporting other negatives are not E_ALL', '-5', naab_error_reporting_text(-5));

/* Integer size */
$intItem = find_item($report, 'php.int_size');
t_true('integer size shows bytes and bits', $intItem !== null && $intItem['value'] === (PHP_INT_SIZE . ' bytes (' . (PHP_INT_SIZE * 8) . '-bit)'), $intItem ? $intItem['value'] : 'missing');

/* Upload temporary directory */
$upload = find_item($report, 'php.upload_tmp');
t_true('upload temp is explained', $upload !== null && $upload['status'] !== 'unknown' && $upload['value'] !== null, $upload ? $upload['value'] : 'missing');

/* PHP binary roles */
$sapi = strtolower(PHP_SAPI);
$currentBinary = find_item($report, 'php.current_binary');
$cliBinaryItem = find_item($report, 'php.binary_cli');
if (strpos($sapi, 'fpm') !== false) {
    t_true('FPM binary is labelled as PHP-FPM', $currentBinary !== null && $currentBinary['label'] === 'php.binary_fpm');
    t_true('PHP CLI is reported separately', $cliBinaryItem !== null);
} else {
    t_true('current PHP binary is labelled by role', $currentBinary !== null || $cliBinaryItem !== null);
    // The current binary and the CLI binary are one path under CLI and
    // must not be emitted as two identical rows.
    t_true('CLI binary is not duplicated when identical to current binary', $cliBinaryItem === null || $currentBinary === null || $cliBinaryItem['value'] !== $currentBinary['value']);
}
$cpuTime = find_item($report, 'php.cpu_time');
t_true('CPU time carries cumulative semantics', $cpuTime === null || $cpuTime['desc'] === 'desc.cpu_time_cumulative');

/* CPU model sanitisation (not lost to the strict version allowlist) */
$model = naab_safe_text('Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz');
t_same('CPU model keeps punctuation', 'Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz', $model);
t_true('CPU model is reported when /proc/cpuinfo provides it', DIRECTORY_SEPARATOR === '\\' || find_item($report, 'hw.cpu_model') !== null);

/* Virtualization / container labels are distinct */
$c = find_item($report, 'overview.container');
$v = find_item($report, 'overview.virtualization');
t_true('container label is explicit', $c !== null && stripos((string) $c['value'], 'container') !== false, $c ? (string) $c['value'] : 'missing');
t_true('virtualization label is separate', $v !== null && $v['value'] !== null);

/* Network */
t_true('request host is a distinct field', find_item($report, 'net.request_host') !== null);
t_true('server name is a distinct field', find_item($report, 'net.server_name') !== null);

/* Storage */
t_true('storage exposes a mount point item', find_item($report, 'storage.mount_point') !== null);

/* Database drivers */
$db = find_section($report, 'database');
$dbDrivers = 0;
foreach ($db['groups'] as $group) {
    if ($group['label'] === 'group.db_drivers') {
        $dbDrivers = count($group['items']);
        t_true('database driver table has columns for PDO and service state', count($group['columns']) >= 5);
    }
}
t_same('all database drivers are represented', 15, $dbDrivers);
t_true('PDO driver list is present', find_item($report, 'db.pdo_drivers') !== null);
t_true('no database connection was made', find_item($report, 'db.connection_tested') !== null && find_item($report, 'db.connection_tested')['value'] === naab_t('ui.no'));

/* Permissions */
$perm = find_section($report, 'permissions');
$permTable = null;
foreach ($perm['groups'] as $group) {
    if ($group['label'] === 'group.permissions_table') {
        $permTable = $group;
    }
}
t_true('permissions table is populated', $permTable !== null && count($permTable['items']) >= 7);
if ($permTable !== null) {
    t_true('permissions include process access', count($permTable['columns']) >= 10);
    foreach ($permTable['items'] as $item) {
        if (!empty($item['rec']) && strpos($item['rec'], 'perm_writable_risk') !== false) {
            t_true('writable sensitive path is a warning', $item['status'] === 'warning');
        }
    }
}

/* Software */
$sw = find_section($report, 'software');
$swItems = 0;
foreach ($sw['groups'] as $group) {
    $swItems += count($group['items']);
}
t_true('software section has meaningful results', $swItems >= 35, 'items=' . $swItems);
$swCtx = naab_collect_software();
foreach ($sw['groups'] as $group) {
    if (strpos($group['label'], 'sw.') !== 0 || $group['label'] === 'sw.policy') {
        continue;
    }
    foreach ($group['items'] as $item) {
        if ($swCtx['probes_enabled'] === false && $item['availability'] === 'disabled') {
            t_true('unrun software probe is not good', $item['status'] !== 'good');
        }
    }
}

/* Security */
$basedir = find_item($report, 'sec.open_basedir');
t_true('unset open_basedir is Not configured, not Unknown', $basedir !== null && $basedir['status'] !== 'unknown' && $basedir['availability'] === 'not_configured');
$hsts = find_item($report, 'web.h_hsts');
t_true('HSTS absence stays not observable', $hsts !== null && ($hsts['availability'] === 'not_observable' || $hsts['value'] !== null));
$label = find_item($report, 'sec.process_label');
t_true('process security attribute has provenance', $label === null || $label['source'] === '/proc/self/attr/current');
$shadow = find_item($report, 'sec.shadow_readable');
$passwd = find_item($report, 'sec.passwd_readable');
if (DIRECTORY_SEPARATOR === '\\') {
    // No /etc/passwd or /etc/shadow concept on Windows: readability must be
    // Unknown there, never a definite No (and never Good via shadow).
    t_true('passwd readability is Unknown on Windows', $passwd !== null && $passwd['status'] === 'unknown' && $passwd['value'] === null);
    t_true('shadow readability is Unknown on Windows', $shadow !== null && $shadow['status'] === 'unknown' && $shadow['value'] === null);
} else {
    t_true('passwd readability is informational', $passwd === null || $passwd['status'] === 'info');
    t_true('shadow unreadable is not presented as Good', $shadow === null || $shadow['status'] !== 'good' || ($shadow['value'] !== null && $shadow['value'] !== ''));
}

/* Privacy / masking */
t_same('path masking is on by default', naab_t('ui.hidden_path'), naab_mask_path('/var/www/html/index.php'));
$GLOBALS['NAAB_CONFIG']['show_sensitive_paths'] = true;
t_same('path masking respects the administrator setting', '/var/www/html/index.php', naab_mask_path('/var/www/html/index.php'));
$GLOBALS['NAAB_CONFIG']['show_sensitive_paths'] = true;
$openReport = naab_build_report();
t_true('privacy block reflects enabled path visibility', $openReport['privacy']['sensitive_paths_included'] === true && $openReport['privacy']['path_masking'] === 'disabled_by_administrator');
$iniOpen = find_item($openReport, 'php.ini_file');
t_true('paths are shown only when explicitly enabled', $iniOpen === null || $iniOpen['value'] !== naab_t('ui.hidden_path'));
$GLOBALS['NAAB_CONFIG']['show_sensitive_paths'] = false;
$csp = "default-src 'none'; script-src 'nonce-abc123'";
$redacted = naab_redact_csp_header($csp);
t_true('CSP nonce is redacted', strpos($redacted, 'abc123') === false && strpos($redacted, "'nonce-<redacted>'") !== false);
t_same('path-like values are masked when masking is on', naab_t('ui.hidden_path'), naab_maybe_mask_path('/etc/php.ini'));
t_same('ordinary values are not masked', 'E_ALL', naab_maybe_mask_path('E_ALL'));
$pathLeaks = [];
foreach (all_groups($report) as $group) {
    foreach (isset($group['items']) ? $group['items'] : [] as $item) {
        $haystack = (string) $item['value'] . ' ' . (string) $item['search'];
        if (!empty($item['cells']) && is_array($item['cells'])) {
            $haystack .= ' ' . implode(' ', $item['cells']);
        }
        foreach ($item['details'] as $detail) {
            $haystack .= ' ' . (isset($detail['value']) ? $detail['value'] : '');
        }
        if (preg_match('#(?:^|[\s"\'])([A-Za-z]:\\\\[^\s"\']+|/(?:var|etc|usr|home|opt|srv|tmp|root|mnt)/[^\s"\']+)#', $haystack)) {
            $pathLeaks[] = $item['id'];
        }
    }
}
t_same('values, searches, cells and details contain no absolute paths while masked', [], $pathLeaks);

/* UI data binding, NaaB branding & collapsible sections */
$htmlEn = naab_render_dashboard($report, 'csrf', 'nonce123', false);
t_true('extension table renders in the dashboard', strpos($htmlEn, 'Zend OPcache') !== false || strpos($htmlEn, 'Core') !== false);
t_true('PHP configuration table renders directives', strpos($htmlEn, 'memory_limit') !== false && strpos($htmlEn, 'opcache.enable') !== false);
t_true('database driver table renders', strpos($htmlEn, 'PDO drivers') !== false || strpos($htmlEn, 'PDO MySQL') !== false);
t_true('permissions table renders', strpos($htmlEn, 'Effective process user') !== false);
t_true('rendered dashboard has grid tables', substr_count($htmlEn, 'class="grid"') >= 10);
t_true('dashboard uses English LTR', strpos($htmlEn, '<html lang="en" dir="ltr">') !== false);
t_true('language switcher is removed', strpos($htmlEn, '?lang=fa') === false && strpos($htmlEn, 'class="lang"') === false);
t_true('NaaB monogram SVG renders in dashboard', strpos($htmlEn, 'class="naab-logo"') !== false);
t_true('NaaB favicon data URI renders', strpos($htmlEn, 'href="data:image/svg+xml,') !== false);
t_true('overview section is expanded by default', strpos($htmlEn, '<section class="section" id="sec-overview"') !== false);
t_true('non-overview sections are collapsed by default', strpos($htmlEn, '<section class="section is-collapsed" id="sec-php_runtime"') !== false);
t_true('toggle sections toolbar button renders', strpos($htmlEn, 'id="toggle-sections"') !== false);
t_true('NaaB Tech footer attribution present', strpos($htmlEn, 'https://naabtech.ir') !== false);
$htmlPrint = naab_render_dashboard($report, 'csrf', 'nonce123', true);
t_true('print view expands all sections without scripts', strpos($htmlPrint, 'class="section is-collapsed"') === false && strpos($htmlPrint, '<script') === false);

/* =========================================================================
 * Schema contract and canonical identities
 * ========================================================================= */
t_same('report schema is versioned', 'naab-syscheck.report/2', $report['schema']);
t_same('numeric schema version', 2, $report['schema_version']);
t_same('unique checks equal counted total', $summary['total'], $summary['unique_checks']);
t_same('unique findings equal counted warnings plus criticals', $summary['warning'] + $summary['critical'], $summary['unique_findings']);
t_same('emitted items equal counted plus referenced', $summary['emitted_total'], $summary['total'] + $summary['referenced_items']);

$ids = [];
$duplicateIds = [];
$statusById = [];
foreach (all_groups($report) as $group) {
    if (isset($group['rows'])) {
        t_fail('canonical schema has no legacy rows', $group['label']);
    }
    foreach (isset($group['items']) ? $group['items'] : [] as $item) {
        if (isset($ids[$item['id']])) {
            $duplicateIds[] = $item['id'];
        }
        $ids[$item['id']] = true;
        $statusById[$item['id']] = $item['status'];
    }
}
t_same('no duplicate diagnostic IDs', [], $duplicateIds);
$referenceErrors = [];
foreach (all_groups($report) as $group) {
    foreach (isset($group['items']) ? $group['items'] : [] as $item) {
        if (!empty($item['reference'])) {
            if (!isset($statusById[$item['reference']])) {
                $referenceErrors[] = $item['id'] . ' -> missing ' . $item['reference'];
            } elseif ($statusById[$item['reference']] !== $item['status']) {
                $referenceErrors[] = $item['id'] . ' status differs from ' . $item['reference'];
            }
        }
    }
}
t_same('referenced views reuse the primary status', [], $referenceErrors);

/* =========================================================================
 * Directive-aware INI units
 * ========================================================================= */
function ini_ctx(array $values, $displayErrors = '0')
{
    $directives = [];
    foreach ($values as $name => $value) {
        $directives[$name] = ['global' => $value, 'local' => $value];
    }
    return ['php' => ['display_errors' => $displayErrors], 'php_config' => ['directives' => $directives]];
}

$gc = naab_ini_assess(ini_ctx(['session.gc_maxlifetime' => '21600']), 'session.gc_maxlifetime');
t_true('gc_maxlifetime is seconds, not bytes', strpos($gc['display'], '21,600 seconds') !== false && strpos($gc['display'], 'KB') === false, $gc['display']);
t_true('gc_maxlifetime has a readable duration', strpos($gc['display'], '6 hours') !== false, $gc['display']);
t_same('gc_maxlifetime status uses seconds', 'good', $gc['status']);
$opMem = naab_ini_assess(ini_ctx(['opcache.memory_consumption' => '256']), 'opcache.memory_consumption');
t_same('opcache memory is formatted in MB', '256 MB', $opMem['display']);
t_same('opcache 256 MB is good', 'good', $opMem['status']);
$opInterned = naab_ini_assess(ini_ctx(['opcache.interned_strings_buffer' => '16']), 'opcache.interned_strings_buffer');
t_same('interned strings buffer is formatted in MB', '16 MB', $opInterned['display']);
$opFiles = naab_ini_assess(ini_ctx(['opcache.max_accelerated_files' => '20000']), 'opcache.max_accelerated_files');
t_same('max_accelerated_files is a count', '20,000 entries', $opFiles['display']);
t_true('max_accelerated_files is never converted to size', strpos($opFiles['display'], 'KB') === false && strpos($opFiles['display'], 'MB') === false);
t_same('opcache 20000 files is good', 'good', $opFiles['status']);
$wasted = naab_ini_assess(ini_ctx(['opcache.max_wasted_percentage' => '5']), 'opcache.max_wasted_percentage');
t_same('percentage directive is formatted as percent', '5%', $wasted['display']);
$socket = naab_ini_assess(ini_ctx(['default_socket_timeout' => '600']), 'default_socket_timeout');
t_same('long socket timeout is informational', 'info', $socket['status']);
t_true('socket timeout is formatted in seconds', strpos($socket['display'], '600 seconds') !== false, $socket['display']);
$shortTag = naab_ini_assess(ini_ctx(['short_open_tag' => '1']), 'short_open_tag');
t_same('short_open_tag is a preference, not a warning', 'info', $shortTag['status']);
$htmlOff = naab_ini_assess(ini_ctx(['html_errors' => '1'], '0'), 'html_errors');
t_same('html_errors is informational when display_errors is off', 'info', $htmlOff['status']);
$htmlOn = naab_ini_assess(ini_ctx(['html_errors' => '1'], '1'), 'html_errors');
t_same('html_errors warns only when errors are displayed', 'warning', $htmlOn['status']);
$emptyDisplay = naab_ini_assess(ini_ctx(['display_errors' => '']), 'display_errors');
t_same('empty display_errors has effective Off', 'Off', $emptyDisplay['display']);
t_same('empty display_errors is not configured but not Unknown', 'not_configured', $emptyDisplay['availability']);
t_same('effective Off display_errors is good', 'good', $emptyDisplay['status']);
t_same('explicitly configured flag is preserved', naab_t('ui.no'), $emptyDisplay['details'][1]['value']);
$secureHttp = naab_ini_assess(ini_ctx(['session.cookie_secure' => '0']), 'session.cookie_secure');
t_same('cookie_secure is informational on plain HTTP', 'info', $secureHttp['status']);
$unitMap = ['memory_limit' => 'bytes', 'post_max_size' => 'bytes', 'session.gc_maxlifetime' => 'seconds', 'opcache.memory_consumption' => 'megabytes', 'opcache.max_accelerated_files' => 'count'];
$specs = naab_ini_specs();
foreach ($unitMap as $directive => $unit) {
    t_same('unit registry: ' . $directive, $unit, isset($specs[$directive]['unit']) ? $specs[$directive]['unit'] : null);
}

/* =========================================================================
 * Extensions: aliases, version provenance and canonical counting
 * ========================================================================= */
t_same('ionCube aliases share one identity', naab_extension_identity('ionCube Loader'), naab_extension_identity('the ionCube PHP Loader'));
t_same('ionCube identity is stable', 'ioncube loader', naab_extension_identity('the ionCube PHP Loader'));
$extMeta = find_item($report, 'ext.openssl_version');
t_true('linked library versions are labelled', $extMeta === null || $extMeta['version_kind'] === 'linked_library');
$zendTotal = find_item($report, 'ext.loaded_zend');
t_true('extension counters are consistent', $zendTotal !== null && (int) $zendTotal['value'] <= (int) find_item($report, 'ext.total')['value']);

/* Synthetic extension normalization regression */
t_same(
    'duplicate ionCube naming variants normalize identically',
    naab_extension_identity('ionCube Loader'),
    naab_extension_identity('the ionCube PHP Loader')
);

/* =========================================================================
 * Software parsing and lifecycle
 * ========================================================================= */
$maria = naab_parse_software_output('mysql', 'mysql  Ver 15.1 Distrib 10.6.22-MariaDB, for Linux (x86_64)\n');
t_same('MariaDB distribution version is parsed', '10.6.22', $maria['version']);
t_same('MariaDB product is identified', 'MariaDB', $maria['product']);
t_same('client protocol version is separate', '15.1', $maria['utility_version']);
t_same('distribution version kind', 'client_distribution', $maria['version_kind']);
$mysqlOnly = naab_parse_software_output('mysql', 'mysql  Ver 15.1 for Linux on x86_64\n');
t_true('bare client protocol is not asserted as server version', $mysqlOnly['version'] !== '15.1');
t_same('bare client protocol is kept separate', '15.1', $mysqlOnly['utility_version']);
$systemd = naab_parse_software_output('systemctl', "systemd 252 (252-46.el9_6.8)\n+PAM +AUDIT\n");
t_same('systemd version is parsed from the systemd banner', '252', $systemd['version']);
$phpLife = naab_lifecycle_assess('php', '8.3.36', '2026-12-01');
t_same('PHP 8.3 is security-only', 'security', $phpLife['stage']);
t_same('PHP 8.3 EOL date', '2027-12-31', $phpLife['eol']);
$pyLife = naab_lifecycle_assess('python', '3.9.25', '2026-12-01');
t_same('Python 3.9 is upstream EOL', 'eol', $pyLife['stage']);
t_same('Python lifecycle source', 'https://devguide.python.org/versions/', $pyLife['source']);
$nodeLife = naab_lifecycle_assess('node', '16.20.2', '2026-12-01');
t_same('Node.js 16 is upstream EOL', 'eol', $nodeLife['stage']);
t_same('Node lifecycle source', 'https://nodejs.org/en/about/previous-releases', $nodeLife['source']);
t_same('unknown lifecycle branch stays unknown', 'unknown', naab_lifecycle_assess('python', '9.9.9', '2026-12-01')['stage']);
t_same('PHP 8.2 is outside full support', 'security', naab_lifecycle_assess('php', '8.2.29', '2026-12-01')['stage']);

/* Software section semantics from synthetic probe records */
function software_section(array $items, $probesEnabled = true)
{
    $section = naab_build_software(['software' => [
        'items' => $items,
        'probes_enabled' => $probesEnabled,
        'probe_available' => true,
        'probe_reason' => 'available',
    ]]);
    return ['sections' => [$section]];
}
$apacheCtx = ['binary' => null, 'version' => '2.4.62', 'version_source' => 'request_metadata', 'product' => 'Apache HTTP Server', 'utility_version' => null, 'version_kind' => 'server_banner', 'probe' => ['ran' => false, 'reason' => 'request_metadata', 'exit' => null, 'timed_out' => false, 'banner' => null], 'metadata_only' => true, 'request_metadata' => 'Apache/2.4.62 (AlmaLinux)'];
$apacheSec = software_section(['apache' => $apacheCtx]);
$apacheItem = find_item($apacheSec, 'sw.apache');
t_true('server metadata provenance stays visible', $apacheItem !== null && strpos($apacheItem['cells'][1], 'Request metadata') !== false);
t_same('metadata-only version is informational, not Good', 'info', $apacheItem['status']);
t_same('metadata version is retained', '2.4.62', $apacheItem['value']);

$npmCtx = ['binary' => '/usr/bin/npm', 'version' => null, 'version_source' => null, 'product' => null, 'utility_version' => null, 'version_kind' => null, 'probe' => ['ran' => true, 'reason' => 'timeout', 'exit' => null, 'timed_out' => true, 'banner' => null], 'metadata_only' => false, 'request_metadata' => null];
$npmItem = find_item(software_section(['npm' => $npmCtx]), 'sw.npm');
t_same('timeout is not reported as absent', 'detected', $npmItem['availability']);
t_same('timeout remains informational', 'info', $npmItem['status']);
t_true('timeout reason and executable are preserved', $npmItem['details'][0]['value'] === naab_t('sw.reason.timeout') && strpos($npmItem['cells'][1], 'path hidden') !== false);

$cronCtx = ['binary' => '/usr/bin/crontab', 'version' => null, 'version_source' => null, 'product' => null, 'utility_version' => null, 'version_kind' => null, 'probe' => ['ran' => true, 'reason' => 'exit_code', 'exit' => 1, 'timed_out' => false, 'banner' => null], 'metadata_only' => false, 'request_metadata' => null];
$cronItem = find_item(software_section(['crontab' => $cronCtx]), 'sw.crontab');
t_same('non-zero probe is Detected, version unavailable', 'detected', $cronItem['availability']);
t_true('exit code is preserved', $cronItem['details'][1]['label'] === 'sw.exit_code' && $cronItem['details'][1]['value'] === '1');

$node16Ctx = ['binary' => '/usr/bin/node', 'version' => '16.20.2', 'version_source' => 'command', 'product' => 'Node.js', 'utility_version' => null, 'version_kind' => 'utility_version', 'probe' => ['ran' => true, 'reason' => 'ok', 'exit' => 0, 'timed_out' => false, 'banner' => 'v16.20.2'], 'metadata_only' => false, 'request_metadata' => null];
$nodeItem = find_item(software_section(['node' => $node16Ctx]), 'sw.node');
t_same('EOL Node is a warning', 'warning', $nodeItem['status']);
t_true('EOL is named in the state', strpos($nodeItem['cells'][3], 'ended') !== false);
t_true('EOL date and source are in details', strpos(json_encode($nodeItem['details']), '2023-09-11') !== false && strpos(json_encode($nodeItem['details']), 'nodejs.org') !== false);

$php83Ctx = ['binary' => '/usr/bin/php', 'version' => '8.3.36', 'version_source' => 'command', 'product' => null, 'utility_version' => null, 'version_kind' => 'utility_version', 'probe' => ['ran' => true, 'reason' => 'ok', 'exit' => 0, 'timed_out' => false, 'banner' => 'PHP 8.3.36'], 'metadata_only' => false, 'request_metadata' => null];
$phpItem = find_item(software_section(['php_cli' => $php83Ctx]), 'sw.php_cli');
t_same('PHP 8.3 is security-only, not Good', 'info', $phpItem['status']);
t_true('PHP security-only state is visible', strpos($phpItem['cells'][3], 'security') !== false);

$missingItem = find_item(software_section(['ruby' => ['binary' => null, 'version' => null, 'version_source' => null, 'product' => null, 'utility_version' => null, 'version_kind' => null, 'probe' => ['ran' => false, 'reason' => 'not_found', 'exit' => null, 'timed_out' => false, 'banner' => null], 'metadata_only' => false, 'request_metadata' => null]]), 'sw.ruby');
t_same('known absence is Not detected, not Unknown health', 'not_detected', $missingItem['availability']);
t_same('known absence is informational', 'info', $missingItem['status']);

/* Time provider semantics */
function time_section($ntp)
{
    $ntp = array_merge([
        'timesyncd_conf' => false, 'chrony_conf' => false, 'chrony_binary' => null,
        'chrony_tracking' => null, 'chrony_synced' => null, 'ntp_conf' => false,
        'synchronized' => null, 'marker_synced' => null, 'provider' => null,
        'synced' => null, 'reason' => 'no_provider_evidence', 'clocksource' => null,
    ], $ntp);
    $section = naab_build_datetime(['datetime' => [
        'php_time' => '2026-11-29 10:00:00', 'utc' => '2026-11-29 10:00:00',
        'offset' => '+00:00', 'dst' => false, 'php_timezone' => 'UTC', 'os_timezone' => 'UTC',
        'ntp' => $ntp,
    ]]);
    return ['sections' => [$section]];
}
$chronyItem = find_item(time_section(['chrony_binary' => '/usr/bin/chronyc', 'chrony_conf' => true, 'chrony_tracking' => 'Leap status : Normal', 'chrony_synced' => true, 'provider' => 'chrony', 'synced' => true, 'reason' => 'chrony_tracking_synced']), 'time.synchronized');
t_same('chrony supplies synchronized state', naab_t('ui.yes'), $chronyItem['value']);
t_true('chrony is named as provider', strpos(json_encode($chronyItem['details']), 'chrony') !== false);
$unknownTime = find_item(time_section([]), 'time.synchronized');
t_same('no provider evidence stays Unknown', 'unknown', $unknownTime['status']);
t_same('missing systemd marker is not unsynchronized', naab_t('ui.unknown'), $unknownTime['value']);

/* Other unit categories supported by the same registry */
t_same('byte unit is explicit', '1024 (1 KB)', naab_ini_format_value('example_bytes', '1024', 'bytes'));
t_same('percent unit is distinct', '75%', naab_ini_format_value('example_pct', '75', 'percent'));
t_same('enum unit is preserved', 'Strict', naab_ini_format_value('example_enum', 'Strict', 'enum'));
t_same('string unit is preserved', 'UTC', naab_ini_format_value('example_string', 'UTC', 'string'));
t_same('kilobyte unit is distinct', '512 KB', naab_ini_format_value('example_kb', '512', 'kilobytes'));
t_same('millisecond unit is distinct', '1,500 ms', naab_ini_format_value('example_ms', '1500', 'milliseconds'));
t_same('minute unit is distinct', '30 minutes', naab_ini_format_value('example_min', '30', 'minutes'));
t_true('bitmask unit is human readable', strpos(naab_ini_format_value('error_reporting', (string) E_ALL, 'bitmask'), 'E_ALL') !== false);
$pathIni = naab_ini_assess(ini_ctx(['session.save_path' => '/var/lib/php/sessions']), 'session.save_path');
t_same('path directive value is masked', naab_t('ui.hidden_path'), $pathIni['display']);
t_same('path directive raw value is masked', naab_t('ui.hidden_path'), $pathIni['raw']);
t_same('path directive availability is available', 'available', $pathIni['availability']);
$override = naab_ini_assess(['php' => ['display_errors' => '0'], 'php_config' => ['directives' => ['display_errors' => ['global' => '0', 'local' => '1']]]], 'display_errors');
t_same('runtime override is reported', naab_t('ui.yes'), $override['details'][2]['value']);

/* Chrony parsing */
t_same('chrony tracking confirms synchronization', true, naab_parse_chrony_tracking("Reference ID : 1A2B3C4D (time.example)\nLeap status : Normal\n"));
t_same('chrony tracking reports lack of synchronization', false, naab_parse_chrony_tracking("Leap status : Not synchronised\n"));
t_same('chrony without leap status stays unknown', null, naab_parse_chrony_tracking("Reference ID : 00000000\n"));

/* Absence must not be reported as Unknown health */
$notDetected = null;
foreach (find_section($report, 'software')['groups'] as $group) {
    foreach ($group['items'] as $item) {
        if ($item['availability'] === 'not_detected') {
            $notDetected = $item;
            break 2;
        }
    }
}
t_true('known software absence is informational', $notDetected === null || $notDetected['status'] === 'info');
$notInstalled = null;
foreach (find_section($report, 'database')['groups'][0]['items'] as $item) {
    if (isset($item['availability']) && $item['availability'] === 'not_installed') {
        $notInstalled = $item;
        break;
    }
}
t_true('known driver absence is not Unknown health', $notInstalled === null || $notInstalled['status'] === 'info');

/* Security context and time provider */
$processLabel = find_item($report, 'sec.process_label');
t_true('process label is never presented as SELinux', $processLabel === null || strpos(strtolower((string) $processLabel['desc']), 'selinux') === false || $processLabel['desc'] === 'desc.process_label_unclassified');
$sync = find_item($report, 'time.synchronized');
t_true('time sync names its provider', $sync === null || $sync['source'] !== '/run/systemd/timesync/synchronized' || $sync['value'] === naab_t('ui.unknown'));

/* Localization completeness for newly added keys */
$newKeys = [
    'ini.group.limits', 'ini.type.size', 'sw.state_version', 'perm.effective_access',
    'storage.mount_point', 'net.request_host', 'hw.host_cores', 'desc.int_size',
    'desc.cpu_time_cumulative', 'desc.hsts_not_observable', 'env.none_container',
    'settings.sensitive_paths_warning', 'rec.perm_writable_risk',
    'sec.apparmor_enabled', 'sec.apparmor_disabled', 'sec.apparmor_present', 'group.ext_empty',
    'sw.litespeed', 'sw.reason.spawn_failed', 'sw.reason.available', 'sw.reason.probe_budget_exhausted',
    'ui.collector_failed', 'desc.collector_failed', 'ui.collector_errors',
    'settings.err_password_changed_relogin',
    'details.capacity', 'details.used', 'details.total', 'details.exists',
    'details.truncated', 'details.cgroup_current_scope', 'details.cgroup_limit_scope',
    'desc.truncated_list',
];
$dict = naab_dictionary();
foreach ($newKeys as $key) {
    t_true('translation present: ' . $key, isset($dict[$key]) && is_string($dict[$key]) && trim($dict[$key]) !== '');
}

/* Security & accuracy regression tests added in review */
list($validIps, $invalidIps) = naab_parse_ip_list("10.0.0.0/abc\n10.0.0.0/\n10.0.0.0/33\n2001:db8::/32\n192.168.1.10");
t_same('valid IPs/CIDRs accepted', ['2001:db8::/32', '192.168.1.10'], $validIps);
t_same('malformed CIDRs rejected', ['10.0.0.0/abc', '10.0.0.0/', '10.0.0.0/33'], $invalidIps);
t_same('malformed CIDR never matches', false, naab_ip_in_cidr('1.2.3.4', '10.0.0.0/abc'));

$origServer = $_SERVER;
$origProxies = $GLOBALS['NAAB_CONFIG']['trusted_proxies'];
$GLOBALS['NAAB_CONFIG']['trusted_proxies'] = ['10.0.0.1', '10.0.0.2'];
$_SERVER['REMOTE_ADDR'] = '10.0.0.2';
$_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.5, 10.0.0.1';
t_same('multi-hop trusted proxy resolves real client IP', '203.0.113.5', naab_client_ip());
$_SERVER['HTTP_X_FORWARDED_PROTO'] = 'https';
$httpsCtx = naab_https_context();
t_same('trusted proxy HTTPS detected', true, $httpsCtx['https']);
$netProxy = naab_collect_network();
t_same('scheme matches trusted proxy HTTPS', 'https', $netProxy['scheme']);
$GLOBALS['NAAB_CONFIG']['trusted_proxies'] = $origProxies;
$_SERVER = $origServer;

$pathConfigSec = naab_build_php_config(['php' => ['display_errors' => '0'], 'php_config' => ['directives' => [
    'session.save_path' => ['global' => '/var/lib/php/sessions', 'local' => '/var/lib/php/sessions'],
    'include_path' => ['global' => '.:/usr/share/php', 'local' => '.:/var/www/lib'],
]]]);
$sessIniItem = find_item(['sections' => [$pathConfigSec]], 'ini.session.save_path');
$incIniItem = find_item(['sections' => [$pathConfigSec]], 'ini.include_path');
t_same('identical masked path INI is not marked overridden', false, $sessIniItem['overridden']);
t_same('differing masked path INI is marked overridden', true, $incIniItem['overridden']);

$nullCtx = [
    'os' => null, 'hardware' => null, 'memory' => null, 'storage' => null,
    'network' => null, 'web' => null, 'php' => null, 'extensions' => null,
    'php_config' => null, 'database' => null, 'software' => null, 'cache' => null,
    'security' => null, 'permissions' => null, 'datetime' => null, 'advanced' => null,
    'errors' => [['collector' => 'hardware', 'error' => 'collector_failed']],
];
$nullSections = [
    naab_build_overview($nullCtx), naab_build_hardware($nullCtx), naab_build_os($nullCtx),
    naab_build_memory($nullCtx), naab_build_storage($nullCtx), naab_build_network($nullCtx),
    naab_build_web($nullCtx), naab_build_php_runtime($nullCtx), naab_build_extensions($nullCtx),
    naab_build_php_config($nullCtx),
    naab_build_software($nullCtx), naab_build_database($nullCtx), naab_build_cache($nullCtx),
    naab_build_security($nullCtx), naab_build_permissions($nullCtx), naab_build_datetime($nullCtx),
    naab_build_advanced($nullCtx),
];
t_same('all 17 builders tolerate null collector context', 17, count($nullSections));
$nullConfigItem = find_item(['sections' => [$nullSections[9]]], 'ini.memory_limit');
$nullOverrideDetail = null;
if ($nullConfigItem !== null) {
    foreach ($nullConfigItem['details'] as $detail) {
        if ($detail['label'] === 'ini.runtime_override') {
            $nullOverrideDetail = $detail['value'];
        }
    }
}
t_true('null php_config context still builds from ini_get with unknown master', $nullConfigItem !== null && $nullOverrideDetail === naab_t('ui.unknown'));
t_same('php_timezone matches date_default_timezone_get()', @date_default_timezone_get(), naab_collect_datetime()['php_timezone']);

/* Second-pass accuracy regressions: DMI commas, unlimited bytes, OPcache states, interfaces */
t_same('DMI vendor with comma preserved', 'VMware, Inc.', naab_safe_text('VMware, Inc.', 160));
t_same('unlimited memory_limit byte unit formatted', naab_t('ui.unlimited') . ' (-1)', naab_ini_format_value('memory_limit', '-1', 'bytes'));

$opDisabledSec = naab_build_cache(['cache' => [
    'opcache' => ['enabled' => false, 'restricted' => false],
    'apcu' => ['enabled' => false, 'version' => null],
    'realpath' => ['enabled' => false],
]]);
$opDisabledItem = find_item(['sections' => [$opDisabledSec]], 'cache.opcache_enabled');
t_same('disabled OPcache is warning without false restricted row', 'warning', $opDisabledItem['status']);
t_same('disabled OPcache has no restricted note', null, find_item(['sections' => [$opDisabledSec]], 'cache.opcache_note'));

$opRestrictedSec = naab_build_cache(['cache' => [
    'opcache' => ['enabled' => true, 'restricted' => true],
    'apcu' => ['enabled' => false, 'version' => null],
    'realpath' => ['enabled' => false],
]]);
$opRestrictedItem = find_item(['sections' => [$opRestrictedSec]], 'cache.opcache_enabled');
t_same('restricted OPcache stays On (info)', 'info', $opRestrictedItem['status']);
t_true('restricted OPcache has restricted note', find_item(['sections' => [$opRestrictedSec]], 'cache.opcache_note') !== null);

if (function_exists('net_get_interfaces') && @net_get_interfaces()) {
    $netData = naab_collect_network();
    t_true('net_get_interfaces entries are retained', count($netData['interfaces']) > 0);
}

/* Third-pass audit regressions */
t_same('IPv6 canonical equivalence matches', true, naab_ip_in_cidr('2001:db8::1', '2001:DB8:0:0::1'));
t_same('IPv6 loopback compressed vs expanded matches', true, naab_ip_in_cidr('::1', '0:0:0:0:0:0:0:1'));
t_same('IPv6 distinct addresses do not match', false, naab_ip_in_cidr('2001:db8::1', '2001:db8::2'));

$php82Dec = naab_php_version_assessment('8.2.29', '2026-12-06');
t_same('PHP 8.2 within 6 months of EOL is warning', 'warning', $php82Dec['status']);
t_same('PHP 8.2 within 6 months of EOL uses php_eol_soon', 'php_eol_soon', $php82Dec['note']);
$phpStale = naab_php_version_assessment('8.3.36', '2029-01-01');
t_same('stale PHP lifecycle is unknown', 'unknown', $phpStale['status']);
t_same('stale PHP lifecycle sets lifecycle.stale note', 'lifecycle.stale', $phpStale['note']);

$samesiteOverride = naab_ini_assess(
    ['php' => ['display_errors' => '0'], 'php_config' => ['directives' => ['session.cookie_samesite' => ['global' => '', 'local' => 'Lax']]]],
    'session.cookie_samesite'
);
t_same('empty global to Lax local is marked overridden', true, $samesiteOverride['overridden']);
$boolSame = naab_ini_assess(
    ['php' => ['display_errors' => '0'], 'php_config' => ['directives' => ['display_errors' => ['global' => '', 'local' => '0']]]],
    'display_errors'
);
t_same('empty global vs 0 local boolean is not falsely overridden', false, $boolSame['overridden']);
$samesiteEmptyLocal = naab_ini_assess(
    ['php' => ['display_errors' => '0'], 'php_config' => ['directives' => ['session.cookie_samesite' => ['global' => 'Strict', 'local' => '']]]],
    'session.cookie_samesite'
);
t_same('empty local samesite preserves non-empty master display', 'Strict', $samesiteEmptyLocal['master_display']);

$zeroSwapSec = naab_build_memory(['memory' => [
    'total' => 1048576, 'free' => 524288, 'available' => 524288, 'buffers' => 0, 'cached' => 0,
    'used' => 524288, 'usage_percent' => 50.0, 'swap_total' => 0, 'swap_free' => 0, 'swap_used' => 0,
    'host_visible' => true, 'cgroup_limit' => null, 'cgroup_current' => null, 'cgroup_source' => null,
    'php_usage' => 1024, 'php_peak' => 2048, 'php_limit' => 134217728, 'php_limit_raw' => '128M',
]]);
$zeroSwapUsage = find_item(['sections' => [$zeroSwapSec]], 'mem.swap_usage');
t_same('zero swap usage is not applicable, not a fabricated 0%', naab_t('ui.not_available'), $zeroSwapUsage['value']);
t_same('zero swap usage is INFO/not_available, not UNKNOWN-counted', 'info', $zeroSwapUsage['status']);
t_same('zero swap usage availability is not_available', 'not_available', $zeroSwapUsage['availability']);

t_same('naab_label supports fallback for unknown keys', 'CustomRuntime', naab_label('env.custom_missing_key', 'CustomRuntime'));
t_same('print view does not nest <main> tags', 1, substr_count($htmlPrint, '<main'));
$errHtml = naab_render_error_page('ui.access_denied', 'ui.csrf_error', 'nonce123', 403);
t_same('error page renders footer brand once', 1, substr_count($errHtml, 'class="auth-foot"'));

/* Fourth-pass audit regressions */
t_same('error_reporting runtime matches error_reporting() (no @ suppression)', error_reporting(), naab_error_reporting_runtime());
t_same('error_reporting -1 renders as E_ALL', 'E_ALL', naab_error_reporting_text(-1));
t_same('error_reporting null stays null', null, naab_error_reporting_text(null));
t_same('PHP 8.6 lifecycle is active in Dec 2026', 'good', naab_php_version_assessment('8.6.0', '2026-12-01')['status']);
t_same('Python 3.15 lifecycle is known', 'active', naab_lifecycle_assess('python', '3.15.0', '2026-12-01')['stage']);
t_same('Node 25 lifecycle is EOL in Dec 2026', 'eol', naab_lifecycle_assess('node', '25.9.0', '2026-12-01')['stage']);
t_same('Node 26 lifecycle is active in Dec 2026', 'active', naab_lifecycle_assess('node', '26.0.0', '2026-12-01')['stage']);

$deStderr = naab_ini_assess(['php_config' => ['directives' => ['display_errors' => ['global' => 'stderr', 'local' => 'stderr', 'access' => 7]]]], 'display_errors');
t_same('display_errors=stderr is shown as stderr, not Off', 'stderr', $deStderr['display']);
t_same('display_errors=stderr is informational', 'info', $deStderr['status']);
$deStdout = naab_ini_assess(['php_config' => ['directives' => ['display_errors' => ['global' => 'stdout', 'local' => 'stdout', 'access' => 7]]]], 'display_errors');
t_same('display_errors=stdout is shown as stdout, not Off', 'stdout', $deStdout['display']);
t_same('display_errors=stdout is critical like On', 'critical', $deStdout['status']);
$postZero = naab_ini_assess(['php_config' => ['directives' => ['post_max_size' => ['global' => '0', 'local' => '0', 'access' => 7]]]], 'post_max_size');
t_same('post_max_size=0 is informational (unlimited)', 'info', $postZero['status']);
t_same('post_max_size=0 displays as unlimited', naab_t('ui.unlimited') . ' (0)', $postZero['display']);
t_same('INI byte values compare semantically (128M == 134217728)', true, naab_ini_values_equal('128M', '134217728', 'bytes', 'bytes_min'));
t_same('IPv4-mapped IPv6 matches plain IPv4', true, naab_ip_in_cidr('::ffff:203.0.113.7', '203.0.113.7'));
t_same('plain IPv4 matches mapped CIDR /120', true, naab_ip_in_cidr('203.0.113.7', '::ffff:203.0.113.0/120'));
t_same('mapped IPv6 matches IPv4 CIDR', true, naab_ip_in_cidr('::ffff:203.0.113.7', '203.0.113.0/24'));
t_same('session cookie path scopes to the script directory', '/tools/', (function () {
    $saved = isset($_SERVER['SCRIPT_NAME']) ? $_SERVER['SCRIPT_NAME'] : null;
    $_SERVER['SCRIPT_NAME'] = '/tools/naab-syscheck.php';
    $path = naab_session_cookie_path();
    if ($saved === null) { unset($_SERVER['SCRIPT_NAME']); } else { $_SERVER['SCRIPT_NAME'] = $saved; }
    return $path;
})());
t_same('session cookie path falls back to root for unsafe script names', '/', (function () {
    $saved = isset($_SERVER['SCRIPT_NAME']) ? $_SERVER['SCRIPT_NAME'] : null;
    $_SERVER['SCRIPT_NAME'] = '/foo bar/x.php';
    $path = naab_session_cookie_path();
    if ($saved === null) { unset($_SERVER['SCRIPT_NAME']); } else { $_SERVER['SCRIPT_NAME'] = $saved; }
    return $path;
})());
t_same('throttle key collapses IPv6 to /64', '20010db800010002/64', naab_throttle_ip_key('2001:db8:1:2::1'));
t_same('throttle key unmaps IPv4-mapped IPv6', '203.0.113.7', naab_throttle_ip_key('::ffff:203.0.113.7'));
t_same('throttle key expands compressed IPv6 zeros', '20010db800000000/64', naab_throttle_ip_key('2001:db8::1'));
t_same('throttle key is case-insensitive for IPv6', '20010db800000000/64', naab_throttle_ip_key('2001:DB8::1'));

$savedRemote = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : null;
$savedXff = isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? $_SERVER['HTTP_X_FORWARDED_FOR'] : null;
$_SERVER['REMOTE_ADDR'] = '10.0.0.1';
$_SERVER['HTTP_X_FORWARDED_FOR'] = 'unknown, 10.0.0.1';
t_same('invalid XFF hop yields unknown client, not the proxy', '', naab_client_ip_from_list(['10.0.0.0/24']));
$_SERVER['HTTP_X_FORWARDED_FOR'] = '203.0.113.9, 10.0.0.1';
t_same('well-formed XFF resolves the client', '203.0.113.9', naab_client_ip_from_list(['10.0.0.0/24']));
if ($savedRemote === null) { unset($_SERVER['REMOTE_ADDR']); } else { $_SERVER['REMOTE_ADDR'] = $savedRemote; }
if ($savedXff === null) { unset($_SERVER['HTTP_X_FORWARDED_FOR']); } else { $_SERVER['HTTP_X_FORWARDED_FOR'] = $savedXff; }

$apacheTimeoutSec = software_section(['apache' => ['binary' => '/usr/sbin/httpd', 'version' => '2.4.62', 'version_source' => 'request_metadata', 'product' => 'Apache HTTP Server', 'utility_version' => null, 'version_kind' => 'server_banner', 'probe' => ['ran' => true, 'reason' => 'timeout', 'exit' => null, 'timed_out' => true, 'banner' => null], 'metadata_only' => true, 'request_metadata' => 'Apache/2.4.62']]);
t_same('metadata version after failed probe is not Good', 'info', find_item($apacheTimeoutSec, 'sw.apache')['status']);
$pyUnknownSec = software_section(['python3' => ['binary' => '/usr/bin/python3', 'version' => '3.99.0', 'version_source' => 'command', 'product' => null, 'utility_version' => null, 'version_kind' => null, 'probe' => ['ran' => true, 'reason' => 'ok', 'exit' => 0, 'timed_out' => false, 'banner' => 'Python 3.99.0'], 'metadata_only' => false, 'request_metadata' => null]]);
t_same('lifecycle-unknown software version is not Good', 'info', find_item($pyUnknownSec, 'sw.python3')['status']);

$opAbsentSec = naab_build_cache(['cache' => [
    'opcache' => ['enabled' => true, 'restricted' => true],
    'opcache_loaded' => false,
    'apcu' => ['enabled' => false, 'available' => false, 'version' => null],
    'realpath' => ['enabled' => false],
]]);
t_same('OPcache absent extension is informational even if ini says on', 'info', find_item(['sections' => [$opAbsentSec]], 'cache.opcache_available')['status']);
t_same('APCu absent extension is not reported as Off', 'not_available', find_item(['sections' => [$opAbsentSec]], 'cache.apcu_enabled')['availability']);

$permSec = naab_build_permissions(['permissions' => [
    'process_user' => 'www-data', 'process_user_source' => 'posix',
    'paths' => ['upload_tmp' => ['available' => true, 'risk' => false, 'readable' => true, 'writable' => false, 'executable' => true, 'effective_access' => 'read', 'type' => 'dir', 'path' => '/tmp/up', 'owner' => 'www-data', 'group' => 'www-data', 'mode' => '0755', 'mount' => ['mount' => null], 'upload_configured' => true]],
]]);
t_same('read-only upload_tmp is a warning, not Good', 'warning', find_item(['sections' => [$permSec]], 'perm.upload_tmp')['status']);

$chronySec = naab_build_datetime(['datetime' => [
    'php_time' => '2026-12-01 00:00:00', 'utc' => '2026-12-01 00:00:00', 'offset' => '+00:00', 'dst' => false,
    'php_timezone' => 'UTC', 'os_timezone' => null,
    'ntp' => ['synced' => null, 'provider' => 'chrony', 'reason' => 'chrony_tracking_unreadable', 'chrony_tracking' => 'Reference ID : 00000000', 'chrony_synced' => null, 'chrony_binary' => '/usr/bin/chronyc', 'chrony_conf' => true, 'chrony_query_failed' => false, 'timesyncd_conf' => false, 'marker_synced' => null, 'ntp_conf' => false, 'clocksource' => null],
]]);
t_same('unparseable chrony tracking is Unknown, not not-synchronized', 'unknown', find_item(['sections' => [$chronySec]], 'time.chrony')['status']);

if (function_exists('net_get_interfaces') && @net_get_interfaces()) {
    $mtuOk = true;
    foreach (naab_collect_network()['interfaces'] as $iface) {
        if ($iface['mtu'] !== null && $iface['mtu'] >= 2147483648) {
            $mtuOk = false;
        }
    }
    t_true('no interface MTU sentinel values are displayed', $mtuOk);
}
if (DIRECTORY_SEPARATOR === '\\') {
    t_same('Windows file mode is unknown, not fabricated 0666', null, naab_file_mode(__FILE__));
    t_same('Windows owner/group are unknown, not fabricated UID 0', [null, null], naab_file_owner_group(__FILE__));
}
/* Helper accuracy regressions (sizes, bools, durations, trust-all, summarizer) */
t_same('parse_bytes canonical values', 134217728, naab_parse_bytes('128M'));
t_same('parse_bytes overflow is refused, not wrapped', null, naab_parse_bytes('999999P'));
t_same('parse_bytes negative other than -1 is refused', null, naab_parse_bytes('-2M'));
t_same('parse_bytes -1 stays unlimited sentinel', -1, naab_parse_bytes('-1'));
t_same('ini_bool numeric level is on', true, naab_ini_bool('5'));
t_same('ini_bool zero is off', false, naab_ini_bool('0'));
t_true('duration keeps minutes beside days', strpos((string) naab_fmt_duration(90061), '1 ' . naab_t('unit.minute')) !== false, (string) naab_fmt_duration(90061));
t_true('trust-all /00 spelling rejected', naab_is_trust_all_cidr('0.0.0.0/00'));
t_true('trust-all ::/0 rejected', naab_is_trust_all_cidr('::/0'));
t_true('trust-all mapped /96 rejected', naab_is_trust_all_cidr('::ffff:0.0.0.0/96'));
t_same('ordinary proxy range kept', false, naab_is_trust_all_cidr('10.0.0.0/8'));
t_same('sanitize drops only trust-all ranges', ['10.0.0.1'], naab_sanitize_trusted_proxies(['0.0.0.0/0', '10.0.0.1']));
$savedRemote2 = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : null;
$savedXff2 = isset($_SERVER['HTTP_X_FORWARDED_FOR']) ? $_SERVER['HTTP_X_FORWARDED_FOR'] : null;
$_SERVER['REMOTE_ADDR'] = '192.0.2.10';
$_SERVER['HTTP_X_FORWARDED_FOR'] = '198.51.100.7';
t_same('trust-all proxy never consumes XFF', '192.0.2.10', naab_client_ip_from_list(['0.0.0.0/0']));
if ($savedRemote2 === null) { unset($_SERVER['REMOTE_ADDR']); } else { $_SERVER['REMOTE_ADDR'] = $savedRemote2; }
if ($savedXff2 === null) { unset($_SERVER['HTTP_X_FORWARDED_FOR']); } else { $_SERVER['HTTP_X_FORWARDED_FOR'] = $savedXff2; }
$dupSummary = naab_summarize_sections([['groups' => [['items' => [
    ['id' => 'dup.id', 'status' => 'warning', 'counted' => true],
    ['id' => 'dup.id', 'status' => 'warning', 'counted' => true],
    ['id' => 'other.id', 'status' => 'good', 'counted' => true],
]]]]]);
t_same('summarizer counts a duplicate ID once (total)', 2, $dupSummary['total']);
t_same('summarizer counts a duplicate ID once (warning)', 1, $dupSummary['warning']);
t_same('summarizer unique_checks matches deduped total', 2, $dupSummary['unique_checks']);
t_same('summarizer unique_findings dedupes', 1, $dupSummary['unique_findings']);
t_true('puzzle icon is a real glyph, not the fallback', naab_icon('puzzle') !== naab_icon('definitely_missing_icon_xyz'));

/* Built artifact must be exactly the src/ concatenation (no stale build) */
$srcManifest = ['00_header.php', '01_config.php', '02_core.php', '02_storage.php', '03_collectors_system.php', '03_i18n.php', '03_lifecycle.php', '04_collectors_php.php', '05_report_core.php', '06_report_php.php', '06b_css.php', '07_render.php', '08_js.php'];
$expectedBuilt = "<?php\n";
$srcOk = true;
foreach ($srcManifest as $partName) {
    $chunk = @file_get_contents(__DIR__ . '/../src/' . $partName);
    if ($chunk === false) {
        $srcOk = false;
        break;
    }
    $stripped = preg_replace('/^\s*<\?php\s*/', '', $chunk, 1);
    $stripped = str_replace("\r\n", "\n", $stripped);
    $stripped = str_replace("\r", "\n", $stripped);
    $expectedBuilt .= rtrim($stripped) . "\n\n";
}
t_true('src/ parts are readable for the sync check', $srcOk);
if ($srcOk) {
    t_same('built file matches src/ concatenation (run php build.php)', hash('sha256', $expectedBuilt), hash('sha256', file_get_contents(__DIR__ . '/../naab-syscheck.php')));
}

$readmeText = @file_get_contents(__DIR__ . '/../README.md');
$builtFile = __DIR__ . '/../naab-syscheck.php';
t_true('README version badge matches the version constant', is_string($readmeText) && strpos($readmeText, 'version-' . NAAB_SYSCHECK_VERSION . '-') !== false);
t_true('README Version line matches the version constant', is_string($readmeText) && strpos($readmeText, 'Version: **' . NAAB_SYSCHECK_VERSION . '**') !== false);
t_true('README example app_version matches the version constant', is_string($readmeText) && strpos($readmeText, '"app_version": "' . NAAB_SYSCHECK_VERSION . '"') !== false);
$headerSrc = @file_get_contents(__DIR__ . '/../src/00_header.php');
t_true('file header version matches the version constant', is_string($headerSrc) && strpos($headerSrc, 'v' . NAAB_SYSCHECK_VERSION) !== false);
if (!is_string($readmeText) || !preg_match('/Release size: \*\*([\d,]+) bytes\*\*/', $readmeText, $mSize) || !preg_match('/SHA-256: \*\*`([0-9a-f]{64})`\*\*/', $readmeText, $mSha)) {
    t_fail('README release size/SHA-256 pin is present and well-formed');
} else {
    t_same('README release size matches the built file', (int) str_replace(',', '', $mSize[1]), filesize($builtFile));
    t_same('README SHA-256 matches the built file', $mSha[1], hash('sha256', file_get_contents($builtFile)));
}

/* --- Review-fix regressions (effective cgroup limits, header values,
       resource thresholds, strict config, chrony leap states) --- */
t_same('chrony insert-second is synchronized', true, naab_parse_chrony_tracking("Leap status : Insert second\n"));
t_same('chrony delete-second is synchronized', true, naab_parse_chrony_tracking("Leap status : Delete second\n"));
t_same('HSTS max-age=0 warns', 'warning', naab_header_status('strict-transport-security', 'max-age=0'));
t_same('X-Frame-Options ALLOWALL warns', 'warning', naab_header_status('x-frame-options', 'ALLOWALL'));
t_same('CSP unsafe-inline warns', 'warning', naab_header_status('content-security-policy', "default-src 'self'; script-src 'unsafe-inline'"));
t_same('restrictive CSP is info', 'info', naab_header_status('content-security-policy', "default-src 'none'"));
t_same('disk 99% is critical', 'critical', naab_usage_status(99.0, 85, 95));
t_same('disk 50% is info', 'info', naab_usage_status(50.0, 85, 95));
$strictCfg = naab_config_load(['allowed_ips' => '203.0.113.7', 'command_probes' => 'false', 'session_idle_timeout' => 99999999]);
t_same('string allowlist is parsed, not dropped to allow-all', ['203.0.113.7'], $strictCfg['allowed_ips']);
t_same("string 'false' does not enable command probes", false, $strictCfg['command_probes']);
t_same('idle timeout is clamped above', 86400, $strictCfg['session_idle_timeout']);
$badCfg = naab_config_load(['allowed_ips' => 'not-an-ip']);
t_true('malformed allowlist fails closed', $badCfg['allowed_ips'] !== [] && !naab_ip_in_list('203.0.113.7', $badCfg['allowed_ips']));
if (DIRECTORY_SEPARATOR !== '\\') {
    $cgRoot = sys_get_temp_dir() . '/naab-cg-test-' . getmypid();
    @mkdir($cgRoot . '/parent/leaf', 0700, true);
    file_put_contents($cgRoot . '/cpu.max', "max 100000\n");
    file_put_contents($cgRoot . '/parent/cpu.max', "50000 100000\n");
    file_put_contents($cgRoot . '/parent/leaf/cpu.max', "max 100000\n");
    file_put_contents($cgRoot . '/memory.max', "max\n");
    file_put_contents($cgRoot . '/parent/memory.max', "1073741824\n");
    file_put_contents($cgRoot . '/parent/leaf/memory.max', "max\n");
    $effCpu = naab_cgroup_cpu_effective($cgRoot . '/parent/leaf', $cgRoot, 2);
    t_same('leaf max under limited parent is 0.5 cores, not unlimited', 0.5, $effCpu['cores']);
    t_same('limited ancestor means not unlimited', false, $effCpu['unlimited']);
    $effMem = naab_cgroup_memory_effective($cgRoot . '/parent/leaf', $cgRoot, 2);
    t_same('leaf max under 1GiB parent reports the parent limit', 1073741824.0, $effMem['limit']);
    @unlink($cgRoot . '/parent/cpu.max');
    $effUnknown = naab_cgroup_cpu_effective($cgRoot . '/parent/leaf', $cgRoot, 2);
    t_same('unreadable ancestor does not claim unlimited', false, $effUnknown['unlimited']);
    foreach (['/parent/leaf/cpu.max', '/parent/leaf/memory.max', '/cpu.max', '/memory.max', '/parent/memory.max'] as $f) {
        @unlink($cgRoot . $f);
    }
    @rmdir($cgRoot . '/parent/leaf');
    @rmdir($cgRoot . '/parent');
    @rmdir($cgRoot);
}
t_same('max_input_time -1 is not displayed as unlimited', naab_t('ini.max_input_time_inherit'), naab_ini_format_value('max_input_time', '-1', 'seconds'));
$unknownAvail = naab_item('hw.gpu_model', 'Unknown', 'unknown', ['availability' => 'unknown']);
t_same('available boolean agrees with unknown availability', false, $unknownAvail['available']);


/* --- Final-round backend regressions --- */

// Config type-juggling fails closed without warnings/Errors.
$objCfg = naab_config_load(['command_probes' => new stdClass(), 'show_sensitive_paths' => ['x'],
    'session_idle_timeout' => new stdClass(), 'allowed_ips' => '203.0.113.7, not-an-ip']);
t_same('object bool config is false', false, $objCfg['command_probes']);
t_same('array bool config is false', false, $objCfg['show_sensitive_paths']);
t_same('object timeout config falls back to default', 1800, $objCfg['session_idle_timeout']);
t_same('allowed_ips string with any invalid entry denies all', ['invalid-config'], $objCfg['allowed_ips']);
t_same('trusted proxy halves union to trust-all (v4)', [],
    naab_sanitize_trusted_proxies(['0.0.0.0/1', '128.0.0.0/1']));
t_same('trusted proxy halves union to trust-all (v6)', [],
    naab_sanitize_trusted_proxies(['::/1', '8000::/1']));
t_same('trusted proxy quarters union to trust-all', [],
    naab_sanitize_trusted_proxies(['0.0.0.0/2', '64.0.0.0/2', '128.0.0.0/2', '192.0.0.0/2']));
t_same('partial trusted proxy list is kept', ['10.0.0.0/8'],
    naab_sanitize_trusted_proxies(['10.0.0.0/8']));
list($unionSettings, $unionBad) = naab_settings_from_post(
    ['allowed_ips' => '', 'trusted_proxies' => "0.0.0.0/1\n128.0.0.0/1", 'session_idle_timeout' => '1800'],
    naab_config_load([])
);
t_same('settings reject union-covering proxy list', [], $unionSettings['trusted_proxies']);
t_true('settings report union-covering proxies as bad', count($unionBad) >= 2);

// Header value parsing.
t_same('HSTS max-age=00 warns', 'warning', naab_header_status('strict-transport-security', 'max-age=00'));
t_same('HSTS without max-age warns', 'warning', naab_header_status('strict-transport-security', 'includeSubDomains'));
t_same('HSTS valid max-age is info', 'info', naab_header_status('strict-transport-security', 'max-age=31536000'));
t_same('nosniff|sniff warns', 'warning', naab_header_status('x-content-type-options', 'nosniff|sniff'));
t_same('exact nosniff is info', 'info', naab_header_status('x-content-type-options', 'nosniff'));
t_same('CSP script-src * warns', 'warning', naab_header_status('content-security-policy', "default-src 'self'; script-src *"));
t_same('CSP default-src https: does not warn', 'info', naab_header_status('content-security-policy', 'default-src https:'));
t_same('Permissions-Policy camera=* warns', 'warning', naab_header_status('permissions-policy', 'camera=*, microphone=()'));
t_same('Permissions-Policy camera=() is info', 'info', naab_header_status('permissions-policy', 'camera=(), microphone=()'));
t_same('duplicate CSP default-src self | img-src * does not warn', 'info',
    naab_header_status('content-security-policy', "default-src 'self' | img-src *"));
t_same('duplicate CSP default-src self | script-src * warns', 'warning',
    naab_header_status('content-security-policy', "default-src 'self' | script-src *"));
t_same('duplicate Permissions-Policy second header wildcard warns', 'warning',
    naab_header_status('permissions-policy', 'camera=() | microphone=*'));
t_same('duplicate HSTS missing max-age in second header warns', 'warning',
    naab_header_status('strict-transport-security', 'max-age=31536000 | includeSubDomains'));

// Origin check rejects non-HTTP schemes and http->https downgrade, allows IPv6 authority.
$savedServer = $_SERVER;
$_SERVER['HTTP_HOST'] = 'example.com';
$_SERVER['HTTPS'] = 'on';
$_SERVER['HTTP_ORIGIN'] = 'http://example.com';
t_same('origin rejects http:// on HTTPS request', false, naab_origin_ok());
$_SERVER['HTTP_ORIGIN'] = 'ftp://example.com';
t_same('origin rejects non-HTTP scheme', false, naab_origin_ok());
$_SERVER['HTTP_ORIGIN'] = 'https://example.com';
t_same('origin accepts matching https://', true, naab_origin_ok());
$_SERVER['HTTP_HOST'] = '[::1]:8099';
unset($_SERVER['HTTPS']);
$_SERVER['HTTP_ORIGIN'] = 'http://[::1]:8099';
t_same('origin accepts matching IPv6 authority', true, naab_origin_ok());
$_SERVER = $savedServer;

// cgroup v2 root omits cpu.max/memory.max by kernel design; child omits them
// when parent subtree_control does not delegate that controller.
$cgV2Root = sys_get_temp_dir() . '/naab-cg-v2root-' . getmypid();
@mkdir($cgV2Root . '/slice/leaf', 0700, true);
file_put_contents($cgV2Root . '/cgroup.subtree_control', "memory pids\n");
file_put_contents($cgV2Root . '/slice/cgroup.subtree_control', "cpu memory\n");
file_put_contents($cgV2Root . '/slice/memory.max', "max\n");
file_put_contents($cgV2Root . '/slice/leaf/cpu.max', "200000 100000\n");
file_put_contents($cgV2Root . '/slice/leaf/memory.max', "max\n");
$effRootCpu = naab_cgroup_cpu_effective($cgV2Root . '/slice/leaf', $cgV2Root, 2);
t_same('cgroup v2 root without cpu.max keeps finite leaf exact', 2.0, $effRootCpu['cores']);
t_same('cgroup v2 root without cpu.max is not upper bound', false, $effRootCpu['upper_bound']);
t_same('cgroup v2 root without cpu.max is known', true, $effRootCpu['known']);
$effRootMem = naab_cgroup_memory_effective($cgV2Root . '/slice/leaf', $cgV2Root, 2);
t_same('cgroup v2 root without memory.max allows unlimited', true, $effRootMem['unlimited']);
foreach (['/slice/leaf/cpu.max', '/slice/leaf/memory.max', '/slice/memory.max', '/slice/cgroup.subtree_control', '/cgroup.subtree_control'] as $f) {
    @unlink($cgV2Root . $f);
}
@rmdir($cgV2Root . '/slice/leaf');
@rmdir($cgV2Root . '/slice');
@rmdir($cgV2Root);

// INI min/recommended alignment: below recommended is not GOOD.
t_same('max_file_uploads 10 is warning', 'warning',
    naab_ini_assess(ini_ctx(['max_file_uploads' => '10']), 'max_file_uploads')['status']);
t_same('max_file_uploads 20 is good', 'good',
    naab_ini_assess(ini_ctx(['max_file_uploads' => '20']), 'max_file_uploads')['status']);
t_same('gc_maxlifetime 1000 is warning', 'warning',
    naab_ini_assess(ini_ctx(['session.gc_maxlifetime' => '1000']), 'session.gc_maxlifetime')['status']);
t_same('max_input_nesting_level 32 is warning', 'warning',
    naab_ini_assess(ini_ctx(['max_input_nesting_level' => '32']), 'max_input_nesting_level')['status']);

// INI registry is the single source for the fallback set.
$registryNames = naab_ini_registry_names();
sort($registryNames);
$specNames = array_keys(naab_ini_specs());
sort($specNames);
t_same('INI fallback registry equals spec set', $specNames, $registryNames);
$iniUnknown = naab_ini_assess(
    ['php' => ['display_errors' => '0'], 'php_config' => ['directives' => [], 'ini_available' => false, 'source' => null]],
    'memory_limit'
);
t_same('ini unobservable is unknown, not not_supported', 'unknown', $iniUnknown['availability']);
t_same('ini unobservable display is Unknown', naab_t('ui.unknown'), $iniUnknown['display']);

// Overview duplicates are references; only the composite kernel is counted.
$overviewSec = find_section($report, 'overview');
$overviewCounted = 0;
foreach ($overviewSec['groups'] as $group) {
    foreach ($group['items'] as $item) {
        if (!empty($item['counted'])) {
            $overviewCounted++;
        }
    }
}
t_same('overview counted items are only the unique kernel composite', 1, $overviewCounted);
$overviewRam = find_item($report, 'overview.ram_usage');
$memUsage = find_item($report, 'mem.usage');
t_same('overview ram usage references mem.usage', 'mem.usage', $overviewRam['reference']);
t_same('overview ram usage status copies primary', $memUsage['status'], $overviewRam['status']);

// available boolean semantics.
t_same('detected availability is available', true,
    naab_item('sw.git', '1.0', 'info', ['availability' => 'detected'])['available']);
t_same('installed availability is available', true,
    naab_item('db.pdo', 'Available', 'good', ['availability' => 'installed'])['available']);
t_same('name_only availability is available', true,
    naab_item('net.iface.x', 'eth0', 'info', ['availability' => 'name_only'])['available']);
t_same('not_configured availability is not available', false,
    naab_item('php.open_basedir', 'Not configured', 'info', ['availability' => 'not_configured'])['available']);
t_same('restricted availability is not available', false,
    naab_item('cache.x', 'Restricted', 'info', ['availability' => 'restricted'])['available']);

// Tri-state synthetic contexts: null facts are Unknown/restricted.
$dbSec = naab_build_database(['database' => [
    'pdo_drivers' => null, 'pdo_list' => [],
    'items' => ['mysqli' => ['loaded' => null, 'version' => null, 'pdo_driver' => null]],
]]);
$dbItem = find_item(['sections' => [$dbSec]], 'db.mysqli');
t_same('db loaded null is unknown', 'unknown', $dbItem['status']);
t_same('db loaded null is restricted', 'restricted', $dbItem['availability']);
t_same('db loaded null value is null', null, $dbItem['value']);

$cacheSec = naab_build_cache(['cache' => [
    'opcache' => null, 'opcache_loaded' => null,
    'apcu' => ['enabled' => null, 'available' => null, 'version' => null],
    'realpath' => ['enabled' => null, 'capacity' => null, 'size' => null, 'entries' => null],
]]);
t_same('opcache loaded null is unknown/restricted', 'restricted',
    find_item(['sections' => [$cacheSec]], 'cache.opcache_available')['availability']);
t_same('apcu available null is unknown', 'unknown',
    find_item(['sections' => [$cacheSec]], 'cache.apcu_enabled')['status']);
t_same('realpath enabled null is unknown', 'unknown',
    find_item(['sections' => [$cacheSec]], 'cache.realpath_enabled')['status']);
$hitSec = naab_build_cache(['cache' => [
    'opcache' => ['enabled' => true, 'restricted' => false, 'hit_rate' => null, 'hits' => 0, 'misses' => 0,
        'scripts' => 0, 'used_memory' => 0, 'free_memory' => 0, 'wasted_memory' => 0,
        'restart_pending' => false, 'jit' => null],
    'opcache_loaded' => true,
    'apcu' => ['enabled' => false, 'available' => false, 'version' => null],
    'realpath' => ['enabled' => true, 'capacity' => 4096, 'size' => 128, 'entries' => 3],
]]);
t_same('opcache hit rate n/a at zero lookups', 'not_available',
    find_item(['sections' => [$hitSec]], 'cache.opcache_hit_rate')['availability']);
t_true('realpath used vs capacity are labelled distinctly',
    strpos(json_encode(find_item(['sections' => [$hitSec]], 'cache.realpath_size')['details']), 'capacity') !== false);

$secCtx = naab_collect_security();
$secCtx['shadow_readable'] = null;
$secCtx['shadow_unknown'] = true;
$secCtx['php_euid'] = null;
$secCtx['php_user'] = null;
$secSec = naab_build_security(['security' => $secCtx, 'web' => ['headers' => [], 'https' => false],
    'php_config' => ['directives' => []], 'php' => ['display_errors' => '0'], 'permissions' => ['paths' => []]]);
t_same('shadow unknown is restricted', 'restricted',
    find_item(['sections' => [$secSec]], 'sec.shadow_readable')['availability']);
$rootItem = find_item(['sections' => [$secSec]], 'sec.running_as_root');
t_true('running_as_root does not vanish when euid unobservable',
    $rootItem !== null && $rootItem['status'] === 'unknown');

$permSec2 = naab_build_permissions(['permissions' => [
    'process_user' => 'www-data', 'process_user_source' => 'test',
    'paths' => ['ini_file' => ['available' => true, 'risk' => null, 'readable' => true, 'writable' => null,
        'executable' => false, 'exists' => true, 'effective_access' => 'unknown', 'type' => 'file',
        'path' => '/etc/php.ini', 'owner' => 'root', 'group' => 'root', 'mode' => '0644',
        'mount' => ['mount' => null], 'upload_configured' => null]],
]]);
t_same('perm writable null is unknown', 'unknown',
    find_item(['sections' => [$permSec2]], 'perm.ini_file')['status']);

$netCtx = naab_collect_network();
$netCtx['sockets'] = null;
$netSec = naab_build_network(['network' => $netCtx]);
t_same('net sockets null is unknown/restricted', 'restricted',
    find_item(['sections' => [$netSec]], 'net.sockets')['availability']);

// Chrony not-synced severity matches time.synchronized.
$chronyWarnSec = time_section(['chrony_binary' => '/usr/bin/chronyc', 'chrony_conf' => true,
    'chrony_tracking' => 'Leap status : Not synchronised', 'chrony_synced' => false,
    'provider' => 'chrony', 'synced' => false, 'reason' => 'chrony_tracking_not_synced']);
t_same('chrony not synchronized is warning', 'warning',
    find_item($chronyWarnSec, 'time.chrony')['status']);

// Software EOL dedup: php_cli at runtime version references php.version;
// python/python3 same binary dedups; differing php version stays counted.
$swEntry = function ($binary, $version) {
    return ['binary' => $binary, 'version' => $version, 'version_source' => 'command',
        'product' => null, 'utility_version' => null, 'version_kind' => 'utility_version',
        'probe' => ['ran' => true, 'reason' => 'ok', 'exit' => 0, 'timed_out' => false, 'banner' => null],
        'metadata_only' => false, 'request_metadata' => null, 'existence_unknown' => false];
};
$swItems = [];
foreach (array_keys(naab_software_definitions()) as $swKey) {
    $swItems[$swKey] = $swEntry(null, null);
    $swItems[$swKey]['probe'] = ['ran' => false, 'reason' => 'not_found', 'exit' => null, 'timed_out' => false, 'banner' => null];
}
$swItems['php_cli'] = $swEntry('/usr/bin/php', PHP_VERSION);
$swItems['python3'] = $swEntry('/usr/bin/python3', '3.12.0');
$swItems['python'] = $swEntry('/usr/bin/python3', '3.12.0');
$swSec2 = naab_build_software(['software' => ['items' => $swItems, 'probes_enabled' => true,
    'probe_available' => true, 'probe_reason' => 'available'],
    'php' => ['version' => PHP_VERSION]]);
$phpCliItem = find_item(['sections' => [$swSec2]], 'sw.php_cli');
t_same('php_cli at runtime version references php.version', 'php.version', $phpCliItem['reference']);
t_same('php_cli reference is not counted', false, $phpCliItem['counted']);
t_same('python same binary references python3', 'sw.python3',
    find_item(['sections' => [$swSec2]], 'sw.python')['reference']);
$swItems['php_cli'] = $swEntry('/usr/bin/php7.4', '7.4.33');
$swSec3 = naab_build_software(['software' => ['items' => $swItems, 'probes_enabled' => true,
    'probe_available' => true, 'probe_reason' => 'available'],
    'php' => ['version' => '8.3.0']]);
$phpCliOld = find_item(['sections' => [$swSec3]], 'sw.php_cli');
t_true('php_cli differing EOL version stays counted warning',
    empty($phpCliOld['reference']) && $phpCliOld['counted'] && $phpCliOld['status'] === 'warning');

// cgroup finite limit with unreadable ancestor is an upper bound.
if (DIRECTORY_SEPARATOR !== '\\') {
    $cgRoot2 = sys_get_temp_dir() . '/naab-cg-upper-' . getmypid();
    @mkdir($cgRoot2 . '/parent/leaf', 0700, true);
    file_put_contents($cgRoot2 . '/cpu.max', "max 100000\n");
    // parent/cpu.max deliberately absent (unreadable level)
    file_put_contents($cgRoot2 . '/parent/leaf/cpu.max', "100000 100000\n");
    file_put_contents($cgRoot2 . '/memory.max', "max\n");
    file_put_contents($cgRoot2 . '/parent/leaf/memory.max', "2147483648\n");
    $effUpper = naab_cgroup_cpu_effective($cgRoot2 . '/parent/leaf', $cgRoot2, 2);
    t_same('finite quota with unreadable ancestor is upper bound', true, $effUpper['upper_bound']);
    t_same('upper-bound quota is not exact/known', false, $effUpper['known']);
    $effMemUpper = naab_cgroup_memory_effective($cgRoot2 . '/parent/leaf', $cgRoot2, 2);
    t_same('finite memory limit with unreadable ancestor is upper bound', true, $effMemUpper['upper_bound']);
    foreach (['/parent/leaf/cpu.max', '/parent/leaf/memory.max', '/cpu.max', '/memory.max'] as $f) {
        @unlink($cgRoot2 . $f);
    }
    @rmdir($cgRoot2 . '/parent/leaf');
    @rmdir($cgRoot2 . '/parent');
    @rmdir($cgRoot2);
}

// Load denominator is min(quota, logical).
$hwCtx = naab_collect_hardware();
$hwCtx['logical_cores'] = 4;
$hwCtx['quota_cores'] = 100.0;
$hwCtx['quota_upper_bound'] = false;
$hwCtx['quota_unlimited'] = false;
$hwCtx['load'] = [10.0, 10.0, 10.0];
$hwSec = naab_build_hardware(['hardware' => $hwCtx,
    'os' => ['virtualization' => null, 'virt_evidence' => []]]);
t_same('load ratio uses min(quota, logical) denominator', 'warning',
    find_item(['sections' => [$hwSec]], 'hw.load_average')['status']);

// disable_functions subprocess: status-bearing facts become Unknown/restricted.
$disabledDriver = sys_get_temp_dir() . '/naab-disabled-driver-' . getmypid() . '.php';
file_put_contents($disabledDriver, <<<'PHP'
<?php
define('NAAB_SYSCHECK_NO_BOOT', true);
require $argv[1];
$GLOBALS['NAAB_CONFIG'] = naab_config_load($GLOBALS['NAAB_SYSCHECK_CONFIG']);
$report = naab_build_report();
$out = [];
foreach ($report['sections'] as $sec) {
    foreach ($sec['groups'] as $g) {
        foreach ($g['items'] as $it) {
            $out[$it['id']] = [$it['value'], $it['status'], $it['availability']];
        }
    }
}
echo json_encode($out) . "\n";
PHP
);
$disabledCmd = implode(' ', array_map('escapeshellarg', [
    PHP_BINARY,
    '-d', 'disable_functions=is_readable,is_writable,is_file,file_exists,is_dir,is_executable,extension_loaded,ini_get,ini_get_all,session_start',
    $disabledDriver,
    __DIR__ . '/../naab-syscheck.php',
]));
$disabledOut = [];
$disabledCode = 0;
$nullSink = DIRECTORY_SEPARATOR === '\\' ? ' 2>NUL' : ' 2>/dev/null';
exec($disabledCmd . $nullSink, $disabledOut, $disabledCode);
@unlink($disabledDriver);
$disabledItems = $disabledOut ? json_decode(end($disabledOut), true) : null;
t_true('disable_functions report builds', is_array($disabledItems) && $disabledCode === 0);
if (is_array($disabledItems)) {
    t_same('disabled is_readable: shadow unknown/' . (DIRECTORY_SEPARATOR !== '\\' ? 'restricted' : 'unknown'),
        [null, 'unknown', DIRECTORY_SEPARATOR !== '\\' ? 'restricted' : 'unknown'],
        isset($disabledItems['sec.shadow_readable']) ? $disabledItems['sec.shadow_readable'] : null);
    t_same('disabled extension_loaded: sockets unknown/restricted', [null, 'unknown', 'restricted'],
        isset($disabledItems['net.sockets']) ? $disabledItems['net.sockets'] : null);
    t_same('disabled ini functions: directive unknown, not not_supported', 'unknown',
        isset($disabledItems['ini.memory_limit'][2]) ? $disabledItems['ini.memory_limit'][2] : null);
    t_same('disabled session_start: session support unknown/restricted', [null, 'unknown', 'restricted'],
        isset($disabledItems['php.session_support']) ? $disabledItems['php.session_support'] : null);
    t_same('disabled is_file: software existence unknown/restricted', 'restricted',
        isset($disabledItems['sw.git'][2]) ? $disabledItems['sw.git'][2] : null);
}


/* ---- shareable redaction + snapshot diff (no stored history) ---- */
$shareSrc = [
    'schema' => 'naab-syscheck.report/2',
    'generated_iso' => '2027-01-01T00:00:00+03:30',
    'environment' => ['hostname' => 'secret-host-01', 'container' => null],
    'summary' => ['good' => 1, 'warning' => 1, 'critical' => 0, 'unknown' => 0, 'info' => 2, 'total' => 4],
    'privacy' => ['sensitive_paths_included' => true, 'path_masking' => 'disabled_by_administrator'],
    'sections' => [[
        'id' => 'network', 'label' => 'section.network', 'icon' => 'network',
        'notes' => ['note on SECRET-HOST-01 at C:/Users/alice/app'],
        'metrics' => [
            ['label' => 'overview.hostname', 'value' => 'secret-host-01', 'derived_from' => 'overview.hostname', 'status' => 'info', 'counted' => false],
            ['label' => 'overview.note', 'value' => 'host SECRET-HOST-01 C:/Users/alice/web', 'derived_from' => 'other.note', 'status' => 'info', 'counted' => false],
        ],
        'groups' => [[
            'label' => 'section.network',
            'items' => [
                ['id' => 'net.hostname', 'label' => 'net.hostname', 'value' => 'secret-host-01', 'status' => 'info', 'details' => [], 'cells' => null, 'raw' => null],
                ['id' => 'net.server_ip', 'label' => 'net.server_ip', 'value' => '203.0.113.7', 'status' => 'info', 'details' => [], 'cells' => null, 'raw' => null],
                ['id' => 'web.docroot', 'label' => 'web.docroot', 'value' => '/home/alice/public_html on Secret-Host-01 (203.0.113.7, 2001:db8::1)', 'status' => 'good', 'details' => ['C:\\Users\\alice\\site', 'D:/Users/bob/site'], 'cells' => null, 'raw' => null, 'search' => 'SECRET-HOST-01 C:/Users/bob/app'],
                ['id' => 'php.version', 'label' => 'php.version', 'value' => '8.3.6', 'status' => 'warning', 'details' => [], 'cells' => null, 'raw' => null],
                ['id' => 'php.current_user', 'label' => 'php.current_user', 'value' => 'acct_owner', 'status' => 'info', 'details' => [], 'cells' => null, 'raw' => 'acct_owner'],
                ['id' => 'net.server_name', 'label' => 'net.server_name', 'value' => 'internal.example.test', 'status' => 'info', 'details' => [], 'cells' => null, 'raw' => null],
                ['id' => 'net.request_host', 'label' => 'net.request_host', 'value' => 'req.example.test', 'status' => 'info', 'details' => [], 'cells' => null, 'raw' => null],
                ['id' => 'php.process_user', 'label' => 'php.process_user', 'value' => 'proc_owner', 'status' => 'info', 'details' => [], 'cells' => null, 'raw' => null],
                ['id' => 'sec.php_user', 'label' => 'sec.php_user', 'value' => 'sec_owner', 'status' => 'info', 'details' => [], 'cells' => null, 'raw' => null],
                ['id' => 'perm.process_user', 'label' => 'perm.process_user', 'value' => 'perm_owner', 'status' => 'info', 'details' => [], 'cells' => null, 'raw' => null],
                ['id' => 'net.dns_resolvers', 'label' => 'net.dns_resolvers', 'value' => 'dns.internal.test', 'status' => 'info', 'details' => [], 'cells' => null, 'raw' => null],
            ],
        ]],
    ]],
];
$shared = naab_redact_report_for_sharing($shareSrc);
$sharedJson = (string) json_encode($shared);
t_true('shareable: hostname removed everywhere (case-insensitive)', stripos($sharedJson, 'secret-host-01') === false);
t_true('shareable: IPs removed', strpos($sharedJson, '203.0.113.7') === false && strpos($sharedJson, '2001:db8') === false);
t_true('shareable: home/windows paths masked (backslash & slash)', strpos($sharedJson, 'alice') === false && strpos($sharedJson, 'bob') === false);
t_same('shareable: overview.metrics hostname redacted', '••• (redacted)', $shared['sections'][0]['metrics'][0]['value']);
t_true('shareable: overview.metrics non-identity value scrubbed', stripos($shared['sections'][0]['metrics'][1]['value'], 'secret-host-01') === false && strpos($shared['sections'][0]['metrics'][1]['value'], 'alice') === false);
t_true('shareable: section notes scrubbed', stripos($shared['sections'][0]['notes'][0], 'secret-host-01') === false && strpos($shared['sections'][0]['notes'][0], 'alice') === false);
t_same('shareable: php.current_user redacted', '••• (redacted)', $shared['sections'][0]['groups'][0]['items'][4]['value']);
t_same('shareable: net.server_name redacted', '••• (redacted)', $shared['sections'][0]['groups'][0]['items'][5]['value']);
t_same('shareable: net.request_host redacted', '••• (redacted)', $shared['sections'][0]['groups'][0]['items'][6]['value']);
t_same('shareable: php.process_user redacted', '••• (redacted)', $shared['sections'][0]['groups'][0]['items'][7]['value']);
t_same('shareable: sec.php_user redacted', '••• (redacted)', $shared['sections'][0]['groups'][0]['items'][8]['value']);
t_same('shareable: perm.process_user redacted', '••• (redacted)', $shared['sections'][0]['groups'][0]['items'][9]['value']);
t_same('shareable: net.dns_resolvers redacted', '••• (redacted)', $shared['sections'][0]['groups'][0]['items'][10]['value']);
t_same('shareable: environment hostname null', null, $shared['environment']['hostname']);
t_same('shareable: privacy flags', [false, true, false],
    [$shared['privacy']['sensitive_paths_included'], $shared['privacy']['shareable_redacted'], $shared['privacy']['hostname_included']]);
t_same('shareable: summary unchanged', $shareSrc['summary'], $shared['summary']);
t_same('shareable: version value kept', '8.3.6', $shared['sections'][0]['groups'][0]['items'][3]['value']);
t_same('shareable: input untouched', 'secret-host-01', $shareSrc['environment']['hostname']);

$edgeSrc = [
    'generated_iso' => '2027-01-01T00:00:00+03:30',
    'environment' => ['hostname' => 'srv-edge'],
    'privacy' => ['sensitive_paths_included' => true],
    'summary' => ['good' => 1, 'warning' => 0, 'critical' => 0, 'unknown' => 0, 'info' => 5, 'total' => 6],
    'sections' => [[
        'id' => 'overview',
        'groups' => [[
            'id' => 'g',
            'items' => [
                ['id' => 'net.server_name', 'label' => 'net.server_name', 'value' => 'panel.example.test', 'status' => 'info', 'details' => [], 'cells' => null, 'raw' => null],
                ['id' => 'net.request_host', 'label' => 'net.request_host', 'value' => 'api.example.test', 'status' => 'info', 'details' => [], 'cells' => null, 'raw' => null],
                ['id' => 'php.current_user', 'label' => 'php.current_user', 'value' => 'acct_secret', 'status' => 'info', 'details' => [], 'cells' => null, 'raw' => null],
                ['id' => 'php.process_user', 'label' => 'php.process_user', 'value' => 'nginx', 'status' => 'info', 'details' => [], 'cells' => null, 'raw' => null],
                ['id' => 'diag.freeform', 'label' => 'diag.freeform', 'value' => 'Addr 2001:db8:: and fe80:: and 2001:db8::/32; PHP Foo::bar and nginx worker; host=panel.example.test req=api.example.test user=acct_secret', 'status' => 'good', 'details' => ['/www/wwwroot/site/config.php', '/usr/home/carol/app', '/users/alice/app', '/VAR/WWW/legacy'], 'cells' => null, 'raw' => null],
            ],
        ]],
    ]],
];
$edgeShared = naab_redact_report_for_sharing($edgeSrc);
$edgeItem = $edgeShared['sections'][0]['groups'][0]['items'][4];
t_true('shareable: trailing-:: IPv6 redacted',
    strpos($edgeItem['value'], '2001:db8::') === false
    && strpos($edgeItem['value'], 'fe80::') === false
    && strpos($edgeItem['value'], '<ip>/32') !== false,
    $edgeItem['value']);
t_true('shareable: PHP scope operator Foo::bar not mangled',
    strpos($edgeItem['value'], 'Foo::bar') !== false,
    $edgeItem['value']);
t_true('shareable: cross-scrubbed server_name/request_host/current_user',
    strpos($edgeItem['value'], 'panel.example.test') === false
    && strpos($edgeItem['value'], 'api.example.test') === false
    && strpos($edgeItem['value'], 'acct_secret') === false,
    $edgeItem['value']);
t_true('shareable: generic process_user nginx not scrubbed from prose',
    strpos($edgeItem['value'], 'nginx worker') !== false,
    $edgeItem['value']);
t_same('shareable: extended Linux paths masked case-insensitively',
    ['<path>', '<path>', '<path>', '<path>'],
    $edgeItem['details']);

$edge2Src = [
    'generated_iso' => '2027-01-01T00:00:00+03:30',
    'environment' => ['hostname' => 'app'],
    'privacy' => ['sensitive_paths_included' => true],
    'summary' => ['good' => 1, 'warning' => 0, 'critical' => 0, 'unknown' => 0, 'info' => 2, 'total' => 3],
    'sections' => [[
        'id' => 'overview',
        'groups' => [[
            'id' => 'g2',
            'items' => [
                ['id' => 'sec.php_user', 'label' => 'sec.php_user', 'value' => 'sec_acct_99', 'status' => 'info', 'details' => [], 'cells' => null, 'raw' => 'sec_acct_99'],
                ['id' => 'perm.process_user', 'label' => 'perm.process_user', 'value' => 'perm_acct_88', 'status' => 'info', 'details' => [], 'cells' => null, 'raw' => 'perm_acct_88'],
                ['id' => 'diag.edge2', 'label' => 'diag.edge2', 'value' => 'application on app; ip6=2001:0123:4567:8901:2345:6789:0123:4567 ll=fe80::1%eth0 enc=fe80::1%20 sec=sec_acct_99 perm=perm_acct_88', 'status' => 'good', 'details' => [], 'cells' => null, 'raw' => null],
            ],
        ]],
    ]],
];
$edge2Shared = naab_redact_report_for_sharing($edge2Src);
$edge2Val = $edge2Shared['sections'][0]['groups'][0]['items'][2]['value'];
t_true('shareable: all-digit 8-group IPv6 redacted',
    strpos($edge2Val, '2001:0123:4567:8901:2345:6789:0123:4567') === false,
    $edge2Val);
t_true('shareable: IPv6 zone suffix stripped without eating %20',
    strpos($edge2Val, 'fe80::1') === false
    && strpos($edge2Val, 'eth0') === false
    && strpos($edge2Val, 'll=<ip>') !== false
    && strpos($edge2Val, 'enc=<ip>%20') !== false,
    $edge2Val);
t_true('shareable: generic hostname app does not corrupt application',
    strpos($edge2Val, 'application') !== false,
    $edge2Val);
t_true('shareable: sec.php_user and perm.process_user cross-scrubbed',
    strpos($edge2Val, 'sec_acct_99') === false
    && strpos($edge2Val, 'perm_acct_88') === false,
    $edge2Val);

$edgeHostSrc = [
    'generated_iso' => '2027-01-01T00:00:00+03:30',
    'environment' => ['hostname' => 'box'],
    'privacy' => ['sensitive_paths_included' => true],
    'summary' => ['good' => 1, 'warning' => 0, 'critical' => 0, 'unknown' => 0, 'info' => 0, 'total' => 1],
    'sections' => [[
        'id' => 'overview',
        'groups' => [[
            'id' => 'g3',
            'items' => [
                ['id' => 'diag.edge3', 'label' => 'diag.edge3', 'value' => 'sandbox hosts box ok', 'status' => 'good', 'details' => [], 'cells' => null, 'raw' => null],
            ],
        ]],
    ]],
];
$edgeHostShared = naab_redact_report_for_sharing($edgeHostSrc);
t_same('shareable: non-generic hostname uses boundary-safe match',
    'sandbox hosts <hostname> ok',
    $edgeHostShared['sections'][0]['groups'][0]['items'][0]['value']);

$diffAfter = $shareSrc;
$diffAfter['generated_iso'] = '2027-01-02T00:00:00+03:30';
$diffAfter['summary'] = ['good' => 2, 'warning' => 0, 'critical' => 0, 'unknown' => 0, 'info' => 2, 'total' => 4];
$diffAfter['sections'][0]['groups'][0]['items'][3]['status'] = 'good';
$diffAfter['sections'][0]['groups'][0]['items'][3]['value'] = '8.4.1';
$diff = naab_diff_reports($shareSrc, $diffAfter);
t_same('diff: one changed check', 1, count($diff['changed']));
t_same('diff: changed id/status', ['php.version', 'warning', 'good'],
    [$diff['changed'][0]['id'], $diff['changed'][0]['from_status'], $diff['changed'][0]['to_status']]);
t_same('diff: summary delta', [1, -1], [$diff['summary_delta']['good'], $diff['summary_delta']['warning']]);
t_same('diff: no added/removed', [[], []], [$diff['added'], $diff['removed']]);
$diffSelf = naab_diff_reports($shareSrc, $shareSrc);
t_same('diff: identical reports are empty', 0, count($diffSelf['changed']));

echo "\nRESULT: $pass passed, $fail failed\n";
if ($fail > 0) {
    echo "Failures:\n";
    foreach ($failures as $failure) {
        echo ' - ' . $failure . "\n";
    }
    exit(1);
}
exit(0);
