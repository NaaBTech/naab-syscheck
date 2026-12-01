<?php
/**
 * Consistency check for NaaB SysCheck.
 * Builds the full report and rendered UI pages, then checks for missing label
 * keys, leftover unresolved keys, collapsed section state, and brand assets.
 *
 * Usage: php tools/check.php
 */

error_reporting(E_ALL);
ini_set('display_errors', '1');

define('NAAB_SYSCHECK_NO_BOOT', true);
require __DIR__ . '/../naab-syscheck.php';

$GLOBALS['NAAB_CONFIG'] = naab_config_load($GLOBALS['NAAB_SYSCHECK_CONFIG']);

$dict = naab_dictionary();
$required = [];
$leftover = [];

function collect_keys($value, array &$out)
{
    if (is_array($value)) {
        foreach ($value as $k => $v) {
            if (in_array($k, ['label', 'desc', 'note', 'rec'], true) && is_string($v)) {
                $key = strpos($v, '|') !== false ? substr($v, 0, strpos($v, '|')) : $v;
                $pattern = $k === 'label'
                    ? '/^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$/'
                    : '/^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$/';
                if (preg_match($pattern, $key)) {
                    $out[$key] = true;
                }
            } elseif ($k === 'columns' && is_array($v)) {
                foreach ($v as $col) {
                    $out[$col] = true;
                }
            } else {
                collect_keys($v, $out);
            }
        }
    }
}

$report = naab_build_report();
collect_keys($report['sections'], $required);

$html = naab_render_dashboard($report, 'csrf-token', 'nonce123', false);
$printHtml = naab_render_dashboard($report, 'csrf-token', 'nonce123', true);
$pages = [
    'setup'    => naab_render_setup('csrf-token', 'nonce123'),
    'login'    => naab_render_login('csrf-token', 'nonce123'),
    'settings' => naab_render_settings('csrf-token', 'nonce123', [
        'session_idle_timeout' => 1800, 'command_probes' => false,
        'show_sensitive_paths' => false, 'allowed_ips' => [], 'trusted_proxies' => [],
    ], [['type' => 'ok', 'text' => 'settings.saved']]),
    'storage'  => naab_render_storage_error('nonce123'),
];

$allHtml = $html . $printHtml . implode('', $pages);
if (preg_match_all('/>\s*((?:ui|section|group|desc|note|rec|ini|setup|login|settings|storage|status|extcat|env|sw|sec|perm|time|adv|cache|db|ext|mem|net|web|php|hw|os|overview)\.[a-z0-9_.]+)\s*</i', $allHtml, $m)) {
    foreach ($m[1] as $hit) {
        $leftover[$hit] = true;
    }
}

$errors = [];
foreach (array_merge([$html, $printHtml], $pages) as $checkHtml) {
    if (stripos($checkHtml, 'Fatal error') !== false || stripos($checkHtml, 'Warning:') !== false) {
        $errors[] = 'Rendered page contains PHP error text';
    }
    if (strpos($checkHtml, '--card:#1b2330') === false) {
        $errors[] = 'Dark theme CSS missing from a rendered page';
    }
    if (strpos($checkHtml, 'data:image/svg+xml,') === false) {
        $errors[] = 'Favicon data URI missing from a rendered page';
    }
    if (strpos($checkHtml, 'dir="rtl"') !== false || strpos($checkHtml, '?lang=fa') !== false) {
        $errors[] = 'Removed RTL/Persian switcher markup still present';
    }
}
if (strpos($html, 'class="naab-logo"') === false) {
    $errors[] = 'NaaB logo SVG missing from dashboard';
}
if (strpos($html, 'class="section" id="sec-overview"') === false) {
    $errors[] = 'Overview section should be open by default';
}
if (strpos($html, 'class="section is-collapsed" id="sec-php_runtime"') === false) {
    $errors[] = 'Non-overview sections should be collapsed by default';
}
if (strpos($printHtml, 'class="section is-collapsed"') !== false || strpos($printHtml, '<script') !== false) {
    $errors[] = 'Print view must be expanded and free of scripts';
}

$missing = [];
foreach (array_keys($required) as $key) {
    if (!isset($dict[$key]) || !is_string($dict[$key])) {
        $missing[] = $key;
    }
}
$missing = array_values(array_unique($missing));
sort($missing);

echo "[en] sections=" . count($report['sections'])
    . " checks=" . $report['summary']['total']
    . " html=" . strlen($html) . " bytes"
    . " pages=" . count($pages) . "\n";

echo "\nMissing label keys (" . count($missing) . "):\n";
foreach ($missing as $key) {
    echo "  - $key\n";
}

echo "\nLeftover keys in rendered HTML (" . count($leftover) . "):\n";
foreach (array_keys($leftover) as $hit) {
    echo "  - $hit\n";
}

echo "\nUI/Brand checks (" . count($errors) . " issues):\n";
foreach ($errors as $err) {
    echo "  - $err\n";
}

$summary = $report['summary'];
echo "\nSummary: good={$summary['good']} warning={$summary['warning']} critical={$summary['critical']} info={$summary['info']} unknown={$summary['unknown']} total={$summary['total']}\n";
echo "JSON bytes: " . strlen(json_encode($report, JSON_UNESCAPED_UNICODE)) . "\n";

$sectionIds = array_map(function ($s) { return $s['id']; }, $report['sections']);
echo "Section order: " . implode(', ', $sectionIds) . "\n";

if ($missing || $leftover || $errors) {
    exit(1);
}
