<?php
/**
 * Development check for NaaB SysCheck.
 * Builds the full report and rendered dashboard in both languages, then reports
 * missing translation keys and leftover key strings in the HTML.
 *
 * Usage: php tools/check.php
 */

error_reporting(E_ALL);
ini_set('display_errors', '1');

define('NAAB_SYSCHECK_NO_BOOT', true);
require __DIR__ . '/../dev/naab-syscheck-dev.php';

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

$report = null;
foreach (['en', 'fa'] as $lang) {
    $GLOBALS['NAAB_LANG'] = $lang;
    $report = naab_build_report();

    $required = [];
    collect_keys($report['sections'], $required);
    $required['section.' . 'x'] = true;
    unset($required['section.x']);

    $html = naab_render_dashboard($report, 'csrf-token', 'nonce123', false);
    $pages = [
        'setup'    => naab_render_setup('csrf-token', 'nonce123'),
        'login'    => naab_render_login('csrf-token', 'nonce123'),
        'settings' => naab_render_settings('csrf-token', 'nonce123', [
            'language' => $lang, 'session_idle_timeout' => 1800, 'command_probes' => false,
            'show_sensitive_paths' => false, 'allowed_ips' => [], 'trusted_proxies' => [],
        ], [['type' => 'ok', 'text' => 'settings.saved']]),
        'storage'  => naab_render_storage_error('nonce123'),
    ];
    $allHtml = $html;
    foreach ($pages as $pageHtml) {
        $allHtml .= $pageHtml;
    }
    if (preg_match_all('/>\s*((?:ui|section|group|desc|note|rec|ini|setup|login|settings|storage|status|extcat|env|sw|sec|perm|time|adv|cache|db|ext|mem|net|web|php|hw|os|overview)\.[a-z0-9_.]+)\s*</i', $allHtml, $m)) {
        foreach ($m[1] as $hit) {
            $leftover[$lang][$hit] = true;
        }
    }
    foreach (array_merge([$html], $pages) as $checkHtml) {
        if (stripos($checkHtml, 'Fatal error') !== false || stripos($checkHtml, 'Warning:') !== false) {
            echo "[$lang] page contains PHP error text!\n";
        }
        if (strpos($checkHtml, '--card:#1b2330') === false) {
            echo "[$lang] dark theme CSS missing from a rendered page!\n";
        }
    }
    echo "[$lang] sections=" . count($report['sections'])
        . " checks=" . $report['summary']['total']
        . " html=" . strlen($html) . " bytes"
        . " pages=" . count($pages) . "\n";
}

$missing = [];
foreach (array_keys($required) as $key) {
    if (!isset($dict[$key])) {
        $missing[] = $key;
    }
}
$missing = array_values(array_unique($missing));
sort($missing);

echo "\nMissing translation keys (" . count($missing) . "):\n";
foreach ($missing as $key) {
    echo "  - $key\n";
}

echo "\nLeftover keys in rendered HTML:\n";
if (!$leftover) {
    echo "  (none)\n";
} else {
    foreach ($leftover as $lang => $hits) {
        foreach (array_keys($hits) as $hit) {
            echo "  [$lang] $hit\n";
        }
    }
}

$summary = $report['summary'];
echo "\nSummary: good={$summary['good']} warning={$summary['warning']} critical={$summary['critical']} info={$summary['info']} unknown={$summary['unknown']} total={$summary['total']}\n";
echo "JSON bytes: " . strlen(json_encode($report, JSON_UNESCAPED_UNICODE)) . "\n";

$sectionIds = array_map(function ($s) { return $s['id']; }, $report['sections']);
echo "Section order: " . implode(', ', $sectionIds) . "\n";
