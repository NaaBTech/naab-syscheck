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
$errors = [];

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
            } elseif ($k === 'notes' && is_array($v)) {
                foreach ($v as $noteKey) {
                    if (is_string($noteKey)) {
                        $out[$noteKey] = true;
                    }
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
if (count($report['sections']) !== 17) {
    $errors[] = 'Expected 17 sections, got ' . count($report['sections']);
}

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
$keyPrefixes = 'ui|section|group|desc|note|rec|ini|setup|login|settings|storage|status|extcat|env|sw|sec|perm|time|adv|cache|db|ext|mem|net|web|php|hw|os|overview|details|lifecycle';
if (preg_match_all('/>\s*((?:' . $keyPrefixes . ')\.[a-z0-9_.]+)\s*</i', $allHtml, $m)) {
    foreach ($m[1] as $hit) {
        $leftover[$hit] = true;
    }
}
// Leftover keys also hide in attribute values (aria-label, title,
// placeholder, data-*): a label resolved only for visible text would
// otherwise pass while assistive tech and search see the raw key.
if (preg_match_all('/(aria-label|title|placeholder|data-[a-z0-9-]+)="([^"]*)"/i', $allHtml, $attrMatches, PREG_SET_ORDER)) {
    foreach ($attrMatches as $attrMatch) {
        // data-search/data-copy carry diagnostic values, where dotted
        // strings (php.ini, category keys) are legitimate data, not labels.
        if (in_array(strtolower($attrMatch[1]), ['data-search', 'data-copy'], true)) {
            continue;
        }
        $attrValue = $attrMatch[2];
        if (preg_match_all('/(?:^|[\s:;|])((?:' . $keyPrefixes . ')\.[a-z0-9_.]+)(?=$|[\s:;|])/i', $attrValue, $m, PREG_OFFSET_CAPTURE)) {
            foreach ($m[1] as $hitMatch) {
                $hit = $hitMatch[0];
                // Legitimate label text can contain dotted words
                // ("Loaded php.ini"). A leftover key is the whole value,
                // the segment after "Label: ", or a known dictionary key
                // leaking through unresolved.
                $before = substr($attrValue, 0, $hitMatch[1]);
                if ($attrValue === $hit || substr($before, -2) === ': ' || isset($dict[$hit])) {
                    $leftover[$hit] = true;
                }
            }
        }
    }
}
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
// Honest-scope UI wording: search covers diagnostic rows and the report
// copy copies what is visible, so the labels must say exactly that.
if (strpos($html, 'Copy visible report') === false || strpos($html, 'Copy full report') !== false) {
    $errors[] = 'Copy-report button must be labelled "Copy visible report"';
}
if (strpos($html, 'placeholder="Search diagnostic rows') === false) {
    $errors[] = 'Search placeholder must scope search to diagnostic rows';
}
// Section toggles are a JS upgrade of a static heading: no dead-focusable
// toggle button may be server-rendered.
if (strpos($html, 'data-section-toggle') === false || preg_match('/<button[^>]*class="section-toggle"/', $html)) {
    $errors[] = 'Section toggles must be JS-upgraded from static headings';
}
// Detail labels in the search index must be the resolved visible text,
// not the raw dictionary key (searching the visible label must match).
$detailSearch = naab_item_search_text([
    'label' => 'ui.dashboard', 'value' => 'x', 'desc' => null,
    'source' => null, 'rec' => null,
    'details' => [['label' => 'details.flags', 'value' => 'y']],
]);
if (strpos($detailSearch, 'details.flags') !== false
    || strpos($detailSearch, naab_lower(naab_label('details.flags'))) === false) {
    $errors[] = 'Detail labels must be resolved in the search index';
}
// Per page: no duplicate ids, and password toggles carry unique
// accessible names plus aria-controls pointing at their field.
foreach (array_merge(['dashboard' => $html, 'print' => $printHtml], $pages) as $pageName => $pageHtml) {
    if (preg_match_all('/\bid="([^"]+)"/', $pageHtml, $idMatches)) {
        $seenIds = [];
        foreach ($idMatches[1] as $id) {
            if (isset($seenIds[$id])) {
                $errors[] = "Duplicate id \"$id\" on $pageName page";
            }
            $seenIds[$id] = true;
        }
    }
    if (preg_match_all('/<button[^>]*class="pw-toggle"[^>]*>/', $pageHtml, $toggleMatches)) {
        $seenNames = [];
        foreach ($toggleMatches[0] as $toggleTag) {
            $name = preg_match('/aria-label="([^"]*)"/', $toggleTag, $nm) ? $nm[1] : '';
            $controls = preg_match('/aria-controls="([^"]*)"/', $toggleTag, $cm) ? $cm[1] : '';
            if ($name === '' || $controls === '') {
                $errors[] = "Password toggle without accessible name/aria-controls on $pageName page";
            } elseif (isset($seenNames[$name])) {
                $errors[] = "Duplicate password-toggle accessible name \"$name\" on $pageName page";
            }
            $seenNames[$name] = true;
            if (strpos($toggleTag, 'aria-pressed') !== false) {
                $errors[] = "Password toggle must not combine aria-pressed with a changing name on $pageName page";
            }
        }
    }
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
