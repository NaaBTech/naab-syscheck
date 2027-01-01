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

// Org consistency (NaaBTech standard, 2026-12-28): the README brand header,
// license footer, changelog, hygiene files and pinned workflow actions must
// keep the agreed form; the old plain-H1 header must fail here.
$repoRoot = dirname(__DIR__);
$readme = @file_get_contents($repoRoot . '/README.md');
if ($readme === false) {
    $errors[] = 'README.md unreadable';
} else {
    $brandHeader = "<p align=\"center\">\n  <picture>\n"
        . "    <source media=\"(prefers-color-scheme: dark)\" srcset=\"assets/brand/naab-syscheck-logo-dark.svg\">\n"
        . "    <img src=\"assets/brand/naab-syscheck-logo-light.svg\" alt=\"NaaB SysCheck\" width=\"520\">\n"
        . "  </picture>\n</p>\n";
    if (strpos($readme, $brandHeader) !== 0) {
        $errors[] = 'README must start with the centered NaaB Tech brand logo header (width 520)';
    }
    if (preg_match('/^# NaaB SysCheck\s*$/m', $readme)) {
        $errors[] = 'README must not duplicate the logo with a plain H1 title';
    }
    if (strpos($readme, '[AGPL-3.0-or-later](LICENSE). Part of [NaaB Tech](https://github.com/NaaBTech).') === false) {
        $errors[] = 'README license footer (AGPL-3.0-or-later, Part of NaaB Tech) missing';
    }
    // Release size/hash claims must be present and match the built artifact byte for byte.
    $artifact = $repoRoot . '/naab-syscheck.php';
    if (!is_file($artifact)) {
        $errors[] = 'naab-syscheck.php missing';
    } else {
        $artifactSize = filesize($artifact);
        $artifactHash = hash_file('sha256', $artifact);
        if (!preg_match('/Release size: \*\*([0-9,]+) bytes\*\*/', $readme, $m)) {
            $errors[] = 'README release size line missing';
        } elseif ((int) str_replace(',', '', $m[1]) !== $artifactSize) {
            $errors[] = 'README release size does not match naab-syscheck.php';
        }
        if (!preg_match('/SHA-256: \*\*`([0-9a-f]{64})`\*\*/', $readme, $m)) {
            $errors[] = 'README SHA-256 line missing';
        } elseif ($m[1] !== $artifactHash) {
            $errors[] = 'README SHA-256 does not match naab-syscheck.php';
        }
        // dist/ is gitignored, so it is absent in CI; when present locally it
        // must not be a stale copy of an older build.
        if (is_file($repoRoot . '/dist/naab-syscheck.php')
            && hash_file('sha256', $repoRoot . '/dist/naab-syscheck.php') !== $artifactHash) {
            $errors[] = 'dist/naab-syscheck.php is stale (differs from naab-syscheck.php)';
        }
        if (is_file($repoRoot . '/dist/SHA256SUMS.txt')) {
            $sums = trim((string) file_get_contents($repoRoot . '/dist/SHA256SUMS.txt'));
            if ($sums !== $artifactHash . '  naab-syscheck.php') {
                $errors[] = 'dist/SHA256SUMS.txt does not match naab-syscheck.php';
            }
        }
    }
}
foreach (['light', 'dark'] as $variant) {
    $svgPath = $repoRoot . '/assets/brand/naab-syscheck-logo-' . $variant . '.svg';
    $svg = @file_get_contents($svgPath);
    if ($svg === false || strpos($svg, '<svg') === false) {
        $errors[] = "Brand logo assets/brand/naab-syscheck-logo-$variant.svg missing";
    } elseif (preg_match('/<script|<image|<foreignObject|\bon[a-z]+\s*=|(?:href|src)\s*=\s*["\']https?:/i', $svg)) {
        $errors[] = "Brand logo $variant must be self-contained (no script/foreignObject/event handlers/external refs)";
    }
}
$changelog = @file_get_contents($repoRoot . '/CHANGELOG.md');
if ($changelog === false || strpos($changelog, '## [Unreleased]') === false
    || strpos($changelog, 'Keep a Changelog') === false) {
    $errors[] = 'CHANGELOG.md must follow Keep a Changelog with an Unreleased section';
}
$hygiene = [
    '.editorconfig' => ['charset = utf-8', 'end_of_line = lf', 'insert_final_newline = true'],
    '.gitattributes' => ['* text=auto eol=lf', '*.zip binary', '*.svg text eol=lf'],
    '.gitignore' => ['.env', '!.env.example', '*-manual-apply-*.zip', 'node_modules/', '.venv/'],
];
foreach ($hygiene as $file => $needles) {
    $content = @file_get_contents($repoRoot . '/' . $file);
    foreach ($needles as $needle) {
        if ($content === false || strpos($content, $needle) === false) {
            $errors[] = "$file must contain: $needle";
        }
    }
}
foreach (glob($repoRoot . '/.github/workflows/*.yml') ?: [] as $workflow) {
    $yaml = (string) file_get_contents($workflow);
    $yamlCode = (string) preg_replace('/^\s*#.*$/m', '', $yaml);
    $name = basename($workflow);
    if (preg_match('/^\s*secrets:\s*inherit\b/m', $yamlCode)) {
        $errors[] = "$name must not use secrets: inherit";
    }
    if (preg_match_all('/^\s*(?:-\s*)?uses:\s*(\S+)/m', $yamlCode, $uses)) {
        foreach ($uses[1] as $use) {
            $ref = trim($use, "\"'");
            if (!preg_match('/@[0-9a-f]{40}$/', $ref)) {
                $errors[] = "$name action not pinned to a full SHA: $ref";
            }
        }
    }
    if (strpos($yamlCode, 'pull_request_target') !== false
        && preg_match('/ref:\s*\$\{\{\s*github\.event\.pull_request\.head/', $yamlCode)) {
        $errors[] = "$name must not check out the PR head under pull_request_target";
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
