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
