<?php
/**
 * Validate a serialized NaaB SysCheck JSON report independently.
 *
 * Usage: php tests/report-invariant.php path/to/report.json
 */

error_reporting(E_ALL);
ini_set('display_errors', '1');

if (!isset($argv[1]) || !is_file($argv[1])) {
    fwrite(STDERR, "usage: php tests/report-invariant.php <report.json>\n");
    exit(1);
}
$report = json_decode(file_get_contents($argv[1]), true);
if (!is_array($report) || !isset($report['sections'], $report['summary'])) {
    fwrite(STDERR, "invalid report JSON\n");
    exit(1);
}

$counts = ['good' => 0, 'warning' => 0, 'critical' => 0, 'unknown' => 0, 'info' => 0, 'total' => 0];
$empty = [];
$tableGroups = 0;
$emitted = 0;
$referenced = 0;
$ids = [];
$statusById = [];
$duplicates = [];
$referenceErrors = [];
$availabilityErrors = [];
$legacyRows = 0;
foreach ($report['sections'] as $section) {
    $items = 0;
    foreach ($section['groups'] as $group) {
        if (!empty($group['columns'])) {
            $tableGroups++;
        }
        if (isset($group['rows'])) {
            $legacyRows++;
        }
        foreach (isset($group['items']) ? $group['items'] : [] as $item) {
            $emitted++;
            if (isset($item['counted']) && !$item['counted']) {
                $referenced++;
                continue;
            }
            $status = isset($item['status']) ? $item['status'] : 'unknown';
            if (!isset($counts[$status])) {
                $status = 'unknown';
            }
            $counts[$status]++;
            $counts['total']++;
            $items++;
            if (!empty($item['id'])) {
                if (isset($ids[$item['id']])) {
                    $duplicates[] = $item['id'];
                }
                $ids[$item['id']] = true;
                $statusById[$item['id']] = $item['status'];
            }
        }
        foreach (isset($group['rows']) ? $group['rows'] : [] as $row) {
            $status = isset($row['status']) ? $row['status'] : 'unknown';
            if (!isset($counts[$status])) {
                $status = 'unknown';
            }
            $counts[$status]++;
            $counts['total']++;
            $items++;
        }
    }
    if ($items === 0) {
        $empty[] = $section['id'];
    }
}
foreach ($report['sections'] as $section) {
    foreach ($section['groups'] as $group) {
        foreach (isset($group['items']) ? $group['items'] : [] as $item) {
            // available (bool) must agree with availability (classification):
            // true exactly for available/detected/installed/name_only with
            // a non-null value; restricted/not_configured/etc. are false.
            $availability = isset($item['availability']) ? $item['availability'] : null;
            $expectedAvailable = in_array($availability, ['available', 'detected', 'installed', 'name_only'], true)
                && isset($item['value']) && $item['value'] !== null;
            if (!isset($item['available']) || (bool) $item['available'] !== $expectedAvailable) {
                $availabilityErrors[] = (isset($item['id']) ? $item['id'] : '?')
                    . ' available=' . var_export(isset($item['available']) ? $item['available'] : null, true)
                    . ' availability=' . var_export($availability, true);
            }
            if (!empty($item['reference'])) {
                if (!isset($statusById[$item['reference']])) {
                    $referenceErrors[] = $item['id'] . ' -> missing ' . $item['reference'];
                } elseif ($statusById[$item['reference']] !== $item['status']) {
                    $referenceErrors[] = $item['id'] . ' status differs from ' . $item['reference'];
                }
            }
        }
    }
}

$counts['unique_checks'] = count($ids);
$counts['unique_findings'] = 0;
foreach ($statusById as $status) {
    if ($status === 'warning' || $status === 'critical') {
        $counts['unique_findings']++;
    }
}
$counts['emitted_total'] = $emitted;
$counts['referenced_items'] = $referenced;

$summary = $report['summary'];
$invariant = ($summary['good'] + $summary['warning'] + $summary['critical'] + $summary['unknown'] + $summary['info']) === $summary['total'];
$matches = ($summary === $counts);
$schemaOk = isset($report['schema']) && $report['schema'] === 'naab-syscheck.report/2' && isset($report['schema_version']) && $report['schema_version'] === 2;

echo 'sections=' . count($report['sections'])
    . ' table_groups=' . $tableGroups
    . ' items=' . $counts['total']
    . ' summary=' . json_encode($summary) . "\n";
echo 'invariant=' . ($invariant ? 'yes' : 'NO')
    . ' summary_matches_serialized=' . ($matches ? 'yes' : 'NO')
    . ' unique_checks=' . $counts['unique_checks']
    . ' findings=' . $counts['unique_findings']
    . ' schema=' . (isset($report['schema']) ? $report['schema'] : 'missing')
    . ' duplicates=' . ($duplicates ? implode(',', array_unique($duplicates)) : 'none')
    . ' reference_errors=' . ($referenceErrors ? implode('; ', $referenceErrors) : 'none')
    . ' availability_errors=' . ($availabilityErrors ? implode('; ', $availabilityErrors) : 'none')
    . ' legacy_rows=' . $legacyRows
    . ' empty_sections=' . ($empty ? implode(',', $empty) : 'none') . "\n";

function find_item($report, $id)
{
    foreach ($report['sections'] as $section) {
        foreach ($section['groups'] as $group) {
            foreach (isset($group['items']) ? $group['items'] : [] as $item) {
                if (isset($item['id']) && $item['id'] === $id) {
                    return $item;
                }
            }
        }
    }
    return null;
}

foreach ([
    'php.int_size', 'php.error_reporting', 'php.upload_tmp', 'php.binary_fpm',
    'php.binary_cli', 'hw.cpu_model', 'hw.host_cores', 'net.request_host',
    'net.server_name', 'storage.mount_point', 'sec.open_basedir', 'sec.process_label',
] as $id) {
    $item = find_item($report, $id);
    echo $id . ' => ' . ($item ? json_encode($item['value'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) : 'MISSING') . "\n";
}

foreach ($report['sections'] as $section) {
    if ($section['id'] === 'network') {
        foreach ($section['groups'] as $group) {
            if ($group['label'] === 'group.network_interfaces') {
                foreach ($group['items'] as $item) {
                    echo 'iface ' . $item['label'] . ' => ' . json_encode($item['value'], JSON_UNESCAPED_SLASHES) . "\n";
                }
            }
        }
    }
}
if (isset($report['privacy'])) {
    echo 'privacy=' . json_encode($report['privacy'], JSON_UNESCAPED_SLASHES) . "\n";
}

exit(($invariant && $matches && !$empty && $schemaOk && !$duplicates && !$referenceErrors && !$availabilityErrors && $legacyRows === 0) ? 0 : 1);
