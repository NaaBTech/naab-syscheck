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
        'as_of' => '2026-12-10',
        'products' => [
            'php' => [
                'source' => 'https://www.php.net/supported-versions.php',
                'label'  => 'PHP',
                'branches' => [
                    '5.6' => ['active_end' => '2017-12-31', 'eol' => '2018-12-31'],
                    '7.0' => ['active_end' => '2017-12-03', 'eol' => '2019-01-10'],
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
                    '8.6' => ['active_end' => '2028-12-31', 'eol' => '2030-12-31'],
                ],
            ],
            'python' => [
                'source' => 'https://devguide.python.org/versions/',
                'label'  => 'Python',
                'branches' => [
                    '2.7'  => ['active_end' => '2020-04-01', 'eol' => '2020-04-01'],
                    '3.6'  => ['active_end' => '2021-12-23', 'eol' => '2021-12-23'],
                    '3.7'  => ['active_end' => '2023-06-27', 'eol' => '2023-06-27'],
                    '3.8'  => ['active_end' => '2024-10-07', 'eol' => '2024-10-07'],
                    '3.9'  => ['active_end' => '2025-10-31', 'eol' => '2025-10-31'],
                    '3.10' => ['active_end' => '2026-10-01', 'eol' => '2026-10-01'],
                    '3.11' => ['active_end' => '2027-10-31', 'eol' => '2027-10-31'],
                    '3.12' => ['active_end' => '2028-10-31', 'eol' => '2028-10-31'],
                    '3.13' => ['active_end' => '2029-10-31', 'eol' => '2029-10-31'],
                    '3.14' => ['active_end' => '2030-10-31', 'eol' => '2030-10-31'],
                    '3.15' => ['active_end' => '2031-10-31', 'eol' => '2031-10-31'],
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
                    '19' => ['active_end' => '2023-04-01', 'eol' => '2023-06-01'],
                    '20' => ['active_end' => '2024-10-22', 'eol' => '2026-04-30'],
                    '21' => ['active_end' => '2024-04-01', 'eol' => '2024-06-01'],
                    '22' => ['active_end' => '2025-10-21', 'eol' => '2027-04-30'],
                    '23' => ['active_end' => '2025-04-01', 'eol' => '2025-06-01'],
                    '24' => ['active_end' => '2026-10-20', 'eol' => '2028-04-30'],
                    '25' => ['active_end' => '2026-04-01', 'eol' => '2026-06-01'],
                    '26' => ['active_end' => '2027-10-20', 'eol' => '2029-04-30'],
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
        return preg_match('/^v?(\d+)/', $version, $m) ? $m[1] : null;
    }
    return preg_match('/^v?(\d+\.\d+)/', $version, $m) ? $m[1] : null;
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
