/* ============================================================================
 *  REPORT — PHP, software, security and remaining sections
 * ==========================================================================*/

function naab_ini_get($ctx, $name, $which = 'local')
{
    if (isset($ctx['php_config']['directives'][$name])) {
        $entry = $ctx['php_config']['directives'][$name];
        if ($which === 'master') {
            return $entry['global'];
        }
        return $entry['local'];
    }
    if ($which === 'master') {
        // ini_get() yields only the local value. Returning it as the master
        // value would fabricate Master == Current for every directive the
        // collector did not supply; master stays unknown instead.
        return null;
    }
    $v = naab_safe_ini_get($name);
    return $v === false ? null : $v;
}

function naab_ini_specs()
{
    return [
        'memory_limit' => [
            'type' => 'bytes_min', 'unit' => 'bytes', 'min' => 134217728, 'recommended' => '128M+',
            'desc' => 'ini.desc.memory_limit',
        ],
        'max_execution_time' => [
            'type' => 'seconds_min', 'unit' => 'seconds', 'min' => 30, 'zero_unlimited' => true, 'recommended' => '30–120 seconds',
            'desc' => 'ini.desc.max_execution_time',
        ],
        'max_input_time' => [
            'type' => 'seconds_min', 'unit' => 'seconds', 'min' => 30, 'zero_unlimited' => true, 'recommended' => '30–60 seconds',
            'desc' => 'ini.desc.max_input_time',
        ],
        'max_input_vars' => [
            'type' => 'count_min', 'unit' => 'count', 'min' => 1000, 'recommended' => '1000+',
            'desc' => 'ini.desc.max_input_vars',
        ],
        'post_max_size' => [
            'type' => 'bytes_min', 'unit' => 'bytes', 'min' => 8388608, 'zero_unlimited' => true, 'recommended' => '8M+',
            'desc' => 'ini.desc.post_max_size',
        ],
        'upload_max_filesize' => [
            'type' => 'bytes_min', 'unit' => 'bytes', 'min' => 2097152, 'recommended' => '2M+',
            'desc' => 'ini.desc.upload_max_filesize',
        ],
        'max_file_uploads' => [
            'type' => 'count_min', 'unit' => 'count', 'min' => 20, 'recommended' => '20',
            'desc' => 'ini.desc.max_file_uploads',
        ],
        'default_socket_timeout' => [
            'type' => 'info', 'unit' => 'seconds', 'recommended' => 'workload-dependent',
            'desc' => 'ini.desc.default_socket_timeout',
        ],
        'output_buffering' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.output_buffering',
        ],
        'zlib.output_compression' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.zlib_output_compression',
        ],
        'display_errors' => [
            'type' => 'bool', 'expect' => false, 'recommended' => 'Off', 'severity' => NStatus::CRITICAL,
            'desc' => 'ini.desc.display_errors',
        ],
        'display_startup_errors' => [
            'type' => 'bool', 'expect' => false, 'recommended' => 'Off',
            'desc' => 'ini.desc.display_startup_errors',
        ],
        'log_errors' => [
            'type' => 'bool', 'expect' => true, 'recommended' => 'On',
            'desc' => 'ini.desc.log_errors',
        ],
        'error_reporting' => [
            'type' => 'bitmask', 'unit' => 'bitmask', 'recommended' => 'E_ALL', 'desc' => 'ini.desc.error_reporting',
        ],
        'short_open_tag' => [
            'type' => 'preference_bool', 'expect' => false, 'recommended' => 'Off (compatibility preference)',
            'desc' => 'ini.desc.short_open_tag',
        ],
        'file_uploads' => [
            'type' => 'bool', 'expect' => true, 'recommended' => 'On',
            'desc' => 'ini.desc.file_uploads',
        ],
        'allow_url_fopen' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.allow_url_fopen',
        ],
        'allow_url_include' => [
            'type' => 'bool', 'expect' => false, 'recommended' => 'Off', 'severity' => NStatus::CRITICAL,
            'desc' => 'ini.desc.allow_url_include',
        ],
        'expose_php' => [
            'type' => 'bool', 'expect' => false, 'recommended' => 'Off',
            'desc' => 'ini.desc.expose_php',
        ],
        'disable_functions' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.disable_functions',
        ],
        'open_basedir' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.open_basedir',
        ],
        'session.auto_start' => [
            'type' => 'bool', 'expect' => false, 'recommended' => 'Off',
            'desc' => 'ini.desc.session_auto_start',
        ],
        'session.use_strict_mode' => [
            'type' => 'bool', 'expect' => true, 'recommended' => 'On',
            'desc' => 'ini.desc.session_use_strict_mode',
        ],
        'session.use_trans_sid' => [
            'type' => 'bool', 'expect' => false, 'recommended' => 'Off', 'severity' => NStatus::CRITICAL,
            'desc' => 'ini.desc.session_use_trans_sid',
        ],
        'session.use_only_cookies' => [
            'type' => 'bool', 'expect' => true, 'recommended' => 'On', 'severity' => NStatus::CRITICAL,
            'desc' => 'ini.desc.session_use_only_cookies',
        ],
        'session.cookie_secure' => [
            'type' => 'context_bool', 'context' => 'cookie_secure', 'expect' => true, 'recommended' => 'On when HTTPS is served',
            'desc' => 'ini.desc.session_cookie_secure',
        ],
        'session.cookie_httponly' => [
            'type' => 'bool', 'expect' => true, 'recommended' => 'On',
            'desc' => 'ini.desc.session_cookie_httponly',
        ],
        'session.cookie_samesite' => [
            'type' => 'enum', 'allowed' => ['lax', 'strict'], 'recommended' => 'Lax / Strict',
            'desc' => 'ini.desc.session_cookie_samesite',
        ],
        'session.use_cookies' => [
            'type' => 'bool', 'expect' => true, 'recommended' => 'On',
            'desc' => 'ini.desc.session_use_cookies',
        ],
        'session.gc_maxlifetime' => [
            'type' => 'seconds_min', 'unit' => 'seconds', 'min' => 1440, 'recommended' => '≥ 1440 seconds',
            'desc' => 'ini.desc.session_gc_maxlifetime',
        ],
        'session.save_handler' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.session_save_handler',
        ],
        'date.timezone' => [
            'type' => 'nonempty', 'recommended' => 'UTC or region/city',
            'desc' => 'ini.desc.date_timezone',
        ],
        'opcache.enable' => [
            'type' => 'bool', 'expect' => true, 'recommended' => 'On',
            'desc' => 'ini.desc.opcache_enable',
        ],
        'opcache.enable_cli' => [
            'type' => 'info', 'recommended' => 'workload-dependent', 'desc' => 'ini.desc.opcache_enable_cli',
        ],
        'opcache.memory_consumption' => [
            'type' => 'mb_min', 'unit' => 'megabytes', 'min' => 64, 'recommended' => '64 MB+',
            'desc' => 'ini.desc.opcache_memory_consumption',
        ],
        'opcache.interned_strings_buffer' => [
            'type' => 'mb_min', 'unit' => 'megabytes', 'min' => 8, 'recommended' => '8 MB+',
            'desc' => 'ini.desc.opcache_interned_strings_buffer',
        ],
        'opcache.max_accelerated_files' => [
            'type' => 'count_min', 'unit' => 'count', 'min' => 10000, 'recommended' => '10000+ entries',
            'desc' => 'ini.desc.opcache_max_accelerated_files',
        ],
        'opcache.revalidate_freq' => [
            'type' => 'info', 'unit' => 'seconds', 'recommended' => 'workload-dependent',
            'desc' => 'ini.desc.opcache_revalidate_freq',
        ],
        'opcache.max_wasted_percentage' => [
            'type' => 'info', 'unit' => 'percent', 'recommended' => 'workload-dependent',
            'desc' => 'ini.desc.opcache_max_wasted_percentage',
        ],
        'realpath_cache_size' => [
            'type' => 'bytes_min', 'unit' => 'bytes', 'min' => 1048576, 'recommended' => '1M+',
            'desc' => 'ini.desc.realpath_cache_size',
        ],
        'realpath_cache_ttl' => [
            'type' => 'seconds_min', 'unit' => 'seconds', 'min' => 120, 'recommended' => '120+ seconds',
            'desc' => 'ini.desc.realpath_cache_ttl',
        ],
        'zend.assertions' => [
            'type' => 'info', 'recommended' => '-1', 'desc' => 'ini.desc.zend_assertions',
        ],
        'upload_tmp_dir' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.upload_tmp_dir',
        ],
        'sys_temp_dir' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.sys_temp_dir',
        ],
        'max_input_nesting_level' => [
            'type' => 'count_min', 'unit' => 'count', 'min' => 64, 'recommended' => '64+', 'desc' => 'ini.desc.generic',
        ],
        'html_errors' => [
            'type' => 'context_bool', 'context' => 'html_errors', 'expect' => false, 'recommended' => 'Off', 'desc' => 'ini.desc.html_errors',
        ],
        'ignore_repeated_errors' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.generic',
        ],
        'ignore_repeated_source' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.generic',
        ],
        'include_path' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.generic',
        ],
        'default_mimetype' => [
            'type' => 'nonempty', 'recommended' => 'text/html', 'desc' => 'ini.desc.generic',
        ],
        'session.gc_probability' => [
            'type' => 'info', 'unit' => 'count', 'recommended' => '—', 'desc' => 'ini.desc.generic',
        ],
        'session.gc_divisor' => [
            'type' => 'info', 'unit' => 'count', 'recommended' => '—', 'desc' => 'ini.desc.generic',
        ],
        'session.save_path' => [
            'type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.generic',
        ],

        'zend.exception_ignore_args' => [
            'type' => 'bool', 'expect' => true, 'recommended' => 'On', 'desc' => 'ini.desc.generic',
        ],
    ];
}

/** Logical groups for the PHP configuration table. */
function naab_ini_categories()
{
    return [
        'ini.group.limits' => [
            'memory_limit', 'max_execution_time', 'max_input_time', 'max_input_vars',
            'post_max_size', 'upload_max_filesize', 'max_file_uploads',
            'default_socket_timeout', 'max_input_nesting_level',
        ],
        'ini.group.runtime' => [
            'output_buffering', 'zlib.output_compression', 'error_reporting', 'log_errors',
            'display_errors', 'display_startup_errors', 'html_errors',
            'ignore_repeated_errors', 'ignore_repeated_source',
        ],
        'ini.group.files' => [
            'file_uploads', 'upload_tmp_dir', 'sys_temp_dir', 'allow_url_fopen', 'allow_url_include',
            'open_basedir', 'include_path', 'default_mimetype',
        ],
        'ini.group.session' => [
            'session.auto_start', 'session.use_strict_mode', 'session.use_trans_sid',
            'session.use_only_cookies', 'session.use_cookies', 'session.cookie_secure', 'session.cookie_httponly',
            'session.cookie_samesite', 'session.gc_maxlifetime', 'session.gc_probability',
            'session.gc_divisor', 'session.save_handler', 'session.save_path',
        ],
        'ini.group.opcache' => [
            'opcache.enable', 'opcache.enable_cli', 'opcache.memory_consumption',
            'opcache.interned_strings_buffer', 'opcache.max_accelerated_files',
            'opcache.revalidate_freq', 'opcache.max_wasted_percentage',
            'realpath_cache_size', 'realpath_cache_ttl',
        ],
        'ini.group.other' => [
            'expose_php', 'short_open_tag', 'date.timezone', 'disable_functions',
            'zend.assertions', 'zend.exception_ignore_args',
        ],
    ];
}

function naab_ini_type_label($type)
{
    $map = [
        'bytes_min' => 'ini.type.size', 'mb_min' => 'ini.type.size_mb',
        'seconds_min' => 'ini.type.duration', 'count_min' => 'ini.type.count',
        'bool' => 'ini.type.boolean', 'context_bool' => 'ini.type.boolean',
        'preference_bool' => 'ini.type.boolean', 'enum' => 'ini.type.enum',
        'nonempty' => 'ini.type.string', 'info' => 'ini.type.info',
        'bitmask' => 'ini.type.bitmask',
    ];
    return naab_t(isset($map[$type]) ? $map[$type] : 'ini.type.info');
}

/** Raw numeric value of a directive, converting size suffixes when needed. */
function naab_ini_numeric($value, $unit = null)
{
    if ($value === null) {
        return null;
    }
    $v = trim((string) $value);
    if ($v === '') {
        return null;
    }
    if ($unit === 'megabytes' && !is_numeric($v)) {
        $bytes = naab_parse_bytes($v);
        return $bytes === null ? null : $bytes / 1048576;
    }
    if (!is_numeric($v)) {
        return null;
    }
    return (float) $v;
}

/**
 * Directive-aware display formatting.
 *
 * The unit comes from the directive registry, never from the number alone.
 * Counts, seconds and percentages are therefore never rendered as KB/MB.
 */
function naab_ini_format_value($name, $value, $unit = null)
{
    if ($value === null) {
        return null;
    }
    $raw = trim((string) $value);
    if ($raw === '') {
        return null;
    }
    if ($unit === 'seconds') {
        if (!is_numeric($raw)) {
            return $raw;
        }
        $seconds = (int) $raw;
        if ($seconds < 0) {
            // max_input_time=-1 means "use max_execution_time", not unlimited.
            return $name === 'max_input_time'
                ? naab_t('ini.max_input_time_inherit')
                : naab_t('ui.unlimited') . ' (-1)';
        }
        $specsForZero = naab_ini_specs();
        if ($seconds === 0 && isset($specsForZero[$name]['zero_unlimited'])) {
            return naab_t('ui.unlimited') . ' (0)';
        }
        $display = number_format($seconds, 0, '.', ',') . ' ' . naab_t('unit.seconds');
        if ($seconds >= 60) {
            $hours = intdiv($seconds, 3600);
            $minutes = intdiv($seconds % 3600, 60);
            $parts = [];
            if ($hours > 0) {
                $parts[] = $hours . ' ' . ($hours === 1 ? naab_t('unit.hour') : naab_t('unit.hours'));
            }
            if ($minutes > 0) {
                $parts[] = $minutes . ' ' . ($minutes === 1 ? naab_t('unit.minute') : naab_t('unit.minutes'));
            }
            if ($parts) {
                $display .= ' (' . implode(' ', $parts) . ')';
            }
        }
        return $display;
    }
    if ($unit === 'megabytes') {
        $mb = naab_ini_numeric($raw, 'megabytes');
        if ($mb === null) {
            return $raw;
        }
        return (floor($mb) == $mb ? number_format($mb, 0, '.', ',') : number_format($mb, 2, '.', '')) . ' MB';
    }
    if ($unit === 'kilobytes') {
        $kb = naab_parse_bytes($raw);
        if ($kb === null) {
            return $raw;
        }
        return naab_fmt_bytes($kb * 1024);
    }
    if ($unit === 'bytes') {
        $bytes = naab_parse_bytes($raw);
        if ($bytes === null) {
            return $raw;
        }
        if ($bytes < 0) {
            return naab_t('ui.unlimited') . ' (' . $raw . ')';
        }
        $specsForZero = naab_ini_specs();
        if ($bytes === 0 && isset($specsForZero[$name]['zero_unlimited'])) {
            return naab_t('ui.unlimited') . ' (0)';
        }
        if ($bytes >= 1024 || preg_match('/[KMGTP]B?$/i', $raw)) {
            return $raw . ' (' . naab_fmt_bytes($bytes) . ')';
        }
        return $raw;
    }
    if ($unit === 'count') {
        if (!is_numeric($raw)) {
            return $raw;
        }
        $count = number_format((float) $raw, 0, '.', ',');
        if ($name === 'opcache.max_accelerated_files') {
            $count .= ' ' . naab_t('unit.entries');
        }
        return $count;
    }
    if ($unit === 'percent') {
        return is_numeric($raw) ? $raw . '%' : $raw;
    }
    if ($unit === 'minutes') {
        return is_numeric($raw) ? number_format((float) $raw, 0, '.', ',') . ' ' . ((float) $raw === 1.0 ? naab_t('unit.minute') : naab_t('unit.minutes')) : $raw;
    }
    if ($unit === 'milliseconds') {
        return is_numeric($raw) ? number_format((float) $raw, 0, '.', ',') . ' ms' : $raw;
    }
    if ($unit === 'bitmask') {
        return is_numeric($raw) ? naab_error_reporting_text((int) $raw) : $raw;
    }
    return $raw;
}

/** Directives whose effective value is a filesystem path. */
function naab_ini_is_path($name)
{
    return in_array($name, [
        'open_basedir', 'upload_tmp_dir', 'sys_temp_dir', 'session.save_path',
        'include_path', 'error_log', 'extension_dir',
    ], true);
}

/** Backwards-compatible wrapper used by PHP runtime values. */
function naab_ini_display_value($name, $value)
{
    return naab_ini_format_value($name, $value, 'bytes');
}

function naab_ini_status(array $spec, $current, array $ctx = [])
{
    if ($current === null) {
        return NStatus::UNKNOWN;
    }
    $type = isset($spec['type']) ? $spec['type'] : 'info';
    $raw = trim((string) $current);

    if ($type === 'bytes_min') {
        $bytes = naab_parse_bytes($raw);
        if ($bytes === null) {
            return NStatus::UNKNOWN;
        }
        if ($bytes < 0 || ($bytes === 0 && !empty($spec['zero_unlimited']))) {
            return NStatus::INFO;
        }
        return $bytes >= $spec['min'] ? NStatus::GOOD : NStatus::WARNING;
    }
    if ($type === 'mb_min') {
        $mb = naab_ini_numeric($raw, 'megabytes');
        if ($mb === null) {
            return NStatus::UNKNOWN;
        }
        return $mb >= $spec['min'] ? NStatus::GOOD : NStatus::WARNING;
    }
    if ($type === 'seconds_min' || $type === 'count_min') {
        $n = naab_ini_numeric($raw);
        if ($n === null) {
            return NStatus::UNKNOWN;
        }
        if ($n <= 0.0 && !empty($spec['zero_unlimited'])) {
            return NStatus::INFO;
        }
        return $n >= $spec['min'] ? NStatus::GOOD : NStatus::WARNING;
    }
    if ($type === 'bool' || $type === 'context_bool' || $type === 'preference_bool') {
        $b = naab_ini_bool($raw);
        if ($b === null) {
            return NStatus::UNKNOWN;
        }
        if ($type === 'preference_bool') {
            return $b === $spec['expect'] ? NStatus::GOOD : NStatus::INFO;
        }
        if ($type === 'context_bool' && isset($spec['context'])) {
            if ($spec['context'] === 'cookie_secure' && !naab_is_https()) {
                return NStatus::INFO;
            }
            if ($spec['context'] === 'html_errors') {
                $display = isset($ctx['php']['display_errors']) ? $ctx['php']['display_errors'] : null;
                if ($display !== null && naab_ini_bool($display) === false) {
                    return NStatus::INFO;
                }
            }
        }
        if ($b === $spec['expect']) {
            return NStatus::GOOD;
        }
        return isset($spec['severity']) ? $spec['severity'] : NStatus::WARNING;
    }
    if ($type === 'enum') {
        return in_array(strtolower($raw), $spec['allowed'], true) ? NStatus::GOOD : NStatus::WARNING;
    }
    if ($type === 'nonempty') {
        return $raw !== '' ? NStatus::GOOD : NStatus::WARNING;
    }
    return NStatus::INFO;
}

/* ---------------------------------------------------------------------------
 * PHP runtime
 * -------------------------------------------------------------------------*/

function naab_build_php_runtime(array $ctx)
{
    if (!is_array($ctx['php'])) {
        return naab_unavailable_section('php_runtime', 'section.php_runtime', 'code');
    }
    $p = $ctx['php'];
    $assessment = naab_php_version_assessment($p['version']);
    $groups = [];
    $binaryLabels = [
        'fpm' => 'php.binary_fpm', 'apache_module' => 'php.binary_apache',
        'cli' => 'php.binary_cli', 'cgi' => 'php.binary_cgi', 'php' => 'php.binary_current',
    ];
    $binaryLabel = isset($binaryLabels[$p['php_binary_role']]) ? $binaryLabels[$p['php_binary_role']] : 'php.binary_current';

    $groups[] = naab_group('group.php_core', [
        naab_item('php.version', $p['version'], $assessment['status'], [
            'desc' => $assessment['note'],
            'rec'  => isset($assessment['eol']) ? 'rec.php_eol|' . $assessment['eol'] : null,
        ]),
        naab_item('php.version_id', (string) $p['version_id'], NStatus::INFO),
        naab_item('php.sapi', $p['sapi'], NStatus::INFO),
        naab_item('php.zend_version', $p['zend_version'], NStatus::INFO),
        naab_item('php.zend_extension', $p['zend_extension'], NStatus::INFO),
        naab_item('php.architecture', $p['architecture'], NStatus::INFO),
        naab_item('php.int_size', $p['int_size'] . ' bytes (' . $p['int_size_bits'] . '-bit)', NStatus::INFO, ['desc' => 'desc.int_size', 'source' => 'PHP_INT_SIZE']),
        naab_item('php.os', $p['os'], NStatus::INFO),
        naab_item('php.os_family', $p['family'], NStatus::INFO),
        naab_item('php.thread_safe', naab_fmt_bool($p['thread_safe']), NStatus::INFO, ['desc' => 'desc.zts']),
        naab_item('php.debug_build', naab_fmt_bool($p['debug_build']), NStatus::INFO),
    ]);

    $configFileItems = [
        naab_item('php.ini_file', naab_mask_path($p['ini_file']), NStatus::INFO),
        naab_item('php.ini_scanned', $p['ini_scanned'] !== null ? naab_mask_path($p['ini_scanned']) : null, NStatus::INFO, ['desc' => 'desc.ini_scanned']),
        naab_item('php.include_path', $p['include_path'] !== null ? naab_mask_path($p['include_path']) : null, NStatus::INFO),
        naab_item('php.timezone', $p['timezone'], NStatus::INFO),
        naab_item('php.current_time', date('Y-m-d H:i:s'), NStatus::INFO, ['desc' => 'desc.server_now']),
        naab_item($binaryLabel, $p['php_binary'] !== null ? naab_mask_path($p['php_binary']) : null, NStatus::INFO, ['id' => 'php.current_binary', 'desc' => 'desc.php_current_binary', 'source' => 'PHP_BINARY']),
    ];
    // Only list the CLI binary separately when it differs from the current
    // process binary; under CLI the two rows would be exact duplicates.
    if ($p['php_cli_binary'] !== $p['php_binary']) {
        $configFileItems[] = naab_item('php.binary_cli', $p['php_cli_binary'] !== null ? naab_mask_path($p['php_cli_binary']) : naab_t('ui.not_detected'), NStatus::INFO, [
            'id' => 'php.binary_cli',
            'desc' => $p['php_cli_binary'] !== null ? 'desc.php_cli_binary' : 'desc.php_cli_binary_unavailable',
            'source' => 'PHP_BINDIR / fixed paths',
            'availability' => $p['php_cli_binary'] !== null ? 'available' : 'not_detected',
        ]);
    }
    $groups[] = naab_group('group.php_config_files', $configFileItems);

    $memLimitRaw = trim((string) $p['memory_limit']);
    $memLimitDisplay = $memLimitRaw === '-1' ? (naab_t('ui.unlimited') . ' (-1)') : naab_ini_display_value('memory_limit', $p['memory_limit']);
    $groups[] = naab_group('group.php_limits', [
        naab_item('php.memory_limit', $memLimitDisplay, NStatus::INFO),
        naab_item('php.upload_max', $p['upload_max'], NStatus::INFO),
        naab_item('php.post_max', $p['post_max'], NStatus::INFO),
        naab_item('php.max_exec', naab_ini_format_value('max_execution_time', $p['max_exec'], 'seconds'), NStatus::INFO),
        naab_item('php.max_input_time', naab_ini_format_value('max_input_time', $p['max_input_time'], 'seconds'), NStatus::INFO),
        naab_item('php.max_input_vars', $p['max_input_vars'], NStatus::INFO),
        naab_item('php.max_file_uploads', $p['max_file_uploads'], NStatus::INFO),
        naab_item('php.output_buffering', $p['output_buffering'], NStatus::INFO),
        naab_item('php.socket_timeout', naab_ini_format_value('default_socket_timeout', $p['default_socket_timeout'], 'seconds'), NStatus::INFO),
        naab_item('php.zlib_compression', naab_fmt_bool(naab_ini_bool($p['zlib_compression'])), NStatus::INFO),
    ]);

    $groups[] = naab_group('group.php_flags', [
        naab_item('php.file_uploads', naab_fmt_bool(naab_ini_bool($p['file_uploads'])), NStatus::INFO),
        naab_item('php.short_open_tag', naab_fmt_bool(naab_ini_bool($p['short_open_tag'])), NStatus::INFO),
        naab_item('php.allow_url_fopen', naab_fmt_bool(naab_ini_bool($p['allow_url_fopen'])), NStatus::INFO),
        naab_item('php.allow_url_include', naab_fmt_bool(naab_ini_bool($p['allow_url_include'])), NStatus::INFO),
        naab_item('php.disabled_functions', !empty($p['disabled_functions_unavailable']) ? null : ($p['disabled_functions'] !== null && trim((string) $p['disabled_functions']) !== '' ? naab_truncate($p['disabled_functions'], 300) : naab_t('ui.none')), NStatus::INFO),
        naab_item('php.open_basedir', $p['open_basedir'] !== null && trim((string) $p['open_basedir']) !== '' ? naab_mask_path($p['open_basedir']) : naab_t('ui.not_configured'), NStatus::INFO, [
            'desc' => 'ini.desc.open_basedir',
            'availability' => $p['open_basedir'] !== null && trim((string) $p['open_basedir']) !== '' ? 'available' : 'not_configured',
        ]),
        naab_item('php.error_reporting', $p['error_reporting_text'], NStatus::INFO, [
            'desc' => 'ini.desc.error_reporting',
            'details' => [['label' => 'ini.raw_value', 'value' => $p['error_reporting'] !== null ? (string) $p['error_reporting'] : null]],
            'source' => 'error_reporting()',
        ]),
        naab_item('php.log_errors', naab_fmt_bool(naab_ini_bool($p['log_errors'])), NStatus::INFO),
        naab_item('php.display_errors', in_array(strtolower(trim((string) $p['display_errors'])), ['stdout', 'stderr'], true) ? strtolower(trim((string) $p['display_errors'])) : naab_fmt_bool(naab_ini_bool($p['display_errors'])), NStatus::INFO),
        // Tri-state: null means unobservable (function/extension check
        // disabled), reported Unknown/restricted, never a definite No.
        !isset($p['session_enabled']) || $p['session_enabled'] === null
            ? naab_item('php.session_support', null, NStatus::UNKNOWN, ['availability' => 'restricted'])
            : naab_item('php.session_support', $p['session_enabled'] ? naab_t('ui.available') : naab_t('ui.not_available'), $p['session_enabled'] ? NStatus::GOOD : NStatus::WARNING, ['availability' => $p['session_enabled'] ? 'available' : 'not_available']),
        !isset($p['opcache_available']) || $p['opcache_available'] === null
            ? naab_item('php.opcache_available', null, NStatus::UNKNOWN, ['availability' => 'restricted'])
            : naab_item('php.opcache_available', $p['opcache_available'] ? naab_t('ui.available') : naab_t('ui.not_available'), $p['opcache_available'] ? NStatus::GOOD : NStatus::INFO, ['availability' => $p['opcache_available'] ? 'available' : 'not_available']),
    ]);

    $memPercent = null;
    $limitBytes = naab_parse_bytes($p['memory_limit']);
    if ($limitBytes !== null && $limitBytes > 0 && $p['memory'] !== null) {
        $memPercent = round(($p['memory'] / $limitBytes) * 100, 1);
    }
    $groups[] = naab_group('group.php_process', [
        naab_item('php.memory_usage', naab_fmt_bytes($p['memory']), NStatus::INFO, ['source' => 'memory_get_usage(true)']),
        naab_item('php.memory_peak', naab_fmt_bytes($p['peak']), NStatus::INFO, ['source' => 'memory_get_peak_usage(true)']),
        naab_item('php.memory_of_limit', $memPercent !== null ? $memPercent . '%' : null, NStatus::INFO, ['progress' => naab_progress($memPercent)]),
        naab_item('php.pid', $p['pid'], NStatus::INFO),
        naab_item('php.current_user', $p['current_user'], NStatus::INFO),
        naab_item('php.process_user', $p['process_user'], NStatus::INFO, ['desc' => 'desc.process_user']),
        naab_item('php.cpu_time', $p['rusage'] !== null && $p['rusage']['user'] !== null ? round((float) $p['rusage']['user'] + (float) $p['rusage']['system'], 3) . ' s' : null, NStatus::INFO, [
            'source' => 'getrusage()',
            'desc' => 'desc.cpu_time_cumulative',
        ]),
        naab_item('php.gc_enabled', naab_fmt_bool($p['gc_enabled']), NStatus::INFO),
        naab_item('php.realpath_size', $p['realpath_size'], NStatus::INFO),
        naab_item('php.realpath_ttl', $p['realpath_ttl'], NStatus::INFO),
    ]);

    $uploadDisplay = null;
    $uploadAvailability = 'not_configured';
    if (!empty($p['upload_tmp_explicit'])) {
        $uploadDisplay = $p['upload_tmp'] !== null ? naab_mask_path($p['upload_tmp']) : null;
        $uploadAvailability = 'available';
    } elseif ($p['upload_tmp_effective'] !== null) {
        $uploadDisplay = naab_t('ini.upload_tmp_default') . ': ' . naab_mask_path($p['upload_tmp_effective']);
    } else {
        $uploadDisplay = naab_t('ini.upload_tmp_unavailable');
    }
    $uploadDetails = [
        ['label' => 'perm.upload_configured', 'value' => !empty($p['upload_tmp_explicit']) ? naab_t('ui.yes') : naab_t('ui.no')],
    ];
    if ($p['upload_tmp_writable'] !== null) {
        $uploadDetails[] = ['label' => 'details.writable', 'value' => $p['upload_tmp_writable'] ? naab_t('ui.yes') : naab_t('ui.no')];
    }
    $groups[] = naab_group('group.php_inventory', [
        naab_item('php.loaded_extensions', $p['loaded_extensions'] !== null ? (string) $p['loaded_extensions'] : null, NStatus::INFO, ['desc' => 'desc.ext_loaded', 'source' => 'get_loaded_extensions()']),
        naab_item('php.zend_extensions', $p['zend_extensions'] !== null ? (string) $p['zend_extensions'] : null, NStatus::INFO, ['desc' => 'desc.ext_zend', 'source' => 'get_loaded_extensions(true)']),
        naab_item('php.php_binary', $p['php_binary'] !== null ? naab_mask_path($p['php_binary']) : null, NStatus::INFO, ['desc' => 'desc.php_current_binary', 'reference' => 'php.current_binary']),
        naab_item('php.sys_temp', $p['sys_temp'] !== null ? naab_mask_path($p['sys_temp']) : null, NStatus::INFO),
        naab_item('php.upload_tmp', $uploadDisplay, NStatus::INFO, ['desc' => 'ini.desc.upload_tmp_dir', 'availability' => $uploadAvailability, 'details' => $uploadDetails]),
    ]);

    return naab_section('php_runtime', 'section.php_runtime', 'code', $groups, ['note.php_runtime']);
}

/* ---------------------------------------------------------------------------
 * Extensions
 * -------------------------------------------------------------------------*/

function naab_build_extensions(array $ctx)
{
    if (!is_array($ctx['extensions'])) {
        return naab_unavailable_section('php_extensions', 'section.php_extensions', 'puzzle');
    }
    $ext = $ctx['extensions'];
    $groups = [];
    $phpCount = isset($ext['php_count']) ? $ext['php_count'] : null;
    $zend = isset($ext['zend_count']) ? $ext['zend_count'] : null;

    $extTotal = isset($ext['total']) ? $ext['total'] : null;
    $groups[] = naab_group('group.ext_summary', [
        naab_item('ext.total', $extTotal !== null ? (string) $extTotal : null, NStatus::INFO, [
            'desc' => 'desc.ext_total',
            'availability' => $extTotal !== null ? 'available' : 'unknown',
            'source' => 'canonical module identities',
            'details' => [
                ['label' => 'ext.raw_php_count', 'value' => isset($ext['raw_regular_count']) && $ext['raw_regular_count'] !== null ? (string) $ext['raw_regular_count'] : naab_t('ui.unknown')],
                ['label' => 'ext.raw_zend_count', 'value' => isset($ext['raw_zend_count']) && $ext['raw_zend_count'] !== null ? (string) $ext['raw_zend_count'] : naab_t('ui.unknown')],
            ],
        ]),
        naab_item('ext.loaded_php', $phpCount !== null ? (string) $phpCount : null, NStatus::INFO, ['desc' => 'desc.ext_loaded', 'source' => 'canonical PHP modules']),
        naab_item('ext.loaded_zend', $zend !== null ? (string) $zend : null, NStatus::INFO, ['desc' => 'desc.ext_zend', 'source' => 'canonical Zend modules']),
        naab_item('ext.count_note', 'PHP + Zend', NStatus::INFO, ['desc' => 'desc.ext_count_policy', 'availability' => 'available', 'source' => 'unique module identities']),
    ]);

    if (!empty($ext['list'])) {
        $categoryGroups = [];
        foreach ($ext['list'] as $e) {
            $categoryGroups[$e['category']][] = $e;
        }
        $order = ['extcat.core', 'extcat.database', 'extcat.security', 'extcat.network', 'extcat.image', 'extcat.xml', 'extcat.performance', 'extcat.text', 'extcat.archive', 'extcat.system', 'extcat.other'];
        foreach ($order as $category) {
            if (empty($categoryGroups[$category])) {
                continue;
            }
            $items = [];
            foreach ($categoryGroups[$category] as $e) {
                $typeLabel = $e['type'] === 'zend' ? naab_t('ext.type_zend') : naab_t('ext.type_php');
                $loaded = $e['version'] === null;
                $status = $loaded ? NStatus::INFO : NStatus::GOOD;
                $versionField = $loaded ? naab_t('ext.version_unavailable') : $e['version'];
                $versionCell = $versionField;
                $functionCell = $e['functions'] !== null ? (string) $e['functions'] : naab_t('ui.not_available');
                $items[] = naab_item($e['name'], $versionField, $status, [
                    'id'     => 'ext.' . strtolower($e['name']),
                    'desc'   => $loaded ? 'ext.desc.loaded_no_version' : 'ext.desc.dynamic',
                    'source' => implode(' + ', $e['sources']),
                    'availability' => 'available',
                    'version_kind' => 'php_extension',
                    'details' => [['label' => 'ext.detected_names', 'value' => implode(', ', $e['detected_names'])]],
                    'cells'  => [$e['name'], $versionCell, $typeLabel, $functionCell],
                    'search' => $e['name'] . ' ' . implode(' ', $e['detected_names']) . ' ' . $category . ' ' . $e['type'],
                ]);
            }
            $groups[] = [
                'label'   => $category,
                'columns' => ['ext.name', 'ext.version', 'ext.type', 'ext.functions'],
                'items'   => $items,
                'note'    => null,
            ];
            unset($categoryGroups[$category]);
        }
        // Defensive: a future category is still shown instead of being dropped.
        foreach ($categoryGroups as $category => $entries) {
            $items = [];
            foreach ($entries as $e) {
                $loaded = $e['version'] === null;
                $versionField = $loaded ? naab_t('ext.version_unavailable') : $e['version'];
                $items[] = naab_item($e['name'], $versionField, $loaded ? NStatus::INFO : NStatus::GOOD, [
                    'id'     => 'ext.' . strtolower($e['name']),
                    'desc'   => $loaded ? 'ext.desc.loaded_no_version' : 'ext.desc.dynamic',
                    'availability' => 'available',
                    'version_kind' => 'php_extension',
                    'cells'  => [$e['name'], $versionField, $e['type'] === 'zend' ? naab_t('ext.type_zend') : naab_t('ext.type_php'), $e['functions'] !== null ? (string) $e['functions'] : naab_t('ui.not_available')],
                    'search' => $e['name'] . ' ' . $category . ' ' . $e['type'],
                ]);
            }
            $groups[] = ['label' => $category, 'columns' => ['ext.name', 'ext.version', 'ext.type', 'ext.functions'], 'items' => $items, 'note' => null];
        }
    } else {
        $groups[] = naab_group('group.ext_empty', [naab_item('ext.none', null, NStatus::UNKNOWN, ['desc' => 'desc.ext_none', 'availability' => 'not_available'])]);
    }

    $pdoDrivers = class_exists('PDO') ? @PDO::getAvailableDrivers() : null;
    $pdoDriversText = is_array($pdoDrivers) ? ($pdoDrivers ? implode(', ', $pdoDrivers) : naab_t('ui.none')) : null;
    $metaItems = [
        naab_item('ext.openssl_version', defined('OPENSSL_VERSION_TEXT') ? naab_safe_version(OPENSSL_VERSION_TEXT) : null, NStatus::INFO, ['version_kind' => 'linked_library', 'source' => 'OPENSSL_VERSION_TEXT']),
        naab_item('ext.icu_version', defined('INTL_ICU_VERSION') ? naab_safe_version(INTL_ICU_VERSION) : null, NStatus::INFO, ['version_kind' => 'linked_library', 'source' => 'INTL_ICU_VERSION']),
        naab_item('ext.libxml_version', defined('LIBXML_DOTTED_VERSION') ? naab_safe_version(LIBXML_DOTTED_VERSION) : null, NStatus::INFO, ['version_kind' => 'linked_library', 'source' => 'LIBXML_DOTTED_VERSION']),
        naab_item('ext.libzip_version', defined('ZipArchive::LIBZIP_VERSION') ? naab_safe_version(ZipArchive::LIBZIP_VERSION) : null, NStatus::INFO, ['version_kind' => 'linked_library', 'source' => 'ZipArchive::LIBZIP_VERSION']),
        naab_item('ext.sodium_version', defined('SODIUM_LIBRARY_VERSION') ? naab_safe_version(SODIUM_LIBRARY_VERSION) : null, NStatus::INFO, ['version_kind' => 'linked_library', 'source' => 'SODIUM_LIBRARY_VERSION']),
        naab_item('ext.pdo_drivers', $pdoDriversText, NStatus::INFO, ['source' => 'PDO::getAvailableDrivers()', 'version_kind' => 'api_identifier']),
    ];
    $groups[] = naab_group('group.ext_meta', $metaItems, 'note.ext_library_versions');

    return naab_section('php_extensions', 'section.php_extensions', 'puzzle', $groups, ['note.ext_dynamic']);
}

/* ---------------------------------------------------------------------------
 * PHP configuration table
 * -------------------------------------------------------------------------*/

/**
 * Canonical assessment of one INI directive.
 *
 * Configuration and Security both consume this result so the effective value
 * and status cannot disagree. The raw master/local values are preserved.
 */
/** Semantic (not textual) equality of two raw INI values. */
function naab_ini_values_equal($a, $b, $unit = null, $type = null)
{
    $a = trim((string) $a);
    $b = trim((string) $b);
    if ($a === $b) {
        return true;
    }
    if ($type === 'bool' || $type === 'context_bool' || $type === 'preference_bool') {
        $ba = naab_ini_bool($a);
        $bb = naab_ini_bool($b);
        return $ba !== null && $bb !== null && $ba === $bb;
    }
    if ($unit === 'bytes') {
        $pa = naab_parse_bytes($a);
        $pb = naab_parse_bytes($b);
        if ($pa !== null && $pb !== null) {
            return $pa === $pb;
        }
    }
    if ($unit === 'megabytes') {
        $na = naab_ini_numeric($a, 'megabytes');
        $nb = naab_ini_numeric($b, 'megabytes');
        if ($na !== null && $nb !== null) {
            return $na === $nb;
        }
    }
    if (is_numeric($a) && is_numeric($b)) {
        return (float) $a === (float) $b;
    }
    return false;
}

function naab_ini_assess(array $ctx, $name)
{
    $specs = naab_ini_specs();
    $spec = isset($specs[$name]) ? $specs[$name] : ['type' => 'info', 'recommended' => '—', 'desc' => 'ini.desc.generic'];
    $local = naab_ini_get($ctx, $name, 'local');
    $master = naab_ini_get($ctx, $name, 'master');
    $iniObservable = isset($ctx['php_config']['ini_available'])
        ? (bool) $ctx['php_config']['ini_available']
        : (function_exists('ini_get_all') || function_exists('ini_get'));
    $exists = isset($ctx['php_config']['directives'][$name])
        || ($iniObservable && naab_safe_ini_get($name) !== false);
    $recommended = isset($spec['recommended']) ? $spec['recommended'] : '—';
    $rec = ($recommended !== '—' && $recommended !== '') ? 'rec.value|' . $recommended : null;
    $type = isset($spec['type']) ? $spec['type'] : 'info';
    $unit = isset($spec['unit']) ? $spec['unit'] : null;
    $localRaw = $local === null ? '' : trim((string) $local);
    $masterRaw = $master === null ? '' : trim((string) $master);
    $configured = $exists && ($localRaw !== '' || $masterRaw !== '');
    $availability = $configured ? 'available' : 'not_configured';
    $details = [];
    $desc = isset($spec['desc']) ? $spec['desc'] : 'ini.desc.generic';
    $currentDisplay = null;
    $masterDisplay = null;

    if (!$exists) {
        // Absent from the table AND no ini function can observe it is
        // Unknown, not "Not supported": with ini_get+ini_get_all disabled
        // every directive would otherwise be fabricated as unsupported.
        $unobservable = !$iniObservable;
        return [
            'name' => $name, 'spec' => $spec, 'status' => NStatus::UNKNOWN,
            'availability' => $unobservable ? 'unknown' : 'not_supported',
            'display' => $unobservable ? naab_t('ui.unknown') : naab_t('ui.not_supported'),
            'master_display' => $unobservable ? naab_t('ui.unknown') : naab_t('ui.not_supported'),
            'rec' => null,
            'details' => [], 'raw' => null, 'configured' => false, 'overridden' => false,
            'desc' => $desc, 'unit' => $unit, 'recommended' => $recommended, 'type' => $type,
        ];
    }

    $errorReportingMask = null;
    if ($type === 'bool' || $type === 'context_bool' || $type === 'preference_bool') {
        // display_errors is tri-state in PHP: Off / On (stdout) / stderr.
        // Rendering stderr|stdout as "Off" would invert the truth.
        $boolDisplay = function ($raw) {
            $token = strtolower(trim((string) $raw));
            if ($token === 'stdout' || $token === 'stderr') {
                return $token;
            }
            $b = naab_ini_bool($raw);
            // An unparseable token (php -d display_errors=banana) is stored
            // verbatim by PHP: show Unknown, never a fabricated Off.
            return $b === null ? naab_t('ui.unknown') : naab_fmt_bool($b);
        };
        $currentDisplay = $boolDisplay($localRaw);
        $masterDisplay = $boolDisplay($masterRaw);
        if ($type === 'context_bool' && isset($spec['context']) && $spec['context'] === 'cookie_secure') {
            $desc = naab_is_https() ? 'ini.desc.session_cookie_secure' : 'desc.cookie_secure_http';
        }
        $details[] = ['label' => 'ini.effective_value', 'value' => $currentDisplay];
        $details[] = ['label' => 'ini.explicitly_configured', 'value' => $configured ? naab_t('ui.yes') : naab_t('ui.no')];
    } elseif ($name === 'error_reporting') {
        // ini values can be empty when no ini entry exists, although PHP
        // applies a compiled default; the runtime mask is the effective
        // current value in that case (never cast '' to a fabricated 0).
        $runtimeMask = naab_error_reporting_runtime();
        $errorReportingMask = is_numeric($localRaw) ? (int) $localRaw : $runtimeMask;
        // Master must not be fabricated from the (possibly overridden)
        // runtime mask when no master value is observable.
        $masterMask = is_numeric($masterRaw) ? (int) $masterRaw : null;
        $currentDisplay = naab_error_reporting_text($errorReportingMask);
        $masterDisplay = $masterMask !== null ? naab_error_reporting_text($masterMask) : naab_t('ui.unknown');
        $details[] = ['label' => 'ini.raw_value', 'value' => $errorReportingMask !== null ? (string) $errorReportingMask : naab_t('ui.unknown')];
        $rec = null;
    } elseif ($name === 'upload_tmp_dir' && $localRaw === '') {
        $upload = naab_upload_tmp_info();
        if ($upload['path'] !== null) {
            $currentDisplay = naab_t('ini.upload_tmp_default') . ': ' . naab_mask_path($upload['path']);
            $details[] = ['label' => 'details.writable', 'value' => $upload['writable'] === null ? naab_t('ui.unknown') : ($upload['writable'] ? naab_t('ui.yes') : naab_t('ui.no'))];
        } else {
            $currentDisplay = naab_t('ini.upload_tmp_unavailable');
        }
        $masterDisplay = $masterRaw === '' ? $currentDisplay : naab_ini_format_value($name, $master, $unit);
        $rec = null;
    } elseif ($name === 'open_basedir' && $localRaw === '') {
        $availability = 'not_configured';
        $currentDisplay = naab_t('ui.not_configured');
        $masterDisplay = $masterRaw === '' ? naab_t('ui.not_configured') : naab_ini_format_value($name, $master, $unit);
        $rec = null;
    } elseif ($name === 'session.save_path' && $localRaw === '') {
        $availability = 'not_configured';
        $currentDisplay = naab_t('ui.not_configured');
        $masterDisplay = $masterRaw === '' ? naab_t('ui.not_configured') : naab_ini_format_value($name, $master, $unit);
        $rec = null;
    } elseif ($name === 'session.cookie_samesite' && $localRaw === '') {
        $availability = 'not_configured';
        $currentDisplay = naab_t('ini.samesite_default');
        $masterDisplay = $masterRaw === '' ? $currentDisplay : naab_ini_format_value($name, $master, $unit);
        $rec = null;
    } elseif ($localRaw === '') {
        $currentDisplay = $name === 'disable_functions' ? naab_t('ui.none') : naab_t('ui.not_configured');
        $masterDisplay = $masterRaw === '' ? $currentDisplay : naab_ini_format_value($name, $master, $unit);
        $rec = null;
    } else {
        $currentDisplay = naab_truncate(naab_ini_format_value($name, $local, $unit), 300);
        $masterDisplay = $master === null ? naab_t('ui.unknown') : naab_truncate(naab_ini_format_value($name, $master, $unit), 300);
        if ($unit !== null) {
            $details[] = ['label' => 'ini.raw_value', 'value' => naab_truncate($localRaw, 200)];
        }
        $details[] = ['label' => 'ini.explicitly_configured', 'value' => $configured ? naab_t('ui.yes') : naab_t('ui.no')];
    }

    if ($master === null) {
        // No master value is observable (ini_get_all() unavailable): the
        // Master column must read Unknown in every branch above, never a
        // copy of the current value or a fabricated Off.
        $masterDisplay = naab_t('ui.unknown');
    }

    if ($currentDisplay !== null && $localRaw !== '' && naab_ini_is_path($name)) {
        $currentDisplay = naab_mask_path($currentDisplay);
    }
    if ($masterDisplay !== null && $masterRaw !== '' && naab_ini_is_path($name)) {
        $masterDisplay = naab_mask_path($masterDisplay);
    }
    $runtimeOverride = $exists && $master !== null && !naab_ini_values_equal($localRaw, $masterRaw, $unit, $type);
    $details[] = ['label' => 'ini.runtime_override', 'value' => $master === null ? naab_t('ui.unknown') : ($runtimeOverride ? naab_t('ui.yes') : naab_t('ui.no'))];

    $status = naab_ini_status($spec, $localRaw, $ctx);
    if ($localRaw === '' && ($type === 'bool' || $type === 'context_bool' || $type === 'preference_bool')) {
        // An empty boolean directive still has a definite effective value (Off).
        $status = naab_ini_status($spec, '0', $ctx);
    }
    if ($name === 'display_errors') {
        $token = strtolower($localRaw);
        if ($token === 'stdout') {
            // stdout means errors are shown to the client, like On.
            $status = isset($spec['severity']) ? $spec['severity'] : NStatus::WARNING;
        } elseif ($token === 'stderr') {
            // Errors go to the server log stream, not to the client.
            $status = NStatus::INFO;
        }
    }
    if ($name === 'session.cookie_samesite' && strtolower($localRaw) === 'none') {
        // SameSite=None is valid only with Secure; browsers reject
        // None without session.cookie_secure even on HTTPS.
        $cookieSecure = naab_ini_bool(naab_ini_get($ctx, 'session.cookie_secure', 'local'));
        $status = (naab_is_https() && $cookieSecure === true) ? NStatus::GOOD : NStatus::WARNING;
    }
    if ($name === 'date.timezone' && $localRaw !== '') {
        $validTz = function_exists('timezone_identifiers_list')
            ? in_array($localRaw, timezone_identifiers_list(), true)
            : true;
        if (!$validTz) {
            $status = NStatus::WARNING;
        }
    }
    if ($name === 'open_basedir' || $name === 'session.save_path') {
        $status = NStatus::INFO;
    }
    if ($name === 'upload_tmp_dir' && $localRaw === '') {
        $status = NStatus::INFO;
    }
    if ($name === 'session.cookie_samesite' && $localRaw === '') {
        $status = NStatus::INFO;
    }

    return [
        'name' => $name, 'spec' => $spec, 'status' => $status,
        'availability' => $availability, 'display' => $currentDisplay,
        'master_display' => $masterDisplay, 'rec' => $rec, 'details' => $details,
        'raw' => ($name === 'error_reporting' && $errorReportingMask !== null)
            ? (string) $errorReportingMask
            : ($localRaw === '' ? null : (naab_ini_is_path($name) ? naab_mask_path($localRaw) : $localRaw)), 'configured' => $configured, 'overridden' => $runtimeOverride,
        'desc' => $desc, 'unit' => $unit, 'recommended' => $recommended, 'type' => $type,
    ];
}

function naab_build_php_config(array $ctx)
{
    $groups = [];

    foreach (naab_ini_categories() as $groupKey => $names) {
        $items = [];
        foreach ($names as $name) {
            $a = naab_ini_assess($ctx, $name);
            $overridden = !empty($a['overridden']);
            // Path-bearing directives must not leak through a search string.
            $searchValue = naab_ini_is_path($name) ? (string) $a['display'] : (string) $a['raw'];
            $search = $name . ' ' . $searchValue . ' ' . (string) $a['master_display'] . ' ' . $a['recommended'];
            $items[] = naab_item($name, $a['display'], $a['status'], [
                'id'           => 'ini.' . $name,
                'desc'         => $a['desc'],
                'source'       => isset($ctx['php_config']['source']) && $ctx['php_config']['source'] !== null
                    ? $ctx['php_config']['source'] : 'ini_get_all() / ini_get()',
                'rec'          => $a['rec'],
                'availability' => $a['availability'],
                'details'      => $a['details'],
                'raw'          => $a['raw'],
                'unit'         => $a['unit'],
                'cells'        => [$name, $a['display'], $a['master_display'], naab_ini_type_label($a['type']), $a['recommended']],
                'search'       => $search,
                'overridden'   => $overridden,
            ]);
        }
        $groups[] = [
            'label'   => $groupKey,
            'columns' => ['ini.directive', 'ini.current', 'ini.master', 'ini.type', 'ini.recommended'],
            'items'   => $items,
            'note'    => 'note.ini_source',
            'type'    => 'ini',
        ];
    }

    return naab_section('php_config', 'section.php_config', 'sliders', $groups, ['note.ini_recommendation_limits']);
}

/* ---------------------------------------------------------------------------
 * Software & services
 * -------------------------------------------------------------------------*/

function naab_software_groups()
{
    return [
        'sw.languages'    => ['php_cli', 'python3', 'python', 'node', 'perl', 'ruby'],
        'sw.web_servers'  => ['nginx', 'apache', 'litespeed', 'php_fpm'],
        'sw.databases'    => ['mysql', 'psql', 'sqlite3'],
        'sw.cache'        => ['redis', 'memcached'],
        'sw.dev_tools'    => ['composer', 'git', 'npm', 'npx'],
        'sw.utilities'    => ['curl', 'wget', 'zip', 'unzip', 'tar', 'rsync'],
        'sw.media'        => ['imagemagick', 'ffmpeg'],
        'sw.containers'   => ['docker', 'podman', 'lxc'],
        'sw.system'       => ['systemctl', 'crontab', 'apt', 'dnf', 'yum', 'apk', 'pacman'],
    ];
}

function naab_build_software(array $ctx)
{
    if (!is_array($ctx['software'])) {
        return naab_unavailable_section('software', 'section.software', 'package');
    }
    $sw = $ctx['software'];
    $groups = [];
    $names = [
        'php_cli' => 'sw.php_cli', 'python3' => 'sw.python3', 'python' => 'sw.python',
        'node' => 'sw.node', 'perl' => 'sw.perl', 'ruby' => 'sw.ruby',
        'composer' => 'sw.composer', 'git' => 'sw.git', 'npm' => 'sw.npm', 'npx' => 'sw.npx',
        'curl' => 'sw.curl', 'wget' => 'sw.wget', 'zip' => 'sw.zip', 'unzip' => 'sw.unzip',
        'tar' => 'sw.tar', 'rsync' => 'sw.rsync', 'imagemagick' => 'sw.imagemagick',
        'ffmpeg' => 'sw.ffmpeg', 'docker' => 'sw.docker', 'podman' => 'sw.podman',
        'lxc' => 'sw.lxc', 'systemctl' => 'sw.systemctl', 'crontab' => 'sw.crontab',
        'apt' => 'sw.apt', 'dnf' => 'sw.dnf', 'yum' => 'sw.yum', 'apk' => 'sw.apk',
        'pacman' => 'sw.pacman', 'mysql' => 'sw.mysql', 'psql' => 'sw.psql',
        'redis' => 'sw.redis', 'memcached' => 'sw.memcached', 'sqlite3' => 'sw.sqlite3',
        'nginx' => 'sw.nginx', 'apache' => 'sw.apache', 'litespeed' => 'sw.litespeed', 'php_fpm' => 'sw.php_fpm',
    ];

    $runtimeVersion = isset($ctx['php']['version']) ? (string) $ctx['php']['version'] : PHP_VERSION;
    $pythonSameBinary = false;
    if (isset($sw['items']['python'], $sw['items']['python3'])
        && $sw['items']['python']['binary'] !== null && $sw['items']['python3']['binary'] !== null
        && $sw['items']['python']['version'] !== null
        && $sw['items']['python']['version'] === $sw['items']['python3']['version']) {
        $pythonReal = naab_fs_realpath($sw['items']['python']['binary']);
        $python3Real = naab_fs_realpath($sw['items']['python3']['binary']);
        $pythonSameBinary = ($pythonReal !== false && $python3Real !== false && $pythonReal === $python3Real)
            || $sw['items']['python']['binary'] === $sw['items']['python3']['binary'];
    }
    $statusByKey = [];
    foreach (naab_software_groups() as $groupKey => $keys) {
        $items = [];
        foreach ($keys as $key) {
            $entry = isset($sw['items'][$key]) ? $sw['items'][$key] : null;
            $labelKey = isset($names[$key]) ? $names[$key] : $key;
            $label = naab_t($labelKey);
            if ($entry === null) {
                continue;
            }
            $metadata = !empty($entry['metadata_only']);
            $ran = !empty($entry['probe']['ran']);
            $reason = isset($entry['probe']['reason']) ? (string) $entry['probe']['reason'] : null;
            $version = $entry['version'] !== null ? $entry['version'] : naab_t('ui.unknown');
            $availability = 'available';
            $versionSource = isset($entry['version_source']) ? $entry['version_source'] : null;
            $details = [];

            $lifecycleKeys = ['php_cli' => 'php', 'php_fpm' => 'php', 'python3' => 'python', 'python' => 'python', 'node' => 'node'];
            $lifecycle = null;
            if ($entry['version'] !== null && isset($lifecycleKeys[$key])) {
                $lifecycle = naab_lifecycle_assess($lifecycleKeys[$key], $entry['version']);
            }

            if ($entry['binary'] === null && !$metadata && !empty($entry['existence_unknown'])) {
                // Existence predicate disabled: absence is unprovable.
                $state = naab_t('sw.state_execution_unavailable');
                $status = NStatus::UNKNOWN;
                $availability = 'restricted';
            } elseif ($entry['binary'] === null && !$metadata) {
                $state = naab_t('sw.state_not_detected');
                $status = NStatus::INFO;
                $availability = 'not_detected';
            } elseif ($lifecycle !== null && $lifecycle['stage'] === 'eol') {
                $state = naab_t('sw.state_upstream_eol') . ' (' . $lifecycle['eol'] . ')';
                $status = NStatus::WARNING;
                $availability = 'detected';
            } elseif ($lifecycle !== null && $lifecycle['stage'] === 'security') {
                $state = naab_t('sw.state_security_only') . ' (' . $lifecycle['eol'] . ')';
                $status = NStatus::INFO;
                $availability = 'detected';
            } elseif ($metadata) {
                // A version filled from SERVER_SOFTWARE after a failed or
                // absent probe is metadata, never a successful version read.
                $state = naab_t('sw.state_metadata');
                $status = NStatus::INFO;
                $availability = 'detected';
            } elseif ($lifecycle !== null && $lifecycle['stage'] === 'unknown') {
                $state = naab_t('sw.state_version');
                $status = NStatus::INFO;
                $availability = 'detected';
            } elseif ($ran && $versionSource === 'command' && $entry['version'] !== null) {
                $state = naab_t('sw.state_version');
                $status = NStatus::GOOD;
                $availability = 'detected';
            } elseif ($entry['version'] !== null) {
                $state = naab_t('sw.state_version_metadata');
                $status = NStatus::INFO;
                $availability = 'detected';
            } elseif (!$sw['probes_enabled']) {
                $state = naab_t('sw.state_probe_disabled');
                $status = NStatus::INFO;
                $availability = $entry['binary'] !== null ? 'detected' : 'disabled';
            } elseif (!$sw['probe_available']) {
                $state = naab_t('sw.state_execution_unavailable');
                $status = NStatus::INFO;
                $availability = 'restricted';
            } else {
                $state = naab_t('sw.state_detected_no_version');
                $status = NStatus::INFO;
                $availability = 'detected';
            }

            if ($lifecycle !== null) {
                $details[] = ['label' => 'lifecycle.stage', 'value' => naab_t(naab_lifecycle_stage_key($lifecycle['stage']))];
                if ($lifecycle['eol'] !== null) {
                    $details[] = ['label' => 'lifecycle.eol_date', 'value' => $lifecycle['eol']];
                }
                $details[] = ['label' => 'lifecycle.source', 'value' => $lifecycle['source']];
                $details[] = ['label' => 'lifecycle.as_of', 'value' => $lifecycle['as_of']];
                $details[] = ['label' => 'lifecycle.scope', 'value' => naab_t('lifecycle.upstream_only')];
            }
            if ($reason !== null) {
                $details[] = ['label' => 'sw.probe_reason', 'value' => naab_t('sw.reason.' . $reason, $reason)];
            }
            if (!empty($entry['probe']['exit'])) {
                $details[] = ['label' => 'sw.exit_code', 'value' => (string) $entry['probe']['exit']];
            }
            if (!empty($entry['probe']['banner'])) {
                $details[] = ['label' => 'sw.raw_banner', 'value' => $entry['probe']['banner']];
            }
            if (!empty($entry['product'])) {
                $details[] = ['label' => 'sw.product', 'value' => $entry['product']];
            }
            if (!empty($entry['utility_version'])) {
                $details[] = ['label' => 'sw.utility_version', 'value' => $entry['utility_version']];
            }
            if ($key === 'mysql') {
                $details[] = ['label' => 'sw.database_server_version', 'value' => naab_t('db.server_version_not_tested')];
            }

            $binaryCell = $metadata
                ? ($entry['binary'] !== null ? naab_t('sw.request_metadata') . '; ' . naab_mask_path($entry['binary']) : naab_t('sw.request_metadata'))
                : ($entry['binary'] !== null ? naab_mask_path($entry['binary']) : naab_t('ui.none'));
            $desc = 'desc.sw_probe_state';
            if ($lifecycle !== null && $lifecycle['stage'] === 'eol') {
                $desc = 'desc.sw_lifecycle_eol';
            } elseif ($lifecycle !== null && $lifecycle['stage'] === 'security') {
                $desc = 'desc.sw_lifecycle_security';
            }
            $valueField = $entry['version'] !== null ? $entry['version'] : naab_t('ui.unknown');
            // PHP CLI/FPM at the runtime version is the same EOL finding as
            // php.version: reference it (copying its status) instead of
            // counting a second WARNING. A differing version stays counted.
            $reference = null;
            if (($key === 'php_cli' || $key === 'php_fpm')
                && $entry['version'] !== null && (string) $entry['version'] === $runtimeVersion) {
                $reference = 'php.version';
                $status = naab_php_version_assessment($runtimeVersion)['status'];
            } elseif ($key === 'python' && $pythonSameBinary && isset($statusByKey['python3'])) {
                $reference = 'sw.python3';
                $status = $statusByKey['python3'];
            }
            $statusByKey[$key] = $status;
            $itemExtra = [
                'id'           => 'sw.' . $key,
                'desc'         => $desc,
                'availability' => $availability,
                'rec'          => $lifecycle !== null && $lifecycle['stage'] === 'eol' ? 'rec.upstream_eol' : null,
                'details'      => $details,
                'version_kind' => isset($entry['version_kind']) ? $entry['version_kind'] : null,
                'raw'          => isset($entry['probe']['banner']) ? $entry['probe']['banner'] : null,
                'cells'        => [$label, $binaryCell, $version, $state],
                'search'       => $label . ' ' . $key . ' ' . (string) $version . ' ' . $binaryCell . ' ' . $state . ' ' . (string) $versionSource,
            ];
            if ($reference !== null) {
                $itemExtra['reference'] = $reference;
            }
            $items[] = naab_item($labelKey, $valueField, $status, $itemExtra);
        }
        if ($items) {
            $groups[] = [
                'label'   => $groupKey,
                'columns' => ['sw.name', 'sw.binary', 'sw.version', 'sw.state'],
                'items'   => $items,
                'note'    => $sw['probes_enabled'] ? 'note.software_probes_on' : 'note.software_probes_off',
            ];
        }
    }

    $probeNote = $sw['probes_enabled'] ? 'note.command_probes_on' : 'note.command_probes_off';
    $capability = $sw['probe_available'] ? naab_t('ui.available') : naab_t('ui.not_available');
    $policyItems = [
        naab_item('sw.probes_enabled', $sw['probes_enabled'] ? naab_t('ui.on') : naab_t('ui.off'), NStatus::INFO, ['desc' => 'desc.sw_probes_enabled']),
        naab_item('sw.probe_capability', $capability, NStatus::INFO, ['desc' => 'desc.sw_capability', 'details' => [['label' => 'sw.probe_reason', 'value' => naab_t('sw.reason.' . $sw['probe_reason'], $sw['probe_reason'])]]]),
        naab_item('sw.policy', naab_t('note.command_policy_short'), NStatus::INFO),
    ];
    if (!$sw['probes_enabled']) {
        $policyItems[] = naab_item('sw.skipped_notice', naab_t('sw.state_probe_disabled'), NStatus::INFO, ['desc' => 'desc.sw_disabled_explain', 'availability' => 'disabled']);
    } elseif (!$sw['probe_available']) {
        $policyItems[] = naab_item('sw.skipped_notice', naab_t('sw.state_execution_unavailable'), NStatus::INFO, ['desc' => 'desc.sw_unavailable_explain', 'availability' => 'restricted']);
    }
    $groups[] = naab_group('group.sw_policy', $policyItems, $probeNote);

    return naab_section('software', 'section.software', 'package', $groups, ['note.software_limits']);
}

/* ---------------------------------------------------------------------------
 * Database drivers
 * -------------------------------------------------------------------------*/

function naab_build_database(array $ctx)
{
    if (!is_array($ctx['database'])) {
        return naab_unavailable_section('database', 'section.database', 'database');
    }
    $db = $ctx['database'];
    $groups = [];

    $names = [
        'mysqli' => 'MySQLi', 'pdo' => 'PDO', 'pdo_mysql' => 'PDO MySQL',
        'pgsql' => 'PostgreSQL (pgsql)', 'pdo_pgsql' => 'PDO PostgreSQL',
        'sqlite3' => 'SQLite3', 'pdo_sqlite' => 'PDO SQLite',
        'sqlsrv' => 'SQL Server (sqlsrv)', 'pdo_sqlsrv' => 'PDO SQL Server',
        'oci8' => 'OCI8', 'mongodb' => 'MongoDB', 'interbase' => 'Firebird (interbase)',
        'pdo_firebird' => 'PDO Firebird', 'odbc' => 'ODBC', 'pdo_odbc' => 'PDO ODBC',
    ];

    $items = [];
    foreach ($db['items'] as $key => $entry) {
        $name = isset($names[$key]) ? $names[$key] : $key;
        $loaded = isset($entry['loaded']) ? $entry['loaded'] : null;
        $pdoCell = $loaded && isset($entry['pdo_driver']) && $entry['pdo_driver'] !== null
            ? $entry['pdo_driver']
            : ($loaded ? naab_t('ui.not_applicable') : ($loaded === null ? naab_t('ui.unknown') : naab_t('ui.not_available')));
        $versionCell = isset($entry['version']) && $entry['version'] !== null ? $entry['version'] : naab_t('ui.unknown');
        $items[] = naab_item(
            $name,
            $loaded === null ? null : ($loaded ? naab_t('ui.available') : naab_t('ui.not_available')),
            $loaded === null ? NStatus::UNKNOWN : ($loaded ? NStatus::GOOD : NStatus::INFO),
            [
                'id'           => 'db.' . $key,
                'desc'         => 'desc.db_driver_scope',
                'availability' => $loaded === null ? 'restricted' : ($loaded ? 'installed' : 'not_installed'),
                'cells'        => [
                    $name,
                    $loaded === null ? naab_t('ui.unknown') : ($loaded ? naab_t('ui.yes') : naab_t('ui.no')),
                    $pdoCell,
                    $versionCell,
                    naab_t('db.service_unknown'),
                ],
                'search'       => $key . ' ' . $name . ' ' . $pdoCell,
            ]
        );
    }

    $groups[] = [
        'label'   => 'group.db_drivers',
        'columns' => ['db.driver', 'db.extension_loaded', 'db.pdo_driver', 'db.client_version', 'db.service_status'],
        'items'   => $items,
        'note'    => 'note.db_no_connection',
    ];

    $groups[] = naab_group('group.db_pdo', [
        naab_item('db.pdo_drivers', $db['pdo_drivers'], NStatus::INFO, ['source' => 'PDO::getAvailableDrivers()']),
        naab_item('db.connection_tested', naab_t('ui.no'), NStatus::INFO, ['desc' => 'desc.db_no_connection']),
        naab_item('db.service_status', naab_t('db.service_unknown'), NStatus::INFO, ['desc' => 'desc.db_service_unknown']),
    ]);

    return naab_section('database', 'section.database', 'database', $groups, ['note.db_security']);
}

/* ---------------------------------------------------------------------------
 * Cache & performance
 * -------------------------------------------------------------------------*/

function naab_build_cache(array $ctx)
{
    if (!is_array($ctx['cache'])) {
        return naab_unavailable_section('cache', 'section.cache', 'bolt');
    }
    $c = $ctx['cache'];
    $groups = [];
    $o = isset($c['opcache']) ? $c['opcache'] : null;
    // Older/synthetic contexts may not carry opcache_loaded; a status array
    // can only exist when the extension was loaded to produce it.
    $opcacheLoaded = array_key_exists('opcache_loaded', $c) ? $c['opcache_loaded'] : ($o !== null ? true : false);
    if ($opcacheLoaded === null && $o !== null) {
        $opcacheLoaded = true;
    }

    if ($opcacheLoaded === null) {
        $groups[] = naab_group('group.opcache', [
            naab_item('cache.opcache_available', null, NStatus::UNKNOWN, ['desc' => 'desc.opcache_unavailable', 'availability' => 'restricted']),
        ]);
    } elseif (!$opcacheLoaded) {
        $groups[] = naab_group('group.opcache', [
            naab_item('cache.opcache_available', naab_t('ui.not_available'), NStatus::INFO, ['desc' => 'desc.opcache_unavailable', 'availability' => 'not_available']),
        ]);
    } elseif ($o !== null && !empty($o['enabled']) && empty($o['restricted'])) {
        $hitRate = isset($o['hit_rate']) ? $o['hit_rate'] : null;
        $hits = isset($o['hits']) ? $o['hits'] : null;
        $misses = isset($o['misses']) ? $o['misses'] : null;
        $groups[] = naab_group('group.opcache', [
            naab_item('cache.opcache_enabled', naab_t('ui.on'), NStatus::GOOD, ['source' => 'opcache_get_status(false)', 'availability' => 'available']),
            // n/a before any lookup (hits+misses=0), unknown if unobserved.
            $hitRate !== null
                ? naab_item('cache.opcache_hit_rate', $hitRate . '%', NStatus::INFO, ['availability' => 'available'])
                : (($hits !== null && $misses !== null)
                    ? naab_item('cache.opcache_hit_rate', naab_t('ui.not_available'), NStatus::INFO, ['availability' => 'not_available'])
                    : naab_item('cache.opcache_hit_rate', null, NStatus::UNKNOWN, ['availability' => 'unknown'])),
            naab_item('cache.opcache_hits', $hits !== null ? (string) $hits : null, NStatus::INFO, ['availability' => $hits !== null ? 'available' : 'unknown']),
            naab_item('cache.opcache_misses', $misses !== null ? (string) $misses : null, NStatus::INFO, ['availability' => $misses !== null ? 'available' : 'unknown']),
            naab_item('cache.opcache_scripts', isset($o['scripts']) && $o['scripts'] !== null ? (string) $o['scripts'] : null, NStatus::INFO, ['desc' => 'desc.opcache_scripts', 'availability' => isset($o['scripts']) && $o['scripts'] !== null ? 'available' : 'unknown']),
            naab_item('cache.opcache_used_memory', naab_fmt_bytes(isset($o['used_memory']) ? $o['used_memory'] : null), NStatus::INFO, ['availability' => isset($o['used_memory']) && $o['used_memory'] !== null ? 'available' : 'unknown']),
            naab_item('cache.opcache_free_memory', naab_fmt_bytes(isset($o['free_memory']) ? $o['free_memory'] : null), NStatus::INFO, ['availability' => isset($o['free_memory']) && $o['free_memory'] !== null ? 'available' : 'unknown']),
            naab_item('cache.opcache_wasted', naab_fmt_bytes(isset($o['wasted_memory']) ? $o['wasted_memory'] : null), NStatus::INFO, ['availability' => isset($o['wasted_memory']) && $o['wasted_memory'] !== null ? 'available' : 'unknown']),
            naab_item('cache.opcache_restart_pending', !empty($o['restart_pending']) ? naab_t('ui.yes') : naab_t('ui.no'), !empty($o['restart_pending']) ? NStatus::WARNING : NStatus::GOOD, ['availability' => 'available']),
            naab_item('cache.opcache_jit', !isset($o['jit']) || $o['jit'] === null ? null : naab_fmt_bool($o['jit']), NStatus::INFO, ['availability' => isset($o['jit']) && $o['jit'] !== null ? 'available' : 'unknown']),
        ]);
    } elseif ($o !== null && !empty($o['restricted'])) {
        $enabled = isset($o['enabled']) ? $o['enabled'] : null;
        $groups[] = naab_group('group.opcache', [
            $enabled === null
                ? naab_item('cache.opcache_enabled', null, NStatus::UNKNOWN, ['source' => 'ini_get()', 'availability' => 'restricted'])
                : naab_item('cache.opcache_enabled', $enabled ? naab_t('ui.on') : naab_t('ui.off'), $enabled ? NStatus::INFO : NStatus::WARNING, ['source' => 'ini_get()', 'availability' => 'restricted']),
            naab_item('cache.opcache_note', naab_t('ui.restricted'), NStatus::INFO, ['availability' => 'restricted']),
        ]);
    } elseif ($o !== null) {
        $groups[] = naab_group('group.opcache', [
            naab_item('cache.opcache_enabled', naab_t('ui.off'), NStatus::WARNING, ['desc' => 'desc.opcache_disabled', 'availability' => 'available']),
        ]);
    } else {
        $groups[] = naab_group('group.opcache', [
            naab_item('cache.opcache_available', naab_t('ui.not_available'), NStatus::INFO, ['desc' => 'desc.opcache_unavailable', 'availability' => 'not_available']),
        ]);
    }

    $apcu = isset($c['apcu']) && is_array($c['apcu']) ? $c['apcu'] : [];
    $apcuAvailable = array_key_exists('available', $apcu) ? $apcu['available'] : false;
    $apcuEnabled = isset($apcu['enabled']) ? $apcu['enabled'] : null;
    if ($apcuAvailable === null) {
        $groups[] = naab_group('group.apcu', [
            naab_item('cache.apcu_enabled', null, NStatus::UNKNOWN, ['availability' => 'restricted']),
            naab_item('cache.apcu_version', isset($apcu['version']) ? $apcu['version'] : null, NStatus::INFO, ['availability' => isset($apcu['version']) && $apcu['version'] !== null ? 'available' : 'restricted']),
        ]);
    } elseif (!$apcuAvailable) {
        $groups[] = naab_group('group.apcu', [
            naab_item('cache.apcu_enabled', naab_t('ui.not_available'), NStatus::INFO, ['availability' => 'not_available']),
            naab_item('cache.apcu_version', naab_t('ui.not_available'), NStatus::INFO, ['availability' => 'not_available']),
        ]);
    } else {
        $groups[] = naab_group('group.apcu', [
            $apcuEnabled === null
                ? naab_item('cache.apcu_enabled', null, NStatus::UNKNOWN, ['availability' => 'restricted'])
                : naab_item('cache.apcu_enabled', $apcuEnabled ? naab_t('ui.on') : naab_t('ui.off'), NStatus::INFO, ['availability' => 'available']),
            naab_item('cache.apcu_version', isset($apcu['version']) ? $apcu['version'] : null, NStatus::INFO, ['availability' => 'available']),
        ]);
    }

    $realpath = isset($c['realpath']) && is_array($c['realpath']) ? $c['realpath'] : [];
    $rpEnabled = isset($realpath['enabled']) ? $realpath['enabled'] : null;
    $rpUsed = isset($realpath['size']) ? $realpath['size'] : null;
    $rpCapacity = isset($realpath['capacity']) ? $realpath['capacity'] : null;
    $rpEntries = isset($realpath['entries']) ? $realpath['entries'] : null;
    $rpDetails = [];
    if ($rpCapacity !== null) {
        $rpDetails[] = ['label' => 'details.capacity', 'value' => naab_fmt_bytes($rpCapacity)];
    }
    if ($rpUsed !== null) {
        $rpDetails[] = ['label' => 'details.used', 'value' => naab_fmt_bytes($rpUsed)];
    }
    $groups[] = naab_group('group.realpath', [
        $rpEnabled === null
            ? naab_item('cache.realpath_enabled', null, NStatus::UNKNOWN, ['availability' => 'restricted', 'details' => $rpDetails])
            : naab_item('cache.realpath_enabled', $rpEnabled ? naab_t('ui.on') : naab_t('ui.off'), NStatus::INFO, ['availability' => 'available', 'details' => $rpDetails]),
        // Used size, labelled distinctly from capacity above.
        $rpUsed !== null
            ? naab_item('cache.realpath_size', naab_fmt_bytes($rpUsed), NStatus::INFO, ['availability' => 'available', 'details' => $rpDetails])
            : naab_item('cache.realpath_size', $rpEnabled === false ? naab_t('ui.not_available') : null, $rpEnabled === false ? NStatus::INFO : NStatus::UNKNOWN, ['availability' => $rpEnabled === false ? 'not_available' : 'restricted']),
        $rpEntries !== null
            ? naab_item('cache.realpath_entries', (string) $rpEntries, NStatus::INFO, ['availability' => 'available'])
            : naab_item('cache.realpath_entries', $rpEnabled === false ? naab_t('ui.not_available') : null, $rpEnabled === false ? NStatus::INFO : NStatus::UNKNOWN, ['availability' => $rpEnabled === false ? 'not_available' : 'restricted']),
    ]);

    return naab_section('cache', 'section.cache', 'bolt', $groups, ['note.cache_measurement']);
}

/* ---------------------------------------------------------------------------
 * Security
 * -------------------------------------------------------------------------*/

function naab_build_security(array $ctx)
{
    if (!is_array($ctx['security'])) {
        return naab_unavailable_section('security', 'section.security', 'shield');
    }
    $security = $ctx['security'];
    $specs = naab_ini_specs();
    $groups = [];

    $phpNames = [
        'display_errors', 'display_startup_errors', 'expose_php', 'allow_url_include',
        'disable_functions', 'open_basedir', 'session.use_strict_mode',
        'session.use_only_cookies', 'session.use_trans_sid', 'session.cookie_secure',
        'session.cookie_httponly', 'session.cookie_samesite',
    ];
    $phpItems = [];
    foreach ($phpNames as $name) {
        // One canonical assessment; the Security row is a reference, not a
        // second, independently calculated finding.
        $a = naab_ini_assess($ctx, $name);
        $secDetails = $a['details'];
        $phpItems[] = naab_item('sec.' . str_replace('.', '_', $name), $a['display'], $a['status'], [
            'id'           => 'sec.' . str_replace('.', '_', $name),
            'reference'    => 'ini.' . $name,
            'desc'         => $a['desc'],
            'rec'          => $a['rec'],
            'availability' => $a['availability'],
            'details'      => $secDetails,
            'raw'          => $a['raw'],
        ]);
    }
    $groups[] = naab_group('group.php_security', $phpItems, 'note.security_readonly');

    $headerChecks = [
        'x-frame-options' => 'web.h_x_frame',
        'x-content-type-options' => 'web.h_content_type',
        'referrer-policy' => 'web.h_referrer',
        'content-security-policy' => 'web.h_csp',
        'strict-transport-security' => 'web.h_hsts',
        'permissions-policy' => 'web.h_permissions',
    ];
    $webItems = [];
    foreach ($headerChecks as $name => $labelKey) {
        $value = isset($ctx['web']['headers'][$name]) ? $ctx['web']['headers'][$name] : null;
        $desc = 'desc.headers_php_only';
        if ($name === 'strict-transport-security' && $value === null) {
            $desc = 'desc.hsts_not_observable';
        }
        // Same measurement, same status as the Web section. This is a
        // secondary representation and is not counted as another check.
        $webItems[] = naab_item($labelKey, $value === null ? naab_t('ui.not_observable') : $value, naab_header_status($name, $value), [
            'id'        => 'sec.ref.' . str_replace('-', '_', $name),
            'reference' => $labelKey,
            'desc'      => $desc,
            'source'    => 'headers_list()',
            'availability' => $value !== null ? 'available' : 'not_observable',
        ]);
    }
    $httpsSource = isset($ctx['security']['https_context']['source']) ? $ctx['security']['https_context']['source'] : 'none';
    $isHttps = isset($ctx['web']['https']) ? (bool) $ctx['web']['https'] : naab_is_https();
    $webItems[] = naab_item('sec.https', $isHttps ? naab_t('ui.yes') : naab_t('ui.no'), $isHttps ? NStatus::GOOD : NStatus::INFO, [
        'id'        => 'sec.ref.https',
        'reference' => 'web.https',
        'desc'      => $isHttps ? 'desc.https_active' : 'desc.https_request_http',
        'details'   => [['label' => 'sec.https_source', 'value' => naab_t('sec.https_source_' . $httpsSource, $httpsSource)]],
    ]);
    // Mirror the Web section exactly: absence from the PHP response is
    // "not observable" (UNKNOWN), never a proven GOOD.
    $poweredBy = isset($ctx['web']['headers']['x-powered-by']) ? $ctx['web']['headers']['x-powered-by'] : null;
    $webItems[] = naab_item('sec.powered_by', $poweredBy !== null ? $poweredBy : naab_t('ui.not_observable'), $poweredBy !== null ? NStatus::WARNING : NStatus::UNKNOWN, [
        'id' => 'sec.powered_by', 'desc' => 'desc.powered_by',
        'reference' => 'web.h_powered_by',
        'availability' => $poweredBy !== null ? 'available' : 'not_observable',
    ]);
    $groups[] = naab_group('group.web_security', $webItems, 'note.header_visibility');

    $selinux = $security['selinux'];
    $apparmor = $security['apparmor'];
    $containerUnknown = empty($security['container']['isolated']) && !empty($security['container']['unknown']);
    $groups[] = naab_group('group.os_security', [
        !empty($security['selinux_unknown'])
            ? naab_item('sec.selinux', null, NStatus::UNKNOWN, ['desc' => 'desc.selinux', 'availability' => 'restricted'])
            : naab_item('sec.selinux', $selinux === null ? null : naab_t('sec.selinux_' . $selinux), $selinux === 'enforcing' ? NStatus::GOOD : NStatus::INFO, ['desc' => 'desc.selinux']),
        !empty($security['apparmor_unknown'])
            ? naab_item('sec.apparmor', null, NStatus::UNKNOWN, ['availability' => 'restricted'])
            : naab_item('sec.apparmor', $apparmor === null ? null : naab_t('sec.apparmor_' . $apparmor), $apparmor === 'enabled' ? NStatus::GOOD : NStatus::INFO),
        $containerUnknown
            ? naab_item('sec.container_isolation', null, NStatus::UNKNOWN, ['availability' => 'restricted'])
            : naab_item('sec.container_isolation', $security['container']['isolated'] ? naab_environment_label($security['container']) : naab_t('env.none_detected'), NStatus::INFO),
        naab_item('sec.php_user', $security['php_user'], NStatus::INFO, [
            'id' => 'sec.php_user',
            'desc' => 'desc.php_user',
            'source' => isset($security['php_user_source']) ? $security['php_user_source'] : null,
        ]),
        $security['shadow_readable'] === null
            ? naab_item('sec.shadow_readable', null, NStatus::UNKNOWN, ['desc' => 'desc.shadow', 'availability' => !empty($security['shadow_unknown']) ? 'restricted' : 'unknown'])
            : naab_item('sec.shadow_readable', $security['shadow_readable'] ? naab_t('ui.yes') : naab_t('ui.no'), $security['shadow_readable'] ? NStatus::WARNING : NStatus::GOOD, ['desc' => 'desc.shadow']),
        $security['passwd_readable'] === null
            ? naab_item('sec.passwd_readable', null, NStatus::UNKNOWN, ['desc' => 'desc.passwd_readable', 'availability' => !empty($security['passwd_unknown']) ? 'restricted' : 'unknown'])
            : naab_item('sec.passwd_readable', $security['passwd_readable'] ? naab_t('ui.yes') : naab_t('ui.no'), NStatus::INFO, ['desc' => 'desc.passwd_readable']),
        naab_item('sec.process_label', $security['process_label'] !== null ? $security['process_label'] : naab_t('ui.not_observable'), $security['process_label'] !== null ? NStatus::INFO : NStatus::UNKNOWN, [
            'desc' => $security['process_label'] !== null ? 'desc.process_label_unclassified' : 'desc.process_label_unavailable',
            'source' => '/proc/self/attr/current',
            'availability' => $security['process_label'] !== null ? 'available' : 'not_observable',
            'details' => $security['process_label'] !== null ? [
                ['label' => 'sec.process_label_class', 'value' => naab_t('sec.process_label_raw')],
                ['label' => 'sec.process_label_scope', 'value' => naab_t('desc.process_label_scope')],
            ] : [],
        ]),
    ], 'note.os_security');

    // Writable application code or web root increases the impact of a compromise.
    $riskPaths = [];
    $riskUnknownPaths = [];
    if (isset($ctx['permissions']['paths'])) {
        foreach (['script', 'script_dir', 'doc_root', 'ini_file'] as $riskKey) {
            if (!isset($ctx['permissions']['paths'][$riskKey])) {
                continue;
            }
            $riskValue = isset($ctx['permissions']['paths'][$riskKey]['risk'])
                ? $ctx['permissions']['paths'][$riskKey]['risk'] : false;
            if ($riskValue === true) {
                $riskPaths[] = $riskKey;
            } elseif ($riskValue === null && !empty($ctx['permissions']['paths'][$riskKey]['available'])) {
                $riskUnknownPaths[] = $riskKey;
            }
        }
    }
    if ($riskPaths || $riskUnknownPaths) {
        $riskLabels = ['script' => 'perm.script', 'script_dir' => 'perm.script_dir', 'doc_root' => 'perm.doc_root', 'ini_file' => 'perm.ini_file'];
        $riskItems = [];
        foreach ($riskPaths as $riskKey) {
            $riskItems[] = naab_item($riskLabels[$riskKey], naab_t('ui.yes'), NStatus::WARNING, [
                'id' => 'sec.writable.' . $riskKey,
                'reference' => 'perm.' . $riskKey,
                'desc' => 'desc.perm_writable_risk',
                'rec' => 'rec.perm_writable_risk',
                'availability' => 'available',
            ]);
        }
        foreach ($riskUnknownPaths as $riskKey) {
            // Writability unobservable: reference the permissions primary
            // (UNKNOWN there) instead of asserting safe or risky.
            $riskItems[] = naab_item($riskLabels[$riskKey], null, NStatus::UNKNOWN, [
                'id' => 'sec.writable.' . $riskKey,
                'reference' => 'perm.' . $riskKey,
                'desc' => 'desc.perm_writable_risk',
                'availability' => 'restricted',
            ]);
        }
        $groups[] = naab_group('group.permissions_risk', $riskItems, 'note.perm_writable_risk');
    }

    $isRoot = (isset($security['php_euid']) && $security['php_euid'] === 0)
        || $security['php_user'] === 'root' || $security['php_user'] === '0';
    if ($isRoot) {
        $groups[] = naab_group('group.security_alert', [
            naab_item('sec.running_as_root', naab_t('ui.yes'), NStatus::CRITICAL, ['desc' => 'desc.running_as_root', 'rec' => 'rec.running_as_root']),
        ]);
    } elseif (!isset($security['php_euid']) || $security['php_euid'] === null) {
        // EUID unobservable: the check must not vanish (which read as
        // "not root"); report UNKNOWN instead.
        $groups[] = naab_group('group.security_alert', [
            naab_item('sec.running_as_root', null, NStatus::UNKNOWN, ['desc' => 'desc.running_as_root', 'availability' => 'restricted']),
        ]);
    }

    return naab_section('security', 'section.security', 'shield', $groups, ['note.security_evidence']);
}

/* ---------------------------------------------------------------------------
 * Permissions
 * -------------------------------------------------------------------------*/

function naab_build_permissions(array $ctx)
{
    if (!is_array($ctx['permissions'])) {
        return naab_unavailable_section('permissions', 'section.permissions', 'lock');
    }
    $perms = $ctx['permissions'];
    $names = [
        'script' => 'perm.script', 'script_dir' => 'perm.script_dir', 'doc_root' => 'perm.doc_root',
        'sys_temp' => 'perm.sys_temp', 'upload_tmp' => 'perm.upload_tmp',
        'session_path' => 'perm.session_path', 'ini_file' => 'perm.ini_file',
    ];
    $accessLabels = [
        'read_write' => 'perm.access_read_write', 'read' => 'perm.access_read',
        'write' => 'perm.access_write', 'none' => 'perm.access_none',
    ];
    $items = [];
    foreach ($perms['paths'] as $key => $p) {
        $labelKey = isset($names[$key]) ? $names[$key] : $key;
        $label = naab_t($labelKey);
        if (empty($p['available'])) {
            $items[] = naab_item($labelKey, null, NStatus::UNKNOWN, [
                'id' => 'perm.' . $key, 'availability' => 'not_available', 'desc' => 'desc.perm_unavailable',
                'cells' => [$label, naab_t('ui.not_available'), naab_t('ui.unknown'), naab_t('ui.unknown'), naab_t('ui.unknown'), naab_t('ui.unknown'), naab_t('ui.unknown'), naab_t('ui.unknown'), naab_t('ui.unknown'), naab_t('ui.unknown')],
                'search' => $label,
            ]);
            continue;
        }
        $risk = array_key_exists('risk', $p) ? $p['risk'] : false;
        // Directories PHP must write to (uploads, sessions, temp) are not
        // healthy when merely readable; files only need to be readable.
        $writeRequired = in_array($key, ['upload_tmp', 'session_path', 'sys_temp'], true);
        $readable = isset($p['readable']) ? $p['readable'] : null;
        $writable = isset($p['writable']) ? $p['writable'] : null;
        $exists = array_key_exists('exists', $p) ? $p['exists'] : true;
        if ($risk === true) {
            $status = NStatus::WARNING;
        } elseif ($risk === null || $readable === null || ($writeRequired && $writable === null) || $exists === null) {
            $status = NStatus::UNKNOWN;
        } else {
            $status = ($readable && (!$writeRequired || $writable)) ? NStatus::GOOD : NStatus::WARNING;
        }
        $details = [];
        $details[] = ['label' => 'details.mount_point', 'value' => isset($p['mount']['mount']) && $p['mount']['mount'] !== null ? naab_mask_path($p['mount']['mount']) : naab_t('ui.unknown')];
        if ($key === 'upload_tmp') {
            $details[] = ['label' => 'perm.upload_configured', 'value' => !empty($p['upload_configured']) ? naab_t('ui.yes') : naab_t('ui.no')];
        }
        $maskedPath = naab_mask_path($p['path']);
        $items[] = naab_item($labelKey, naab_t(isset($accessLabels[$p['effective_access']]) ? $accessLabels[$p['effective_access']] : 'perm.access_unknown'), $status, [
            'id'           => 'perm.' . $key,
            'desc'         => $risk === true ? 'desc.perm_writable_risk' : 'desc.perm_scope',
            'availability' => $status === NStatus::UNKNOWN ? 'restricted' : ($exists === false ? 'not_available' : 'available'),
            'rec'          => $risk === true ? 'rec.perm_writable_risk' : null,
            'details'      => $details,
            'cells'        => [
                $label,
                $maskedPath,
                $p['type'] === 'dir' ? naab_t('perm.type_dir') : ($p['type'] === 'file' ? naab_t('perm.type_file') : naab_t('ui.unknown')),
                $readable === null ? naab_t('ui.unknown') : ($readable ? naab_t('ui.yes') : naab_t('ui.no')),
                $writable === null ? naab_t('ui.unknown') : ($writable ? naab_t('ui.yes') : naab_t('ui.no')),
                !isset($p['executable']) || $p['executable'] === null ? naab_t('ui.unknown') : ($p['executable'] ? naab_t('ui.yes') : naab_t('ui.no')),
                $p['owner'] !== null ? $p['owner'] : naab_t('ui.unknown'),
                $p['group'] !== null ? $p['group'] : naab_t('ui.unknown'),
                $p['mode'] !== null ? $p['mode'] : naab_t('ui.unknown'),
                naab_t(isset($accessLabels[$p['effective_access']]) ? $accessLabels[$p['effective_access']] : 'perm.access_unknown'),
            ],
            'search'       => $label . ' ' . $maskedPath,
        ]);
    }

    $groups[] = [
        'label'   => 'group.permissions_table',
        'columns' => ['perm.item', 'perm.path', 'perm.type', 'perm.readable', 'perm.writable', 'perm.executable', 'perm.owner', 'perm.group', 'perm.mode', 'perm.effective_access'],
        'items'   => $items,
        'note'    => 'note.permissions_readonly',
    ];

    $groups[] = naab_group('group.permissions_meta', [
        naab_item('perm.process_user', isset($perms['process_user']) ? $perms['process_user'] : null, NStatus::INFO, ['desc' => 'desc.perm_process_user', 'source' => isset($perms['process_user_source']) ? $perms['process_user_source'] : null]),
        naab_item('perm.group', isset($perms['paths']['script']['group']) ? $perms['paths']['script']['group'] : null, NStatus::INFO),
        naab_item('perm.paths_hidden', naab_config('show_sensitive_paths', false) ? naab_t('ui.no') : naab_t('ui.yes'), NStatus::INFO, ['desc' => 'desc.paths_hidden']),
    ]);

    return naab_section('permissions', 'section.permissions', 'lock', $groups, ['note.permissions_limits']);
}

/* ---------------------------------------------------------------------------
 * Date & time
 * -------------------------------------------------------------------------*/

function naab_build_datetime(array $ctx)
{
    if (!is_array($ctx['datetime'])) {
        return naab_unavailable_section('datetime', 'section.datetime', 'clock');
    }
    $t = $ctx['datetime'];
    $groups = [];

    $groups[] = naab_group('group.time_now', [
        naab_item('time.server_time', $t['php_time'], NStatus::INFO, ['desc' => 'desc.server_now']),
        naab_item('time.utc', $t['utc'], NStatus::INFO),
        naab_item('time.offset', $t['offset'], NStatus::INFO),
        naab_item('time.dst', $t['dst'] ? naab_t('ui.yes') : naab_t('ui.no'), NStatus::INFO),
        naab_item('time.php_timezone', $t['php_timezone'], NStatus::INFO),
        naab_item('time.os_timezone', $t['os_timezone'], NStatus::INFO),
    ]);

    $ntp = $t['ntp'];
    $syncStatus = NStatus::UNKNOWN;
    if ($ntp['synced'] === true) {
        $syncValue = naab_t('ui.yes');
        $syncStatus = NStatus::GOOD;
    } elseif ($ntp['synced'] === false) {
        $syncValue = naab_t('ui.no');
        $syncStatus = NStatus::WARNING;
    } else {
        $syncValue = naab_t('ui.unknown');
    }

    $syncDetails = [
        ['label' => 'time.sync_provider', 'value' => $ntp['provider'] !== null ? $ntp['provider'] : naab_t('ui.unknown')],
        ['label' => 'time.sync_reason', 'value' => naab_t('time.reason.' . $ntp['reason'], $ntp['reason'])],
    ];
    if ($ntp['chrony_tracking'] !== null) {
        $syncDetails[] = ['label' => 'time.chrony_tracking', 'value' => $ntp['chrony_tracking']];
    }
    $syncSource = 'no writable NTP state';
    if ($ntp['provider'] === 'chrony') {
        $syncSource = 'chronyc tracking';
    } elseif ($ntp['provider'] === 'systemd-timesyncd') {
        $syncSource = '/run/systemd/timesync/synchronized';
    }

    if ($ntp['chrony_tracking'] !== null) {
        if ($ntp['chrony_synced'] === true) {
            $chronyValue = naab_t('time.chrony_running');
            $chronyStatus = NStatus::GOOD;
        } elseif ($ntp['chrony_synced'] === false) {
            $chronyValue = naab_t('time.chrony_not_synced');
            // Same severity as time.synchronized=false: not synchronized
            // is a warning whichever item reports it.
            $chronyStatus = NStatus::WARNING;
        } else {
            $chronyValue = naab_t('time.chrony_state_unknown');
            $chronyStatus = NStatus::UNKNOWN;
        }
    } elseif (!empty($ntp['chrony_query_failed'])) {
        $chronyValue = naab_t('time.chrony_query_failed');
        $chronyStatus = NStatus::UNKNOWN;
    } elseif ($ntp['chrony_binary'] !== null || $ntp['chrony_conf'] === true) {
        $chronyValue = naab_t('time.chrony_installed_not_queried');
        $chronyStatus = NStatus::INFO;
    } elseif ($ntp['chrony_conf'] === null || !empty($ntp['chrony_existence_unknown'])) {
        $chronyValue = null;
        $chronyStatus = NStatus::UNKNOWN;
    } else {
        $chronyValue = naab_t('ui.not_detected');
        $chronyStatus = NStatus::INFO;
    }

    $timesyncdConf = isset($ntp['timesyncd_conf']) ? $ntp['timesyncd_conf'] : null;
    $timesyncdValue = $timesyncdConf === null && $ntp['marker_synced'] === null
        ? null
        : ($timesyncdConf
            ? ($ntp['marker_synced'] === null ? naab_t('time.timesyncd_configured_no_marker') : ($ntp['marker_synced'] ? naab_t('time.timesyncd_synced') : naab_t('time.timesyncd_unsynced')))
            : ($ntp['marker_synced'] === null ? naab_t('ui.not_detected') : naab_t('time.timesyncd_marker_only')));

    $groups[] = naab_group('group.time_sync', [
        naab_item('time.synchronized', $syncValue, $syncStatus, [
            'desc' => 'desc.time_sync',
            'source' => $syncSource,
            'availability' => $ntp['synced'] === null ? 'unknown' : 'available',
            'details' => $syncDetails,
        ]),
        naab_item('time.chrony', $chronyValue, $chronyStatus, ['desc' => 'desc.time_chrony', 'availability' => ($ntp['chrony_binary'] !== null || $ntp['chrony_conf'] === true) ? 'available' : ($chronyValue === null ? 'restricted' : 'not_detected')]),
        naab_item('time.timesyncd', $timesyncdValue, $timesyncdValue === null ? NStatus::UNKNOWN : NStatus::INFO, ['availability' => ($timesyncdConf === true || $ntp['marker_synced'] !== null) ? 'available' : ($timesyncdValue === null ? 'restricted' : 'not_detected')]),
        !isset($ntp['ntp_conf']) || $ntp['ntp_conf'] === null
            ? naab_item('time.ntp', null, NStatus::UNKNOWN, ['availability' => 'restricted'])
            : naab_item('time.ntp', $ntp['ntp_conf'] ? naab_t('ui.available') : naab_t('ui.not_detected'), NStatus::INFO, ['availability' => $ntp['ntp_conf'] ? 'available' : 'not_detected']),
        naab_item('time.clocksource', $ntp['clocksource'] !== null ? naab_safe_version(trim($ntp['clocksource'])) : null, NStatus::INFO),
    ], 'note.time_no_external');

    return naab_section('datetime', 'section.datetime', 'clock', $groups, ['note.time_accuracy']);
}

/* ---------------------------------------------------------------------------
 * Advanced
 * -------------------------------------------------------------------------*/

function naab_build_advanced(array $ctx)
{
    if (!is_array($ctx['advanced'])) {
        return naab_unavailable_section('advanced', 'section.advanced', 'terminal');
    }
    $a = $ctx['advanced'];
    $groups = [];

    $groups[] = naab_group('group.adv_config', [
        naab_item('adv.ini_loaded', $a['ini_loaded'] !== null ? naab_mask_path($a['ini_loaded']) : null, NStatus::INFO),
        naab_item('adv.ini_scanned', $a['ini_scanned'] !== null ? naab_mask_path($a['ini_scanned']) : null, NStatus::INFO),
        naab_item('adv.config_path', defined('PHP_CONFIG_FILE_PATH') ? naab_mask_path(PHP_CONFIG_FILE_PATH) : null, NStatus::INFO),
        naab_item('adv.scan_dir', defined('PHP_CONFIG_FILE_SCAN_DIR') ? naab_mask_path(PHP_CONFIG_FILE_SCAN_DIR) : null, NStatus::INFO),
        naab_item('adv.include_path', naab_ini_get($ctx, 'include_path', 'local') !== null ? naab_mask_path(naab_ini_get($ctx, 'include_path', 'local')) : null, NStatus::INFO),
        naab_item('adv.uid', $a['uid'], NStatus::INFO),
        naab_item('adv.gid', $a['gid'], NStatus::INFO),
        naab_item('adv.internal_functions', $a['defined_functions'] !== null ? (string) $a['defined_functions'] : null, NStatus::INFO),
        naab_item('adv.declared_classes', $a['declared_classes'] !== null ? (string) $a['declared_classes'] : null, NStatus::INFO),
        naab_item('adv.included_files', $a['included_files'] !== null ? (string) $a['included_files'] : null, NStatus::INFO),
    ]);

    $envItems = [];
    foreach ($a['env'] as $name => $value) {
        $isPath = in_array($name, ['HOME', 'PATH', 'TMPDIR', 'TEMP', 'SHELL'], true)
            // TZ is normally a zone name (safe to show), but a TZ holding an
            // absolute tzfile path is a filesystem path like any other.
            || ($name === 'TZ' && is_string($value) && $value !== '' && $value[0] === '/');
        $display = $isPath ? naab_mask_path($value) : $value;
        $envItems[] = naab_item($name, $display, NStatus::INFO, ['desc' => 'desc.env_allowlist']);
    }
    $envItems[] = naab_item('adv.env_total', $a['env_total'] !== null ? (string) $a['env_total'] : null, NStatus::INFO, ['desc' => 'desc.env_count_only']);
    $groups[] = naab_group('group.adv_env', $envItems, 'note.env_redaction');

    $serverItems = [];
    foreach ($a['server'] as $name => $value) {
        // QUERY_STRING is deliberately never exported; show it as unknown
        // rather than a fabricated empty value.
        $serverItems[] = naab_item($name, ($name === 'QUERY_STRING' && $value === '') ? null : $value, NStatus::INFO);
    }
    $serverItems[] = naab_item('adv.server_total', isset($a['server_total']) && $a['server_total'] !== null ? (string) $a['server_total'] : null, NStatus::INFO, ['desc' => 'desc.server_allowlist']);
    $groups[] = naab_group('group.adv_server', $serverItems);

    if (is_array($a['rlimits'])) {
        $limitItems = [];
        foreach ($a['rlimits'] as $name => $value) {
            if (!is_scalar($value)) {
                continue;
            }
            $limitItems[] = naab_item($name, ($value === -1 || $value === '-1') ? naab_t('ui.unlimited') . ' (-1)' : (string) $value, NStatus::INFO);
        }
        if ($limitItems) {
            $groups[] = naab_group('group.adv_rlimits', $limitItems, 'note.rlimits');
        }
    }

    if ($a['constants']) {
        $details = [];
        foreach ($a['constants'] as $name => $value) {
            $display = naab_config('show_sensitive_paths', false) ? $value : naab_maybe_mask_path($value);
            $details[] = ['label' => $name, 'value' => naab_truncate($display, 200)];
        }
        $groups[] = naab_group('group.adv_constants', [
            naab_item('adv.constants', (string) count($details) . ' ' . naab_t('unit.values'), NStatus::INFO, [
                'details' => $details,
                'desc' => 'desc.constants',
            ]),
            naab_item('adv.constants_paths_masked', naab_config('show_sensitive_paths', false) ? naab_t('ui.no') : naab_t('ui.yes'), NStatus::INFO),
        ]);
    }

    return naab_section('advanced', 'section.advanced', 'terminal', $groups, ['note.advanced_limits']);
}
