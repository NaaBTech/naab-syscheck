/* ============================================================================
 *  COLLECTORS — web, PHP runtime, extensions, configuration, software
 * ==========================================================================*/

function naab_collect_web()
{
    $httpsContext = naab_https_context();
    $web = [
        'software'   => naab_safe_version(naab_server('SERVER_SOFTWARE')),
        'sapi'       => PHP_SAPI,
        'type'       => null,
        'mpm'        => null,
        'modules'    => null,
        'modules_total' => null,
        'https'      => !empty($httpsContext['https']),
        'https_source' => $httpsContext['source'],
        'protocol'   => naab_safe_version(naab_server('SERVER_PROTOCOL')),
        'headers'    => [],
        'gateway'    => naab_safe_version(naab_server('GATEWAY_INTERFACE')),
        'fcgi'       => false,
        'source'     => [],
        'notes'      => [],
    ];

    $software = strtolower((string) $web['software']);
    $sapi = strtolower((string) PHP_SAPI);

    // LiteSpeed banners also contain "Apache" for compatibility, so the
    // more specific product token must win over the generic Apache check.
    if (strpos($software, 'litespeed') !== false || strpos($software, 'openlitespeed') !== false || strpos($sapi, 'litespeed') !== false) {
        $web['type'] = 'LiteSpeed';
    } elseif (strpos($software, 'apache') !== false || strpos($sapi, 'apache') !== false) {
        $web['type'] = 'Apache';
    } elseif (strpos($software, 'nginx') !== false) {
        $web['type'] = 'Nginx';
    } elseif (strpos($software, 'microsoft-iis') !== false || strpos($software, 'iis') !== false || strpos($sapi, 'isapi') !== false) {
        $web['type'] = 'IIS';
    } elseif (strpos($software, 'caddy') !== false) {
        $web['type'] = 'Caddy';
    } elseif (strpos($software, 'cloudflare') !== false) {
        $web['type'] = 'Cloudflare (reverse proxy)';
    } elseif ($web['software'] !== null) {
        $web['type'] = 'Other';
    }

    if (strpos($sapi, 'fpm') !== false) {
        $web['fcgi'] = true;
        $web['notes'][] = 'php_fpm';
    } elseif (strpos($sapi, 'cgi') !== false || strpos($sapi, 'fcgi') !== false) {
        $web['fcgi'] = true;
        $web['notes'][] = 'fastcgi';
    }
    if ((strpos($sapi, 'apache') !== false) && function_exists('apache_get_modules')) {
        $modules = @apache_get_modules();
        if (is_array($modules)) {
            $web['modules_total'] = count($modules);
            $web['modules'] = array_slice(array_values($modules), 0, 200);
        }
    }
    // Apache MPM is visible as a module file name on Debian/RHEL layouts.
    // Only an enabled module on an Apache host counts; merely-available
    // packages (or Apache files on an Nginx host) prove nothing.
    $mpmDirs = $web['type'] === 'Apache'
        ? ['/etc/apache2/mods-enabled', '/etc/httpd/mods-enabled']
        : [];
    foreach ($mpmDirs as $mpmDir) {
        $entries = naab_list_dir($mpmDir, 500);
        if ($entries === null) {
            continue;
        }
        foreach ($entries as $entry) {
            if (preg_match('/^mpm_(prefork|worker|event)\.load$/', $entry, $mm)) {
                $web['mpm'] = $mm[1];
                $web['source'][] = $mpmDir;
                break 2;
            }
        }
    }
    if (function_exists('apache_get_version')) {
        $version = @apache_get_version();
        if (is_string($version) && $version !== '') {
            $web['apache_version'] = naab_safe_version($version);
        }
    }

    $rawHeaders = function_exists('headers_list') ? @headers_list() : [];
    if (is_array($rawHeaders)) {
        foreach ($rawHeaders as $header) {
            if (!is_string($header) || strpos($header, ':') === false) {
                continue;
            }
            list($name, $value) = explode(':', $header, 2);
            $name = strtolower(trim($name));
            $value = trim($value);
            // Allowlist at collection: only the exported security headers
            // (plus powered-by/server) are ever retained, so no other
            // response header value can leak into the report context.
            if (!in_array($name, ['x-frame-options', 'x-content-type-options', 'referrer-policy',
                'content-security-policy', 'strict-transport-security', 'permissions-policy',
                'x-powered-by', 'server'], true)) {
                continue;
            }
            if (naab_is_sensitive_name($name)) {
                continue;
            }
            // Never export the per-request CSP nonce; keep the policy shape.
            if ($name === 'content-security-policy') {
                $value = naab_redact_csp_header($value);
            }
            // Preserve duplicate headers: overwriting would hide an earlier
            // weakening policy behind a later restrictive one.
            $web['headers'][$name] = isset($web['headers'][$name])
                ? $web['headers'][$name] . ' | ' . $value
                : $value;
        }
        $web['source'][] = 'headers_list()';
    }

    return $web;
}

function naab_collect_php_runtime()
{
    $ini = function ($name) {
        $v = naab_safe_ini_get($name);
        return $v === false ? null : $v;
    };

    $rusage = null;
    if (function_exists('getrusage')) {
        $ru = @getrusage();
        if (is_array($ru)) {
            $rusage = [
                'user' => isset($ru['ru_utime.tv_sec']) ? (int) $ru['ru_utime.tv_sec'] + (isset($ru['ru_utime.tv_usec']) ? (int) $ru['ru_utime.tv_usec'] / 1000000 : 0) : null,
                'system' => isset($ru['ru_stime.tv_sec']) ? (int) $ru['ru_stime.tv_sec'] + (isset($ru['ru_stime.tv_usec']) ? (int) $ru['ru_stime.tv_usec'] / 1000000 : 0) : null,
            ];
        }
    }

    $binary = defined('PHP_BINARY') ? PHP_BINARY : null;
    $sapiLower = strtolower((string) PHP_SAPI);
    $binaryRole = 'php';
    if (strpos($sapiLower, 'fpm') !== false) {
        $binaryRole = 'fpm';
    } elseif (strpos($sapiLower, 'apache') !== false || strpos($sapiLower, 'isapi') !== false) {
        $binaryRole = 'apache_module';
    } elseif (strpos($sapiLower, 'cgi') !== false || strpos($sapiLower, 'fcgi') !== false) {
        $binaryRole = 'cgi';
    } elseif ($sapiLower === 'cli' || strpos($sapiLower, 'cli-server') !== false) {
        $binaryRole = 'cli';
    }
    $cliCandidate = null;
    if ($binaryRole === 'cli' && $binary !== null) {
        $cliCandidate = $binary;
    } else {
        // One shared candidate list with the software inventory (including
        // versioned distro names), and presence alone is not identity:
        // on POSIX the candidate must also be executable when observable.
        $winCli = (DIRECTORY_SEPARATOR === '\\' && defined('PHP_BINDIR')) ? PHP_BINDIR . DIRECTORY_SEPARATOR . 'php.exe' : null;
        $posixCli = defined('PHP_BINDIR') ? PHP_BINDIR . '/php' : null;
        $definitions = naab_software_definitions();
        $candidates = array_values(array_unique(array_merge(
            [$winCli, $posixCli],
            isset($definitions['php_cli']['paths']) ? $definitions['php_cli']['paths'] : []
        )));
        foreach ($candidates as $candidate) {
            if (naab_fs_is_file_tri($candidate) === true
                && (DIRECTORY_SEPARATOR === '\\' || naab_fs_is_executable_tri($candidate) !== false)) {
                $cliCandidate = $candidate;
                break;
            }
        }
    }
    // session_start disabled != session support absent: only a definitely
    // unloaded session extension is a definite No; otherwise unknown.
    $sessionEnabled = function_exists('session_start') ? true
        : (naab_extension_loaded_tri('session') === false ? false : null);
    $opcacheAvailable = function_exists('opcache_get_status') ? true
        : naab_extension_loaded_tri('Zend OPcache');
    $uploadTmp = naab_upload_tmp_info();
    list($processUser) = naab_process_user();
    // ini_get('error_reporting') is '' when no ini entry exists, although
    // PHP applies a compiled default; the runtime mask is the truth.
    $errorReportingRuntime = naab_error_reporting_runtime();
    $disabledFunctions = $ini('disable_functions');
    $loadedExtList = function_exists('get_loaded_extensions') ? @get_loaded_extensions(false) : null;
    $zendExtList = function_exists('get_loaded_extensions') ? @get_loaded_extensions(true) : null;

    return [
        'version'            => PHP_VERSION,
        'version_id'         => PHP_VERSION_ID,
        'sapi'               => PHP_SAPI,
        'zend_version'       => function_exists('zend_version') ? naab_safe_version(@zend_version()) : null,
        'zend_extension'     => defined('ZEND_EXTENSION_VERSION') ? naab_safe_version(ZEND_EXTENSION_VERSION) : (defined('ZEND_VERSION') ? naab_safe_version(ZEND_VERSION) : null),
        'architecture'       => function_exists('php_uname') ? naab_safe_version(@php_uname('m')) : null,
        'int_size'           => PHP_INT_SIZE,
        'int_size_bits'      => PHP_INT_SIZE * 8,
        'os'                 => PHP_OS,
        'family'             => defined('PHP_OS_FAMILY') ? PHP_OS_FAMILY : PHP_OS,
        'thread_safe'        => defined('ZEND_THREAD_SAFE') ? (bool) ZEND_THREAD_SAFE : null,
        'debug_build'        => defined('ZEND_DEBUG_BUILD') ? (bool) ZEND_DEBUG_BUILD : null,
        'ini_file'           => function_exists('php_ini_loaded_file') ? (php_ini_loaded_file() ?: null) : null,
        'ini_scanned'        => function_exists('php_ini_scanned_files') ? (php_ini_scanned_files() ?: null) : null,
        'include_path'       => $ini('include_path'),
        'timezone'           => function_exists('date_default_timezone_get') ? @date_default_timezone_get() : null,
        'memory_limit'       => $ini('memory_limit'),
        'upload_max'         => $ini('upload_max_filesize'),
        'post_max'           => $ini('post_max_size'),
        'max_exec'           => $ini('max_execution_time'),
        'max_input_time'     => $ini('max_input_time'),
        'max_input_vars'     => $ini('max_input_vars'),
        'max_file_uploads'   => $ini('max_file_uploads'),
        'output_buffering'   => $ini('output_buffering'),
        'zlib_compression'   => $ini('zlib.output_compression'),
        'error_reporting'    => $errorReportingRuntime !== null ? (string) $errorReportingRuntime : $ini('error_reporting'),
        'error_reporting_text' => $errorReportingRuntime !== null
            ? naab_error_reporting_text($errorReportingRuntime)
            : naab_error_reporting_text($ini('error_reporting')),
        'log_errors'         => $ini('log_errors'),
        'display_errors'     => $ini('display_errors'),
        'display_startup'    => $ini('display_startup_errors'),
        'file_uploads'       => $ini('file_uploads'),
        'short_open_tag'     => $ini('short_open_tag'),
        'allow_url_fopen'    => $ini('allow_url_fopen'),
        'allow_url_include'  => $ini('allow_url_include'),
        'disabled_functions' => $disabledFunctions,
        'disabled_functions_unavailable' => !function_exists('ini_get'),
        'open_basedir'       => $ini('open_basedir'),
        'realpath_size'      => $ini('realpath_cache_size'),
        'realpath_ttl'       => $ini('realpath_cache_ttl'),
        'session_enabled'    => $sessionEnabled,
        'opcache_available'  => $opcacheAvailable,
        'pid'                => function_exists('getmypid') ? @getmypid() : null,
        'current_user'       => function_exists('get_current_user') ? (($cu = @get_current_user()) !== false && $cu !== '' ? $cu : null) : null,
        'process_user'       => $processUser,
        'rusage'             => $rusage,
        'memory'             => function_exists('memory_get_usage') ? memory_get_usage(true) : null,
        'peak'               => function_exists('memory_get_peak_usage') ? memory_get_peak_usage(true) : null,
        'upload_tmp'         => $ini('upload_tmp_dir'),
        'upload_tmp_explicit' => $uploadTmp['explicit'],
        'upload_tmp_effective' => $uploadTmp['path'],
        'upload_tmp_writable' => $uploadTmp['writable'],
        'sys_temp'           => function_exists('sys_get_temp_dir') ? @sys_get_temp_dir() : null,
        'gc_enabled'         => function_exists('gc_enabled') ? (bool) @gc_enabled() : null,
        'default_socket_timeout' => $ini('default_socket_timeout'),
        'php_binary'         => $binary,
        'php_binary_role'    => $binaryRole,
        'php_cli_binary'     => $cliCandidate,
        'loaded_extensions'  => is_array($loadedExtList) ? count($loadedExtList) : null,
        'zend_extensions'    => is_array($zendExtList) ? count($zendExtList) : null,
        'ini_all_available'  => function_exists('ini_get_all'),
    ];
}

function naab_extension_categories()
{
    return [
        'extcat.core'        => ['core', 'date', 'filter', 'hash', 'json', 'spl', 'tokenizer', 'standard', 'reflection', 'pcre', 'random', 'ctype', 'zend opcache', 'zend optimizer'],
        'extcat.database'    => ['mysqli', 'pdo', 'pdo_mysql', 'pdo_pgsql', 'pdo_sqlite', 'pdo_sqlsrv', 'pgsql', 'sqlite3', 'sqlsrv', 'oci8', 'mongodb', 'odbc', 'pdo_odbc', 'pdo_firebird', 'interbase', 'dba', 'mysqlnd'],
        'extcat.security'    => ['openssl', 'sodium', 'ldap', 'bcmath'],
        'extcat.network'     => ['curl', 'sockets', 'ftp', 'imap', 'soap', 'snmp'],
        'extcat.image'       => ['gd', 'imagick', 'exif', 'fileinfo'],
        'extcat.xml'         => ['dom', 'xml', 'simplexml', 'xmlreader', 'xmlwriter', 'xsl', 'libxml'],
        'extcat.performance' => ['opcache', 'apcu', 'redis', 'memcached', 'memcache'],
        'extcat.text'        => ['mbstring', 'iconv', 'intl', 'gettext'],
        'extcat.archive'     => ['zlib', 'zip', 'phar', 'bz2'],
        'extcat.system'      => ['pcntl', 'posix', 'sysvmsg', 'sysvsem', 'sysvshm', 'shmop', 'ffi'],
    ];
}

/**
 * Canonical identity for an extension name.
 *
 * get_loaded_extensions(true) may return a marketing alias for the same
 * module ("the ionCube PHP Loader" versus "ionCube Loader"). Only justified
 * aliases are merged; every original name is preserved as evidence.
 */
function naab_extension_identity($name)
{
    $n = strtolower(trim((string) $name));
    $n = preg_replace('/\s+/', ' ', $n);
    $n = preg_replace('/^the /', '', $n);
    if (strpos($n, 'ioncube') !== false) {
        return 'ioncube loader';
    }
    return $n;
}

function naab_collect_extensions()
{
    // When the listing function itself is unavailable/disabled, totals must
    // stay null (Unknown) instead of collapsing to a fabricated zero.
    $extAvailable = function_exists('get_loaded_extensions');
    $regular = $extAvailable ? @get_loaded_extensions(false) : null;
    $zend = $extAvailable ? @get_loaded_extensions(true) : null;
    if (!is_array($regular)) {
        $regular = null;
    }
    if (!is_array($zend)) {
        $zend = null;
    }
    $categories = naab_extension_categories();
    $modules = [];

    foreach ([['names' => $regular === null ? [] : $regular, 'source' => 'get_loaded_extensions()', 'zend' => false],
              ['names' => $zend === null ? [] : $zend, 'source' => 'get_loaded_extensions(true)', 'zend' => true]] as $set) {
        foreach ($set['names'] as $name) {
            $identity = naab_extension_identity($name);
            if (!isset($modules[$identity])) {
                $modules[$identity] = [
                    'name' => $name,
                    'names' => [],
                    'sources' => [],
                    'zend' => false,
                    'version' => null,
                    'functions' => null,
                ];
            }
            $module = &$modules[$identity];
            if (!in_array($name, $module['names'], true)) {
                $module['names'][] = $name;
            }
            if (!in_array($set['source'], $module['sources'], true)) {
                $module['sources'][] = $set['source'];
            }
            if ($set['zend']) {
                $module['zend'] = true;
            }
            // Prefer a readable name from the regular extension list.
            if (!$set['zend']) {
                $module['name'] = $name;
            }
            if (function_exists('phpversion')) {
                $v = @phpversion($name);
                if (is_string($v) && $v !== '' && $module['version'] === null) {
                    $module['version'] = naab_safe_version($v);
                }
            }
            if (function_exists('get_extension_funcs')) {
                $funcs = @get_extension_funcs($name);
                if (is_array($funcs) && ($module['functions'] === null || count($funcs) > $module['functions'])) {
                    $module['functions'] = count($funcs);
                }
            }
            unset($module);
        }
    }

    // ionCube exposes its version through the regular module name only on some
    // builds; try the documented helper once before declaring it unavailable.
    if (isset($modules['ioncube loader']) && $modules['ioncube loader']['version'] === null) {
        if (function_exists('ionCube_Loader_version')) {
            $v = @ionCube_Loader_version();
            if (is_string($v) && $v !== '') {
                $modules['ioncube loader']['version'] = naab_safe_version($v);
            }
        }
        if ($modules['ioncube loader']['version'] === null && function_exists('phpversion')) {
            foreach (['ionCube Loader', 'ionCube', 'the ionCube PHP Loader'] as $alias) {
                $v = @phpversion($alias);
                if (is_string($v) && $v !== '') {
                    $modules['ioncube loader']['version'] = naab_safe_version($v);
                    break;
                }
            }
        }
    }

    $list = [];
    foreach ($modules as $identity => $module) {
        $lower = strtolower($module['name']);
        $category = 'extcat.other';
        foreach ($categories as $catKey => $names) {
            if (in_array($lower, $names, true)) {
                $category = $catKey;
                break;
            }
        }
        $version = $module['version'];
        $list[] = [
            'name'        => $module['name'],
            'identity'    => $identity,
            'detected_names' => $module['names'],
            'sources'     => $module['sources'],
            'version'     => $version,
            'version_kind' => $version !== null ? 'php_extension' : null,
            'type'        => $module['zend'] ? 'zend' : 'php',
            'functions'   => $module['functions'],
            'category'    => $category,
        ];
    }
    usort($list, function ($a, $b) {
        return strcasecmp($a['name'], $b['name']);
    });

    $counts = [];
    $zendModules = 0;
    foreach ($list as $ext) {
        $counts[$ext['category']] = isset($counts[$ext['category']]) ? $counts[$ext['category']] + 1 : 1;
        if ($ext['type'] === 'zend') {
            $zendModules++;
        }
    }

    return [
        'list'   => $list,
        'counts' => $counts,
        'available' => $extAvailable && $regular !== null && $zend !== null,
        'total'  => ($extAvailable && $regular !== null && $zend !== null) ? count($list) : null,
        'php_count' => ($extAvailable && $regular !== null && $zend !== null) ? count($list) - $zendModules : null,
        'zend_count' => ($extAvailable && $regular !== null && $zend !== null) ? $zendModules : null,
        'raw_regular_count' => $regular !== null ? count($regular) : null,
        'raw_zend_count'    => $zend !== null ? count($zend) : null,
    ];
}

/** Flat INI directive registry names (single source: naab_ini_categories). */
function naab_ini_registry_names()
{
    $names = [];
    foreach (naab_ini_categories() as $groupNames) {
        foreach ($groupNames as $name) {
            $names[] = $name;
        }
    }
    return $names;
}

function naab_collect_php_config()
{
    $config = ['directives' => [], 'source' => null,
        'ini_available' => function_exists('ini_get_all') || function_exists('ini_get')];
    $registry = array_flip(naab_ini_registry_names());
    if (function_exists('ini_get_all')) {
        $all = @ini_get_all(null, true);
        if (is_array($all)) {
            $config['source'] = 'ini_get_all()';
            foreach ($all as $name => $entry) {
                // Allowlist at collection: only registry directives are
                // retained, never the full ini table (paths/secrets of
                // unrelated extensions stay out of the report context).
                if (!isset($registry[$name])) {
                    continue;
                }
                $config['directives'][$name] = [
                    'global' => isset($entry['global_value']) ? $entry['global_value'] : null,
                    'local'  => isset($entry['local_value']) ? $entry['local_value'] : null,
                    'access' => isset($entry['access']) ? (int) $entry['access'] : null,
                ];
            }
        }
    }
    if (!$config['directives'] && function_exists('ini_get')) {
        // Fallback set is the registry itself, so it can never drift from
        // the assessed directive list again.
        foreach (naab_ini_registry_names() as $name) {
            $v = naab_safe_ini_get($name);
            if ($v !== false) {
                // ini_get() yields only the local value; copying it into
                // "global" would fabricate Master == Current and hide real
                // per-directory/per-pool overrides. Master stays unknown.
                $config['directives'][$name] = ['global' => null, 'local' => $v, 'access' => null];
            }
        }
        $config['source'] = 'ini_get()';
    }
    // When both ini functions are disabled the source stays null: claiming
    // ini_get() supplied values that were never read would be fabrication.
    return $config;
}

function naab_collect_database()
{
    $db = [
        'pdo_drivers' => null,
        'pdo_list' => [],
        'items' => [],
        'notes' => [],
    ];

    if (class_exists('PDO') && method_exists('PDO', 'getAvailableDrivers')) {
        $drivers = @PDO::getAvailableDrivers();
        if (is_array($drivers)) {
            $db['pdo_list'] = array_values($drivers);
            $db['pdo_drivers'] = $drivers ? implode(', ', $drivers) : naab_t('ui.none');
        }
    }

    $db['items'] = [
        'mysqli' => [
            'loaded'  => naab_extension_loaded_tri('mysqli'),
            'version' => function_exists('mysqli_get_client_info') ? naab_safe_version(@mysqli_get_client_info()) : null,
        ],
        'pdo' => [
            'loaded'  => naab_extension_loaded_tri('pdo'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pdo')) : null,
        ],
        'pdo_mysql' => ['loaded' => naab_extension_loaded_tri('pdo_mysql'), 'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pdo_mysql')) : null],
        'pgsql' => [
            'loaded'  => naab_extension_loaded_tri('pgsql'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pgsql')) : null,
        ],
        'pdo_pgsql' => ['loaded' => naab_extension_loaded_tri('pdo_pgsql'), 'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pdo_pgsql')) : null],
        'sqlite3' => [
            'loaded'  => naab_extension_loaded_tri('sqlite3'),
            'version' => (class_exists('SQLite3') && method_exists('SQLite3', 'version')) ? (($sv = @SQLite3::version()) && isset($sv['versionString']) ? naab_safe_version($sv['versionString']) : null) : null,
        ],
        'pdo_sqlite' => ['loaded' => naab_extension_loaded_tri('pdo_sqlite'), 'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pdo_sqlite')) : null],
        'sqlsrv' => [
            'loaded'  => naab_extension_loaded_tri('sqlsrv'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('sqlsrv')) : null,
        ],
        'pdo_sqlsrv' => ['loaded' => naab_extension_loaded_tri('pdo_sqlsrv'), 'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pdo_sqlsrv')) : null],
        'oci8' => [
            'loaded'  => naab_extension_loaded_tri('oci8'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('oci8')) : null,
        ],
        'mongodb' => [
            'loaded'  => naab_extension_loaded_tri('mongodb'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('mongodb')) : null,
        ],
        'interbase' => ['loaded' => naab_extension_loaded_tri('interbase'), 'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('interbase')) : null],
        'pdo_firebird' => ['loaded' => naab_extension_loaded_tri('pdo_firebird'), 'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pdo_firebird')) : null],
        'odbc' => [
            'loaded'  => naab_extension_loaded_tri('odbc'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('odbc')) : null,
        ],
        'pdo_odbc' => ['loaded' => naab_extension_loaded_tri('pdo_odbc'), 'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pdo_odbc')) : null],
    ];

    // Link each driver to the PDO driver list where PDO has an equivalent.
    $pdoMap = [
        'pdo_mysql' => 'mysql', 'pdo_pgsql' => 'pgsql', 'pdo_sqlite' => 'sqlite',
        'pdo_sqlsrv' => 'sqlsrv', 'pdo_odbc' => 'odbc', 'pdo_firebird' => 'firebird',
    ];
    foreach ($db['items'] as $key => &$entry) {
        $entry['pdo_driver'] = null;
        if (isset($pdoMap[$key])) {
            $entry['pdo_driver'] = in_array($pdoMap[$key], $db['pdo_list'], true) ? $pdoMap[$key] : null;
        }
        // Positive evidence is definite even when extension_loaded() is
        // disabled: a listed PDO driver or a client version proves loaded.
        if ($entry['loaded'] === null && ($entry['pdo_driver'] !== null
            || (isset($entry['version']) && $entry['version'] !== null))) {
            $entry['loaded'] = true;
        } elseif ($entry['loaded'] === null && function_exists('phpversion')
            && !in_array($key, ['mysqli', 'sqlite3'], true) && @phpversion($key) === false) {
            $entry['loaded'] = false; // phpversion() false is definite absence
        }
    }
    unset($entry);

    return $db;
}

function naab_software_definitions()
{
    // Keep the allowlist explicit; never resolve binaries from user input.
    return [
        'php_cli' => [
            // Versioned names cover Debian/Ubuntu installs that ship only
            // php8.x (no unversioned php) from the distro packages.
            'paths' => ['/usr/bin/php', '/usr/local/bin/php', '/usr/local/php/bin/php', '/usr/bin/php8.5', '/usr/bin/php8.4', '/usr/bin/php8.3', '/usr/bin/php8.2', '/usr/bin/php8.1', '/usr/bin/php8.0', '/usr/bin/php7.4', 'C:\\php\\php.exe', 'C:\\xampp\\php\\php.exe'],
            'args'  => ['-v'],
        ],
        'php_fpm' => ['paths' => ['/usr/sbin/php-fpm', '/usr/local/sbin/php-fpm', '/usr/sbin/php-fpm8.5', '/usr/sbin/php-fpm8.4', '/usr/sbin/php-fpm8.3', '/usr/sbin/php-fpm8.2', '/usr/sbin/php-fpm8.1', '/usr/sbin/php-fpm8.0', '/usr/sbin/php-fpm7.4'], 'args' => ['-v']],
        'nginx'   => ['paths' => ['/usr/sbin/nginx', '/usr/bin/nginx'], 'args' => ['-v']],
        'apache'  => ['paths' => ['/usr/sbin/apache2', '/usr/sbin/httpd', '/usr/bin/httpd'], 'args' => ['-v']],
        'litespeed' => ['paths' => ['/usr/local/lsws/bin/lshttpd', '/usr/local/lsws/bin/openlitespeed'], 'args' => ['-v']],
        // Debian/Ubuntu's php*-fpm packages ship only the versioned binary
        // (e.g. /usr/sbin/php-fpm8.3); without these the inventory would
        // report php-fpm missing while it is serving the request.
        'mysql'   => ['paths' => ['/usr/bin/mysql', '/usr/local/bin/mysql'], 'args' => ['--version']],
        'psql'    => ['paths' => ['/usr/bin/psql', '/usr/local/bin/psql'], 'args' => ['--version']],
        'sqlite3' => ['paths' => ['/usr/bin/sqlite3', '/usr/local/bin/sqlite3'], 'args' => ['--version']],
        'redis'   => ['paths' => ['/usr/bin/redis-server', '/usr/local/bin/redis-server'], 'args' => ['--version']],
        'memcached' => ['paths' => ['/usr/bin/memcached', '/usr/local/bin/memcached'], 'args' => ['--version']],
        'python3' => ['paths' => ['/usr/bin/python3', '/usr/local/bin/python3', 'C:\\Python311\\python.exe'], 'args' => ['--version']],
        'python'  => ['paths' => ['/usr/bin/python', '/usr/local/bin/python'], 'args' => ['--version']],
        'node'    => ['paths' => ['/usr/bin/node', '/usr/local/bin/node', 'C:\\Program Files\\nodejs\\node.exe'], 'args' => ['--version']],
        'perl'    => ['paths' => ['/usr/bin/perl', '/usr/local/bin/perl'], 'args' => ['--version']],
        'ruby'    => ['paths' => ['/usr/bin/ruby', '/usr/local/bin/ruby'], 'args' => ['--version']],
        'composer' => ['paths' => ['/usr/local/bin/composer', '/usr/bin/composer'], 'args' => ['--version']],
        'git'     => ['paths' => ['/usr/bin/git', '/usr/local/bin/git', 'C:\\Program Files\\Git\\cmd\\git.exe'], 'args' => ['--version']],
        'npm'     => ['paths' => ['/usr/bin/npm', '/usr/local/bin/npm'], 'args' => ['--version']],
        'npx'     => ['paths' => ['/usr/bin/npx', '/usr/local/bin/npx'], 'args' => ['--version']],
        'curl'    => ['paths' => ['/usr/bin/curl', '/usr/local/bin/curl', 'C:\\Windows\\System32\\curl.exe'], 'args' => ['--version']],
        'wget'    => ['paths' => ['/usr/bin/wget', '/usr/local/bin/wget'], 'args' => ['--version']],
        'zip'     => ['paths' => ['/usr/bin/zip'], 'args' => ['--version']],
        'unzip'   => ['paths' => ['/usr/bin/unzip'], 'args' => ['-v']],
        'tar'     => ['paths' => ['/bin/tar', '/usr/bin/tar'], 'args' => ['--version']],
        'rsync'   => ['paths' => ['/usr/bin/rsync', '/usr/local/bin/rsync'], 'args' => ['--version']],
        'imagemagick' => ['paths' => ['/usr/bin/convert', '/usr/local/bin/convert'], 'args' => ['--version']],
        'ffmpeg'  => ['paths' => ['/usr/bin/ffmpeg', '/usr/local/bin/ffmpeg'], 'args' => ['-version']],
        'docker'  => ['paths' => ['/usr/bin/docker', '/usr/local/bin/docker'], 'args' => ['--version']],
        'podman'  => ['paths' => ['/usr/bin/podman', '/usr/local/bin/podman'], 'args' => ['--version']],
        'lxc'     => ['paths' => ['/usr/bin/lxc-info', '/usr/local/bin/lxc-info'], 'args' => ['--version']],
        'systemctl' => ['paths' => ['/usr/bin/systemctl', '/bin/systemctl'], 'args' => ['--version']],
        // Never probe /usr/bin/cron itself: the daemon ignores --version
        // semantics on some distros and would actually start, violating the
        // read-only contract. The crontab client is the safe probe target.
        'crontab' => ['paths' => ['/usr/bin/crontab'], 'args' => ['--version']],
        'apt'     => ['paths' => ['/usr/bin/apt', '/usr/bin/apt-get'], 'args' => ['--version']],
        'dnf'     => ['paths' => ['/usr/bin/dnf'], 'args' => ['--version']],
        'yum'     => ['paths' => ['/usr/bin/yum'], 'args' => ['--version']],
        'apk'     => ['paths' => ['/sbin/apk', '/usr/sbin/apk'], 'args' => ['--version']],
        'pacman'  => ['paths' => ['/usr/bin/pacman'], 'args' => ['--version']],
    ];
}


/** Parse Chrony's tracking output into a synchronization decision. */
function naab_parse_chrony_tracking($output)
{
    if (!is_string($output) || trim($output) === '') {
        return null;
    }
    if (preg_match('/Leap status\s*:\s*(Normal|Insert second|Delete second|Not synchronised)/i', $output, $m)) {
        // Insert/Delete second are synchronized states (leap second pending).
        return strtolower($m[1]) !== 'not synchronised';
    }
    return null;
}

/**
 * Parse a software version from a program's own banner.
 *
 * A client utility version is not the database server version. For MySQL and
 * MariaDB the "Distrib" token is authoritative; a bare "Ver 15.1" is the
 * client protocol version and is kept separately as utility_version.
 */
function naab_parse_software_output($key, $stdout, $stderr = '')
{
    $text = trim((string) $stdout);
    if ($text === '') {
        $text = trim((string) $stderr);
    }
    if ($text === '') {
        return ['version' => null, 'product' => null, 'utility_version' => null, 'version_kind' => null, 'banner' => null];
    }
    $lines = preg_split('/\r?\n/', $text);
    $banner = naab_safe_text(trim($lines[0]), 200);
    $out = ['version' => null, 'product' => null, 'utility_version' => null, 'version_kind' => null, 'banner' => $banner];

    if ($key === 'mysql') {
        if (preg_match('/Distrib\s+([0-9]+(?:\.[0-9]+)+)(?:[- ]([A-Za-z][A-Za-z0-9]*))?/i', $text, $m)) {
            $out['version'] = naab_safe_version($m[1]);
            $out['version_kind'] = 'client_distribution';
            if (!empty($m[2])) {
                $out['product'] = strcasecmp($m[2], 'mariadb') === 0 ? 'MariaDB' : 'MySQL';
            } elseif (stripos($text, 'mariadb') !== false) {
                $out['product'] = 'MariaDB';
            } else {
                $out['product'] = 'MySQL-compatible';
            }
            if (preg_match('/Ver\s+([0-9]+\.[0-9]+)/', $text, $v)) {
                $out['utility_version'] = $v[1];
            }
            return $out;
        }
        if (preg_match('/Ver\s+([0-9]+\.[0-9]+\.[0-9][0-9A-Za-z.\-_~]*)/', $text, $m)) {
            $out['version'] = naab_safe_version($m[1]);
            $out['version_kind'] = 'client_version';
            $out['product'] = stripos($text, 'mariadb') !== false ? 'MariaDB' : 'MySQL';
            return $out;
        }
        if (preg_match('/Ver\s+([0-9]+\.[0-9]+)/', $text, $m)) {
            $out['utility_version'] = $m[1];
            $out['version_kind'] = 'client_protocol';
            $out['product'] = stripos($text, 'mariadb') !== false ? 'MariaDB' : 'MySQL-compatible';
        }
        return $out;
    }

    if ($key === 'systemctl') {
        if (preg_match('/systemd\s+([0-9][0-9A-Za-z.\-_]*)/i', $text, $m)) {
            $out['version'] = naab_safe_version($m[1]);
            $out['product'] = 'systemd';
            $out['version_kind'] = 'utility_version';
            return $out;
        }
    }

    if ($key === 'apache') {
        if (preg_match('/Apache\/([0-9][0-9A-Za-z.\-_]*)/i', $text, $m)) {
            $out['version'] = naab_safe_version($m[1]);
            $out['product'] = 'Apache HTTP Server';
            $out['version_kind'] = 'server_version';
            return $out;
        }
    }

    if ($key === 'nginx') {
        if (preg_match('/nginx\/([0-9][0-9A-Za-z.\-_]*)/i', $text, $m)) {
            $out['version'] = naab_safe_version($m[1]);
            $out['product'] = 'nginx';
            $out['version_kind'] = 'server_version';
            return $out;
        }
    }

    if ($key === 'litespeed') {
        if (preg_match('/LiteSpeed\/([0-9][0-9A-Za-z.\-_]*)/i', $text, $m)) {
            $out['version'] = naab_safe_version($m[1]);
            $out['product'] = 'LiteSpeed';
            $out['version_kind'] = 'server_version';
            return $out;
        }
        // Slashless form printed by some editions, e.g.
        // "LiteSpeed Web Server Enterprise 5.0.4".
        if (preg_match('/LiteSpeed(?: Web Server)?(?: Enterprise| Community)?\s+([0-9][0-9A-Za-z.\-_]*)/i', $text, $m)) {
            $out['version'] = naab_safe_version($m[1]);
            $out['product'] = 'LiteSpeed';
            $out['version_kind'] = 'server_version';
            return $out;
        }
    }

    $out['version'] = naab_parse_version_output($text);
    $out['version_kind'] = $out['version'] !== null ? 'utility_version' : null;
    return $out;
}

function naab_collect_software()
{
    $disabled = (string) naab_safe_ini_get('disable_functions');
    $disabledList = array_filter(array_map('trim', explode(',', strtolower($disabled))));
    // Probe capability requires the full function set naab_run_command()
    // needs, not proc_open alone.
    $requiredProbeFns = ['proc_open', 'proc_close', 'proc_terminate', 'proc_get_status',
        'usleep', 'fread', 'fclose', 'feof', 'stream_set_blocking'];
    if (DIRECTORY_SEPARATOR !== '\\') {
        $requiredProbeFns[] = 'stream_select';
    }
    $procAvailable = true;
    foreach ($requiredProbeFns as $requiredFn) {
        if (!function_exists($requiredFn) || in_array($requiredFn, $disabledList, true)) {
            $procAvailable = false;
            break;
        }
    }
    $software = [
        'items' => [],
        'probes_enabled' => (bool) naab_config('command_probes', false),
        'probe_available' => $procAvailable,
        // A function in disable_functions also makes function_exists()
        // return false, so membership in the parsed list must be tested
        // before concluding proc_open is unavailable in this build.
        'probe_reason' => $procAvailable ? 'available' : (in_array('proc_open', $disabledList, true) ? 'proc_open_disabled' : 'probe_functions_unavailable'),
        'disabled_functions' => $disabled !== '' ? $disabled : null,
    ];

    foreach (naab_software_definitions() as $key => $def) {
        $found = null;
        $existenceUnknown = false;
        foreach ($def['paths'] as $candidate) {
            // Presence alone is not executability (Windows extension checks
            // are not meaningful, so only POSIX requires is_executable()).
            // A disabled predicate makes absence unprovable (unknown), while
            // a found executable remains definite positive evidence.
            $isFile = naab_fs_is_file_tri($candidate);
            if ($isFile === null) {
                $existenceUnknown = true;
                continue;
            }
            if ($isFile) {
                $isExec = DIRECTORY_SEPARATOR === '\\' ? true : naab_fs_is_executable_tri($candidate);
                // Keep candidate when executability is true or unobservable
                // (null, e.g. is_executable disabled); only definite false skips.
                if ($isExec !== false) {
                    $found = $candidate;
                    break;
                }
            }
        }
        $version = null;
        $parsed = null;
        $probe = ['ran' => false, 'reason' => null, 'exit' => null, 'timed_out' => false, 'banner' => null];
        $versionSource = null;
        if ($found !== null && $software['probes_enabled']) {
            if (!$software['probe_available']) {
                $probe['reason'] = $software['probe_reason'];
            } else {
                $result = naab_run_command(array_merge([$found], $def['args']), 800, 4096);
                $probe['ran'] = true;
                $probe['reason'] = $result['reason'];
                $probe['exit'] = $result['exit'];
                $probe['timed_out'] = $result['reason'] === 'timeout';
                // Many tools print their banner then exit non-zero for a
                // version flag: parse the banner anyway, keeping the
                // exit/timeout reason visible instead of discarding it.
                if ($result['ok'] || trim((string) $result['stdout']) !== '' || trim((string) $result['stderr']) !== '') {
                    $parsed = naab_parse_software_output($key, $result['stdout'], $result['stderr']);
                    $probe['banner'] = $parsed['banner'];
                    $version = $parsed['version'];
                    if ($version !== null) {
                        $versionSource = 'command';
                    } elseif ($result['ok'] && $parsed['utility_version'] !== null) {
                        $probe['reason'] = 'version_not_identified';
                    } elseif ($result['ok']) {
                        $probe['reason'] = 'version_not_parsed';
                    }
                }
            }
        } elseif ($found === null) {
            $probe['reason'] = $existenceUnknown ? 'restricted' : 'not_found';
        } else {
            $probe['reason'] = 'probes_disabled';
        }
        $software['items'][$key] = [
            'binary'         => $found,
            'version'        => $version,
            'version_source' => $versionSource,
            'product'        => $parsed !== null ? $parsed['product'] : null,
            'utility_version' => $parsed !== null ? $parsed['utility_version'] : null,
            'version_kind'   => $parsed !== null ? $parsed['version_kind'] : null,
            'probe'          => $probe,
            'metadata_only'  => false,
            'request_metadata' => null,
            'existence_unknown' => $found === null && $existenceUnknown,
        ];
    }

    // The current web server is already known from request metadata; it must
    // not disappear from Software just because no version command was run.
    $serverSoftware = isset($_SERVER['SERVER_SOFTWARE']) ? (string) $_SERVER['SERVER_SOFTWARE'] : '';
    if ($serverSoftware !== '') {
        $lower = strtolower($serverSoftware);
        $key = null;
        // Same precedence as the web collector: LiteSpeed banners contain
        // "Apache", so the specific token must win.
        if (strpos($lower, 'litespeed') !== false || strpos($lower, 'openlitespeed') !== false) {
            $key = 'litespeed';
        } elseif (strpos($lower, 'apache') !== false) {
            $key = 'apache';
        } elseif (strpos($lower, 'nginx') !== false) {
            $key = 'nginx';
        }
        if ($key !== null) {
            $metadataVersion = null;
            if (preg_match('/(?:Apache|nginx|LiteSpeed)\/([0-9][0-9A-Za-z.\-_]*)/i', $serverSoftware, $m)) {
                $metadataVersion = naab_safe_version($m[1]);
            }
            $item = &$software['items'][$key];
            $item['request_metadata'] = naab_safe_text($serverSoftware, 120);
            if ($item['version'] === null && $metadataVersion !== null) {
                // Only the request banner supplied a version; this is not a
                // successful command probe and must be labelled as metadata.
                $item['version'] = $metadataVersion;
                $item['version_source'] = 'request_metadata';
                $item['version_kind'] = 'server_banner';
                $item['metadata_only'] = true;
                if (empty($item['probe']['ran']) && ($item['probe']['reason'] === null || $item['probe']['reason'] === 'not_found')) {
                    $item['probe']['reason'] = 'request_metadata';
                }
            } elseif ($item['binary'] === null) {
                $item['metadata_only'] = true;
            } elseif ($item['version'] !== null) {
                $item['version_source'] = $item['version_source'] !== null ? $item['version_source'] : 'request_metadata';
                $item['metadata_only'] = $item['version_source'] === 'request_metadata';
            }
            // An executable that exists but whose probe failed stays detected;
            // the probe reason is preserved instead of being overwritten.
            unset($item);
        }
    }
    $software['current_server'] = naab_safe_text($serverSoftware, 120);

    return $software;
}

function naab_collect_cache()
{
    $cache = [
        'opcache' => null,
        // Loaded is definite when a status function exists or the
        // extension check says so; null when extension_loaded() is
        // disabled and no function proves it.
        'opcache_loaded' => function_exists('opcache_get_status') ? true
            : naab_extension_loaded_tri('Zend OPcache'),
        'apcu' => null,
        'realpath' => null,
        'source' => [],
    ];

    $opcacheIniEnabled = PHP_SAPI === 'cli'
        ? naab_ini_bool(naab_safe_ini_get('opcache.enable_cli'))
        : naab_ini_bool(naab_safe_ini_get('opcache.enable'));
    if (!function_exists('ini_get')) {
        $opcacheIniEnabled = null;
    }

    if (function_exists('opcache_get_status')) {
        $status = @opcache_get_status(false);
        if (is_array($status)) {
            $cache['opcache_loaded'] = true;
            $conf = function_exists('opcache_get_configuration') ? @opcache_get_configuration() : null;
            $cache['source'][] = 'opcache_get_status(false)';
            $hits = isset($status['opcache_statistics']['hits']) ? (int) $status['opcache_statistics']['hits'] : null;
            $misses = isset($status['opcache_statistics']['misses']) ? (int) $status['opcache_statistics']['misses'] : null;
            $cache['opcache'] = [
                'enabled'        => !empty($status['opcache_enabled']),
                'restricted'     => false,
                // Hit rate is n/a (null) before any lookup, never 0%/100%.
                'hit_rate'       => ($hits !== null && $misses !== null && ($hits + $misses) > 0
                    && isset($status['opcache_statistics']['opcache_hit_rate']))
                    ? round((float) $status['opcache_statistics']['opcache_hit_rate'], 1) : null,
                'hits'           => $hits,
                'misses'         => $misses,
                'scripts'        => isset($status['opcache_statistics']['num_cached_scripts']) ? (int) $status['opcache_statistics']['num_cached_scripts'] : null,
                'used_memory'    => isset($status['memory_usage']['used_memory']) ? (int) $status['memory_usage']['used_memory'] : null,
                'free_memory'    => isset($status['memory_usage']['free_memory']) ? (int) $status['memory_usage']['free_memory'] : null,
                'wasted_memory'  => isset($status['memory_usage']['wasted_memory']) ? (int) $status['memory_usage']['wasted_memory'] : null,
                'restart_pending' => !empty($status['restart_pending']),
                'max_files'      => isset($conf['directives']['opcache.max_accelerated_files']) ? $conf['directives']['opcache.max_accelerated_files'] : null,
                'memory_consumption' => isset($conf['directives']['opcache.memory_consumption']) ? $conf['directives']['opcache.memory_consumption'] : null,
                'jit'            => isset($status['jit']['enabled']) ? (bool) $status['jit']['enabled'] : null,
            ];
        } elseif ($opcacheIniEnabled === false) {
            // Status false + ini Off is a definite Off, not restricted.
            $cache['opcache'] = ['enabled' => false, 'restricted' => false];
        } else {
            // Status unavailable (restricted API): enabled follows ini,
            // unknown when ini itself is unobservable.
            $cache['opcache'] = ['enabled' => $opcacheIniEnabled, 'restricted' => true];
        }
    } elseif ($cache['opcache_loaded'] === true) {
        $cache['opcache'] = ['enabled' => $opcacheIniEnabled, 'restricted' => true];
    }

    // APCu: availability is the extension, not one function (apcu_cache_info
    // may be disabled while APCu works). Enabled respects apc.enable_cli
    // under CLI and apcu_enabled() when present; unknown when ini is
    // unobservable and no function can answer.
    $apcuLoaded = function_exists('apcu_cache_info') || function_exists('apcu_enabled')
        ? true : naab_extension_loaded_tri('apcu');
    $apcuVersion = function_exists('phpversion') ? naab_safe_version(@phpversion('apcu')) : null;
    if ($apcuLoaded === null && $apcuVersion !== null) {
        $apcuLoaded = true;
    } elseif ($apcuLoaded === null && function_exists('phpversion') && @phpversion('apcu') === false) {
        $apcuLoaded = false; // phpversion() false is definite absence
    }
    $apcuEnabled = null;
    if (function_exists('apcu_enabled')) {
        $apcuEnabled = (bool) @apcu_enabled();
    } elseif (function_exists('ini_get')) {
        $apcuEnabled = naab_ini_bool(naab_safe_ini_get('apc.enabled'));
        if (PHP_SAPI === 'cli' && $apcuEnabled === true) {
            $apcuEnabled = naab_ini_bool(naab_safe_ini_get('apc.enable_cli'));
        }
    }
    if ($apcuLoaded === false) {
        $apcuEnabled = false;
    }
    $cache['apcu'] = [
        'enabled'  => $apcuEnabled,
        'available' => $apcuLoaded,
        'version'  => $apcuVersion,
    ];

    // Realpath cache: capacity (ini) and used size are distinct facts.
    // Enabled is unknown when capacity is unobservable; a disabled
    // realpath_cache_* function does not prove the cache is Off when the
    // configured capacity is non-zero.
    $capacity = function_exists('ini_get')
        ? naab_parse_bytes(naab_safe_ini_get('realpath_cache_size')) : null;
    $used = null;
    $entries = null;
    if (function_exists('realpath_cache_size')) {
        $usedRaw = @realpath_cache_size();
        $used = is_numeric($usedRaw) ? (int) $usedRaw : null;
    }
    if (function_exists('realpath_cache_get')) {
        $entryList = @realpath_cache_get();
        $entries = is_array($entryList) ? count($entryList) : null;
    }
    $cache['realpath'] = [
        'enabled' => $capacity === null ? null : $capacity > 0,
        'capacity' => $capacity,
        'size'    => $used,
        'entries' => $entries,
        'restricted' => !function_exists('realpath_cache_size') || !function_exists('realpath_cache_get'),
    ];

    return $cache;
}

function naab_collect_security()
{
    list($processUser, $processEuid, $processUserSource) = naab_process_user();
    $s = [
        'selinux' => null,
        'selinux_unknown' => false,
        'apparmor' => null,
        'apparmor_unknown' => false,
        'process_label' => null,
        'shadow_readable' => null,
        'passwd_readable' => null,
        'open_basedir' => naab_safe_ini_get('open_basedir'),
        'https_context' => naab_https_context(),
        'php_user' => $processUser,
        'php_euid' => $processEuid,
        'php_user_source' => $processUserSource,
        'source' => [],
        'container' => naab_detect_container(),
    ];

    $selinuxPath = '/sys/fs/selinux/enforce';
    $selinuxFile = naab_fs_is_file_tri($selinuxPath);
    if ($selinuxFile === true) {
        $value = naab_read_file($selinuxPath, 8);
        if ($value !== null) {
            $trimmed = trim($value);
            $s['selinux'] = $trimmed === '1' ? 'enforcing' : ($trimmed === '0' ? 'permissive' : 'present');
            $s['source'][] = $selinuxPath;
        } else {
            $s['selinux'] = 'present'; // marker exists, mode unreadable
        }
    } elseif ($selinuxFile === null) {
        $s['selinux_unknown'] = true;
    }

    $apparmorPath = '/sys/module/apparmor/parameters/enabled';
    $apparmorFile = naab_fs_is_file_tri($apparmorPath);
    if ($apparmorFile === true) {
        $value = naab_read_file($apparmorPath, 8);
        if ($value !== null) {
            $flag = strtoupper(trim($value));
            $s['apparmor'] = $flag === 'Y' ? 'enabled' : ($flag === 'N' ? 'disabled' : 'present');
            $s['source'][] = $apparmorPath;
        } else {
            $s['apparmor'] = 'present';
        }
    } elseif ($apparmorFile === null) {
        $s['apparmor_unknown'] = true;
    }

    $label = naab_read_file('/proc/self/attr/current', 512);
    if ($label !== null && trim($label) !== '') {
        $rawLabel = naab_safe_text(trim($label), 200);
        $s['process_label'] = $rawLabel;
        $s['process_label_raw'] = $rawLabel;
        // The literal value is evidence only. "kernel" is not an SELinux or
        // AppArmor context, so the raw attribute stays unclassified.
        $s['process_label_class'] = 'raw_unclassified';
        $s['process_label_source'] = '/proc/self/attr/current';
    }

    // Only meaningful where these files/concepts exist (POSIX). On Windows
    // both are simply absent, which must read Unknown, never a definite
    // "No" — let alone a Good for an unreadable shadow file.
    if (DIRECTORY_SEPARATOR !== '\\') {
        // Tri-state: disabled is_file/is_readable yields null (unknown),
        // never a definite readable/unreadable fact.
        $shadowFile = naab_fs_is_file_tri('/etc/shadow');
        $s['shadow_readable'] = $shadowFile === true ? naab_fs_is_readable_tri('/etc/shadow') : null;
        $s['shadow_unknown'] = $shadowFile === null
            || ($shadowFile === true && $s['shadow_readable'] === null);
        $passwdFile = naab_fs_is_file_tri('/etc/passwd');
        $s['passwd_readable'] = $passwdFile === true ? naab_fs_is_readable_tri('/etc/passwd') : null;
        $s['passwd_unknown'] = $passwdFile === null
            || ($passwdFile === true && $s['passwd_readable'] === null);
    }

    return $s;
}

function naab_collect_permissions()
{
    $sessionPath = naab_session_save_path();
    $upload = naab_upload_tmp_info();
    list($processUser, , $processUserSource) = naab_process_user();

    $paths = [
        'script'      => isset($_SERVER['SCRIPT_FILENAME']) ? $_SERVER['SCRIPT_FILENAME'] : null,
        'script_dir'  => __DIR__,
        'doc_root'    => isset($_SERVER['DOCUMENT_ROOT']) ? $_SERVER['DOCUMENT_ROOT'] : null,
        'sys_temp'    => function_exists('sys_get_temp_dir') ? sys_get_temp_dir() : null,
        'upload_tmp'  => $upload['path'],
        'session_path' => $sessionPath,
        'ini_file'    => function_exists('php_ini_loaded_file') ? (php_ini_loaded_file() ?: null) : null,
    ];

    $out = [];
    foreach ($paths as $key => $path) {
        if (!is_string($path) || $path === '') {
            $out[$key] = ['available' => false, 'effective_user' => $processUser];
            continue;
        }
        $exists = naab_fs_file_exists_tri($path);
        list($owner, $group) = naab_file_owner_group($path);
        $readable = naab_fs_is_readable_tri($path);
        $writable = naab_fs_is_writable_tri($path);
        $isDir = $exists === true ? naab_fs_is_dir_tri($path) : null;
        if ($exists !== true || $readable === null || $writable === null) {
            // A configured path that does not exist, or whose predicates
            // are disabled, has unknown access, not a definite "none".
            $access = 'unknown';
        } elseif ($readable && $writable) {
            $access = 'read_write';
        } elseif ($readable) {
            $access = 'read';
        } elseif ($writable) {
            $access = 'write';
        } else {
            $access = 'none';
        }
        // ini_file is in the risk set too: a writable php.ini is code-exec
        // adjacent (auto_prepend_file and friends).
        $sensitive = in_array($key, ['script', 'script_dir', 'doc_root', 'ini_file'], true);
        $out[$key] = [
            'available' => true,
            'path'      => $path,
            'real'      => naab_fs_realpath($path) ?: null,
            'exists'    => $exists,
            'type'      => $isDir === null ? null : ($isDir ? 'dir' : 'file'),
            'readable'  => $readable,
            'writable'  => $writable,
            'executable' => naab_fs_is_executable_tri($path),
            'owner'     => $owner,
            'group'     => $group,
            'mode'      => naab_file_mode($path),
            'is_dir'    => $isDir,
            'mount'     => naab_mount_info($path),
            'effective_user' => $processUser,
            'effective_access' => $access,
            'upload_configured' => $key === 'upload_tmp' ? $upload['explicit'] : null,
            'risk'      => $sensitive ? $writable : false,
        ];
    }
    return [
        'paths' => $out,
        'process_user' => $processUser,
        'process_user_source' => $processUserSource,
    ];
}

function naab_collect_datetime()
{
    $osTimezone = null;
    $tzFile = naab_read_file('/etc/timezone', 256);
    if ($tzFile !== null && trim($tzFile) !== '') {
        $osTimezone = naab_safe_version(trim($tzFile));
    }
    if ($osTimezone === null && function_exists('readlink')) {
        $link = @readlink('/etc/localtime');
        if (is_string($link) && strpos($link, 'zoneinfo/') !== false) {
            $parts = explode('zoneinfo/', $link, 2);
            $osTimezone = naab_safe_version($parts[1]);
        }
    }

    $chronyBin = null;
    $chronyExistenceUnknown = false;
    foreach (['/usr/bin/chronyc', '/usr/local/bin/chronyc', '/sbin/chronyc'] as $candidate) {
        $candidateFile = naab_fs_is_file_tri($candidate);
        if ($candidateFile === null) {
            $chronyExistenceUnknown = true;
            continue;
        }
        if ($candidateFile
            && (DIRECTORY_SEPARATOR === '\\' || naab_fs_is_executable_tri($candidate) !== false)) {
            $chronyBin = $candidate;
            break;
        }
    }
    $chronyTracking = null;
    $chronySynced = null;
    $chronyQueryFailed = false;
    if ($chronyBin !== null && naab_config('command_probes', false)) {
        // Fixed binary, fixed arguments, short timeout. No shell, no input.
        $tracking = naab_run_command([$chronyBin, 'tracking'], 700, 2048);
        if ($tracking['ok'] && trim($tracking['stdout']) !== '') {
            $chronyTracking = naab_safe_text(trim($tracking['stdout']), 600);
            $chronySynced = naab_parse_chrony_tracking($chronyTracking);
        } else {
            $chronyQueryFailed = true;
        }
    }
    // systemd-timesyncd touches this file (empty) on each successful
    // synchronization; its mere presence is the synchronized signal, the
    // content carries no '1'. Deriving "not synchronized" from empty
    // content inverts the verdict for the normal case.
    $markerExists = naab_fs_is_file_tri('/run/systemd/timesync/synchronized');
    $timesyncdMarker = $markerExists === true ? naab_read_file('/run/systemd/timesync/synchronized', 8) : null;
    $markerSynced = $markerExists === true ? true : null;

    $syncProvider = null;
    $syncValue = null;
    $syncReason = 'no_provider_evidence';
    if ($chronySynced !== null) {
        $syncProvider = 'chrony';
        $syncValue = $chronySynced;
        $syncReason = $chronySynced ? 'chrony_tracking_synced' : 'chrony_tracking_not_synced';
    } elseif ($markerSynced !== null) {
        $syncProvider = 'systemd-timesyncd';
        $syncValue = $markerSynced;
        $syncReason = $markerSynced ? 'timesyncd_marker_synced' : 'timesyncd_marker_unsynced';
    } elseif ($chronyTracking !== null) {
        // The probe ran and returned output, but no Leap-status line could
        // be parsed: the sync state is unknown, not "not synchronized".
        $syncProvider = 'chrony';
        $syncReason = 'chrony_tracking_unreadable';
    } elseif ($chronyQueryFailed) {
        $syncReason = 'chrony_query_failed';
    } elseif ($chronyBin !== null || naab_fs_is_file_tri('/etc/chrony.conf') === true || naab_fs_is_file_tri('/etc/chrony/chrony.conf') === true) {
        $syncReason = 'chrony_state_not_queried';
    }
    $chronyConfA = naab_fs_is_file_tri('/etc/chrony.conf');
    $chronyConfB = naab_fs_is_file_tri('/etc/chrony/chrony.conf');
    $ntp = [
        'timesyncd_conf' => naab_fs_is_file_tri('/etc/systemd/timesyncd.conf'),
        'chrony_conf'    => ($chronyConfA === true || $chronyConfB === true) ? true
            : (($chronyConfA === null || $chronyConfB === null || $chronyExistenceUnknown) ? null : false),
        'chrony_existence_unknown' => $chronyBin === null && $chronyExistenceUnknown,
        'chrony_binary'  => $chronyBin,
        'chrony_tracking' => $chronyTracking,
        'chrony_synced'  => $chronySynced,
        'chrony_query_failed' => $chronyQueryFailed,
        'ntp_conf'       => naab_fs_is_file_tri('/etc/ntp.conf'),
        'synchronized'   => $timesyncdMarker,
        'marker_synced'  => $markerSynced,
        'provider'       => $syncProvider,
        'synced'         => $syncValue,
        'reason'         => $syncReason,
        'clocksource'    => naab_read_file('/sys/devices/system/clocksource/clocksource0/current_clocksource', 64),
    ];

    return [
        'time'        => time(),
        'utc'         => gmdate('Y-m-d H:i:s'),
        'php_time'    => date('Y-m-d H:i:s'),
        'php_timezone' => function_exists('date_default_timezone_get') ? @date_default_timezone_get() : null,
        'os_timezone' => $osTimezone,
        'ntp'         => $ntp,
        'offset'      => date('P'),
        'dst'         => date('I') === '1',
    ];
}

function naab_collect_advanced()
{
    $envAllow = ['LANG', 'LC_ALL', 'LC_CTYPE', 'TZ', 'TMPDIR', 'TEMP', 'HOME', 'PATH', 'SHELL', 'container', 'KUBERNETES_SERVICE_HOST', 'WSL_DISTRO_NAME', 'HOSTNAME'];
    $env = [];
    foreach ($envAllow as $name) {
        $value = naab_getenv($name);
        if (is_string($value)) {
            $env[$name] = naab_redact_value($name, naab_truncate($value, 300));
        }
    }
    $envTotal = null;
    if (function_exists('getenv')) {
        $all = @getenv();
        if (is_array($all)) {
            $envTotal = count($all);
        }
    }

    $serverAllow = ['SERVER_SOFTWARE', 'SERVER_PROTOCOL', 'GATEWAY_INTERFACE', 'REQUEST_METHOD', 'DOCUMENT_ROOT', 'SCRIPT_FILENAME', 'SCRIPT_NAME', 'QUERY_STRING'];
    $server = [];
    foreach ($serverAllow as $name) {
        if (isset($_SERVER[$name])) {
            $value = (string) $_SERVER[$name];
            if (in_array($name, ['DOCUMENT_ROOT', 'SCRIPT_FILENAME', 'SCRIPT_NAME'], true)) {
                $value = naab_mask_path($value);
            }
            if ($name === 'QUERY_STRING') {
                $value = ''; // never echo potential tokens
            }
            $server[$name] = naab_truncate($value, 300);
        }
    }

    $rlimits = null;
    if (function_exists('posix_getrlimit')) {
        $limits = @posix_getrlimit();
        if (is_array($limits)) {
            $rlimits = $limits;
        }
    }

    $constants = [
        'PHP_VERSION', 'PHP_VERSION_ID', 'PHP_MAJOR_VERSION', 'PHP_MINOR_VERSION',
        'PHP_RELEASE_VERSION', 'PHP_EXTRA_VERSION', 'PHP_ZTS', 'PHP_DEBUG',
        'PHP_MAXPATHLEN', 'PHP_OS', 'PHP_OS_FAMILY', 'PHP_SAPI', 'PHP_EOL',
        'PHP_INT_SIZE', 'PHP_INT_MAX', 'PHP_FLOAT_DIG', 'DEFAULT_INCLUDE_PATH',
        'PEAR_INSTALL_DIR', 'PEAR_EXTENSION_DIR', 'PHP_EXTENSION_DIR', 'PHP_PREFIX',
        'PHP_BINDIR', 'PHP_BINARY', 'PHP_MANDIR', 'PHP_LIBDIR', 'PHP_DATADIR',
        'PHP_SYSCONFDIR', 'PHP_LOCALSTATEDIR', 'PHP_CONFIG_FILE_PATH',
        'PHP_CONFIG_FILE_SCAN_DIR', 'PHP_SHLIB_SUFFIX', 'PHP_FD_SETSIZE',
    ];
    $constValues = [];
    foreach ($constants as $const) {
        if (defined($const)) {
            $value = constant($const);
            if (is_bool($value)) {
                $value = $value ? 'true' : 'false';
            }
            $constValues[$const] = (string) $value;
        }
    }

    $definedFunctions = null;
    if (function_exists('get_defined_functions')) {
        $allFunctions = @get_defined_functions();
        if (is_array($allFunctions) && isset($allFunctions['internal']) && is_array($allFunctions['internal'])) {
            $definedFunctions = count($allFunctions['internal']);
        }
    }
    $declaredClasses = null;
    if (function_exists('get_declared_classes')) {
        $classes = @get_declared_classes();
        $declaredClasses = is_array($classes) ? count($classes) : null;
    }
    $includedFiles = null;
    if (function_exists('get_included_files')) {
        $files = @get_included_files();
        $includedFiles = is_array($files) ? count($files) : null;
    }

    return [
        'env' => $env,
        'env_total' => $envTotal,
        'server' => $server,
        'server_total' => is_array($_SERVER) ? count($_SERVER) : null,
        'rlimits' => $rlimits,
        'constants' => $constValues,
        'php_user' => function_exists('get_current_user') ? @get_current_user() : null,
        'uid' => function_exists('posix_geteuid') ? @posix_geteuid() : null,
        'gid' => function_exists('posix_getegid') ? @posix_getegid() : null,
        'defined_functions' => $definedFunctions,
        'declared_classes' => $declaredClasses,
        'included_files' => $includedFiles,
        'server_api' => PHP_SAPI,
        'ini_loaded' => function_exists('php_ini_loaded_file') ? (php_ini_loaded_file() ?: null) : null,
        'ini_scanned' => function_exists('php_ini_scanned_files') ? (php_ini_scanned_files() ?: null) : null,
    ];
}

/** Collect everything once. Each collector runs in isolation. */
function naab_collect_all()
{
    // Fresh probe budget per report (see naab_run_command).
    naab_reset_probe_budget();
    $ctx = [
        'os'       => null,
        'hardware' => null,
        'memory'   => null,
        'storage'  => null,
        'network'  => null,
        'web'      => null,
        'php'      => null,
        'extensions' => null,
        'php_config' => null,
        'database' => null,
        'software' => null,
        'cache'    => null,
        'security' => null,
        'permissions' => null,
        'datetime' => null,
        'advanced' => null,
        'errors'   => [],
    ];

    $collectors = [
        'os'       => 'naab_collect_os',
        'hardware' => 'naab_collect_hardware',
        'memory'   => 'naab_collect_memory',
        'storage'  => 'naab_collect_storage',
        'network'  => 'naab_collect_network',
        'web'      => 'naab_collect_web',
        'php'      => 'naab_collect_php_runtime',
        'extensions' => 'naab_collect_extensions',
        'php_config' => 'naab_collect_php_config',
        'database' => 'naab_collect_database',
        // Datetime (chronyc probe) runs before the software inventory so
        // dozens of version probes cannot starve it of probe budget.
        'datetime' => 'naab_collect_datetime',
        'software' => 'naab_collect_software',
        'cache'    => 'naab_collect_cache',
        'security' => 'naab_collect_security',
        'permissions' => 'naab_collect_permissions',
        'advanced' => 'naab_collect_advanced',
    ];

    foreach ($collectors as $key => $fn) {
        try {
            $ctx[$key] = $fn();
        } catch (Throwable $e) {
            $ctx[$key] = null;
            $ctx['errors'][] = ['collector' => $key, 'error' => 'collector_failed'];
        }
    }

    return $ctx;
}
