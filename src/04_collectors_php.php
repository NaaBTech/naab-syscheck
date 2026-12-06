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

    if (strpos($software, 'apache') !== false || strpos($sapi, 'apache') !== false) {
        $web['type'] = 'Apache';
    } elseif (strpos($software, 'nginx') !== false) {
        $web['type'] = 'Nginx';
    } elseif (strpos($software, 'litespeed') !== false || strpos($software, 'openlitespeed') !== false) {
        $web['type'] = 'LiteSpeed';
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
            $web['modules'] = array_slice(array_values($modules), 0, 200);
        }
    }
    // Apache MPM is visible as a module file name on Debian/RHEL layouts.
    foreach (['/etc/apache2/mods-enabled', '/etc/httpd/mods-enabled', '/etc/apache2/mods-available'] as $mpmDir) {
        $entries = naab_list_dir($mpmDir, 80);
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
            if ($name === 'set-cookie' || naab_is_sensitive_name($name)) {
                continue;
            }
            // Never export the per-request CSP nonce; keep the policy shape.
            if ($name === 'content-security-policy') {
                $value = naab_redact_csp_header($value);
            }
            $web['headers'][$name] = $value;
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
        $winCli = (DIRECTORY_SEPARATOR === '\\' && defined('PHP_BINDIR')) ? PHP_BINDIR . DIRECTORY_SEPARATOR . 'php.exe' : null;
        $posixCli = defined('PHP_BINDIR') ? PHP_BINDIR . '/php' : null;
        foreach ([$winCli, $posixCli, '/usr/bin/php', '/usr/local/bin/php'] as $candidate) {
            if (is_string($candidate) && $candidate !== '' && @is_file($candidate)) {
                $cliCandidate = $candidate;
                break;
            }
        }
    }
    $uploadTmp = naab_upload_tmp_info();
    list($processUser) = naab_process_user();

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
        'error_reporting'    => $ini('error_reporting'),
        'error_reporting_text' => naab_error_reporting_text((int) $ini('error_reporting')),
        'log_errors'         => $ini('log_errors'),
        'display_errors'     => $ini('display_errors'),
        'display_startup'    => $ini('display_startup_errors'),
        'file_uploads'       => $ini('file_uploads'),
        'short_open_tag'     => $ini('short_open_tag'),
        'allow_url_fopen'    => $ini('allow_url_fopen'),
        'allow_url_include'  => $ini('allow_url_include'),
        'disabled_functions' => $ini('disable_functions'),
        'open_basedir'       => $ini('open_basedir'),
        'realpath_size'      => $ini('realpath_cache_size'),
        'realpath_ttl'       => $ini('realpath_cache_ttl'),
        'session_enabled'    => function_exists('session_start'),
        'opcache_available'  => extension_loaded('Zend OPcache') || function_exists('opcache_get_status'),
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
        'loaded_extensions'  => function_exists('get_loaded_extensions') ? count(get_loaded_extensions()) : 0,
        'zend_extensions'    => function_exists('get_loaded_extensions') ? count(get_loaded_extensions(true)) : 0,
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

function naab_extension_meta()
{
    $meta = [
        'openssl' => defined('OPENSSL_VERSION_TEXT') ? naab_safe_version(OPENSSL_VERSION_TEXT) : null,
        'intl'    => defined('INTL_ICU_VERSION') ? 'ICU ' . naab_safe_version(INTL_ICU_VERSION) : null,
        'libxml'  => defined('LIBXML_DOTTED_VERSION') ? naab_safe_version(LIBXML_DOTTED_VERSION) : null,
        'sodium'  => defined('SODIUM_LIBRARY_VERSION') ? naab_safe_version(SODIUM_LIBRARY_VERSION) : null,
        'zip'     => class_exists('ZipArchive') && defined('ZipArchive::LIBZIP_VERSION') ? naab_safe_version(ZipArchive::LIBZIP_VERSION) : null,
    ];

    if (function_exists('curl_version')) {
        $cv = @curl_version();
        if (is_array($cv)) {
            $bits = [];
            if (isset($cv['version'])) {
                $bits[] = 'cURL ' . naab_safe_version($cv['version']);
            }
            if (isset($cv['ssl_version'])) {
                $bits[] = naab_safe_version($cv['ssl_version']);
            }
            $meta['curl'] = $bits ? implode(' / ', $bits) : null;
        }
    }
    if (function_exists('gd_info')) {
        $gd = @gd_info();
        if (is_array($gd)) {
            $formats = [];
            foreach (['GIF Read Support', 'GIF Create Support', 'JPEG Support', 'PNG Support', 'WebP Support', 'AVIF Support', 'BMP Support'] as $key) {
                if (!empty($gd[$key])) {
                    $formats[] = str_replace([' Read Support', ' Create Support', ' Support'], '', $key);
                }
            }
            $meta['gd'] = isset($gd['GD Version']) ? naab_safe_version($gd['GD Version']) : null;
            if ($formats) {
                $suffix = implode(', ', array_unique($formats));
                $meta['gd'] = $meta['gd'] !== null ? ($meta['gd'] . ' / ' . $suffix) : $suffix;
            }
        }
    }
    if (class_exists('Imagick') && method_exists('Imagick', 'getVersion')) {
        $iv = @Imagick::getVersion();
        if (is_array($iv) && isset($iv['versionString'])) {
            $meta['imagick'] = naab_safe_version($iv['versionString']);
        }
    }
    if (class_exists('PDO') && method_exists('PDO', 'getAvailableDrivers')) {
        $drivers = @PDO::getAvailableDrivers();
        if (is_array($drivers)) {
            $meta['pdo'] = $drivers ? implode(', ', $drivers) : null;
        }
    }
    if (class_exists('SQLite3') && method_exists('SQLite3', 'version')) {
        $sv = @SQLite3::version();
        if (is_array($sv) && isset($sv['versionString'])) {
            $meta['sqlite3'] = naab_safe_version($sv['versionString']);
        }
    }
    if (class_exists('mysqli') && function_exists('mysqli_get_client_info')) {
        $meta['mysqli'] = naab_safe_version(@mysqli_get_client_info());
    }
    return $meta;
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
    $regular = function_exists('get_loaded_extensions') ? get_loaded_extensions(false) : [];
    $zend = function_exists('get_loaded_extensions') ? get_loaded_extensions(true) : [];
    $categories = naab_extension_categories();
    $modules = [];

    foreach ([['names' => $regular, 'source' => 'get_loaded_extensions()', 'zend' => false],
              ['names' => $zend, 'source' => 'get_loaded_extensions(true)', 'zend' => true]] as $set) {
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
            'version_kind' => 'php_extension',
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
        'total'  => count($list),
        'php_count' => count($list) - $zendModules,
        'zend_count' => $zendModules,
        'raw_regular_count' => count($regular),
        'raw_zend_count'    => count($zend),
    ];
}

function naab_collect_php_config()
{
    $config = ['directives' => [], 'source' => null];
    if (function_exists('ini_get_all')) {
        $all = @ini_get_all(null, true);
        if (is_array($all)) {
            $config['source'] = 'ini_get_all()';
            foreach ($all as $name => $entry) {
                $config['directives'][$name] = [
                    'global' => isset($entry['global_value']) ? $entry['global_value'] : null,
                    'local'  => isset($entry['local_value']) ? $entry['local_value'] : null,
                    'access' => isset($entry['access']) ? (int) $entry['access'] : null,
                ];
            }
        }
    }
    if (!$config['directives']) {
        $names = ['memory_limit', 'max_execution_time', 'max_input_time', 'max_input_vars', 'post_max_size', 'upload_max_filesize', 'max_file_uploads', 'default_socket_timeout', 'output_buffering', 'zlib.output_compression', 'display_errors', 'display_startup_errors', 'log_errors', 'error_reporting', 'short_open_tag', 'file_uploads', 'allow_url_fopen', 'allow_url_include', 'expose_php', 'disable_functions', 'open_basedir', 'session.auto_start', 'session.use_strict_mode', 'session.use_trans_sid', 'session.use_only_cookies', 'session.cookie_secure', 'session.cookie_httponly', 'session.cookie_samesite', 'session.gc_maxlifetime', 'session.save_handler', 'date.timezone', 'opcache.enable', 'opcache.enable_cli', 'opcache.memory_consumption', 'opcache.max_accelerated_files', 'realpath_cache_size', 'realpath_cache_ttl', 'zend.assertions'];
        foreach ($names as $name) {
            $v = naab_safe_ini_get($name);
            if ($v !== false) {
                $config['directives'][$name] = ['global' => $v, 'local' => $v, 'access' => null];
            }
        }
        $config['source'] = 'ini_get()';
    }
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
            'loaded'  => extension_loaded('mysqli'),
            'version' => function_exists('mysqli_get_client_info') ? naab_safe_version(@mysqli_get_client_info()) : null,
        ],
        'pdo' => [
            'loaded'  => extension_loaded('pdo'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pdo')) : null,
        ],
        'pdo_mysql' => ['loaded' => extension_loaded('pdo_mysql')],
        'pgsql' => [
            'loaded'  => extension_loaded('pgsql'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('pgsql')) : null,
        ],
        'pdo_pgsql' => ['loaded' => extension_loaded('pdo_pgsql')],
        'sqlite3' => [
            'loaded'  => extension_loaded('sqlite3'),
            'version' => (class_exists('SQLite3') && method_exists('SQLite3', 'version')) ? (($sv = @SQLite3::version()) && isset($sv['versionString']) ? naab_safe_version($sv['versionString']) : null) : null,
        ],
        'pdo_sqlite' => ['loaded' => extension_loaded('pdo_sqlite')],
        'sqlsrv' => [
            'loaded'  => extension_loaded('sqlsrv'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('sqlsrv')) : null,
        ],
        'pdo_sqlsrv' => ['loaded' => extension_loaded('pdo_sqlsrv')],
        'oci8' => [
            'loaded'  => extension_loaded('oci8'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('oci8')) : null,
        ],
        'mongodb' => [
            'loaded'  => extension_loaded('mongodb'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('mongodb')) : null,
        ],
        'interbase' => ['loaded' => extension_loaded('interbase')],
        'pdo_firebird' => ['loaded' => extension_loaded('pdo_firebird')],
        'odbc' => [
            'loaded'  => extension_loaded('odbc'),
            'version' => function_exists('phpversion') ? naab_safe_version(@phpversion('odbc')) : null,
        ],
        'pdo_odbc' => ['loaded' => extension_loaded('pdo_odbc')],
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
    }
    unset($entry);

    return $db;
}

function naab_software_definitions()
{
    // Keep the allowlist explicit; never resolve binaries from user input.
    return [
        'php_cli' => [
            'paths' => ['/usr/bin/php', '/usr/local/bin/php', '/usr/local/php/bin/php', 'C:\\php\\php.exe', 'C:\\xampp\\php\\php.exe'],
            'args'  => ['-v'],
        ],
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
        'crontab' => ['paths' => ['/usr/bin/crontab', '/usr/bin/cron'], 'args' => ['--version']],
        'apt'     => ['paths' => ['/usr/bin/apt', '/usr/bin/apt-get'], 'args' => ['--version']],
        'dnf'     => ['paths' => ['/usr/bin/dnf'], 'args' => ['--version']],
        'yum'     => ['paths' => ['/usr/bin/yum'], 'args' => ['--version']],
        'apk'     => ['paths' => ['/sbin/apk', '/usr/sbin/apk'], 'args' => ['--version']],
        'pacman'  => ['paths' => ['/usr/bin/pacman'], 'args' => ['--version']],
        'mysql'   => ['paths' => ['/usr/bin/mysql', '/usr/local/bin/mysql'], 'args' => ['--version']],
        'psql'    => ['paths' => ['/usr/bin/psql', '/usr/local/bin/psql'], 'args' => ['--version']],
        'redis'   => ['paths' => ['/usr/bin/redis-server', '/usr/local/bin/redis-server'], 'args' => ['--version']],
        'memcached' => ['paths' => ['/usr/bin/memcached', '/usr/local/bin/memcached'], 'args' => ['--version']],
        'sqlite3' => ['paths' => ['/usr/bin/sqlite3', '/usr/local/bin/sqlite3'], 'args' => ['--version']],
        'nginx'   => ['paths' => ['/usr/sbin/nginx', '/usr/bin/nginx'], 'args' => ['-v']],
        'apache'  => ['paths' => ['/usr/sbin/apache2', '/usr/sbin/httpd', '/usr/bin/httpd'], 'args' => ['-v']],
        'litespeed' => ['paths' => ['/usr/local/lsws/bin/lshttpd', '/usr/local/lsws/bin/openlitespeed'], 'args' => ['-v']],
        'php_fpm' => ['paths' => ['/usr/sbin/php-fpm', '/usr/local/sbin/php-fpm'], 'args' => ['-v']],
    ];
}

/** Parse Chrony's tracking output into a synchronization decision. */
function naab_parse_chrony_tracking($output)
{
    if (!is_string($output) || trim($output) === '') {
        return null;
    }
    if (preg_match('/Leap status\s*:\s*(Normal|Not synchronised)/i', $output, $m)) {
        return strtolower($m[1]) === 'normal';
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
    }

    $out['version'] = naab_parse_version_output($text);
    $out['version_kind'] = $out['version'] !== null ? 'utility_version' : null;
    return $out;
}

function naab_collect_software()
{
    $disabled = (string) naab_safe_ini_get('disable_functions');
    $disabledList = array_filter(array_map('trim', explode(',', strtolower($disabled))));
    $procAvailable = function_exists('proc_open') && !in_array('proc_open', $disabledList, true);
    $software = [
        'items' => [],
        'probes_enabled' => (bool) naab_config('command_probes', false),
        'probe_available' => $procAvailable,
        'probe_reason' => $procAvailable ? 'available' : (function_exists('proc_open') ? 'proc_open_disabled' : 'proc_open_unavailable'),
        'disabled_functions' => $disabled !== '' ? $disabled : null,
    ];

    foreach (naab_software_definitions() as $key => $def) {
        $found = null;
        foreach ($def['paths'] as $candidate) {
            if (@is_file($candidate)) {
                $found = $candidate;
                break;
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
                if ($result['ok']) {
                    $parsed = naab_parse_software_output($key, $result['stdout'], $result['stderr']);
                    $probe['banner'] = $parsed['banner'];
                    $version = $parsed['version'];
                    if ($version !== null) {
                        $versionSource = 'command';
                    } elseif ($parsed['utility_version'] !== null) {
                        $probe['reason'] = 'version_not_identified';
                    } else {
                        $probe['reason'] = 'version_not_parsed';
                    }
                }
            }
        } elseif ($found === null) {
            $probe['reason'] = 'not_found';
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
        ];
    }

    // The current web server is already known from request metadata; it must
    // not disappear from Software just because no version command was run.
    $serverSoftware = isset($_SERVER['SERVER_SOFTWARE']) ? (string) $_SERVER['SERVER_SOFTWARE'] : '';
    if ($serverSoftware !== '') {
        $lower = strtolower($serverSoftware);
        $key = null;
        if (strpos($lower, 'apache') !== false) {
            $key = 'apache';
        } elseif (strpos($lower, 'nginx') !== false) {
            $key = 'nginx';
        } elseif (strpos($lower, 'litespeed') !== false) {
            $key = 'litespeed';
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
        'apcu' => null,
        'realpath' => null,
        'source' => [],
    ];

    $opcacheIniEnabled = PHP_SAPI === 'cli'
        ? naab_ini_bool(naab_safe_ini_get('opcache.enable_cli'))
        : naab_ini_bool(naab_safe_ini_get('opcache.enable'));

    if (function_exists('opcache_get_status')) {
        $status = @opcache_get_status(false);
        if (is_array($status)) {
            $conf = function_exists('opcache_get_configuration') ? @opcache_get_configuration() : null;
            $cache['source'][] = 'opcache_get_status(false)';
            $cache['opcache'] = [
                'enabled'        => !empty($status['opcache_enabled']),
                'restricted'     => false,
                'hit_rate'       => isset($status['opcache_statistics']['opcache_hit_rate']) ? round((float) $status['opcache_statistics']['opcache_hit_rate'], 1) : null,
                'hits'           => isset($status['opcache_statistics']['hits']) ? (int) $status['opcache_statistics']['hits'] : null,
                'misses'         => isset($status['opcache_statistics']['misses']) ? (int) $status['opcache_statistics']['misses'] : null,
                'scripts'        => isset($status['opcache_statistics']['num_cached_scripts']) ? (int) $status['opcache_statistics']['num_cached_scripts'] : null,
                'used_memory'    => isset($status['memory_usage']['used_memory']) ? (int) $status['memory_usage']['used_memory'] : null,
                'free_memory'    => isset($status['memory_usage']['free_memory']) ? (int) $status['memory_usage']['free_memory'] : null,
                'wasted_memory'  => isset($status['memory_usage']['wasted_memory']) ? (int) $status['memory_usage']['wasted_memory'] : null,
                'restart_pending' => !empty($status['restart_pending']),
                'max_files'      => isset($conf['directives']['opcache.max_accelerated_files']) ? $conf['directives']['opcache.max_accelerated_files'] : null,
                'memory_consumption' => isset($conf['directives']['opcache.memory_consumption']) ? $conf['directives']['opcache.memory_consumption'] : null,
                'jit'            => isset($status['jit']['enabled']) ? (bool) $status['jit']['enabled'] : null,
            ];
        } else {
            $restricted = $opcacheIniEnabled === true;
            $cache['opcache'] = ['enabled' => $restricted, 'restricted' => $restricted];
        }
    } elseif ($opcacheIniEnabled === true) {
        $cache['opcache'] = ['enabled' => true, 'restricted' => true];
    }

    $cache['apcu'] = [
        'enabled'  => (bool) naab_ini_bool(naab_safe_ini_get('apc.enabled')),
        'available' => function_exists('apcu_cache_info'),
        'version'  => function_exists('phpversion') ? naab_safe_version(@phpversion('apcu')) : null,
    ];

    if (function_exists('realpath_cache_get') && function_exists('realpath_cache_size')) {
        $entries = @realpath_cache_get();
        $cache['realpath'] = [
            'enabled' => true,
            'size'    => (int) @realpath_cache_size(),
            'entries' => is_array($entries) ? count($entries) : null,
        ];
    } else {
        $cache['realpath'] = ['enabled' => false];
    }

    return $cache;
}

function naab_collect_security()
{
    list($processUser, $processEuid, $processUserSource) = naab_process_user();
    $s = [
        'selinux' => null,
        'apparmor' => null,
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
    if (@is_file($selinuxPath)) {
        $value = naab_read_file($selinuxPath, 8);
        if ($value !== null) {
            $trimmed = trim($value);
            $s['selinux'] = $trimmed === '1' ? 'enforcing' : ($trimmed === '0' ? 'permissive' : 'present');
            $s['source'][] = $selinuxPath;
        }
    }

    $apparmorPath = '/sys/module/apparmor/parameters/enabled';
    if (@is_file($apparmorPath)) {
        $value = naab_read_file($apparmorPath, 8);
        if ($value !== null) {
            $s['apparmor'] = strtoupper(trim($value)) === 'Y' ? 'enabled' : 'disabled';
            $s['source'][] = $apparmorPath;
        }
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

    $s['shadow_readable'] = @is_readable('/etc/shadow');
    $s['passwd_readable'] = @is_readable('/etc/passwd');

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
        $exists = @file_exists($path);
        list($owner, $group) = naab_file_owner_group($path);
        $readable = @is_readable($path);
        $writable = @is_writable($path);
        $isDir = $exists ? @is_dir($path) : null;
        $access = 'none';
        if ($readable && $writable) {
            $access = 'read_write';
        } elseif ($readable) {
            $access = 'read';
        } elseif ($writable) {
            $access = 'write';
        }
        $sensitive = in_array($key, ['script', 'script_dir', 'doc_root'], true);
        $out[$key] = [
            'available' => true,
            'path'      => $path,
            'real'      => @realpath($path) ?: null,
            'exists'    => $exists,
            'type'      => $isDir === null ? null : ($isDir ? 'dir' : 'file'),
            'readable'  => $readable,
            'writable'  => $writable,
            'executable' => @is_executable($path),
            'owner'     => $owner,
            'group'     => $group,
            'mode'      => naab_file_mode($path),
            'is_dir'    => $isDir,
            'mount'     => naab_mount_info($path),
            'effective_user' => $processUser,
            'effective_access' => $access,
            'upload_configured' => $key === 'upload_tmp' ? $upload['explicit'] : null,
            'risk'      => $sensitive && $writable,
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
    foreach (['/usr/bin/chronyc', '/usr/local/bin/chronyc', '/sbin/chronyc'] as $candidate) {
        if (@is_file($candidate)) {
            $chronyBin = $candidate;
            break;
        }
    }
    $chronyTracking = null;
    $chronySynced = null;
    if ($chronyBin !== null && naab_config('command_probes', false)) {
        // Fixed binary, fixed arguments, short timeout. No shell, no input.
        $tracking = naab_run_command([$chronyBin, 'tracking'], 700, 2048);
        if ($tracking['ok'] && trim($tracking['stdout']) !== '') {
            $chronyTracking = naab_safe_text(trim($tracking['stdout']), 600);
            $chronySynced = naab_parse_chrony_tracking($chronyTracking);
        }
    }
    $timesyncdMarker = naab_read_file('/run/systemd/timesync/synchronized', 8);
    $markerSynced = is_string($timesyncdMarker) ? trim($timesyncdMarker) === '1' : null;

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
    } elseif ($chronyBin !== null || @is_file('/etc/chrony.conf') || @is_file('/etc/chrony/chrony.conf')) {
        $syncReason = 'chrony_state_not_queried';
    }

    $ntp = [
        'timesyncd_conf' => @is_file('/etc/systemd/timesyncd.conf'),
        'chrony_conf'    => @is_file('/etc/chrony.conf') || @is_file('/etc/chrony/chrony.conf'),
        'chrony_binary'  => $chronyBin,
        'chrony_tracking' => $chronyTracking,
        'chrony_synced'  => $chronySynced,
        'ntp_conf'       => @is_file('/etc/ntp.conf'),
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
    $envTotal = 0;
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
            if (in_array($name, ['DOCUMENT_ROOT', 'SCRIPT_FILENAME'], true)) {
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

    return [
        'env' => $env,
        'env_total' => $envTotal,
        'server' => $server,
        'server_total' => count($_SERVER),
        'rlimits' => $rlimits,
        'constants' => $constValues,
        'php_user' => function_exists('get_current_user') ? @get_current_user() : null,
        'uid' => function_exists('posix_geteuid') ? @posix_geteuid() : null,
        'gid' => function_exists('posix_getegid') ? @posix_getegid() : null,
        'defined_functions' => function_exists('get_defined_functions') ? count(get_defined_functions()['internal']) : null,
        'declared_classes' => function_exists('get_declared_classes') ? count(get_declared_classes()) : null,
        'included_files' => function_exists('get_included_files') ? count(get_included_files()) : null,
        'server_api' => PHP_SAPI,
        'ini_loaded' => function_exists('php_ini_loaded_file') ? (php_ini_loaded_file() ?: null) : null,
        'ini_scanned' => function_exists('php_ini_scanned_files') ? (php_ini_scanned_files() ?: null) : null,
    ];
}

/** Collect everything once. Each collector runs in isolation. */
function naab_collect_all()
{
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
        'software' => 'naab_collect_software',
        'cache'    => 'naab_collect_cache',
        'security' => 'naab_collect_security',
        'permissions' => 'naab_collect_permissions',
        'datetime' => 'naab_collect_datetime',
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
