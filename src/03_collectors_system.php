/* ============================================================================
 *  COLLECTORS — system layer
 *  Every collector is independent, read-only, bounded and error tolerant.
 * ==========================================================================*/

/**
 * Build a diagnostic item.
 *
 * @param string      $labelKey translation key for the label
 * @param mixed       $value    display value (string|null)
 * @param string      $status   one of NStatus::*
 * @param array       $extra    desc, source, rec, details, available
 */
function naab_item($labelKey, $value, $status = NStatus::INFO, array $extra = [])
{
    $available = array_key_exists('available', $extra) ? (bool) $extra['available'] : ($value !== null);
    if (!$available) {
        $status = NStatus::UNKNOWN;
    } elseif ($value === null) {
        $status = NStatus::UNKNOWN;
    }
    $availability = isset($extra['availability']) ? (string) $extra['availability'] : ($available ? 'available' : 'not_available');
    if ($value === null && $availability === 'available') {
        $availability = 'unknown';
    }
    return [
        'id'           => isset($extra['id']) ? (string) $extra['id'] : (string) $labelKey,
        'label'        => $labelKey,
        'value'        => $value === null ? null : (string) $value,
        'status'       => $status,
        'availability' => $availability,
        'desc'         => isset($extra['desc']) ? $extra['desc'] : null,
        'source'       => isset($extra['source']) ? $extra['source'] : null,
        'rec'          => isset($extra['rec']) ? $extra['rec'] : null,
        'details'      => isset($extra['details']) ? $extra['details'] : [],
        'unit'         => isset($extra['unit']) ? $extra['unit'] : null,
        'available'    => $available,
        'progress'     => isset($extra['progress']) && is_numeric($extra['progress']) ? (float) $extra['progress'] : null,
        'cells'        => isset($extra['cells']) && is_array($extra['cells']) ? array_values($extra['cells']) : null,
        'search'       => isset($extra['search']) ? (string) $extra['search'] : null,
        'overridden'   => !empty($extra['overridden']),
        'raw'          => isset($extra['raw']) ? (string) $extra['raw'] : null,
        'version_kind' => isset($extra['version_kind']) ? (string) $extra['version_kind'] : null,
        'reference'    => isset($extra['reference']) ? (string) $extra['reference'] : null,
        'counted'      => array_key_exists('counted', $extra) ? (bool) $extra['counted'] : !isset($extra['reference']),
    ];
}

function naab_group($labelKey, array $items, $noteKey = null)
{
    return ['label' => $labelKey, 'items' => $items, 'note' => $noteKey];
}

/* ---------------------------------------------------------------------------
 * Operating system / container / virtualization
 * -------------------------------------------------------------------------*/

function naab_parse_os_release()
{
    $raw = naab_read_file('/etc/os-release', 8192);
    if ($raw === null) {
        $raw = naab_read_file('/usr/lib/os-release', 8192);
    }
    $out = [];
    if ($raw === null) {
        return $out;
    }
    foreach (preg_split('/\r?\n/', $raw) as $line) {
        $line = trim($line);
        if ($line === '' || $line[0] === '#' || strpos($line, '=') === false) {
            continue;
        }
        list($k, $v) = explode('=', $line, 2);
        $v = trim($v);
        $len = strlen($v);
        if ($len >= 2 && ($v[0] === '"' || $v[0] === "'") && $v[$len - 1] === $v[0]) {
            $v = substr($v, 1, -1);
        }
        $out[trim($k)] = $v;
    }
    return $out;
}

function naab_detect_container()
{
    $evidence = [];
    $type = null;

    if (@file_exists('/.dockerenv')) {
        $evidence[] = 'docker_marker';
        $type = 'docker';
    }
    if (@file_exists('/run/.containerenv')) {
        $evidence[] = 'podman_marker';
        $type = $type ? $type : 'podman';
    }
    $containerEnv = naab_getenv('container');
    if (is_string($containerEnv) && $containerEnv !== '') {
        $evidence[] = 'container_env';
        if ($type === null) {
            $type = strtolower($containerEnv);
        }
    }
    $kubeHost = naab_getenv('KUBERNETES_SERVICE_HOST');
    if (is_string($kubeHost) && $kubeHost !== '') {
        $evidence[] = 'kubernetes_env';
        $type = $type ? $type : 'kubernetes';
    }
    $cgroup = naab_read_file('/proc/1/cgroup', 16384);
    if ($cgroup !== null) {
        if (preg_match('/kubepods/i', $cgroup)) {
            $evidence[] = 'cgroup_kubepods';
            $type = $type ? $type : 'kubernetes';
        }
        if (preg_match('/lxc/i', $cgroup)) {
            $evidence[] = 'cgroup_lxc';
            $type = $type ? $type : 'lxc';
        }
        if (preg_match('/docker/i', $cgroup)) {
            $evidence[] = 'cgroup_docker';
            $type = $type ? $type : 'docker';
        }
        if (preg_match('/(containerd|podman|garden|buildkit)/i', $cgroup)) {
            $evidence[] = 'cgroup_runtime';
            if ($type === null) {
                $type = 'container';
            }
        }
    }
    $selfCgroup = naab_read_file('/proc/self/cgroup', 8192);
    if ($selfCgroup !== null && preg_match('/(docker|kubepods|containerd|lxc)/i', $selfCgroup, $m)) {
        $token = strtolower($m[1]);
        $evidence[] = 'self_cgroup_' . $token;
        if ($type === null) {
            $map = ['kubepods' => 'kubernetes', 'docker' => 'docker', 'lxc' => 'lxc'];
            $type = isset($map[$token]) ? $map[$token] : 'container';
        }
    }

    return [
        'type'     => $type,
        'evidence' => array_values(array_unique($evidence)),
        'isolated' => $type !== null,
    ];
}

function naab_collect_os()
{
    $os = [
        'family'      => defined('PHP_OS_FAMILY') ? PHP_OS_FAMILY : PHP_OS,
        'name'        => null,
        'distro'      => null,
        'version'     => null,
        'kernel_name' => null,
        'kernel_release' => null,
        'kernel_version' => null,
        'architecture' => null,
        'hostname'    => null,
        'uptime'      => null,
        'boot_time'   => null,
        'container'   => naab_detect_container(),
        'virtualization' => null,
        'virt_evidence' => [],
        'source'      => [],
        'os_release'  => [],
        'wsl'         => false,
    ];

    $os['os_release'] = naab_parse_os_release();
    if ($os['os_release']) {
        $os['source'][] = '/etc/os-release';
        if (isset($os['os_release']['PRETTY_NAME'])) {
            $os['name'] = $os['os_release']['PRETTY_NAME'];
        } elseif (isset($os['os_release']['NAME'])) {
            $os['name'] = $os['os_release']['NAME'];
        }
        if (isset($os['os_release']['ID'])) {
            $os['distro'] = $os['os_release']['ID'];
        }
        if (isset($os['os_release']['VERSION_ID'])) {
            $os['version'] = $os['os_release']['VERSION_ID'];
        } elseif (isset($os['os_release']['VERSION'])) {
            $os['version'] = $os['os_release']['VERSION'];
        }
    }

    if (function_exists('php_uname')) {
        $os['kernel_name']    = naab_safe_version(@php_uname('s'));
        $os['kernel_release'] = naab_safe_version(@php_uname('r'));
        $os['kernel_version'] = naab_truncate(@php_uname('v'), 200);
        $os['architecture']   = naab_safe_version(@php_uname('m'));
        $os['hostname']       = naab_safe_version(@php_uname('n'));
        $os['source'][] = 'php_uname()';
    }

    if ($os['name'] === null) {
        if (defined('PHP_OS_FAMILY') && PHP_OS_FAMILY === 'Windows') {
            $os['name'] = 'Windows';
        } else {
            $os['name'] = $os['kernel_name'];
        }
    }

    if ($os['hostname'] === null && function_exists('gethostname')) {
        $os['hostname'] = naab_safe_version(@gethostname());
    }

    $wsl = naab_getenv('WSL_DISTRO_NAME');
    if (is_string($wsl) && $wsl !== '') {
        $os['wsl'] = true;
        $os['source'][] = 'WSL_DISTRO_NAME';
    }

    $uptimeRaw = naab_read_file('/proc/uptime', 256);
    if ($uptimeRaw !== null) {
        $parts = preg_split('/\s+/', trim($uptimeRaw));
        if (isset($parts[0]) && is_numeric($parts[0])) {
            $os['uptime'] = (int) floor((float) $parts[0]);
            $os['boot_time'] = time() - $os['uptime'];
            $os['source'][] = '/proc/uptime';
        }
    }

    // Virtualization indicators (never a single-source definitive claim).
    $cpuInfo = naab_read_file('/proc/cpuinfo', 131072);
    if ($cpuInfo !== null && preg_match('/^flags\s*:.*\bhypervisor\b/mi', $cpuInfo)) {
        $os['virt_evidence'][] = 'cpuinfo_hypervisor_flag';
    }
    $dmiProduct = naab_read_file('/sys/class/dmi/id/product_name', 512);
    $dmiVendor  = naab_read_file('/sys/class/dmi/id/sys_vendor', 512);
    if ($dmiProduct !== null) {
        $os['virt_evidence'][] = 'dmi_product_name';
        $os['dmi_product'] = naab_safe_text($dmiProduct, 160);
    }
    if ($dmiVendor !== null) {
        $os['virt_evidence'][] = 'dmi_sys_vendor';
        $os['dmi_vendor'] = naab_safe_text($dmiVendor, 160);
    }
    if ($os['virt_evidence']) {
        $os['virtualization'] = 'virtualized_or_vm_indicators';
    }

    return $os;
}

/* ---------------------------------------------------------------------------
 * Hardware: CPU, limits, GPU/board
 * -------------------------------------------------------------------------*/

function naab_collect_hardware()
{
    $h = [
        'cpu_vendor'      => null,
        'cpu_model'       => null,
        'cpu_source'      => null,
        'cpu_arch'        => null,
        'cpu_mhz'         => null,
        'cpu_mhz_max'     => null,
        'physical_cores'  => null,
        'logical_cores'   => null,
        'sockets'         => null,
        'flags'           => [],
        'flags_total'     => 0,
        'flags_available' => false,
        'load'            => null,
        'quota_cores'     => null,
        'quota_raw'       => null,
        'host_cpu_visible'=> null,
        'hypervisor'      => null,
        'container'       => null,
        'gpu'             => null,
        'gpu_vendor'      => null,
        'board_vendor'    => null,
        'board_name'      => null,
        'bios_version'    => null,
        'source'          => [],
        'notes'           => [],
    ];

    $cpuInfo = naab_read_file('/proc/cpuinfo', 131072);
    if ($cpuInfo !== null) {
        $h['source'][] = '/proc/cpuinfo';
        $h['cpu_source'] = '/proc/cpuinfo';
        $processors = preg_split('/\r?\n\r?\n/', trim($cpuInfo));
        $physical = [];
        $logical = 0;
        $vendor = null;
        $model = null;
        $mhzMax = null;
        $flags = [];
        foreach ($processors as $block) {
            if (trim($block) === '') {
                continue;
            }
            $fields = [];
            foreach (preg_split('/\r?\n/', $block) as $line) {
                if (strpos($line, ':') === false) {
                    continue;
                }
                list($k, $v) = explode(':', $line, 2);
                $fields[strtolower(trim($k))] = trim($v);
            }
            if (!isset($fields['processor']) && !isset($fields['model name']) && !isset($fields['hardware'])) {
                continue;
            }
            $logical++;
            if ($vendor === null) {
                if (isset($fields['vendor_id'])) {
                    $vendor = $fields['vendor_id'];
                } elseif (isset($fields['cpu implementer'])) {
                    $vendor = 'ARM ' . $fields['cpu implementer'];
                } elseif (isset($fields['vendor'])) {
                    $vendor = $fields['vendor'];
                }
            }
            if ($model === null) {
                if (isset($fields['model name'])) {
                    $model = naab_safe_text($fields['model name']);
                } elseif (isset($fields['hardware'])) {
                    $model = naab_safe_text($fields['hardware']);
                } elseif (isset($fields['cpu model'])) {
                    $model = naab_safe_text($fields['cpu model']);
                }
            }
            if (isset($fields['cpu mhz']) && is_numeric($fields['cpu mhz'])) {
                $mhz = (float) $fields['cpu mhz'];
                if ($mhzMax === null || $mhz > $mhzMax) {
                    $mhzMax = $mhz;
                }
            }
            if (!$flags) {
                foreach (['flags', 'features'] as $flagKey) {
                    if (isset($fields[$flagKey]) && $fields[$flagKey] !== '') {
                        $flags = preg_split('/\s+/', $fields[$flagKey]);
                        break;
                    }
                }
            }
            $socket = isset($fields['physical id']) ? $fields['physical id'] : '0';
            $core   = isset($fields['core id']) ? $fields['core id'] : (isset($fields['processor']) ? $fields['processor'] : (string) $logical);
            $physical[$socket . ':' . $core] = true;
        }
        $h['logical_cores'] = $logical > 0 ? $logical : null;
        $h['physical_cores'] = $physical ? count($physical) : null;
        $h['cpu_vendor'] = $vendor !== null ? naab_safe_text($vendor, 80) : null;
        $h['cpu_model']  = $model !== null ? naab_safe_text($model, 200) : null;
        if ($mhzMax !== null) {
            $h['cpu_mhz_max'] = round($mhzMax);
        }
        $h['flags_total'] = count($flags);
        $h['flags'] = array_slice($flags, 0, 120);
        $h['flags_available'] = (bool) $flags;
    }

    $h['cpu_arch'] = function_exists('php_uname') ? naab_safe_version(@php_uname('m')) : null;

    if (DIRECTORY_SEPARATOR === '\\') {
        $identifier = naab_getenv('PROCESSOR_IDENTIFIER');
        if (is_string($identifier) && $identifier !== '') {
            $h['cpu_model'] = naab_safe_text($identifier);
            $h['cpu_source'] = 'PROCESSOR_IDENTIFIER';
            $h['source'][] = 'PROCESSOR_IDENTIFIER';
        }
        $arch = naab_getenv('PROCESSOR_ARCHITECTURE');
        if (is_string($arch) && $arch !== '') {
            $h['cpu_arch'] = naab_safe_text($arch, 60);
        }
    }

    if ($h['logical_cores'] === null) {
        $n = naab_getenv('NUMBER_OF_PROCESSORS');
        if (is_string($n) && ctype_digit($n)) {
            $h['logical_cores'] = (int) $n;
            $h['source'][] = 'NUMBER_OF_PROCESSORS';
        }
    }

    if (function_exists('sys_getloadavg')) {
        $load = @sys_getloadavg();
        if (is_array($load) && count($load) === 3) {
            $h['load'] = array_map(function ($v) { return round((float) $v, 2); }, $load);
        }
    }

    // Container CPU quota (cgroup v2 then v1).
    $cpuMax = naab_read_file('/sys/fs/cgroup/cpu.max', 128);
    if ($cpuMax !== null) {
        $parts = preg_split('/\s+/', trim($cpuMax));
        if (count($parts) >= 2 && strtolower($parts[0]) !== 'max' && is_numeric($parts[0]) && is_numeric($parts[1]) && (float) $parts[1] > 0) {
            $h['quota_cores'] = round(((float) $parts[0]) / ((float) $parts[1]), 2);
            $h['quota_raw'] = trim($cpuMax);
            $h['source'][] = '/sys/fs/cgroup/cpu.max';
        }
    }
    if ($h['quota_cores'] === null) {
        $quota  = naab_read_file('/sys/fs/cgroup/cpu/cpu.cfs_quota_us', 64);
        $period = naab_read_file('/sys/fs/cgroup/cpu/cpu.cfs_period_us', 64);
        if ($quota !== null && $period !== null && is_numeric(trim($quota)) && is_numeric(trim($period))) {
            $q = (float) trim($quota);
            $p = (float) trim($period);
            if ($q > 0 && $p > 0) {
                $h['quota_cores'] = round($q / $p, 2);
                $h['quota_raw'] = trim($quota) . ' / ' . trim($period);
                $h['source'][] = '/sys/fs/cgroup/cpu';
            }
        }
    }

    $h['container'] = naab_detect_container();

    // GPU / motherboard / BIOS: only reliable, non-invasive sources.
    $gpuVendorFile = naab_read_file('/sys/class/drm/card0/device/vendor', 64);
    $gpuDeviceFile = naab_read_file('/sys/class/drm/card0/device/device', 64);
    if ($gpuVendorFile !== null) {
        $h['gpu_vendor'] = naab_safe_version(trim($gpuVendorFile));
        $h['source'][] = '/sys/class/drm';
        if ($gpuDeviceFile !== null) {
            $h['gpu'] = naab_t('ui.pci_device') . ' ' . naab_safe_version(trim($gpuDeviceFile));
        } else {
            $h['gpu'] = $h['gpu_vendor'];
        }
    }

    $boardVendor = naab_read_file('/sys/class/dmi/id/board_vendor', 256);
    $boardName   = naab_read_file('/sys/class/dmi/id/board_name', 256);
    $bios        = naab_read_file('/sys/class/dmi/id/bios_version', 256);
    if ($boardVendor !== null) {
        $h['board_vendor'] = naab_safe_text($boardVendor, 160);
    }
    if ($boardName !== null) {
        $h['board_name'] = naab_safe_text($boardName, 160);
    }
    if ($bios !== null) {
        $h['bios_version'] = naab_safe_text($bios, 160);
    }

    return $h;
}

/* ---------------------------------------------------------------------------
 * Memory: host (if visible), cgroup, PHP
 * -------------------------------------------------------------------------*/

function naab_collect_memory()
{
    $m = [
        'total'          => null,
        'free'           => null,
        'available'      => null,
        'buffers'        => null,
        'cached'         => null,
        'used'           => null,
        'usage_percent'  => null,
        'swap_total'     => null,
        'swap_free'      => null,
        'swap_used'      => null,
        'source'         => [],
        'host_visible'   => false,
        'container_type' => null,
        'cgroup_limit'   => null,
        'cgroup_current' => null,
        'cgroup_source'  => null,
        'cgroup_swap'    => null,
        'php_usage'      => function_exists('memory_get_usage') ? memory_get_usage(true) : null,
        'php_peak'       => function_exists('memory_get_peak_usage') ? memory_get_peak_usage(true) : null,
        'php_limit'      => naab_parse_bytes(naab_safe_ini_get('memory_limit')),
        'php_limit_raw'  => ($v = naab_safe_ini_get('memory_limit')) !== false ? $v : null,
        'notes'          => [],
    ];

    $memInfo = naab_read_file('/proc/meminfo', 65536);
    if ($memInfo !== null) {
        $values = [];
        foreach (preg_split('/\r?\n/', $memInfo) as $line) {
            if (preg_match('/^([A-Za-z0-9_()]+):\s+(\d+)\s*kB/i', trim($line), $mm)) {
                $values[$mm[1]] = (int) $mm[2] * 1024;
            }
        }
        if (isset($values['MemTotal'])) {
            $m['total'] = $values['MemTotal'];
            $m['free'] = isset($values['MemFree']) ? $values['MemFree'] : null;
            $m['available'] = isset($values['MemAvailable']) ? $values['MemAvailable'] : null;
            $m['buffers'] = isset($values['Buffers']) ? $values['Buffers'] : null;
            $m['cached']  = isset($values['Cached']) ? $values['Cached'] : null;
            $m['swap_total'] = isset($values['SwapTotal']) ? $values['SwapTotal'] : null;
            $m['swap_free']  = isset($values['SwapFree']) ? $values['SwapFree'] : null;
            if ($m['swap_total'] !== null && $m['swap_free'] !== null) {
                $m['swap_used'] = max(0, $m['swap_total'] - $m['swap_free']);
            }
            if ($m['available'] !== null) {
                $m['used'] = max(0, $m['total'] - $m['available']);
            } elseif ($m['free'] !== null) {
                $m['used'] = max(0, $m['total'] - $m['free'] - (int) $m['buffers'] - (int) $m['cached']);
            }
            if ($m['used'] !== null && $m['total'] > 0) {
                $m['usage_percent'] = round(($m['used'] / $m['total']) * 100, 1);
            }
            $m['source'][] = '/proc/meminfo';
            $m['host_visible'] = true;
        }
    }

    // cgroup v2
    $v2max = naab_read_file('/sys/fs/cgroup/memory.max', 64);
    $v2cur = naab_read_file('/sys/fs/cgroup/memory.current', 64);
    if ($v2max !== null) {
        $max = trim($v2max);
        if (strtolower($max) !== 'max' && ctype_digit($max)) {
            $m['cgroup_limit'] = (int) $max;
            $m['cgroup_source'] = '/sys/fs/cgroup/memory.max';
            $m['container_type'] = 'cgroup_v2';
        }
        if ($v2cur !== null && ctype_digit(trim($v2cur))) {
            $m['cgroup_current'] = (int) trim($v2cur);
        }
    }
    // cgroup v1
    if ($m['cgroup_limit'] === null) {
        $v1max = naab_read_file('/sys/fs/cgroup/memory/memory.limit_in_bytes', 64);
        $v1cur = naab_read_file('/sys/fs/cgroup/memory/memory.usage_in_bytes', 64);
        if ($v1max !== null && ctype_digit(trim($v1max))) {
            $limit = (int) trim($v1max);
            // Values at/above ~2^62 mean "unlimited" in cgroup v1.
            if ($limit > 0 && $limit < 4611686018427387904) {
                $m['cgroup_limit'] = $limit;
                $m['cgroup_source'] = '/sys/fs/cgroup/memory/memory.limit_in_bytes';
                $m['container_type'] = 'cgroup_v1';
            }
        }
        if ($v1cur !== null && ctype_digit(trim($v1cur))) {
            $m['cgroup_current'] = (int) trim($v1cur);
        }
    }

    if ($m['cgroup_limit'] !== null && $m['cgroup_current'] === null && $m['used'] !== null) {
        // Usage unknown inside limit: do not derive host RAM from the limit.
        $m['notes'][] = 'cgroup_limit_without_usage';
    }

    return $m;
}

/* ---------------------------------------------------------------------------
 * Storage
 * -------------------------------------------------------------------------*/

function naab_collect_storage()
{
    $paths = [];

    $add = function ($key, $path, $kind) use (&$paths) {
        if (!is_string($path) || $path === '') {
            return;
        }
        if (strpos($path, ';') !== false) {
            $path = trim(explode(';', $path)[0]);
        }
        if ($path === '') {
            return;
        }
        $real = @realpath($path);
        $resolved = $real !== false ? $real : $path;
        $spacePath = ($kind === 'file' || @is_file($resolved)) ? dirname($resolved) : $resolved;
        $mount = naab_mount_info($resolved);
        $totalSpace = function_exists('disk_total_space') ? @disk_total_space($spacePath) : false;
        $freeSpace  = function_exists('disk_free_space') ? @disk_free_space($spacePath) : false;
        $paths[] = [
            'key'      => $key,
            'path'     => $path,
            'real'     => $real !== false ? $real : $path,
            'kind'     => $kind,
            'total'    => $totalSpace === false ? null : $totalSpace,
            'free'     => $freeSpace === false ? null : $freeSpace,
            'readable' => @is_readable($path),
            'writable' => @is_writable($path),
            'exists'   => @file_exists($path),
            'mount'    => $mount['mount'],
            'device'   => $mount['device'],
            'fs'       => $mount['fs'],
        ];
    };

    $appDir = __DIR__;
    $script = isset($_SERVER['SCRIPT_FILENAME']) ? $_SERVER['SCRIPT_FILENAME'] : '';
    $docRoot = isset($_SERVER['DOCUMENT_ROOT']) ? $_SERVER['DOCUMENT_ROOT'] : '';
    $uploadTmp = naab_safe_ini_get('upload_tmp_dir');
    $sessionPath = naab_session_save_path();

    $add('app_dir', $appDir, 'dir');
    $add('script', $script, 'file');
    $add('doc_root', $docRoot, 'dir');
    $add('sys_temp', function_exists('sys_get_temp_dir') ? sys_get_temp_dir() : '', 'dir');
    $add('upload_tmp', is_string($uploadTmp) && $uploadTmp !== '' ? $uploadTmp : null, 'dir');
    $add('session_path', $sessionPath, 'dir');

    $seen = [];
    foreach ($paths as &$p) {
        if ($p['total'] !== null && $p['free'] !== null) {
            $p['used'] = max(0, $p['total'] - $p['free']);
            $p['percent'] = $p['total'] > 0 ? round(($p['used'] / $p['total']) * 100, 1) : null;
        } else {
            $p['used'] = null;
            $p['percent'] = null;
        }
        // Paths on the same mount share one capacity value; compare the mount
        // point and device, not only the resolved path.
        $fsKey = $p['mount'] !== null ? $p['mount'] . '|' . (string) $p['device'] : 'path|' . $p['real'];
        $p['same_filesystem_as'] = isset($seen[$fsKey]) ? $seen[$fsKey] : null;
        $p['note'] = isset($seen[$fsKey]) ? 'same_filesystem' : null;
        if (!isset($seen[$fsKey])) {
            $seen[$fsKey] = $p['key'];
        }
    }
    unset($p);

    return ['paths' => $paths];
}

/* ---------------------------------------------------------------------------
 * Network (no scanning, no external requests)
 * -------------------------------------------------------------------------*/

function naab_collect_network()
{
    $httpsContext = naab_https_context();
    $n = [
        'server_addr'   => naab_safe_text(naab_server('SERVER_ADDR'), 60),
        'server_name'   => naab_safe_text(naab_server('SERVER_NAME')),
        'request_host'  => naab_safe_text(naab_server('HTTP_HOST')),
        'server_port'   => naab_safe_text(naab_server('SERVER_PORT'), 16),
        'protocol'      => naab_safe_text(naab_server('SERVER_PROTOCOL'), 30),
        'scheme'        => null,
        'https'         => !empty($httpsContext['https']),
        'https_source'  => $httpsContext['source'],
        'hostname'      => null,
        'interfaces'    => [],
        'interface_source' => null,
        'dns'           => [],
        'client_ip'     => naab_client_ip(),
        'curl'          => null,
        'openssl'       => defined('OPENSSL_VERSION_TEXT') ? naab_safe_version(OPENSSL_VERSION_TEXT) : null,
        'sockets'       => extension_loaded('sockets'),
        'ipv4'          => null,
        'ipv6'          => null,
        'source'        => [],
    ];

    if ($n['https_source'] === 'trusted_proxy' && $n['https']) {
        $n['scheme'] = 'https';
    } elseif (isset($_SERVER['REQUEST_SCHEME'])) {
        $n['scheme'] = naab_safe_text($_SERVER['REQUEST_SCHEME'], 20);
    } else {
        $n['scheme'] = $n['https'] ? 'https' : 'http';
    }

    if (function_exists('gethostname')) {
        $n['hostname'] = naab_safe_version(@gethostname());
    }
    if ($n['hostname'] === null && function_exists('php_uname')) {
        $n['hostname'] = naab_safe_version(@php_uname('n'));
    }

    if (!empty($n['server_addr']) && filter_var($n['server_addr'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        $n['ipv4'] = $n['server_addr'];
    }
    if (!empty($n['server_addr']) && filter_var($n['server_addr'], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        $n['ipv6'] = $n['server_addr'];
    }

    if (function_exists('curl_version')) {
        $cv = @curl_version();
        if (is_array($cv)) {
            $n['curl'] = [
                'version' => isset($cv['version']) ? naab_safe_version($cv['version']) : null,
                'ssl'     => isset($cv['ssl_version']) ? naab_safe_version($cv['ssl_version']) : null,
                'protocols' => isset($cv['protocols']) && is_array($cv['protocols']) ? count($cv['protocols']) : null,
            ];
        }
    }

    // Interface names and addresses. net_get_interfaces() is the portable, read-only
    // source; sysfs supplies names/state when it is unavailable.
    $interfaceMap = [];
    if (function_exists('net_get_interfaces')) {
        $raw = @net_get_interfaces();
        if (is_array($raw)) {
            $n['interface_source'] = 'net_get_interfaces()';
            $n['source'][] = 'net_get_interfaces()';
            foreach ($raw as $name => $entry) {
                $rawName = naab_safe_text((string) $name, 80);
                if ($rawName === null) {
                    continue;
                }
                $descName = isset($entry['description']) && is_string($entry['description']) ? naab_safe_text($entry['description'], 80) : null;
                $isGuid = (bool) preg_match('/^\{[0-9A-Fa-f-]{20,}\}$/', $rawName);
                $displayName = ($isGuid && $descName !== null) ? $descName : $rawName;
                $addresses = [];
                $hasLoopAddr = false;
                if (isset($entry['unicast']) && is_array($entry['unicast'])) {
                    foreach ($entry['unicast'] as $unicast) {
                        if (!isset($unicast['address']) || filter_var($unicast['address'], FILTER_VALIDATE_IP) === false) {
                            continue;
                        }
                        $address = $unicast['address'];
                        if ($address === '127.0.0.1' || $address === '::1') {
                            $hasLoopAddr = true;
                        }
                        if (isset($unicast['prefix']) && is_numeric($unicast['prefix'])) {
                            $address .= '/' . (int) $unicast['prefix'];
                        }
                        $addresses[] = $address;
                    }
                }
                $mac = isset($entry['mac']) && is_string($entry['mac']) && trim($entry['mac']) !== '00:00:00:00:00:00'
                    ? naab_safe_text(trim($entry['mac']), 30) : null;
                $mtu = isset($entry['mtu']) && is_numeric($entry['mtu']) && (int) $entry['mtu'] > 0
                    ? (int) $entry['mtu'] : null;
                $isLoopback = $rawName === 'lo'
                    || stripos($rawName, 'loopback') !== false
                    || ($descName !== null && stripos($descName, 'loopback') !== false)
                    || $hasLoopAddr;
                $interfaceMap[$rawName] = [
                    'id'        => $rawName,
                    'name'      => $displayName,
                    'state'     => isset($entry['up']) ? (!empty($entry['up']) ? 'up' : 'down') : null,
                    'addresses' => $addresses,
                    'mac'       => $mac,
                    'mtu'       => $mtu,
                    'loopback'  => $isLoopback,
                ];
                if (count($interfaceMap) >= 20) {
                    break;
                }
            }
        }
    }
    $ifaces = naab_list_dir('/sys/class/net', 20);
    if ($ifaces !== null) {
        if ($n['interface_source'] === null) {
            $n['interface_source'] = '/sys/class/net';
            $n['source'][] = '/sys/class/net';
        }
        foreach ($ifaces as $iface) {
            if (!preg_match('/^[A-Za-z0-9_.:@-]{1,32}$/', $iface)) {
                continue;
            }
            $state = naab_read_file('/sys/class/net/' . $iface . '/operstate', 64);
            $mac = naab_read_file('/sys/class/net/' . $iface . '/address', 64);
            $mtu = naab_read_file('/sys/class/net/' . $iface . '/mtu', 32);
            if (!isset($interfaceMap[$iface])) {
                $interfaceMap[$iface] = [
                    'id'        => $iface,
                    'name'      => $iface,
                    'state'     => $state !== null ? naab_safe_text(trim($state), 20) : null,
                    'addresses' => [],
                    'mac'       => null,
                    'mtu'       => null,
                    'loopback'  => $iface === 'lo',
                ];
            }
            if ($interfaceMap[$iface]['state'] === null && $state !== null) {
                $interfaceMap[$iface]['state'] = naab_safe_text(trim($state), 20);
            }
            if ($interfaceMap[$iface]['mac'] === null && $mac !== null && trim($mac) !== '00:00:00:00:00:00') {
                $interfaceMap[$iface]['mac'] = naab_safe_text(trim($mac), 30);
            }
            if ($interfaceMap[$iface]['mtu'] === null && $mtu !== null && ctype_digit(trim($mtu))) {
                $interfaceMap[$iface]['mtu'] = (int) trim($mtu);
            }
        }
    }
    ksort($interfaceMap);
    $n['interfaces'] = array_values($interfaceMap);

    // Derive a visible IPv4/IPv6 address from the interface list only when the
    // web server did not provide SERVER_ADDR. Prefer active, non-loopback links.
    if ($n['ipv4'] === null || $n['ipv6'] === null) {
        $passes = [
            function ($iface) { return empty($iface['loopback']) && $iface['state'] === 'up'; },
            function ($iface) { return empty($iface['loopback']); },
            function ($iface) { return true; },
        ];
        foreach ($passes as $match) {
            foreach ($n['interfaces'] as $iface) {
                if (!$match($iface)) {
                    continue;
                }
                foreach ($iface['addresses'] as $address) {
                    $ip = explode('/', $address, 2)[0];
                    if ($n['ipv4'] === null && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                        $n['ipv4'] = $ip;
                    }
                    if ($n['ipv6'] === null && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                        $n['ipv6'] = $ip;
                    }
                }
            }
        }
    }

    $resolv = naab_read_file('/etc/resolv.conf', 8192);
    if ($resolv !== null) {
        $n['source'][] = '/etc/resolv.conf';
        foreach (preg_split('/\r?\n/', $resolv) as $line) {
            if (preg_match('/^\s*nameserver\s+(\S+)/i', $line, $m)) {
                if (filter_var($m[1], FILTER_VALIDATE_IP) !== false) {
                    $n['dns'][] = $m[1];
                }
                if (count($n['dns']) >= 5) {
                    break;
                }
            }
        }
    }

    return $n;
}
