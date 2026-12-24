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
    $availability = isset($extra['availability']) ? (string) $extra['availability'] : ($available ? 'available' : 'not_available');
    if ($value === null && $availability === 'available') {
        $availability = 'unknown';
    }
    // The boolean must agree with the classification. Semantics: available
    // means the thing is present/usable. 'detected' and 'installed' are
    // present (true); 'name_only' is present-but-partial (true: the
    // interface exists, only its addresses are unobserved);
    // 'not_configured' (a setting with a displayed default is not itself
    // configured), 'restricted', 'not_detected', 'not_available',
    // 'not_installed', 'not_supported', 'not_observable', 'disabled' and
    // 'unknown' are not available (false), even when a sentinel display
    // value ("Unknown", "Not configured") is shown. Status is untouched
    // here: known absence is legitimately INFO.
    $available = in_array($availability, ['available', 'detected', 'installed', 'name_only'], true)
        && $value !== null;
    if (array_key_exists('available', $extra) && !$extra['available']) {
        $status = NStatus::UNKNOWN;
    } elseif ($value === null) {
        $status = NStatus::UNKNOWN;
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
        $k = trim($k);
        if (!preg_match('/^[A-Za-z0-9_]+$/', $k)) {
            continue;
        }
        $v = trim($v);
        $len = strlen($v);
        if ($len >= 2 && ($v[0] === '"' || $v[0] === "'") && $v[$len - 1] === $v[0]) {
            $v = substr($v, 1, -1);
        }
        // os-release is host-controlled text: strip control/escape bytes
        // before any value reaches the report or exports.
        $v = naab_safe_text($v, 200);
        if ($v !== null) {
            $out[$k] = $v;
        }
    }
    return $out;
}

/** Placeholder strings firmware vendors use instead of real DMI values. */
function naab_dmi_is_placeholder($text)
{
    if (!is_string($text)) {
        return true;
    }
    $v = strtolower(trim($text));
    if ($v === '' || in_array($v, ['n/a', 'none', 'unknown', 'tbd', 'not available', 'oem'], true)) {
        return true;
    }
    foreach (['to be filled by o.e.m', 'not applicable', 'default string', 'system product name', 'system manufacturer', 'not specified', 'to be filled'] as $needle) {
        if (strpos($v, $needle) !== false) {
            return true;
        }
    }
    return false;
}

/** True when DMI text names a known virtualization platform. */
function naab_dmi_is_vm_text($text)
{
    return is_string($text) && (bool) preg_match('/(vmware|qemu|kvm|virtualbox|vbox|xen|hyper-v|hyperv|parallels|bochs|cloud-hypervisor|virtual machine)/i', $text);
}

/** Sanitised DMI value, or null for missing/placeholder firmware text. */
function naab_dmi_value($raw, $max = 160)
{
    $v = naab_safe_text($raw, $max);
    return ($v === null || naab_dmi_is_placeholder($v)) ? null : $v;
}

/**
 * Count processor entries in /proc/cpuinfo by streaming, so core counts on
 * many-core hosts are not silently truncated by the bounded in-memory read.
 */
/** /proc/cpuinfo read once per request (OS + hardware collectors share). */
function naab_cpuinfo_raw()
{
    static $cached = false;
    if ($cached === false) {
        $cached = naab_read_file('/proc/cpuinfo', 131072);
    }
    return $cached;
}

function naab_count_cpuinfo_processors()
{
    static $cached = false;
    if ($cached !== false) {
        return $cached;
    }
    $result = naab_count_cpuinfo_processors_uncached();
    $cached = $result;
    return $result;
}

function naab_count_cpuinfo_processors_uncached()
{
    if (!function_exists('fopen') || !function_exists('fgets') || !function_exists('feof')) {
        return null;
    }
    try {
        $fp = @fopen('/proc/cpuinfo', 'rb');
        if (!is_resource($fp)) {
            return null;
        }
        $count = 0;
        $bytes = 0;
        while (!@feof($fp) && $bytes < 8388608 && $count < 8192) {
            $line = @fgets($fp, 4096);
            if ($line === false) {
                break;
            }
            $bytes += strlen($line);
            if (preg_match('/^processor\s*:/i', $line)) {
                $count++;
            }
        }
        $hitEof = @feof($fp);
        if (function_exists('fclose')) {
            @fclose($fp);
        }
        // Hitting the byte/count cap without EOF means the exact count is
        // unknown; returning the cap would present a plausible wrong number.
        return $count > 0 && $hitEof ? $count : null;
    } catch (Throwable $e) {
        return null;
    }
}

function naab_detect_container()
{
    static $cached = null;
    if ($cached !== null) {
        return $cached;
    }
    $evidence = [];
    $type = null;
    // Positive evidence is definite; no evidence plus an unobservable
    // marker predicate is unknown, never a definite "not a container".
    $unknown = false;

    $dockerMarker = naab_fs_file_exists_tri('/.dockerenv');
    if ($dockerMarker === true) {
        $evidence[] = 'docker_marker';
        $type = 'docker';
    } elseif ($dockerMarker === null) {
        $unknown = true;
    }
    $podmanMarker = naab_fs_file_exists_tri('/run/.containerenv');
    if ($podmanMarker === true) {
        $evidence[] = 'podman_marker';
        $type = $type ? $type : 'podman';
    } elseif ($podmanMarker === null) {
        $unknown = true;
    }
    $containerEnv = naab_getenv('container');
    if (is_string($containerEnv) && $containerEnv !== '') {
        $evidence[] = 'container_env';
        if ($type === null) {
            // Only known values become the container type; anything else is
            // reported generically instead of trusting the raw env string.
            $envType = strtolower(trim($containerEnv));
            $known = ['docker' => 'docker', 'podman' => 'podman', 'lxc' => 'lxc', 'kubernetes' => 'kubernetes', 'systemd-nspawn' => 'systemd-nspawn', 'containerd' => 'container', 'oci' => 'container'];
            $type = isset($known[$envType]) ? $known[$envType] : 'container';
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

    $cached = [
        'type'     => $type,
        'evidence' => array_values(array_unique($evidence)),
        'isolated' => $type !== null,
        'unknown'  => $type === null && $unknown,
    ];
    return $cached;
}

/**
 * Base directory of this process's cgroup-v2 cgroup, resolved from
 * /proc/self/cgroup ("0::/path"). Reading only the hierarchy root would,
 * on a systemd host, report the root cgroup's "max"/aggregate instead of
 * the service slice this process actually runs under. Falls back to the
 * hierarchy root when no usable sub-cgroup path exists (the common case
 * inside Docker/Kubernetes cgroup namespaces).
 */
function naab_cgroup_v2_base()
{
    $raw = naab_read_file('/proc/self/cgroup', 8192);
    if ($raw !== null) {
        foreach (preg_split('/\r?\n/', $raw) as $line) {
            if (preg_match('/^0::(\/.*)$/', trim($line), $m)) {
                $sub = $m[1];
                // Reject only a real ".." path segment, not names containing
                // the substring (a..b is a legal cgroup name).
                if ($sub !== '' && preg_match('#(^|/)\.\.(/|$)#', $sub) !== 1) {
                    $candidate = '/sys/fs/cgroup' . $sub;
                    if (naab_fs_is_dir($candidate)) {
                        return rtrim($candidate, '/');
                    }
                }
                break;
            }
        }
    }
    return '/sys/fs/cgroup';
}

/** Base directory of this process's cgroup-v1 controller cgroup (see above). */
function naab_cgroup_v1_base($controller)
{
    $default = '/sys/fs/cgroup/' . $controller;
    $raw = naab_read_file('/proc/self/cgroup', 16384);
    if ($raw !== null) {
        foreach (preg_split('/\r?\n/', $raw) as $line) {
            $parts = explode(':', trim($line), 3);
            if (count($parts) !== 3) {
                continue;
            }
            $controllers = explode(',', $parts[1]);
            if (!in_array($controller, $controllers, true)) {
                continue;
            }
            $sub = $parts[2];
            if ($sub !== '' && preg_match('#(^|/)\.\.(/|$)#', $sub) !== 1) {
                $candidate = $default . $sub;
                if (naab_fs_is_dir($candidate)) {
                    return rtrim($candidate, '/');
                }
                // Combined-controller mounts (cpu,cpuacct) may exist only
                // under the joined name, with no single-controller alias.
                if (count($controllers) > 1) {
                    $combined = '/sys/fs/cgroup/' . implode(',', $controllers) . $sub;
                    if (naab_fs_is_dir($combined)) {
                        return rtrim($combined, '/');
                    }
                }
            }
            break;
        }
    }
    return $default;
}


/**
 * Ancestor chain of a cgroup directory, leaf first, up to and including the
 * hierarchy root. Effective limits are the minimum over the whole chain: a
 * leaf "max" under a limited parent is limited, not unlimited.
 */
function naab_cgroup_ancestors($base, $root)
{
    $base = rtrim((string) $base, '/');
    $root = rtrim((string) $root, '/');
    if ($base === '' || strpos($base . '/', $root . '/') !== 0) {
        return [$base];
    }
    $chain = [];
    $cur = $base;
    while (true) {
        $chain[] = $cur;
        if ($cur === $root) {
            break;
        }
        $parent = dirname($cur);
        if ($parent === $cur || strpos($parent . '/', $root . '/') !== 0) {
            break;
        }
        $cur = $parent;
    }
    return $chain;
}

/**
 * Effective CPU quota in cores over a cgroup chain.
 * Returns ['cores' => ?float, 'unlimited' => bool, 'known' => bool, 'raw' => ?string]
 * known=false when no finite limit was found but some level was unreadable,
 * so "unlimited" must not be claimed.
 */
function naab_cgroup_cpu_effective($base, $root, $version)
{
    $finite = null;
    $raw = null;
    $sawAny = false;
    $unknown = false;
    foreach (naab_cgroup_ancestors($base, $root) as $dir) {
        if ($version === 2) {
            $file = $dir . '/cpu.max';
            $content = naab_read_file($file, 128);
            if ($content === null) {
                if (naab_fs_is_dir($dir)) {
                    // On cgroup v2, the root directory never has cpu.max, and
                    // child directories omit it when parent subtree_control
                    // does not delegate the cpu controller.
                    if (naab_fs_is_file_tri($file) === false) {
                        if ($dir === $root) {
                            continue;
                        }
                        $subtree = naab_read_file(dirname($dir) . '/cgroup.subtree_control', 256);
                        if ($subtree !== null) {
                            $controllers = preg_split('/\s+/', trim($subtree));
                            if (!in_array('cpu', $controllers, true)) {
                                continue;
                            }
                        }
                    }
                    $unknown = true;
                }
                continue;
            }
            $sawAny = true;
            $parts = preg_split('/\s+/', trim($content));
            if (count($parts) >= 1 && strtolower($parts[0]) === 'max') {
                continue;
            }
            if (count($parts) >= 2 && is_numeric($parts[0]) && is_numeric($parts[1]) && (float) $parts[1] > 0 && (float) $parts[0] > 0) {
                $cores = (float) $parts[0] / (float) $parts[1];
                if ($finite === null || $cores < $finite) {
                    $finite = $cores;
                    $raw = trim($content);
                }
            } else {
                $unknown = true;
            }
        } else {
            $quota = naab_read_file($dir . '/cpu.cfs_quota_us', 64);
            $period = naab_read_file($dir . '/cpu.cfs_period_us', 64);
            if ($quota === null) {
                if (naab_fs_is_dir($dir)) {
                    $unknown = true;
                }
                continue;
            }
            $sawAny = true;
            if (trim($quota) === '-1') {
                continue;
            }
            if ($period !== null && is_numeric(trim($quota)) && is_numeric(trim($period)) && (float) trim($quota) > 0 && (float) trim($period) > 0) {
                $cores = (float) trim($quota) / (float) trim($period);
                if ($finite === null || $cores < $finite) {
                    $finite = $cores;
                    $raw = trim($quota) . ' / ' . trim($period);
                }
            } else {
                $unknown = true;
            }
        }
    }
    return [
        'cores' => $finite !== null ? round($finite, 4) : null,
        'unlimited' => $finite === null && $sawAny && !$unknown,
        // known/exact only when every level was readable: a finite limit
        // with an unreadable ancestor/other level is an upper bound (the
        // true limit may be lower), never an exact quota.
        'known' => $sawAny && !$unknown,
        'exact' => $sawAny && !$unknown,
        'upper_bound' => $finite !== null && $unknown,
        'raw' => $raw,
    ];
}

/** Effective memory limit (bytes, float-safe) over a cgroup chain. Same shape as CPU helper with 'limit'. */
function naab_cgroup_memory_effective($base, $root, $version)
{
    $finite = null;
    $sawAny = false;
    $unknown = false;
    foreach (naab_cgroup_ancestors($base, $root) as $dir) {
        if ($version === 2) {
            $file = $dir . '/memory.max';
            $content = naab_read_file($file, 64);
            if ($content === null) {
                if (naab_fs_is_dir($dir)) {
                    // On cgroup v2, the root directory never has memory.max,
                    // and child directories omit it when parent
                    // subtree_control does not delegate the memory controller.
                    if (naab_fs_is_file_tri($file) === false) {
                        if ($dir === $root) {
                            continue;
                        }
                        $subtree = naab_read_file(dirname($dir) . '/cgroup.subtree_control', 256);
                        if ($subtree !== null) {
                            $controllers = preg_split('/\s+/', trim($subtree));
                            if (!in_array('memory', $controllers, true)) {
                                continue;
                            }
                        }
                    }
                    $unknown = true;
                }
                continue;
            }
            $sawAny = true;
            $max = trim($content);
            if (strtolower($max) === 'max') {
                continue;
            }
            if (ctype_digit($max)) {
                $value = (float) $max;
                if ($finite === null || $value < $finite) {
                    $finite = $value;
                }
            } else {
                $unknown = true;
            }
        } else {
            $content = naab_read_file($dir . '/memory.limit_in_bytes', 64);
            if ($content === null) {
                if (naab_fs_is_dir($dir)) {
                    $unknown = true;
                }
                continue;
            }
            $sawAny = true;
            if (ctype_digit(trim($content))) {
                $value = (float) trim($content);
                if ($value > 0 && $value < 4611686018427387904.0) {
                    if ($finite === null || $value < $finite) {
                        $finite = $value;
                    }
                }
            } else {
                $unknown = true;
            }
        }
    }
    return [
        'limit' => $finite,
        'unlimited' => $finite === null && $sawAny && !$unknown,
        'known' => $sawAny && !$unknown,
        'exact' => $sawAny && !$unknown,
        'upper_bound' => $finite !== null && $unknown,
    ];
}

/** Tri-state: true when a cgroup-v2 hierarchy is mounted/present, false
 *  when provably absent, null when the predicate is unobservable. */
function naab_cgroup_v2_present()
{
    $unknown = false;
    foreach (['cgroup.controllers', 'cpu.max', 'memory.max'] as $name) {
        $r = naab_fs_is_file_tri('/sys/fs/cgroup/' . $name);
        if ($r === true) {
            return true;
        }
        if ($r === null) {
            $unknown = true;
        }
    }
    return $unknown ? null : false;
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
    $cpuInfo = naab_cpuinfo_raw();
    $os['virt_unknown'] = !function_exists('is_readable') || !function_exists('file_get_contents') || !function_exists('is_file');
    if ($cpuInfo !== null && preg_match('/^flags\s*:.*\bhypervisor\b/mi', $cpuInfo)) {
        $os['virt_evidence'][] = 'cpuinfo_hypervisor_flag';
    }
    // Bare-metal x86 exposes DMI too, so readability alone is not evidence
    // of virtualization; only known VM platform names are.
    $dmiProduct = naab_dmi_value(naab_read_file('/sys/class/dmi/id/product_name', 512));
    $dmiVendor  = naab_dmi_value(naab_read_file('/sys/class/dmi/id/sys_vendor', 512));
    if ($dmiProduct !== null) {
        $os['dmi_product'] = $dmiProduct;
        if (naab_dmi_is_vm_text($dmiProduct)) {
            $os['virt_evidence'][] = 'dmi_product_name';
        }
    }
    if ($dmiVendor !== null) {
        $os['dmi_vendor'] = $dmiVendor;
        if (naab_dmi_is_vm_text($dmiVendor)) {
            $os['virt_evidence'][] = 'dmi_sys_vendor';
        }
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
        'quota_unlimited' => false,
        'quota_upper_bound' => false,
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

    $cpuInfo = naab_cpuinfo_raw();
    if ($cpuInfo !== null) {
        $h['source'][] = '/proc/cpuinfo';
        $h['cpu_source'] = '/proc/cpuinfo';
        $processors = preg_split('/\r?\n\r?\n/', trim($cpuInfo));
        $physical = [];
        $sawCoreId = false;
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
                    $impl = strtolower(trim($fields['cpu implementer']));
                    $implNames = ['0x41' => 'ARM', '0x42' => 'Broadcom', '0x43' => 'Cavium', '0x48' => 'HiSilicon', '0x50' => 'Apple', '0x51' => 'Qualcomm', '0x56' => 'Marvell', '0x61' => 'Intel'];
                    $vendor = isset($implNames[$impl]) ? $implNames[$impl] : 'ARM ' . $fields['cpu implementer'];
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
            if (isset($fields['core id'])) {
                $sawCoreId = true;
            }
            $socket = isset($fields['physical id']) ? $fields['physical id'] : '0';
            $core   = isset($fields['core id']) ? $fields['core id'] : (isset($fields['processor']) ? $fields['processor'] : (string) $logical);
            $physical[$socket . ':' . $core] = true;
        }
        $h['logical_cores'] = $logical > 0 ? $logical : null;
        // Without any "core id" topology evidence the processor fallback
        // above would report physical == logical (counting SMT siblings as
        // physical cores). That is a guess, so report unknown instead.
        $h['physical_cores'] = $sawCoreId && $physical ? count($physical) : null;
        // The bounded read may have truncated a many-core cpuinfo; get the
        // exact logical count by streaming and drop the partial physical
        // count rather than presenting an undercount as complete.
        $streamedLogical = naab_count_cpuinfo_processors();
        if ($streamedLogical !== null && ($h['logical_cores'] === null || $streamedLogical !== $h['logical_cores'])) {
            if ($h['logical_cores'] !== null && $streamedLogical > $h['logical_cores']) {
                // The bounded read truncated cpuinfo: partial samples (core
                // topology and the sampled max frequency) must not pose as
                // complete values.
                $h['physical_cores'] = null;
                $mhzMax = null;
            }
            $h['logical_cores'] = $streamedLogical;
        }
        $h['cpu_vendor'] = $vendor !== null ? naab_safe_text($vendor, 80) : null;
        $h['cpu_model']  = $model !== null ? naab_safe_text($model, 200) : null;
        if ($h['cpu_model'] === null) {
            // ARM64 boards usually expose the machine model only via the
            // device tree (NUL-terminated string), not in cpuinfo.
            $dtModel = naab_read_file('/sys/firmware/devicetree/base/model', 256);
            if ($dtModel !== null) {
                $dtModel = trim(rtrim($dtModel, "\x00"));
                if ($dtModel !== '') {
                    $h['cpu_model'] = naab_safe_text($dtModel, 200);
                    $h['source'][] = '/sys/firmware/devicetree/base/model';
                }
            }
        }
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

    // Container CPU quota: effective limit is the minimum over the whole
    // ancestor chain and over both hierarchies on hybrid mounts. A leaf
    // "max" under a limited parent is limited; an unreadable ancestor makes
    // "unlimited" unclaimable (Unknown instead).
    $cgV2Base = naab_cgroup_v2_base();
    // A hierarchy that is not mounted is known-absent, not unknown: on a
    // v1-only host the missing v2 files must not veto a v1 unlimited, and
    // vice versa.
    $cpuV2Present = naab_cgroup_v2_present();
    $cpuV2 = $cpuV2Present === true
        ? naab_cgroup_cpu_effective($cgV2Base, '/sys/fs/cgroup', 2)
        : ['cores' => null, 'unlimited' => false, 'known' => $cpuV2Present === false, 'exact' => $cpuV2Present === false, 'upper_bound' => false, 'raw' => null];
    $cgCpuBase = naab_cgroup_v1_base('cpu');
    // v1 root = /sys/fs/cgroup/<controller-or-combined>
    $cpuV1Parts = explode('/', trim($cgCpuBase, '/'));
    $cpuV1Root = '/' . implode('/', array_slice($cpuV1Parts, 0, 4));
    $cpuV1Present = naab_fs_is_dir_tri($cgCpuBase);
    $cpuV1 = $cpuV1Present === true
        ? naab_cgroup_cpu_effective($cgCpuBase, $cgCpuBase === $cpuV1Root || strpos($cgCpuBase . '/', $cpuV1Root . '/') === 0 ? $cpuV1Root : $cgCpuBase, 1)
        : ['cores' => null, 'unlimited' => false, 'known' => $cpuV1Present === false, 'exact' => $cpuV1Present === false, 'upper_bound' => false, 'raw' => null];
    $finiteQuotas = [];
    if ($cpuV2['cores'] !== null) {
        $finiteQuotas[] = $cpuV2['cores'];
    }
    if ($cpuV1['cores'] !== null) {
        $finiteQuotas[] = $cpuV1['cores'];
    }
    if ($finiteQuotas !== []) {
        $h['quota_cores'] = min($finiteQuotas);
        $h['quota_raw'] = $cpuV2['cores'] !== null && $cpuV2['cores'] <= $h['quota_cores'] ? $cpuV2['raw'] : $cpuV1['raw'];
        // Upper bound when any present hierarchy had an unreadable level
        // or an unobserved hierarchy could hide a lower limit.
        $h['quota_upper_bound'] = !empty($cpuV2['upper_bound']) || !empty($cpuV1['upper_bound'])
            || ($cpuV2['cores'] === null && empty($cpuV2['known']))
            || ($cpuV1['cores'] === null && empty($cpuV1['known']));
        $h['source'][] = 'cgroup cpu quota (effective, incl. ancestors)';
    } elseif ($cpuV2['unlimited'] || $cpuV1['unlimited']) {
        // Unlimited only when at least one hierarchy is fully known-unlimited
        // and neither hierarchy has an unreadable level hiding a limit.
        $otherUnknown = ($cpuV2['unlimited'] && !$cpuV1['known'])
            || ($cpuV1['unlimited'] && !$cpuV2['known']);
        if (!$otherUnknown) {
            $h['quota_unlimited'] = true;
            $h['source'][] = 'cgroup cpu quota (effective, incl. ancestors)';
        }
    }

    $h['container'] = naab_detect_container();

    // GPU / motherboard / BIOS: only reliable, non-invasive sources.
    // Several DRM cards may exist; use the first with a readable vendor ID.
    $gpuVendorFile = null;
    $gpuDeviceFile = null;
    foreach (['card0', 'card1', 'card2'] as $card) {
        $gpuVendorFile = naab_read_file('/sys/class/drm/' . $card . '/device/vendor', 64);
        if ($gpuVendorFile !== null) {
            $gpuDeviceFile = naab_read_file('/sys/class/drm/' . $card . '/device/device', 64);
            break;
        }
    }
    if ($gpuVendorFile !== null) {
        $h['gpu_vendor'] = naab_safe_version(trim($gpuVendorFile));
        $h['source'][] = '/sys/class/drm';
        $gpuDevice = $gpuDeviceFile !== null ? naab_safe_version(trim($gpuDeviceFile)) : null;
        // A bare PCI hex ID (0x....) is not a model name, and neither is the
        // vendor hex ID from the vendor file: leave the model unknown rather
        // than labelling a hex ID as the GPU model.
        if ($gpuDevice !== null && !preg_match('/^0x[0-9a-f]+$/i', $gpuDevice)) {
            $h['gpu'] = naab_t('ui.pci_device') . ' ' . $gpuDevice;
        }
    }

    $h['board_vendor'] = naab_dmi_value(naab_read_file('/sys/class/dmi/id/board_vendor', 256));
    $h['board_name'] = naab_dmi_value(naab_read_file('/sys/class/dmi/id/board_name', 256));
    $h['bios_version'] = naab_dmi_value(naab_read_file('/sys/class/dmi/id/bios_version', 256));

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
        'cgroup_limit_unlimited' => false,
        'cgroup_limit_upper_bound' => false,
        'cgroup_current' => null,
        'cgroup_current_source' => null,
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
                $bytes = (float) $mm[2] * 1024;
                // Float beyond PHP_INT_MAX (32-bit builds) instead of
                // clamping, which fabricated used=0 / 0% on large hosts.
                $values[$mm[1]] = $bytes > (float) PHP_INT_MAX ? $bytes : (int) $bytes;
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

    // Effective cgroup memory limit: minimum over ancestors and over both
    // hierarchies on hybrid mounts. Current usage is the leaf counter.
    // Source names are generic: full cgroup paths can embed pod/container
    // identifiers that must not leak when path display is masked.
    $cgV2Base = naab_cgroup_v2_base();
    $memV2Present = naab_cgroup_v2_present();
    $memV2 = $memV2Present === true
        ? naab_cgroup_memory_effective($cgV2Base, '/sys/fs/cgroup', 2)
        : ['limit' => null, 'unlimited' => false, 'known' => $memV2Present === false, 'exact' => $memV2Present === false, 'upper_bound' => false];
    $v2cur = naab_read_file($cgV2Base . '/memory.current', 64);
    $cgMemBase = naab_cgroup_v1_base('memory');
    $memV1Parts = explode('/', trim($cgMemBase, '/'));
    $memV1Root = '/' . implode('/', array_slice($memV1Parts, 0, 4));
    $memV1Present = naab_fs_is_dir_tri($cgMemBase);
    $memV1 = $memV1Present === true
        ? naab_cgroup_memory_effective($cgMemBase, $memV1Root, 1)
        : ['limit' => null, 'unlimited' => false, 'known' => $memV1Present === false, 'exact' => $memV1Present === false, 'upper_bound' => false];
    $finiteLimits = [];
    if ($memV2['limit'] !== null) {
        $finiteLimits[] = $memV2['limit'];
    }
    if ($memV1['limit'] !== null) {
        $finiteLimits[] = $memV1['limit'];
    }
    if ($finiteLimits !== []) {
        $effective = min($finiteLimits);
        // Keep int when safely representable; float beyond PHP_INT_MAX
        // (32-bit builds) instead of saturating to a wrong value.
        $m['cgroup_limit'] = $effective <= (float) PHP_INT_MAX ? (int) $effective : $effective;
        $m['cgroup_limit_upper_bound'] = !empty($memV2['upper_bound']) || !empty($memV1['upper_bound'])
            || ($memV2['limit'] === null && empty($memV2['known']))
            || ($memV1['limit'] === null && empty($memV1['known']));
        $m['cgroup_source'] = 'cgroup memory limit (effective, incl. ancestors)';
        $m['container_type'] = $memV2['limit'] !== null ? 'cgroup_v2' : 'cgroup_v1';
    } elseif ($memV2['unlimited'] || $memV1['unlimited']) {
        $otherUnknown = ($memV2['unlimited'] && !$memV1['known'])
            || ($memV1['unlimited'] && !$memV2['known']);
        if (!$otherUnknown) {
            $m['cgroup_limit_unlimited'] = true;
            $m['cgroup_source'] = 'cgroup memory limit (effective, incl. ancestors)';
            $m['container_type'] = $memV2['unlimited'] ? 'cgroup_v2' : 'cgroup_v1';
        }
    }
    if ($v2cur !== null && ctype_digit(trim($v2cur))) {
        $curFloat = (float) trim($v2cur);
        $m['cgroup_current'] = $curFloat <= (float) PHP_INT_MAX ? (int) $curFloat : $curFloat;
        $m['cgroup_current_source'] = 'cgroup v2 memory.current';
        if ($m['container_type'] === null) {
            $m['container_type'] = 'cgroup_v2';
        }
    } else {
        $v1cur = naab_read_file($cgMemBase . '/memory.usage_in_bytes', 64);
        if ($v1cur !== null && ctype_digit(trim($v1cur))) {
            $curFloat = (float) trim($v1cur);
            $m['cgroup_current'] = $curFloat <= (float) PHP_INT_MAX ? (int) $curFloat : $curFloat;
            $m['cgroup_current_source'] = 'cgroup v1 memory.usage_in_bytes';
            if ($m['container_type'] === null) {
                $m['container_type'] = 'cgroup_v1';
            }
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
        // No ';' splitting here: that syntax belongs only to
        // session.save_path, which naab_session_save_path() already
        // resolves. A generic path containing ';' must stay intact.
        $real = naab_fs_realpath($path);
        $resolved = $real !== false ? $real : $path;
        $spacePath = ($kind === 'file' || naab_fs_is_file($resolved)) ? dirname($resolved) : $resolved;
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
            'readable' => naab_fs_is_readable_tri($path),
            'writable' => naab_fs_is_writable_tri($path),
            'exists'   => naab_fs_file_exists_tri($path),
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
    // HTTP_HOST is client-supplied: only a syntactically valid host[:port]
    // (or bracketed IPv6 literal) is reflected into the report.
    $rawHost = naab_server('HTTP_HOST');
    $requestHost = null;
    if (is_string($rawHost) && preg_match('/^(?:[A-Za-z0-9._\-]+|\[[0-9A-Fa-f:]+\])(?::(\d{1,5}))?$/', trim($rawHost), $hostMatch)) {
        // A syntactically numeric but out-of-range port is not a valid host.
        if (!isset($hostMatch[1]) || $hostMatch[1] === '' || ((int) $hostMatch[1] >= 1 && (int) $hostMatch[1] <= 65535)) {
            $requestHost = naab_safe_text(trim($rawHost), 253);
        }
    }
    $n = [
        'server_addr'   => naab_safe_text(naab_server('SERVER_ADDR'), 60),
        'server_name'   => naab_safe_text(naab_server('SERVER_NAME')),
        'request_host'  => $requestHost,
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
        'sockets'       => naab_extension_loaded_tri('sockets'),
        'ipv4'          => null,
        'ipv6'          => null,
        'ipv4_interface' => null,
        'ipv6_interface' => null,
        'source'        => [],
    ];

    // Scheme must agree with the HTTPS verdict: when forwarded headers were
    // present but ignored as untrusted, REQUEST_SCHEME may still claim
    // https, so report the scheme as unknown instead of contradicting it.
    if ($n['https']) {
        $n['scheme'] = 'https';
    } elseif ($n['https_source'] !== 'untrusted_forwarded_ignored') {
        $requestScheme = isset($_SERVER['REQUEST_SCHEME']) && is_string($_SERVER['REQUEST_SCHEME'])
            ? strtolower(trim($_SERVER['REQUEST_SCHEME'])) : '';
        // Scheme must agree with the HTTPS verdict: REQUEST_SCHEME=https
        // with https=No is contradictory evidence, reported unknown.
        // No evidence of a scheme must stay unknown, not fabricated "http".
        $n['scheme'] = $requestScheme === 'http' ? 'http' : null;
    }

    if (function_exists('gethostname')) {
        $n['hostname'] = naab_safe_version(@gethostname());
    }
    if ($n['hostname'] === null && function_exists('php_uname')) {
        $n['hostname'] = naab_safe_version(@php_uname('n'));
    }

    if (!empty($n['server_addr']) && naab_valid_ip($n['server_addr'])) {
        $mapped = naab_unmap_ipv4($n['server_addr']);
        if ($mapped !== null) {
            $n['ipv4'] = $mapped;
        } elseif (strpos($n['server_addr'], ':') !== false) {
            $n['ipv6'] = $n['server_addr'];
        } else {
            $n['ipv4'] = $n['server_addr'];
        }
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
    $n['interfaces_total'] = null;
    if (function_exists('net_get_interfaces')) {
        $raw = @net_get_interfaces();
        if (is_array($raw)) {
            $n['interfaces_total'] = count($raw);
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
                        if (!isset($unicast['address']) || !naab_valid_ip($unicast['address'])) {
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
                // MAC addresses are persistent hardware identifiers and are
                // deliberately not collected or exported (the documented
                // interface data is names, addresses, state and MTU only).
                $mac = null;
                // Windows reports 4294967295 (2^32-1) for loopback MTU; any
                // value >= 2^31 is a sentinel, not a real interface MTU.
                $mtu = isset($entry['mtu']) && is_numeric($entry['mtu']) && (int) $entry['mtu'] > 0 && (int) $entry['mtu'] < 2147483648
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
    $ifacesAll = naab_list_dir('/sys/class/net', 500);
    if ($ifacesAll !== null && $n['interfaces_total'] === null) {
        $validIfaces = 0;
        foreach ($ifacesAll as $ifaceName) {
            if (preg_match('/^[A-Za-z0-9_.:@-]{1,32}$/', $ifaceName)) {
                $validIfaces++;
            }
        }
        $n['interfaces_total'] = $validIfaces;
    }
    $ifaces = $ifacesAll !== null ? array_slice($ifacesAll, 0, 20) : null;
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
            if ($interfaceMap[$iface]['mtu'] === null && $mtu !== null && ctype_digit(trim($mtu))) {
                $mtuValue = (int) trim($mtu);
                if ($mtuValue > 0 && $mtuValue < 2147483648) {
                    $interfaceMap[$iface]['mtu'] = $mtuValue;
                }
            }
        }
    }
    ksort($interfaceMap);
    $n['interfaces'] = array_values($interfaceMap);
    if ($n['interfaces_total'] !== null && $n['interfaces_total'] < count($n['interfaces'])) {
        $n['interfaces_total'] = count($n['interfaces']);
    }

    // Derive a visible IPv4/IPv6 address from the interface list only when the
    // web server did not provide SERVER_ADDR. Link-local and loopback
    // addresses are never presented as the server address; global addresses
    // win over private/ULA ones, and the chosen interface is recorded.
    if ($n['ipv4'] === null || $n['ipv6'] === null) {
        $scopeOf = function ($ip) {
            // Classify the embedded IPv4 of a mapped address by IPv4 rules
            // (::ffff:127.0.0.1 is loopback, not "global" by its zero prefix).
            $mappedEarly = naab_unmap_ipv4($ip);
            if ($mappedEarly !== null) {
                $ip = $mappedEarly;
            }
            $bin = naab_ip_bin($ip);
            if ($bin === false) {
                return 'invalid';
            }
            if (strlen($bin) === 4) {
                $b0 = ord($bin[0]);
                $b1 = ord($bin[1]);
                $b2 = ord($bin[2]);
                if ($b0 === 127) {
                    return 'loopback';
                }
                if ($b0 === 169 && $b1 === 254) {
                    return 'link_local';
                }
                if ($b0 === 10 || ($b0 === 172 && $b1 >= 16 && $b1 <= 31) || ($b0 === 192 && $b1 === 168)) {
                    return 'private';
                }
                if ($b0 === 100 && ($b1 & 0xc0) === 0x40) {
                    return 'shared'; // CGNAT 100.64.0.0/10: not globally routable
                }
                if ($b0 === 0 || $b0 >= 224
                    || ($b0 === 192 && $b1 === 0 && $b2 === 2)
                    || ($b0 === 198 && $b1 === 51 && $b2 === 100)
                    || ($b0 === 203 && $b1 === 0 && $b2 === 113)) {
                    return 'reserved'; // 0/8, documentation ranges, multicast/reserved 224/4
                }
                return 'global';
            }
            if ($bin === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01") {
                return 'loopback';
            }
            if ($bin === str_repeat("\x00", 16)) {
                return 'reserved'; // :: unspecified
            }
            $first = ord($bin[0]);
            $second = ord($bin[1]);
            if ($first === 0xfe && ($second & 0xc0) === 0x80) {
                return 'link_local';
            }
            if (($first & 0xfe) === 0xfc) {
                return 'private';
            }
            if (($first & 0xff) === 0xff) {
                return 'reserved'; // multicast ff00::/8
            }
            if ($first === 0x20 && $second === 0x01 && ord($bin[2]) === 0x0d && ord($bin[3]) === 0xb8) {
                return 'reserved'; // documentation 2001:db8::/32
            }
            return 'global';
        };
        $passes = [
            function ($iface, $scope) { return empty($iface['loopback']) && $iface['state'] === 'up' && $scope === 'global'; },
            function ($iface, $scope) { return empty($iface['loopback']) && $scope === 'global'; },
            function ($iface, $scope) { return empty($iface['loopback']) && $iface['state'] === 'up' && $scope === 'private'; },
            function ($iface, $scope) { return empty($iface['loopback']) && $scope === 'private'; },
            // CGNAT-only hosts have no global/private address at all; their
            // shared address is still the honest last-resort server address.
            function ($iface, $scope) { return empty($iface['loopback']) && $iface['state'] === 'up' && $scope === 'shared'; },
            function ($iface, $scope) { return empty($iface['loopback']) && $scope === 'shared'; },
        ];
        foreach ($passes as $match) {
            foreach ($n['interfaces'] as $iface) {
                foreach ($iface['addresses'] as $address) {
                    $ip = explode('/', $address, 2)[0];
                    if (!naab_valid_ip($ip)) {
                        continue;
                    }
                    $scope = $scopeOf($ip);
                    if ($scope === 'loopback' || $scope === 'link_local' || $scope === 'invalid' || $scope === 'reserved') {
                        continue;
                    }
                    if (!$match($iface, $scope)) {
                        continue;
                    }
                    $mapped = naab_unmap_ipv4($ip);
                    if ($mapped !== null) {
                        if ($n['ipv4'] === null) {
                            $n['ipv4'] = $mapped;
                            $n['ipv4_interface'] = $iface['name'];
                        }
                    } elseif (strpos($ip, ':') !== false) {
                        if ($n['ipv6'] === null) {
                            $n['ipv6'] = $ip;
                            $n['ipv6_interface'] = $iface['name'];
                        }
                    } else {
                        if ($n['ipv4'] === null) {
                            $n['ipv4'] = $ip;
                            $n['ipv4_interface'] = $iface['name'];
                        }
                    }
                }
            }
            if ($n['ipv4'] !== null && $n['ipv6'] !== null) {
                break;
            }
        }
    }

    $n['dns_total'] = null;
    $resolv = naab_read_file('/etc/resolv.conf', 8192);
    if ($resolv !== null) {
        $n['source'][] = '/etc/resolv.conf';
        $n['dns_total'] = 0;
        foreach (preg_split('/\r?\n/', $resolv) as $line) {
            if (preg_match('/^\s*nameserver\s+(\S+)/i', $line, $m)) {
                // Link-local resolvers may carry a zone id (fe80::1%eth0),
                // which filter_var rejects; validate the bare address and
                // keep the resolver token as written.
                $addrBase = strpos($m[1], '%') !== false ? substr($m[1], 0, strpos($m[1], '%')) : $m[1];
                if (naab_valid_ip($addrBase)) {
                    $n['dns_total']++;
                    if (count($n['dns']) < 5) {
                        $n['dns'][] = $m[1];
                    }
                }
            }
        }
    }

    return $n;
}
