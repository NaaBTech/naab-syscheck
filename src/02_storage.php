/* ============================================================================
 *  PRIVATE RUNTIME STORAGE
 *
 *  NaaB SysCheck is deployed as a single PHP file. Authentication and settings
 *  are persisted in a small private directory created automatically OUTSIDE the
 *  public document root (for example ~/.naab-syscheck/<install-key>/).
 *
 *  Discovery is ordered and never touches the document root:
 *
 *    1. the effective execution user's home directory (POSIX passwd entry,
 *       HOME/USERPROFILE environment), and any directory the administrator
 *       pinned with the NAAB_SYSCHECK_DATA_DIR constant;
 *    2. other persistent private locations (the directory above the document
 *       root, the directory above the script);
 *    3. the system temporary directory (sys_get_temp_dir(), TMPDIR, /tmp,
 *       /var/tmp) as a last resort, clearly marked as temporary.
 *
 *  Every candidate is canonicalised, checked for writability, ownership,
 *  symlinks, and restrictive permissions before use. If no candidate passes,
 *  the application fails closed and shows an explanation instead of falling
 *  back to public storage.
 * ==========================================================================*/

final class NaabStore
{
    private static $ready = false;
    private static $dir = null;
    private static $base = null;
    private static $key = null;
    private static $euid = null;
    private static $error = null;
    private static $kind = null;
    private static $source = null;
    private static $candidates = null;
    private static $state = null;
    private static $stateLoaded = false;

    /** Initialise storage. Safe to call repeatedly. */
    public static function init()
    {
        if (self::$ready) {
            return true;
        }
        if (self::$error !== null) {
            return false;
        }

        if (defined('NAAB_SYSCHECK_DATA_DIR')) {
            $pinValue = constant('NAAB_SYSCHECK_DATA_DIR');
            $pinIsAbsolute = is_string($pinValue) && trim($pinValue) !== ''
                && ($pinValue[0] === '/' || $pinValue[0] === '\\' || preg_match('/^[A-Za-z]:[\\\\\/]/', $pinValue) === 1);
            if (!$pinIsAbsolute) {
                // A defined-but-invalid pin (empty, non-string, relative)
                // must fail closed, never silently fall through to HOME/tmp
                // and split the installation across backends.
                self::$error = 'pinned_invalid';
                self::$candidates = [[
                    'path'   => '(invalid NAAB_SYSCHECK_DATA_DIR)',
                    'kind'   => 'persistent',
                    'source' => 'configured (NAAB_SYSCHECK_DATA_DIR)',
                    'result' => 'pinned_invalid',
                ]];
                return false;
            }
        }

        try {
            $docRoot = self::documentRoot();
            $candidates = self::candidateBases($docRoot);
        } catch (Throwable $e) {
            // e.g. realpath()/is_dir() disabled by the host: fail closed
            // with a storage diagnostic instead of propagating an Error.
            self::$error = 'storage_error';
            self::$candidates = [];
            return false;
        }
        $report = [];
        if (!$candidates) {
            self::$error = 'home_not_found';
            self::$candidates = $report;
            return false;
        }
        // Without a real document root a web SAPI cannot prove any candidate
        // is outside the web root, so fail closed instead of guessing from
        // the script directory (which may be nested inside the real root).
        if ($docRoot === null && PHP_SAPI !== 'cli' && PHP_SAPI !== 'cli-server') {
            self::$error = 'document_root_unavailable';
            foreach ($candidates as $candidate) {
                $report[] = [
                    'path'   => $candidate['path'],
                    'kind'   => $candidate['kind'],
                    'source' => $candidate['source'],
                    'result' => 'document_root_unavailable',
                ];
            }
            self::$candidates = $report;
            return false;
        }

        $expectedKey = self::installKey();
        // Probe every candidate (both layouts) for existing state BEFORE any
        // preparation creates directories. If an installation already exists
        // anywhere, selecting a different empty backend/layout would
        // resurrect unauthenticated first-run setup (e.g. home becomes
        // writable after state was created in /tmp, or a squatted primary
        // container is removed after the alternate layout was used).
        $stateExistsSomewhere = false;
        foreach ($candidates as $probeCandidate) {
            // 'maybe' (own container/key-dir/base present but not
            // traversable, so state.json cannot be stat'ed) counts exactly
            // like 'exists': selecting an empty backend would resurrect
            // unauthenticated setup over a merely permission-hidden state.
            if (self::stateProbeAt($probeCandidate['path'], $expectedKey) !== 'none') {
                $stateExistsSomewhere = true;
                break;
            }
        }
        $skippedWithState = false;
        foreach ($candidates as $candidate) {
            $reason = null;
            try {
                if (!empty($candidate['pinned']) && function_exists('mkdir') && !@is_dir($candidate['path'])) {
                    // A pinned directory that does not exist yet is created
                    // (and then validated exactly like any other candidate)
                    // instead of silently falling through to a home/temp
                    // location the administrator explicitly did not pin.
                    @mkdir($candidate['path'], 0700, true);
                    if (function_exists('clearstatcache')) {
                        clearstatcache(true, $candidate['path']);
                    }
                }
                $result = self::prepare($candidate['path'], $docRoot, $reason);
            } catch (Throwable $e) {
                // e.g. a required filesystem function is disabled.
                $result = null;
                $reason = 'storage_error';
            }
            $report[] = [
                'path'   => $candidate['path'],
                'kind'   => $candidate['kind'],
                'source' => $candidate['source'],
                'result' => $result !== null ? 'selected' : $reason,
            ];
            if ($result !== null) {
                // If a higher-priority (preferred) backend already holds an
                // installation but failed preparation this request, silently
                // falling through to a backend without state would resurrect
                // unauthenticated first-run setup. Fail closed instead.
                $selectedHasState = function_exists('is_file')
                    && @is_file($result['dir'] . DIRECTORY_SEPARATOR . 'state.json');
                if (!$selectedHasState && ($skippedWithState || $stateExistsSomewhere)) {
                    // State exists in another backend or layout but the
                    // selected directory is empty: offering setup here would
                    // hand the installation to the first visitor. Fail closed;
                    // the administrator must restore/remove the old state
                    // directory deliberately (see README recovery section).
                    self::$error = 'backend_changed';
                    self::$candidates = $report;
                    return false;
                }
                self::$base = $result['base'];
                self::$dir = $result['dir'];
                self::$kind = $candidate['kind'];
                self::$source = $candidate['source'];
                self::$key = $result['key'];
                self::$candidates = $report;
                self::$ready = true;
                self::$error = null;
                return true;
            }
            if (!empty($candidate['pinned'])) {
                // An explicitly pinned location that cannot be prepared is
                // fatal: silently using another backend would split the
                // installation across directories with different passwords.
                self::$error = $reason;
                self::$candidates = $report;
                return false;
            }
            self::$error = $reason;
            if (!$skippedWithState && self::stateProbeAt($candidate['path'], $expectedKey) !== 'none') {
                $skippedWithState = true;
            }
        }

        self::$candidates = $report;
        if (self::$error === null) {
            self::$error = 'unavailable';
        }
        return false;
    }

    public static function dir()
    {
        return self::init() ? self::$dir : null;
    }

    public static function baseDir()
    {
        return self::init() ? self::$base : null;
    }

    /** 'persistent' or 'temporary'; null when storage is unavailable. */
    public static function kind()
    {
        return self::init() ? self::$kind : null;
    }

    /** True when the selected backend may be cleared by the operating system. */
    public static function isTemporary()
    {
        return self::kind() === 'temporary';
    }

    public static function error()
    {
        return self::$error;
    }

    /**
     * Resolution details for the current execution context. Never rendered to
     * unauthenticated visitors: the CLI and the authenticated Settings card
     * are the only consumers.
     */
    public static function diagnostics()
    {
        $ok = self::init();
        if (self::$candidates === null) {
            $docRoot = self::documentRoot();
            $report = [];
            foreach (self::candidateBases($docRoot) as $candidate) {
                $report[] = [
                    'path'   => $candidate['path'],
                    'kind'   => $candidate['kind'],
                    'source' => $candidate['source'],
                    'result' => 'not_tested',
                ];
            }
            self::$candidates = $report;
        }
        return [
            'context'        => PHP_SAPI === 'cli' ? 'CLI' : 'Web',
            'sapi'           => PHP_SAPI,
            'effective_user' => self::effectiveUser(),
            'document_root'  => self::documentRoot(),
            'available'      => $ok,
            'error'          => self::$error,
            'dir'            => $ok ? self::$dir : null,
            'kind'           => $ok ? self::$kind : null,
            'source'         => $ok ? self::$source : null,
            'mode'           => $ok && DIRECTORY_SEPARATOR !== '\\' ? self::fileMode(self::$dir) : null,
            'outside_root'   => $ok ? !self::isWithin(self::$dir, self::exclusionRoot(self::documentRoot())) : null,
            'candidates'     => (array) self::$candidates,
        ];
    }

    /** True only when a valid state file with a usable password hash exists. */
    public static function isInitialized()
    {
        $state = self::state();
        return is_array($state)
            && isset($state['password_hash'])
            && self::validHash($state['password_hash']);
    }

    public static function state()
    {
        if (self::$stateLoaded) {
            return self::$state;
        }
        if (!self::init()) {
            return null;
        }
        self::$stateLoaded = true;
        self::$state = null;

        $path = self::$dir . DIRECTORY_SEPARATOR . 'state.json';
        if (!function_exists('is_file') || !@is_file($path)) {
            return null;
        }
        $raw = self::readLocked($path);
        if ($raw === false) {
            self::$error = 'state_unreadable';
            return null;
        }
        if (!function_exists('json_decode')) {
            self::$error = 'state_corrupt';
            return null;
        }
        $data = @json_decode($raw, true);
        if (!is_array($data)) {
            self::$error = 'state_corrupt';
            return null;
        }
        if (empty($data['password_hash']) || !self::validHash($data['password_hash'])) {
            self::$error = 'state_corrupt';
            return null;
        }
        self::$state = $data;
        return self::$state;
    }

    public static function stateExists()
    {
        if (!self::init()) {
            return false;
        }
        return function_exists('is_file') && @is_file(self::$dir . DIRECTORY_SEPARATOR . 'state.json');
    }

    /** Cheap existence probe for a candidate base without preparing it. */
    private static function stateFileExistsAt($base, $key)
    {
        return self::stateProbeAt($base, $key) === 'exists';
    }

    /** Owner uid of a path, or null when unobservable. */
    private static function ownerUid($path)
    {
        if (!function_exists('fileowner')) {
            return null;
        }
        try {
            $owner = @fileowner($path);
        } catch (Throwable $e) {
            return null;
        }
        return $owner === false ? null : (int) $owner;
    }

    /** Path presence via lstat/file_exists/is_link (no traversal of it). */
    private static function pathPresent($path)
    {
        if (self::isLinkPath($path)) {
            return true;
        }
        if (function_exists('lstat')) {
            return @lstat($path) !== false;
        }
        return function_exists('file_exists') && @file_exists($path);
    }

    /**
     * Tri-state state probe for one candidate base: 'exists' (state.json
     * stat'ed), 'maybe' (our own container/key-dir/base is present but not
     * traversable, so a state file may be hidden behind permissions), or
     * 'none' (provably no state: absent, or a squatter's symlink/file/
     * other-owner container, which the alternate layout safely bypasses).
     */
    private static function stateProbeAt($base, $key)
    {
        if (!is_string($base) || $base === '') {
            return 'none';
        }
        $baseTrimmed = rtrim($base, '/\\');
        $layouts = [
            ['container' => $baseTrimmed . DIRECTORY_SEPARATOR . '.naab-syscheck',
             'keyDir' => $baseTrimmed . DIRECTORY_SEPARATOR . '.naab-syscheck' . DIRECTORY_SEPARATOR . $key],
            ['container' => $baseTrimmed . DIRECTORY_SEPARATOR . '.naab-syscheck-' . $key,
             'keyDir' => null],
        ];
        foreach ($layouts as $layout) {
            $stateDir = $layout['keyDir'] !== null ? $layout['keyDir'] : $layout['container'];
            if (function_exists('is_file') && @is_file($stateDir . DIRECTORY_SEPARATOR . 'state.json')) {
                return 'exists';
            }
        }
        if (DIRECTORY_SEPARATOR === '\\') {
            return 'none'; // POSIX mode/owner reasoning does not apply.
        }
        $expectedUid = self::expectedUid();
        // Own base that cannot be traversed hides everything below it.
        // An other-owner non-traversable base (e.g. /root seen by www-data)
        // is just an unusable candidate, not hidden state of ours.
        if (self::pathPresent($baseTrimmed) && function_exists('is_dir') && @is_dir($baseTrimmed)
            && function_exists('is_executable') && !@is_executable($baseTrimmed)) {
            $baseOwner = self::ownerUid($baseTrimmed);
            if ($expectedUid !== null && $baseOwner !== null && $baseOwner === $expectedUid) {
                return 'maybe';
            }
            if ($expectedUid === null || $baseOwner === null) {
                // Ownership unobservable and traversal impossible: only a
                // container we can still stat below could prove 'none'.
                if (!self::pathPresent($layouts[0]['container']) && !self::pathPresent($layouts[1]['container'])) {
                    return 'maybe';
                }
            }
        }
        foreach ($layouts as $layout) {
            $container = $layout['container'];
            if (!self::pathPresent($container)) {
                continue;
            }
            if (self::isLinkPath($container) || !(function_exists('is_dir') && @is_dir($container))) {
                continue; // squatter symlink/file: alternate layout is safe
            }
            $containerOwner = self::ownerUid($container);
            if ($expectedUid !== null && $containerOwner !== null && $containerOwner !== $expectedUid) {
                continue; // other-owner squat: alternate layout is safe
            }
            // Own (or owner-unobservable) container.
            if (!function_exists('is_executable') || !@is_executable($container)) {
                return 'maybe'; // cannot stat children: state may be hidden
            }
            if ($layout['keyDir'] !== null && self::pathPresent($layout['keyDir'])) {
                $keyDir = $layout['keyDir'];
                if (self::isLinkPath($keyDir) || !(function_exists('is_dir') && @is_dir($keyDir))) {
                    // A non-directory inside our own container is not a
                    // squat we can bypass; fail closed.
                    return 'maybe';
                }
                $keyOwner = self::ownerUid($keyDir);
                if ($expectedUid !== null && $keyOwner !== null && $keyOwner !== $expectedUid) {
                    return 'maybe';
                }
                if (!function_exists('is_executable') || !@is_executable($keyDir)) {
                    return 'maybe';
                }
                // Traversable key-dir and state.json stat'ed absent above:
                // provably no state in this layout.
            }
        }
        return 'none';
    }

    /** Symlink check tolerant of a disabled is_link(). */
    private static function isLinkPath($path)
    {
        if (function_exists('is_link')) {
            return @is_link($path);
        }
        if (function_exists('lstat')) {
            $st = @lstat($path);
            return is_array($st) && (($st['mode'] & 0120000) === 0120000);
        }
        return false;
    }

    /** Effective UID from POSIX when observable (avoids a write probe). */
    private static function expectedUid()
    {
        if (function_exists('posix_geteuid')) {
            $uid = @posix_geteuid();
            if (is_int($uid)) {
                return $uid;
            }
        }
        return null;
    }

    public static function passwordHash()
    {
        $state = self::state();
        return is_array($state) && isset($state['password_hash']) ? $state['password_hash'] : null;
    }

    public static function createdAt()
    {
        $state = self::state();
        return is_array($state) && isset($state['created_at']) ? (int) $state['created_at'] : null;
    }

    public static function authVersion()
    {
        $state = self::state();
        if (is_array($state) && isset($state['auth_version'])) {
            return (string) $state['auth_version'];
        }
        return '1';
    }

    public static function installId()
    {
        $state = self::state();
        if (is_array($state) && !empty($state['install_id']) && is_string($state['install_id'])) {
            return $state['install_id'];
        }
        return self::$key !== null ? self::$key : 'naab';
    }

    public static function settings()
    {
        $state = self::state();
        return is_array($state) && isset($state['settings']) && is_array($state['settings'])
            ? $state['settings']
            : [];
    }

    /** Create the first state file atomically under an initialization lock. */
    public static function initialize($hash, array $settings = [])
    {
        if (!self::init() || !self::validHash($hash)) {
            return false;
        }
        $lock = self::acquireLock('setup.lock');
        if (!$lock) {
            self::$error = 'lock_failed';
            return false;
        }
        // Re-read under the lock: another request may have initialized first.
        self::$stateLoaded = false;
        self::$state = null;
        $existing = self::state();
        if (is_array($existing)) {
            self::releaseLock($lock);
            return false;
        }
        if (self::stateExists()) {
            self::releaseLock($lock);
            self::$error = 'state_corrupt';
            return false;
        }
        $state = self::blankState();
        $state['password_hash'] = $hash;
        $state['password_changed_at'] = time();
        $state['settings'] = $settings;
        $ok = self::writeState($state);
        self::releaseLock($lock);
        return $ok;
    }

    /**
     * Replace the password hash under the state lock. When $expectedHash is
     * supplied, a concurrent password change aborts the write instead of
     * restoring the older credential.
     */
    public static function savePasswordHash($hash, $bumpVersion = false, $expectedHash = null)
    {
        if (!self::validHash($hash)) {
            return false;
        }
        return self::mutateState(function (array $state) use ($hash, $bumpVersion, $expectedHash) {
            if ($expectedHash !== null
                && (!isset($state['password_hash']) || !hash_equals((string) $state['password_hash'], (string) $expectedHash))) {
                return false;
            }
            $state['password_hash'] = $hash;
            $state['password_changed_at'] = time();
            if ($bumpVersion) {
                $state['auth_version'] = bin2hex(random_bytes(8));
            }
            return $state;
        });
    }

    /** Update settings without discarding a concurrent password change. */
    public static function updateSettings(array $settings)
    {
        return self::mutateState(function (array $state) use ($settings) {
            $state['settings'] = $settings;
            return $state;
        });
    }

    public static function fileMode($path)
    {
        if (!is_string($path) || $path === '' || DIRECTORY_SEPARATOR === '\\') {
            return null;
        }
        if (!function_exists('file_exists') || !function_exists('fileperms') || !@file_exists($path)) {
            return null;
        }
        $perms = @fileperms($path);
        if ($perms === false) {
            return null;
        }
        return substr(sprintf('%o', $perms), -4);
    }

    public static function isOutsideWebRoot()
    {
        if (!self::init()) {
            return false;
        }
        return !self::isWithin(self::$dir, self::exclusionRoot(self::documentRoot()));
    }

    /* ---------------------------------------------------------------------
     * Internals
     * -------------------------------------------------------------------*/

    private static function blankState()
    {
        return [
            'version'            => 1,
            'install_id'         => bin2hex(random_bytes(16)),
            'created_at'         => time(),
            'password_hash'      => '',
            'password_changed_at'=> 0,
            'auth_version'       => bin2hex(random_bytes(8)),
            'settings'           => [],
        ];
    }

    private static function validHash($hash)
    {
        if (!is_string($hash) || strlen($hash) < 20) {
            return false;
        }
        if (function_exists('password_get_info')) {
            $info = @password_get_info($hash);
            return isset($info['algoName']) && $info['algoName'] !== 'unknown';
        }
        return (bool) preg_match('/^\$(2y|2a|2b|argon2i|argon2id)\$/', $hash);
    }

    /**
     * Deterministic installation key from the canonical script path.
     * realpath() collapses symlinked/relative spellings of the same file;
     * on Windows the path is also lower-cased because the filesystem is
     * case-insensitive, so one deployment cannot split into two installs
     * (two passwords) through a differently-cased access path.
     */
    public static function installKey()
    {
        $file = __FILE__;
        if (function_exists('realpath')) {
            $real = @realpath($file);
            if (is_string($real) && $real !== '') {
                $file = $real;
            }
        }
        $file = str_replace('\\', '/', $file);
        if (DIRECTORY_SEPARATOR === '\\') {
            $file = strtolower($file);
        }
        return substr(hash('sha256', $file), 0, 16);
    }

    /**
     * Validate one candidate root and prepare the installation directory below
     * it. Returns ['base' => ..., 'dir' => ..., 'key' => ...] or null with the
     * rejection reason written to $reason.
     */
    private static function prepare($base, $docRoot, &$reason)
    {
        $excludeRoot = self::exclusionRoot($docRoot);
        $baseReal = @realpath($base);
        if ($baseReal === false || !@is_dir($baseReal)) {
            $reason = 'not_a_directory';
            return null;
        }
        if (!@is_writable($baseReal)) {
            $reason = 'not_writable';
            return null;
        }
        if (self::isWithin($baseReal, $excludeRoot)) {
            $reason = 'inside_web_root';
            return null;
        }

        $key = self::installKey();
        $containerName = '.naab-syscheck';
        $installIsContainer = false;
        $primaryContainer = rtrim($baseReal, '/\\') . DIRECTORY_SEPARATOR . '.naab-syscheck';
        $primaryUnusable = false;
        if (self::isLinkPath($primaryContainer)) {
            $primaryUnusable = true;
        } elseif (function_exists('file_exists') && @file_exists($primaryContainer) && !@is_dir($primaryContainer)) {
            $primaryUnusable = true;
        } elseif (@is_dir($primaryContainer)) {
            $expectedUidEarly = self::expectedUid();
            if ($expectedUidEarly !== null && !self::sameOwner($primaryContainer, $expectedUidEarly)) {
                $primaryUnusable = true;
            } elseif ((function_exists('is_writable') && !@is_writable($primaryContainer))
                || (DIRECTORY_SEPARATOR !== '\\' && function_exists('is_executable') && !@is_executable($primaryContainer))) {
                // Our own container, merely permission-inaccessible
                // (chmod 000/0500): state may exist inside it. Falling
                // back to the empty alternate layout would resurrect
                // unauthenticated setup, so fail this candidate instead;
                // init() sees the probe's exists/maybe and fails closed.
                // (Other-owner containers above remain squats -> alternate.
                // Owner-unobservable + inaccessible also fails closed.)
                $reason = 'not_writable';
                return null;
            } elseif (!self::permissionsPrivate($primaryContainer, true)) {
                @chmod($primaryContainer, 0700);
                clearstatcache(true, $primaryContainer);
                if (!self::permissionsPrivate($primaryContainer, true)) {
                    $primaryUnusable = true;
                }
            }
        }
        if ($primaryUnusable) {
            // Another local user pre-created the shared container name in a
            // world-writable base (classic /tmp squatting). Fall back to the
            // key-suffixed sibling container instead of failing closed
            // outright. The primary layout is always preferred when usable,
            // so existing installations never move.
            $containerName = '.naab-syscheck-' . $key;
            $installIsContainer = true;
        }

        $candidate = rtrim($baseReal, '/\\') . DIRECTORY_SEPARATOR . $containerName;
        if (self::isLinkPath($candidate)) {
            $reason = 'symlink_rejected';
            return null;
        }
        if (@file_exists($candidate) && !@is_dir($candidate)) {
            $reason = 'not_a_directory';
            return null;
        }
        if (!@file_exists($candidate)) {
            // Create with the restrictive mode in one step; umask is bypassed
            // by chmod() below so the result never depends on process umask.
            @mkdir($candidate, 0700);
            clearstatcache(true, $candidate);
            if (self::isLinkPath($candidate)) {
                $reason = 'symlink_rejected';
                return null;
            }
            if (!@is_dir($candidate)) {
                $reason = 'create_failed';
                return null;
            }
        }
        $real = @realpath($candidate);
        if ($real === false || !@is_dir($real)) {
            $reason = 'create_failed';
            return null;
        }
        if (self::isWithin($real, $excludeRoot)) {
            $reason = 'inside_web_root';
            return null;
        }
        if (!@is_writable($real)) {
            $reason = 'not_writable';
            return null;
        }
        if (self::isLinkPath($candidate)) {
            $reason = 'symlink_rejected';
            return null;
        }
        clearstatcache(true, $real);
        if (!self::permissionsPrivate($real, true)) {
            @chmod($real, 0700);
            clearstatcache(true, $real);
        }
        if (!self::permissionsPrivate($real, true)) {
            $reason = 'permissions_not_restrictive';
            return null;
        }
        // Skip the create/delete write probe when POSIX already identifies
        // this process and the directory owner matches it.
        $expectedUid = self::expectedUid();
        if ($expectedUid !== null && self::sameOwner($real, $expectedUid)) {
            $probe = $expectedUid;
        } else {
            $probe = self::writeProbe($real);
        }
        if ($probe === null) {
            $reason = 'not_writable';
            return null;
        }
        if ($probe !== false && !self::sameOwner($real, $probe)) {
            $reason = 'owner_mismatch';
            return null;
        }

        // Deterministic installation key: the deployed file path is stable
        // across requests, workers and restarts, and distinct per deployment.
        $dir = $installIsContainer ? $real : rtrim($real, '/\\') . DIRECTORY_SEPARATOR . $key;
        if (self::isLinkPath($dir)) {
            $reason = 'symlink_rejected';
            return null;
        }
        if (!@file_exists($dir)) {
            @mkdir($dir, 0700);
            clearstatcache(true, $dir);
            if (self::isLinkPath($dir)) {
                $reason = 'symlink_rejected';
                return null;
            }
            if (!@is_dir($dir)) {
                $reason = 'create_failed';
                return null;
            }
        }
        $dirReal = @realpath($dir);
        if ($dirReal === false || !@is_dir($dirReal)) {
            $reason = 'create_failed';
            return null;
        }
        if (!@is_writable($dirReal)
            || (DIRECTORY_SEPARATOR !== '\\' && function_exists('is_executable') && !@is_executable($dirReal))) {
            // Own key-dir present but inaccessible (chmod 000): candidate
            // fails; the probe reports maybe/exists so no empty backend
            // is selected over the hidden state.
            $reason = 'not_writable';
            return null;
        }
        if (self::isWithin($dirReal, $excludeRoot)) {
            $reason = 'inside_web_root';
            return null;
        }
        if (self::isLinkPath($dir)) {
            $reason = 'symlink_rejected';
            return null;
        }
        clearstatcache(true, $dirReal);
        if (!self::permissionsPrivate($dirReal, true)) {
            @chmod($dirReal, 0700);
            clearstatcache(true, $dirReal);
        }
        if (!self::permissionsPrivate($dirReal, true)) {
            $reason = 'permissions_not_restrictive';
            return null;
        }
        $expectedUid = self::expectedUid();
        if ($expectedUid !== null && self::sameOwner($dirReal, $expectedUid)) {
            $probe = $expectedUid;
        } else {
            $probe = self::writeProbe($dirReal);
        }
        if ($probe === null) {
            $reason = 'not_writable';
            return null;
        }
        if ($probe !== false) {
            self::$euid = $probe;
            if (!self::sameOwner($dirReal, $probe)) {
                $reason = 'owner_mismatch';
                return null;
            }
        }

        return ['base' => $baseReal, 'dir' => $dirReal, 'key' => $key];
    }

    private static function writeState(array $state)
    {
        if (!self::init()) {
            return false;
        }
        $lock = self::acquireLock('.lock');
        if (!$lock) {
            self::$error = 'lock_failed';
            return false;
        }
        $ok = self::writeStateData($state);
        self::releaseLock($lock);
        if ($ok) {
            self::$state = $state;
            self::$stateLoaded = true;
        }
        return $ok;
    }

    /** Read-modify-write the state under one exclusive lock. */
    private static function mutateState($mutator)
    {
        if (!self::init()) {
            return false;
        }
        $lock = self::acquireLock('.lock');
        if (!$lock) {
            self::$error = 'lock_failed';
            return false;
        }
        $path = self::$dir . DIRECTORY_SEPARATOR . 'state.json';
        if (self::isLinkPath($path)) {
            self::$error = 'state_symlink_rejected';
            self::releaseLock($lock);
            return false;
        }
        $raw = false;
        $state = null;
        try {
            $raw = function_exists('file_get_contents') ? @file_get_contents($path, false, null, 0, 65536) : false;
            $state = is_string($raw) && function_exists('json_decode') ? @json_decode($raw, true) : null;
        } catch (Throwable $e) {
            $state = null;
        }
        if (!is_array($state) || empty($state['password_hash']) || !self::validHash($state['password_hash'])) {
            self::$error = 'state_corrupt';
            self::releaseLock($lock);
            return false;
        }
        $state = $mutator($state);
        if (!is_array($state)) {
            self::$error = 'state_conflict';
            self::releaseLock($lock);
            return false;
        }
        $ok = self::writeStateData($state);
        self::releaseLock($lock);
        if ($ok) {
            self::$state = $state;
            self::$stateLoaded = true;
        }
        return $ok;
    }

    /** Write JSON atomically; caller must hold the state lock. */
    private static function writeStateData(array $state)
    {
        $path = self::$dir . DIRECTORY_SEPARATOR . 'state.json';
        if (!function_exists('json_encode')) {
            self::$error = 'state_encode_failed';
            return false;
        }
        $json = @json_encode($state, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if (!is_string($json)) {
            self::$error = 'state_encode_failed';
            return false;
        }

        $tmp = self::$dir . DIRECTORY_SEPARATOR . '.state-' . bin2hex(random_bytes(6)) . '.tmp';
        $ok = false;
        $flushFailed = false;
        try {
            if (function_exists('fopen') && function_exists('fwrite')) {
                $fp = @fopen($tmp, 'x');
                if (is_resource($fp)) {
                    if (function_exists('chmod')) {
                        @chmod($tmp, 0600);
                    }
                    $written = @fwrite($fp, $json);
                    $ok = $written === strlen($json);
                    if ($ok && function_exists('fflush') && @fflush($fp) !== true) {
                        // Buffered data may never reach disk: the rename
                        // must not publish a possibly-empty state file.
                        $ok = false;
                        $flushFailed = true;
                    }
                    if ($ok && function_exists('fsync')) {
                        @fsync($fp);
                    }
                    if (function_exists('fclose') && @fclose($fp) !== true && $ok) {
                        $ok = false;
                        $flushFailed = true;
                    }
                }
            }
            if (!$ok && !$flushFailed && function_exists('file_put_contents')) {
                $ok = @file_put_contents($tmp, $json, LOCK_EX) === strlen($json);
            }
        } catch (Throwable $e) {
            $ok = false;
        }
        if ($ok) {
            if (function_exists('chmod')) {
                @chmod($tmp, 0600);
                clearstatcache(true, $tmp);
            }
            if (!self::permissionsPrivate($tmp, false)) {
                // Verify the mode BEFORE the rename: reporting failure after
                // the new state is already in effect would tell the admin
                // setup/password-change failed while the new password works.
                self::$error = 'state_permissions_not_restrictive';
                if (function_exists('unlink')) {
                    @unlink($tmp);
                }
                return false;
            }
            $renamed = function_exists('rename') ? @rename($tmp, $path) : false;
            if (!$renamed) {
                // Windows cannot always replace an existing file with rename();
                // fall back to a locked in-place write. Readers take the
                // shared state lock, so they never observe a torn write.
                // Refuse to follow a planted symlink at the state path.
                if (self::isLinkPath($path)) {
                    self::$error = 'state_symlink_rejected';
                    $ok = false;
                } else {
                    $ok = function_exists('file_put_contents')
                        ? @file_put_contents($path, $json, LOCK_EX) === strlen($json)
                        : false;
                }
                if (function_exists('unlink')) {
                    @unlink($tmp);
                }
            } else {
                self::fsyncDir();
            }
        } elseif (function_exists('unlink')) {
            @unlink($tmp);
        }
        if ($ok) {
            if (function_exists('chmod')) {
                @chmod($path, 0600);
            }
            if (!self::permissionsPrivate($path, false)) {
                // The new state is already live (renamed/written): reporting
                // failure now would tell the admin setup/password-change
                // failed while the new password works. Retry chmod, then
                // only log; the verified 0700 directory still enforces
                // privacy, and the pre-rename check already gated the mode
                // the temp file carried into place.
                if (function_exists('chmod')) {
                    @chmod($path, 0600);
                    clearstatcache(true, $path);
                }
                if (!self::permissionsPrivate($path, false) && function_exists('naab_log_error')) {
                    naab_log_error('naab-syscheck: state file permissions not restrictive after write');
                }
            }
        } else {
            self::$error = 'state_write_failed';
        }
        return $ok;
    }

    /** Best-effort fsync of the state directory (POSIX, PHP >= 8.1). */
    private static function fsyncDir()
    {
        if (DIRECTORY_SEPARATOR === '\\' || !function_exists('fsync') || !function_exists('fopen')) {
            return;
        }
        try {
            $fp = @fopen(self::$dir, 'r');
            if (is_resource($fp)) {
                @fsync($fp);
                if (function_exists('fclose')) {
                    @fclose($fp);
                }
            }
        } catch (Throwable $e) {
            // Durability hint only; never fail the write for it.
        }
    }

    private static function readLocked($path)
    {
        if (self::isLinkPath($path)) {
            return false;
        }
        // Fail closed: never fall back to an unlocked read, which could
        // observe the torn file of an in-place Windows fallback write.
        $lock = self::acquireLock('.lock', LOCK_SH);
        if (!$lock) {
            return false;
        }
        try {
            $raw = function_exists('file_get_contents') ? @file_get_contents($path, false, null, 0, 65536) : false;
        } catch (Throwable $e) {
            $raw = false;
        }
        self::releaseLock($lock);
        return $raw;
    }

    private static function acquireLock($name, $mode = LOCK_EX)
    {
        if (!self::$ready) {
            return false;
        }
        if (!function_exists('fopen') || !function_exists('flock')) {
            return false;
        }
        $path = self::$dir . DIRECTORY_SEPARATOR . $name;
        if (self::isLinkPath($path)) {
            return false;
        }
        try {
            $fp = @fopen($path, 'c');
            if (!is_resource($fp)) {
                return false;
            }
            if (function_exists('chmod')) {
                @chmod($path, 0600);
            }
            if (!@flock($fp, $mode)) {
                if (function_exists('fclose')) {
                    @fclose($fp);
                }
                return false;
            }
        } catch (Throwable $e) {
            return false;
        }
        return $fp;
    }

    private static function releaseLock($fp)
    {
        if (is_resource($fp)) {
            if (function_exists('flock')) {
                @flock($fp, LOCK_UN);
            }
            if (function_exists('fclose')) {
                @fclose($fp);
            }
        }
    }

    /**
     * Ordered list of candidate storage roots. Persistent locations come first
     * so the same installation keeps using the same directory whenever one is
     * available; the system temporary directory is the documented last resort.
     */
    private static function candidateBases($docRoot)
    {
        $list = [];
        $push = function ($path, $kind, $source, $keepUnresolved = false, $pinned = false) use (&$list) {
            if (!is_string($path) || $path === '') {
                return;
            }
            $real = function_exists('realpath') ? @realpath($path) : false;
            if ($real === false || !function_exists('is_dir') || !@is_dir($real)) {
                if (!$keepUnresolved) {
                    return;
                }
                $real = $path;
            }
            $key = DIRECTORY_SEPARATOR === '\\' ? strtolower($real) : $real;
            foreach ($list as $entry) {
                $existing = DIRECTORY_SEPARATOR === '\\' ? strtolower($entry['path']) : $entry['path'];
                if ($existing === $key) {
                    return;
                }
            }
            $list[] = ['path' => $real, 'kind' => $kind, 'source' => $source, 'pinned' => $pinned];
        };

        // 1. Administrator-pinned location (fully validated like any other).
        if (defined('NAAB_SYSCHECK_DATA_DIR')) {
            $push(constant('NAAB_SYSCHECK_DATA_DIR'), 'persistent', 'configured (NAAB_SYSCHECK_DATA_DIR)', true, true);
        }

        // 2. Effective execution user's home directory. Environment variables
        //    first (fast, honours hosting overrides), then the POSIX passwd
        //    entry for the effective UID. get_current_user() is deliberately
        //    NOT used: it reports the owner of the script file, not the user
        //    PHP-FPM runs as.
        foreach (['HOME', 'USERPROFILE'] as $name) {
            $envVal = function_exists('getenv') ? @getenv($name) : false;
            $push($envVal, 'persistent', 'home directory (' . $name . ')');
            if (isset($_SERVER[$name]) && is_string($_SERVER[$name])) {
                $push($_SERVER[$name], 'persistent', 'home directory (' . $name . ')');
            }
        }
        $pw = self::passwdEntry();
        if (is_array($pw) && !empty($pw['dir'])) {
            $push($pw['dir'], 'persistent', 'home directory (passwd entry)');
        }

        // 3. Other persistent private locations: above the document root and
        //    above the script. These are the historical shared-hosting spots.
        if ($docRoot !== null) {
            $push(dirname($docRoot), 'persistent', 'parent of document root');
        }
        $push(dirname(__DIR__), 'persistent', 'parent of script directory');

        // 4. System temporary storage: last resort, marked temporary.
        $tmp = function_exists('sys_get_temp_dir') ? @sys_get_temp_dir() : null;
        $push($tmp, 'temporary', 'system temporary directory (sys_get_temp_dir)');
        foreach (['TMPDIR', 'TMP', 'TEMP'] as $name) {
            $value = function_exists('getenv') ? @getenv($name) : false;
            if (is_string($value) && $value !== '') {
                $push($value, 'temporary', 'temporary directory (' . $name . ')');
            }
        }
        if (DIRECTORY_SEPARATOR !== '\\') {
            $push('/tmp', 'temporary', 'temporary directory (/tmp)');
            $push('/var/tmp', 'temporary', 'temporary directory (/var/tmp)');
        }

        return $list;
    }

    private static function passwdEntry()
    {
        if (!function_exists('posix_getpwuid')) {
            return null;
        }
        $uid = function_exists('posix_geteuid') ? @posix_geteuid() : false;
        if ($uid === false && function_exists('posix_getuid')) {
            $uid = @posix_getuid();
        }
        if ($uid === false) {
            return null;
        }
        $pw = @posix_getpwuid($uid);
        return is_array($pw) ? $pw : null;
    }

    /**
     * Identify the effective execution user. get_current_user() is never used
     * as the answer: it reports the owner of the script file, which on PHP-FPM
     * is usually root even though the request runs as the pool user.
     */
    private static function effectiveUser()
    {
        $uid = null;
        if (function_exists('posix_geteuid')) {
            $uid = @posix_geteuid();
            if ($uid === false) {
                $uid = null;
            }
        }
        if ($uid === null && self::$euid !== null) {
            $uid = self::$euid; // Observed from a file this process created.
        }
        if ($uid === null && DIRECTORY_SEPARATOR === '\\') {
            $name = function_exists('get_current_user') ? (string) @get_current_user() : '';
            return $name !== '' ? $name . ' (Windows account; not a POSIX uid)' : 'unknown (Windows)';
        }
        if ($uid === null) {
            return 'unknown (uid not observable; posix extension unavailable)';
        }
        $name = null;
        if (function_exists('posix_getpwuid')) {
            $pw = @posix_getpwuid($uid);
            if (is_array($pw) && !empty($pw['name'])) {
                $name = (string) $pw['name'];
            }
        }
        return $name !== null ? $name . ' (uid ' . (int) $uid . ')' : 'uid ' . (int) $uid;
    }

    private static function documentRoot()
    {
        if (!empty($_SERVER['DOCUMENT_ROOT']) && is_string($_SERVER['DOCUMENT_ROOT'])) {
            $real = function_exists('realpath') ? @realpath($_SERVER['DOCUMENT_ROOT']) : false;
            if ($real !== false) {
                return $real;
            }
        }
        // The script directory is only a document-root proxy for CLI
        // diagnostics (a trusted local operator), never for a web SAPI:
        // a nested script would otherwise misclassify its parent as
        // "outside the web root". Web requests without DOCUMENT_ROOT
        // fail closed in init().
        if (PHP_SAPI === 'cli' || PHP_SAPI === 'cli-server') {
            $script = !empty($_SERVER['SCRIPT_FILENAME']) && is_string($_SERVER['SCRIPT_FILENAME'])
                ? dirname($_SERVER['SCRIPT_FILENAME'])
                : '';
            $target = $script !== '' ? $script : dirname(__FILE__);
            $real = function_exists('realpath') ? @realpath($target) : false;
            if ($real !== false) {
                return $real;
            }
        }
        return null;
    }

    /** Root that candidates must stay outside when no document root is known. */
    private static function exclusionRoot($docRoot)
    {
        if ($docRoot !== null) {
            return $docRoot;
        }
        $real = function_exists('realpath') ? @realpath(dirname(__FILE__)) : false;
        return $real === false ? null : $real;
    }

    private static function isWithin($path, $root)
    {
        if ($root === null || $path === null) {
            return false;
        }
        $path = str_replace('\\', '/', rtrim($path, '/\\'));
        $root = str_replace('\\', '/', rtrim($root, '/\\'));
        if (DIRECTORY_SEPARATOR === '\\') {
            $path = strtolower($path);
            $root = strtolower($root);
        }
        return $path === $root || strpos($path . '/', $root . '/') === 0;
    }

    private static function permissionsPrivate($path, $isDir)
    {
        if (DIRECTORY_SEPARATOR === '\\') {
            return true; // Windows ACLs are not represented by POSIX mode bits.
        }
        if (!function_exists('fileperms')) {
            return false; // cannot verify privacy: fail closed
        }
        $perms = @fileperms($path);
        if ($perms === false) {
            return false;
        }
        // Include setuid/setgid/sticky bits: a setgid-inherited 02700 is
        // not the promised 0700, even though its low bits are restrictive.
        $mode = $perms & 07777;
        $max = $isDir ? 0700 : 0600;
        return ($mode & ~$max) === 0;
    }

    /**
     * Prove that this process can create a file in $dir, and learn its own
     * effective uid from the file it just created. Returns the uid, false when
     * the platform cannot report ownership, or null when the write failed.
     */
    private static function writeProbe($dir)
    {
        $probe = rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . '.write-probe-' . bin2hex(random_bytes(6));
        $fp = @fopen($probe, 'x');
        if (!$fp) {
            return null;
        }
        @fclose($fp);
        @chmod($probe, 0600);
        clearstatcache(true, $probe);
        $private = self::permissionsPrivate($probe, false);
        $owner = @fileowner($probe);
        @unlink($probe);
        if (!$private) {
            return null;
        }
        if ($owner === false || DIRECTORY_SEPARATOR === '\\') {
            return false;
        }
        return (int) $owner;
    }

    private static function sameOwner($path, $uid)
    {
        if (!function_exists('fileowner')) {
            return false;
        }
        try {
            $owner = @fileowner($path);
        } catch (Throwable $e) {
            return false;
        }
        return $owner !== false && (int) $owner === (int) $uid;
    }
}
