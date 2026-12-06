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

        $docRoot = self::documentRoot();
        $candidates = self::candidateBases($docRoot);
        $report = [];
        if (!$candidates) {
            self::$error = 'home_not_found';
            self::$candidates = $report;
            return false;
        }

        foreach ($candidates as $candidate) {
            $reason = null;
            $result = self::prepare($candidate['path'], $docRoot, $reason);
            $report[] = [
                'path'   => $candidate['path'],
                'kind'   => $candidate['kind'],
                'source' => $candidate['source'],
                'result' => $result !== null ? 'selected' : $reason,
            ];
            if ($result !== null) {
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
            self::$error = $reason;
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

    /** Where the selected backend came from, for diagnostics and notices. */
    public static function source()
    {
        return self::init() ? self::$source : null;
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
            'mode'           => $ok ? self::fileMode(self::$dir) : null,
            'outside_root'   => $ok ? !self::isWithin(self::$dir, self::documentRoot()) : null,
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
        if (!@is_file($path)) {
            return null;
        }
        $raw = self::readLocked($path);
        if ($raw === false) {
            self::$error = 'state_unreadable';
            return null;
        }
        $data = json_decode($raw, true);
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
        return @is_file(self::$dir . DIRECTORY_SEPARATOR . 'state.json');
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
        if (!@file_exists($path)) {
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
        return !self::isWithin(self::$dir, self::documentRoot());
    }

    public static function stateFilePath()
    {
        return self::dir() !== null ? self::$dir . DIRECTORY_SEPARATOR . 'state.json' : null;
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
        $info = password_get_info($hash);
        return isset($info['algoName']) && $info['algoName'] !== 'unknown';
    }

    /**
     * Validate one candidate root and prepare the installation directory below
     * it. Returns ['base' => ..., 'dir' => ..., 'key' => ...] or null with the
     * rejection reason written to $reason.
     */
    private static function prepare($base, $docRoot, &$reason)
    {
        $baseReal = @realpath($base);
        if ($baseReal === false || !@is_dir($baseReal)) {
            $reason = 'not_a_directory';
            return null;
        }
        if (!@is_writable($baseReal)) {
            $reason = 'not_writable';
            return null;
        }
        if (self::isWithin($baseReal, $docRoot)) {
            $reason = 'inside_web_root';
            return null;
        }

        $candidate = rtrim($baseReal, '/\\') . DIRECTORY_SEPARATOR . '.naab-syscheck';
        if (@is_link($candidate)) {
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
            if (@is_link($candidate)) {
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
        if (self::isWithin($real, $docRoot)) {
            $reason = 'inside_web_root';
            return null;
        }
        if (!@is_writable($real)) {
            $reason = 'not_writable';
            return null;
        }
        @chmod($real, 0700);
        clearstatcache(true, $real);
        if (!self::permissionsPrivate($real, true)) {
            $reason = 'permissions_not_restrictive';
            return null;
        }
        $probe = self::writeProbe($real);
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
        $key = substr(hash('sha256', str_replace('\\', '/', __FILE__)), 0, 16);
        $dir = rtrim($real, '/\\') . DIRECTORY_SEPARATOR . $key;
        if (@is_link($dir)) {
            $reason = 'symlink_rejected';
            return null;
        }
        if (!@file_exists($dir)) {
            @mkdir($dir, 0700);
            clearstatcache(true, $dir);
            if (@is_link($dir)) {
                $reason = 'symlink_rejected';
                return null;
            }
            if (!@is_dir($dir)) {
                $reason = 'create_failed';
                return null;
            }
        }
        $dirReal = @realpath($dir);
        if ($dirReal === false || !@is_dir($dirReal) || !@is_writable($dirReal)) {
            $reason = 'create_failed';
            return null;
        }
        if (self::isWithin($dirReal, $docRoot)) {
            $reason = 'inside_web_root';
            return null;
        }
        @chmod($dirReal, 0700);
        clearstatcache(true, $dirReal);
        if (!self::permissionsPrivate($dirReal, true)) {
            $reason = 'permissions_not_restrictive';
            return null;
        }
        $probe = self::writeProbe($dirReal);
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
        $raw = @file_get_contents($path, false, null, 0, 65536);
        $state = is_string($raw) ? json_decode($raw, true) : null;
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
        $json = json_encode($state, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($json === false) {
            self::$error = 'state_encode_failed';
            return false;
        }

        $tmp = self::$dir . DIRECTORY_SEPARATOR . '.state-' . bin2hex(random_bytes(6)) . '.tmp';
        $ok = @file_put_contents($tmp, $json, LOCK_EX) === strlen($json);
        if ($ok) {
            @chmod($tmp, 0600);
            if (!@rename($tmp, $path)) {
                // Windows cannot always replace an existing file with rename();
                // fall back to a locked in-place write. Readers take a shared lock.
                $ok = @file_put_contents($path, $json, LOCK_EX) === strlen($json);
                @unlink($tmp);
            }
        } else {
            @unlink($tmp);
        }
        if ($ok) {
            @chmod($path, 0600);
        } else {
            self::$error = 'state_write_failed';
        }
        return $ok;
    }

    private static function readLocked($path)
    {
        $lock = self::acquireLock('.lock', LOCK_SH);
        if ($lock) {
            $raw = @file_get_contents($path, false, null, 0, 65536);
            self::releaseLock($lock);
            return $raw;
        }
        return @file_get_contents($path, false, null, 0, 65536);
    }

    private static function acquireLock($name, $mode = LOCK_EX)
    {
        if (!self::$ready) {
            return false;
        }
        $path = self::$dir . DIRECTORY_SEPARATOR . $name;
        $fp = @fopen($path, 'c');
        if (!$fp) {
            return false;
        }
        @chmod($path, 0600);
        if (!@flock($fp, $mode)) {
            @fclose($fp);
            return false;
        }
        return $fp;
    }

    private static function releaseLock($fp)
    {
        if (is_resource($fp)) {
            @flock($fp, LOCK_UN);
            @fclose($fp);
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
        $push = function ($path, $kind, $source, $keepUnresolved = false) use (&$list) {
            if (!is_string($path) || $path === '') {
                return;
            }
            $real = @realpath($path);
            if ($real === false || !@is_dir($real)) {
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
            $list[] = ['path' => $real, 'kind' => $kind, 'source' => $source];
        };

        // 1. Administrator-pinned location (fully validated like any other).
        if (defined('NAAB_SYSCHECK_DATA_DIR')) {
            $push(constant('NAAB_SYSCHECK_DATA_DIR'), 'persistent', 'configured (NAAB_SYSCHECK_DATA_DIR)', true);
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
        if (!empty($_SERVER['DOCUMENT_ROOT'])) {
            $real = @realpath((string) $_SERVER['DOCUMENT_ROOT']);
            if ($real !== false) {
                return $real;
            }
        }
        if (PHP_SAPI !== 'cli' && !empty($_SERVER['SCRIPT_FILENAME'])) {
            $real = @realpath(dirname((string) $_SERVER['SCRIPT_FILENAME']));
            if ($real !== false) {
                return $real;
            }
        }
        return null;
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
        $perms = @fileperms($path);
        if ($perms === false) {
            return false;
        }
        $mode = $perms & 0777;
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
        $owner = @fileowner($path);
        return $owner !== false && (int) $owner === (int) $uid;
    }
}
