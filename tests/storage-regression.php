<?php
/**
 * NaaB SysCheck — private-storage and throttle regression suite.
 *
 * Exercises the storage resolver branches that the report regression suite
 * cannot reach (it loads the built file with NAAB_SYSCHECK_NO_BOOT and never
 * initialises the store): pinned-directory creation and fail-closed
 * behaviour, symlink rejection, inside-web-root rejection, a setup/verify
 * round-trip across processes, and the throttle reservation gate that
 * bounds parallel password-guessing bursts.
 *
 * Each scenario runs the built file in a child PHP process with
 * NAAB_SYSCHECK_DATA_DIR pinned to a temporary directory outside the
 * driver's own directory (the CLI document-root proxy), then cleans up.
 *
 * Usage: php build.php && php tests/storage-regression.php
 */

error_reporting(E_ALL);
ini_set('display_errors', '1');

$pass = 0;
$fail = 0;
$failures = [];

function t_ok($name)
{
    global $pass;
    $pass++;
}

function t_fail($name, $detail = '')
{
    global $fail, $failures;
    $fail++;
    $failures[] = $name . ($detail !== '' ? ' — ' . $detail : '');
    echo "FAIL: $name" . ($detail !== '' ? " ($detail)" : '') . "\n";
}

function t_true($name, $condition, $detail = '')
{
    if ($condition) {
        t_ok($name);
    } else {
        t_fail($name, $detail);
    }
}

function t_same($name, $expected, $actual)
{
    if ($expected === $actual) {
        t_ok($name);
    } else {
        t_fail($name, 'expected ' . var_export($expected, true) . ', got ' . var_export($actual, true));
    }
}

function naab_test_rrmdir($path)
{
    if (is_link($path) || is_file($path)) {
        @unlink($path);
        return;
    }
    if (!is_dir($path)) {
        return;
    }
    $entries = @scandir($path);
    if (is_array($entries)) {
        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            naab_test_rrmdir($path . DIRECTORY_SEPARATOR . $entry);
        }
    }
    @rmdir($path);
}

$builtFile = __DIR__ . '/../naab-syscheck.php';
if (!is_file($builtFile)) {
    echo "Built file missing; run php build.php first\n";
    exit(1);
}
$builtFile = realpath($builtFile);

$tmpRoot = rtrim(sys_get_temp_dir(), '/\\') . DIRECTORY_SEPARATOR . 'naab-storage-test-' . getmypid();
$driverDir = $tmpRoot . DIRECTORY_SEPARATOR . 'driver';
if (!@mkdir($driverDir, 0700, true) && !is_dir($driverDir)) {
    echo "Cannot create temp test directory under " . sys_get_temp_dir() . "\n";
    exit(1);
}

$cleanup = function () use ($tmpRoot) {
    $realTmp = realpath(sys_get_temp_dir());
    $realRoot = realpath($tmpRoot);
    if ($realTmp !== false && $realRoot !== false && strpos($realRoot, $realTmp) === 0) {
        naab_test_rrmdir($tmpRoot);
    }
};
register_shutdown_function($cleanup);

$driverCode = <<<'PHP'
<?php
// Child-process driver: argv = mode, pinDir, password(optional)
$mode = isset($argv[1]) ? $argv[1] : '';
$pinDir = isset($argv[2]) ? $argv[2] : '';
$password = isset($argv[3]) ? $argv[3] : '';
define('NAAB_SYSCHECK_DATA_DIR', $pinDir);
define('NAAB_SYSCHECK_NO_BOOT', true);
require $argv[4];
$GLOBALS['NAAB_CONFIG'] = naab_config_load($GLOBALS['NAAB_SYSCHECK_CONFIG']);
$out = ['mode' => $mode];
try {
    if ($mode === 'probe') {
        $out['ready'] = NaabStore::init();
        $out['error'] = NaabStore::error();
        $out['dir'] = $out['ready'] ? NaabStore::dir() : null;
        $out['temporary'] = $out['ready'] ? NaabStore::isTemporary() : null;
    } elseif ($mode === 'init') {
        $out['ready'] = NaabStore::init();
        if ($out['ready']) {
            $hash = password_hash($password, PASSWORD_DEFAULT);
            $out['initialized'] = NaabStore::initialize($hash);
            $out['error'] = NaabStore::error();
            $out['dir'] = NaabStore::dir();
        }
    } elseif ($mode === 'verify') {
        $out['ready'] = NaabStore::init();
        $_SERVER['REMOTE_ADDR'] = '203.0.113.9';
        $out['initialized'] = $out['ready'] ? NaabStore::isInitialized() : false;
        $stored = $out['ready'] ? NaabStore::passwordHash() : null;
        $out['hash_ok'] = is_string($stored) && password_verify($password, $stored);
    } elseif ($mode === 'throttle_identity') {
        $_SESSION = [];
        $_SERVER['REMOTE_ADDR'] = '203.0.113.21';
        $out['ready'] = NaabStore::init();
        $a = new NaabThrottle('identity-seed', 5, 300);
        for ($i = 0; $i < 5; $i++) {
            $a->reserveAttempt();
        }
        $out['a_locked'] = $a->remainingLockSeconds() > 0;
        // Same browser session, different client IP (dock/VPN rotation):
        // session counters from A must not lock or poison B.
        $_SERVER['REMOTE_ADDR'] = '203.0.113.22';
        $b = new NaabThrottle('identity-seed', 5, 300);
        $out['b_remaining'] = $b->remainingLockSeconds();
        $b->reserveAttempt();
        $out['b_first_exhausted'] = $b->reserveAttemptExhausted();
    } elseif ($mode === 'throttle_prune') {
        $_SESSION = [];
        $_SERVER['REMOTE_ADDR'] = '203.0.113.31';
        $out['ready'] = NaabStore::init();
        $seedFile = function () {
            $dirs = glob(NaabStore::dir() . DIRECTORY_SEPARATOR . '.throttle-*.json');
            return is_array($dirs) ? $dirs : [];
        };
        $a = new NaabThrottle('prune-seed', 2, 3600);
        $a->reserveAttempt();
        $a->reserveAttempt();
        // Escalate every existing bucket to a long lockout with an old mtime:
        // prune must NOT unlock it early (until is authoritative).
        foreach ($seedFile() as $f) {
            $s = json_decode(file_get_contents($f), true);
            $s['fails'] = 9;
            $s['until'] = time() + 10000;
            $s['last'] = time() - 8000;
            file_put_contents($f, json_encode($s));
            touch($f, time() - 8000);
        }
        $_SERVER['REMOTE_ADDR'] = '203.0.113.32';
        $b = new NaabThrottle('prune-seed', 2, 3600);
        $b->reserveAttempt(); // triggers pruneExpired()
        $stillEscalated = 0;
        $zeroedFiles = [];
        foreach ($seedFile() as $f) {
            $s = json_decode(file_get_contents($f), true);
            if (isset($s['fails']) && (int) $s['fails'] === 9) {
                $stillEscalated++;
            }
            if (isset($s['fails']) && (int) $s['fails'] === 0) {
                $zeroedFiles[] = $f;
            }
        }
        $out['still_escalated'] = $stillEscalated;
        $out['zeroed_count'] = count($zeroedFiles);
        // An expired zero bucket must be deleted by a later prune pass.
        // Use a dedicated stale file (not a live bucket of this client, which
        // bump() would legitimately increment before pruning runs).
        $staleZero = NaabStore::dir() . DIRECTORY_SEPARATOR . '.throttle-stalezero.json';
        file_put_contents($staleZero, '{"fails":0,"until":0,"last":0}');
        touch($staleZero, time() - 8000);
        $b->reserveAttempt();
        $out['candidate_deleted'] = !file_exists($staleZero);
    } elseif ($mode === 'throttle_expiry') {
        $_SERVER['REMOTE_ADDR'] = '203.0.113.10';
        $out['ready'] = NaabStore::init();
        $throttle = new NaabThrottle('expiry-seed', 2, 1);
        $throttle->reserveAttempt();
        $out['first'] = $throttle->reserveAttemptExhausted();
        $throttle->reserveAttempt();
        $out['threshold'] = $throttle->reserveAttemptExhausted();
        sleep(2);
        $after = new NaabThrottle('expiry-seed', 2, 1);
        $after->reserveAttempt();
        $out['post_expiry'] = $after->reserveAttemptExhausted();
        $after->reserveAttempt();
        $out['burst_after'] = $after->reserveAttemptExhausted();
    } elseif ($mode === 'throttle') {
        $_SERVER['REMOTE_ADDR'] = '203.0.113.9';
        $out['ready'] = NaabStore::init();
        $throttle = new NaabThrottle('storage-test-seed', 5, 300);
        $out['exhausted'] = [];
        for ($i = 1; $i <= 7; $i++) {
            // Simulate a parallel burst: reserve with no lock pre-check in
            // between, exactly what a concurrent batch of login requests does.
            $throttle->reserveAttempt();
            $out['exhausted'][$i] = $throttle->reserveAttemptExhausted();
        }
        $recheck = new NaabThrottle('storage-test-seed', 5, 300);
        $out['locked_after'] = $recheck->remainingLockSeconds() > 0;
        $throttle->clear();
        $afterClear = new NaabThrottle('storage-test-seed', 5, 300);
        $afterClear->reserveAttempt();
        $out['exhausted_after_clear'] = $afterClear->reserveAttemptExhausted();
    } elseif ($mode === 'throttle_success') {
        $_SESSION = [];
        $_SERVER['REMOTE_ADDR'] = '203.0.113.41';
        $out['ready'] = NaabStore::init();
        $t = new NaabThrottle('success-seed', 5, 300);
        for ($i = 0; $i < 50; $i++) {
            $t->reserveAttempt();
            $t->clear();
        }
        $out['remaining'] = $t->remainingLockSeconds();
        $maxFails = 0;
        foreach (glob(NaabStore::dir() . DIRECTORY_SEPARATOR . '.throttle-*.json') as $f) {
            $b = json_decode(file_get_contents($f), true);
            $maxFails = max($maxFails, isset($b['fails']) ? (int) $b['fails'] : 0);
        }
        $out['max_fails'] = $maxFails;
    } elseif ($mode === 'throttle_burst_global') {
        $_SESSION = [];
        $_SERVER['REMOTE_ADDR'] = '203.0.113.42';
        $out['ready'] = NaabStore::init();
        $t = new NaabThrottle('burst-global-seed', 5, 300);
        for ($i = 0; $i < 12; $i++) {
            $t->reserveAttempt();
        }
        $maxFails = 0;
        foreach (glob(NaabStore::dir() . DIRECTORY_SEPARATOR . '.throttle-*.json') as $f) {
            $b = json_decode(file_get_contents($f), true);
            $maxFails = max($maxFails, isset($b['fails']) ? (int) $b['fails'] : 0);
        }
        $out['max_fails'] = $maxFails;
    } elseif ($mode === 'throttle_distributed') {
        $out['ready'] = NaabStore::init();
        for ($i = 0; $i < 40; $i++) {
            $_SESSION = [];
            $_SERVER['REMOTE_ADDR'] = '198.51.100.' . $i;
            $t = new NaabThrottle('distributed-seed', 5, 300);
            $t->reserveAttempt();
        }
        $_SESSION = [];
        $_SERVER['REMOTE_ADDR'] = '198.51.100.200';
        $fresh = new NaabThrottle('distributed-seed', 5, 300);
        $out['fresh_remaining'] = $fresh->remainingLockSeconds();
    } elseif ($mode === 'throttle_until_clamp') {
        $_SESSION = [];
        $_SERVER['REMOTE_ADDR'] = '203.0.113.43';
        $out['ready'] = NaabStore::init();
        $t = new NaabThrottle('clamp-seed', 5, 300);
        for ($i = 0; $i < 5; $i++) {
            $t->reserveAttempt();
        }
        $farFuture = time() + 31536000;
        foreach (glob(NaabStore::dir() . DIRECTORY_SEPARATOR . '.throttle-*.json') as $f) {
            $b = json_decode(file_get_contents($f), true);
            $b['until'] = $farFuture;
            file_put_contents($f, json_encode($b));
        }
        $first = $t->remainingLockSeconds();
        $maxUntil = 0;
        foreach (glob(NaabStore::dir() . DIRECTORY_SEPARATOR . '.throttle-*.json') as $f) {
            $b = json_decode(file_get_contents($f), true);
            $maxUntil = max($maxUntil, isset($b['until']) ? (int) $b['until'] : 0);
        }
        $out['first_remaining'] = $first;
        $out['second_remaining'] = $t->remainingLockSeconds();
        $out['max_until_ahead'] = $maxUntil - time();
    } elseif ($mode === 'session_preactive') {
        $GLOBALS['NAAB_CONFIG'] = naab_config_load($GLOBALS['NAAB_SYSCHECK_CONFIG']);
        session_name('HOSTSESS');
        session_set_cookie_params(['lifetime' => 31536000, 'path' => '/', 'domain' => '.example.com',
            'secure' => false, 'httponly' => false, 'samesite' => 'None']);
        ini_set('session.use_trans_sid', '1');
        session_start();
        $_SESSION['host'] = 1;
        $out['ok'] = NaabSession::start($GLOBALS['NAAB_CONFIG']);
        $out['error'] = NaabSession::$error;
        $out['name'] = session_name();
        $out['params'] = session_get_cookie_params();
        $out['trans_sid'] = ini_get('session.use_trans_sid');
        $out['only_cookies'] = ini_get('session.use_only_cookies');
        $out['strict_mode'] = ini_get('session.use_strict_mode');
    } elseif ($mode === 'session_fresh_ini') {
        ini_set('session.cookie_domain', '.example.com');
        ini_set('session.cookie_lifetime', '31536000');
        ini_set('session.cookie_path', '/elsewhere/');
        $out['ok'] = NaabSession::start($GLOBALS['NAAB_CONFIG']);
        $out['error'] = NaabSession::$error;
        $out['name'] = session_name();
        $out['params'] = session_get_cookie_params();
    } else {
        $out['error'] = 'unknown_mode';
    }
} catch (Throwable $e) {
    $out['exception'] = get_class($e) . ': ' . $e->getMessage();
}
echo json_encode($out) . "\n";
PHP;

$driverPath = $driverDir . DIRECTORY_SEPARATOR . 'driver.php';
if (file_put_contents($driverPath, $driverCode) === false) {
    echo "Cannot write driver\n";
    exit(1);
}

function naab_test_run_driver($mode, $pinDir, $builtFile, $driverPath, $password = '')
{
    $args = [
        PHP_BINARY,
        $driverPath,
        $mode,
        $pinDir,
        $password,
        $builtFile,
    ];
    $cmd = implode(' ', array_map('escapeshellarg', $args));
    $output = [];
    $code = 0;
    exec($cmd . ' 2>&1', $output, $code);
    $lastLine = '';
    foreach ($output as $line) {
        if (trim($line) !== '') {
            $lastLine = trim($line);
        }
    }
    $decoded = json_decode($lastLine, true);
    return is_array($decoded) ? $decoded : ['decode_failed' => true, 'raw' => $lastLine, 'exit' => $code];
}

/* 1. Nonexistent pinned directory is created and selected. */
$pin = $tmpRoot . DIRECTORY_SEPARATOR . 'cases' . DIRECTORY_SEPARATOR . 'deep' . DIRECTORY_SEPARATOR . 'pinned';
$result = naab_test_run_driver('probe', $pin, $builtFile, $driverPath);
t_same('pinned nonexistent directory is created and ready', true, isset($result['ready']) ? $result['ready'] : null);
t_true('pinned storage dir lives under the pin', isset($result['dir']) && is_string($result['dir']) && strpos($result['dir'], '.naab-syscheck') !== false, isset($result['dir']) ? (string) $result['dir'] : 'no dir');
t_true('pinned directory exists on disk', is_dir($pin));

/* 2. Setup + verify round-trip across processes (same pin). */
$password = 'Storage-Test-Passphrase-1';
$initResult = naab_test_run_driver('init', $pin, $builtFile, $driverPath, $password);
t_true('initialize() succeeds on pinned storage', !empty($initResult['initialized']), json_encode($initResult));
$verifyOk = naab_test_run_driver('verify', $pin, $builtFile, $driverPath, $password);
t_true('second process sees the initialized installation', !empty($verifyOk['initialized']) && !empty($verifyOk['hash_ok']), json_encode($verifyOk));
$verifyBad = naab_test_run_driver('verify', $pin, $builtFile, $driverPath, 'wrong-password-value');
t_same('wrong password does not verify', false, isset($verifyBad['hash_ok']) ? $verifyBad['hash_ok'] : null);

/* 3. A symlinked .naab-syscheck inside the pin is never followed: the
      anti-squatting alternate layout is used instead and the link target
      stays untouched (POSIX only; creating directory symlinks needs
      privilege on Windows). */
if (DIRECTORY_SEPARATOR !== '\\') {
    $pinLink = $tmpRoot . DIRECTORY_SEPARATOR . 'cases' . DIRECTORY_SEPARATOR . 'linkpin';
    $linkTarget = $tmpRoot . DIRECTORY_SEPARATOR . 'cases' . DIRECTORY_SEPARATOR . 'linktarget';
    @mkdir($pinLink, 0700, true);
    @mkdir($linkTarget, 0700, true);
    if (@symlink($linkTarget, $pinLink . DIRECTORY_SEPARATOR . '.naab-syscheck')) {
        $linkResult = naab_test_run_driver('probe', $pinLink, $builtFile, $driverPath);
        t_same('symlinked storage container falls back to alternate layout', true, isset($linkResult['ready']) ? $linkResult['ready'] : null);
        t_true('alternate layout is key-suffixed', isset($linkResult['dir']) && is_string($linkResult['dir']) && strpos($linkResult['dir'], '.naab-syscheck-') !== false, isset($linkResult['dir']) ? (string) $linkResult['dir'] : 'no dir');
        $targetEntries = @scandir($linkTarget);
        t_same('symlink target is left untouched', 2, is_array($targetEntries) ? count($targetEntries) : -1);

        /* 3b. Setup must not resurrect when the squat disappears: initialize
               in the alternate layout, remove the symlink, and the now-empty
               primary layout must fail closed instead of offering setup. */
        $altInit = naab_test_run_driver('init', $pinLink, $builtFile, $driverPath, $password);
        t_true('initialize() succeeds in alternate layout', !empty($altInit['initialized']), json_encode($altInit));
        @unlink($pinLink . DIRECTORY_SEPARATOR . '.naab-syscheck');
        $resurrect = naab_test_run_driver('probe', $pinLink, $builtFile, $driverPath);
        t_same('empty primary layout does not resurrect setup', false, isset($resurrect['ready']) ? $resurrect['ready'] : null);
        t_same('layout switch fails closed as backend_changed', 'backend_changed', isset($resurrect['error']) ? $resurrect['error'] : null);
    } else {
        echo "SKIP: symlink creation unavailable on this host\n";
    }
} else {
    echo "SKIP: symlink scenario is POSIX-only (Windows directory symlinks need privilege)\n";
}

/* 4. A pinned directory inside the (CLI-proxy) document root is rejected. */
$pinInside = $driverDir . DIRECTORY_SEPARATOR . 'inside-docroot';
$insideResult = naab_test_run_driver('probe', $pinInside, $builtFile, $driverPath);
t_same('pinned directory inside the web root is rejected', false, isset($insideResult['ready']) ? $insideResult['ready'] : null);

/* 5. Throttle reservation gate bounds a parallel guessing burst. */
$pinThrottle = $tmpRoot . DIRECTORY_SEPARATOR . 'cases' . DIRECTORY_SEPARATOR . 'throttle';
$throttleResult = naab_test_run_driver('throttle', $pinThrottle, $builtFile, $driverPath);
$exhausted = isset($throttleResult['exhausted']) && is_array($throttleResult['exhausted']) ? $throttleResult['exhausted'] : [];
t_same('attempts 1-5 (budget) are not exhausted', [false, false, false, false, false], [$exhausted[1] ?? null, $exhausted[2] ?? null, $exhausted[3] ?? null, $exhausted[4] ?? null, $exhausted[5] ?? null]);
t_same('attempt 6 in a parallel burst is exhausted', true, isset($exhausted[6]) ? $exhausted[6] : null);
t_same('attempt 7 in a parallel burst is exhausted', true, isset($exhausted[7]) ? $exhausted[7] : null);
t_same('bucket reports locked after the burst', true, isset($throttleResult['locked_after']) ? $throttleResult['locked_after'] : null);
t_same('clear() re-arms the budget', false, isset($throttleResult['exhausted_after_clear']) ? $throttleResult['exhausted_after_clear'] : null);

/* 6. After a lockout expires, the first new attempt is verified again
      (one free try per window); only burst attempts counted while the
      bucket is locked are exhausted. */
$pinExpiry = $tmpRoot . DIRECTORY_SEPARATOR . 'cases' . DIRECTORY_SEPARATOR . 'throttle-expiry';
$expiryResult = naab_test_run_driver('throttle_expiry', $pinExpiry, $builtFile, $driverPath);
t_same('expiry scenario: first attempt not exhausted', false, isset($expiryResult['first']) ? $expiryResult['first'] : null);
t_same('expiry scenario: threshold attempt not exhausted', false, isset($expiryResult['threshold']) ? $expiryResult['threshold'] : null);
t_same('first attempt after lockout expiry is verified', false, isset($expiryResult['post_expiry']) ? $expiryResult['post_expiry'] : null);
t_same('burst attempt while re-locked is exhausted', true, isset($expiryResult['burst_after']) ? $expiryResult['burst_after'] : null);

/* 7. Session throttle state is bound to its seed+IP identity: failures
      from IP A must not lock or poison IP B in the same browser session. */
$pinIdentity = $tmpRoot . DIRECTORY_SEPARATOR . 'cases' . DIRECTORY_SEPARATOR . 'throttle-identity';
$identityResult = naab_test_run_driver('throttle_identity', $pinIdentity, $builtFile, $driverPath);
t_same('identity scenario: IP A locks itself', true, isset($identityResult['a_locked']) ? $identityResult['a_locked'] : null);
t_same('IP B is not locked by A session counters', 0, isset($identityResult['b_remaining']) ? $identityResult['b_remaining'] : null);
t_same('IP B first attempt is not exhausted', false, isset($identityResult['b_first_exhausted']) ? $identityResult['b_first_exhausted'] : null);

/* 8. Prune never unlocks a still-locked bucket early, and deletes expired
      zero buckets instead of resetting them forever. */
$pinPrune = $tmpRoot . DIRECTORY_SEPARATOR . 'cases' . DIRECTORY_SEPARATOR . 'throttle-prune';
$pruneResult = naab_test_run_driver('throttle_prune', $pinPrune, $builtFile, $driverPath);
t_true('prune keeps escalated lockouts intact', isset($pruneResult['still_escalated']) && $pruneResult['still_escalated'] >= 1, json_encode($pruneResult));
t_same('prune does not zero a still-locked bucket', 0, isset($pruneResult['zeroed_count']) ? $pruneResult['zeroed_count'] : null);
t_same('prune deletes an expired zero bucket', true, isset($pruneResult['candidate_deleted']) ? $pruneResult['candidate_deleted'] : null);

/* 9. Squatted primary container in a shared base falls back to the
      key-suffixed sibling container instead of failing closed. */
$pinSquat = $tmpRoot . DIRECTORY_SEPARATOR . 'cases' . DIRECTORY_SEPARATOR . 'squatted';
@mkdir($pinSquat, 0700, true);
file_put_contents($pinSquat . DIRECTORY_SEPARATOR . '.naab-syscheck', 'squatted by another local user');
$squatResult = naab_test_run_driver('probe', $pinSquat, $builtFile, $driverPath);
t_same('squatted primary container falls back to alternate layout', true, isset($squatResult['ready']) ? $squatResult['ready'] : null);
t_true('alternate layout dir is key-suffixed', isset($squatResult['dir']) && strpos((string) $squatResult['dir'], '.naab-syscheck-') !== false, isset($squatResult['dir']) ? (string) $squatResult['dir'] : 'no dir');

/* 10. Defined-but-invalid pins (empty / relative) fail closed. */
$emptyPinResult = naab_test_run_driver('probe', '', $builtFile, $driverPath);
t_same('empty pinned directory fails closed', false, isset($emptyPinResult['ready']) ? $emptyPinResult['ready'] : null);
t_same('empty pin error is pinned_invalid', 'pinned_invalid', isset($emptyPinResult['error']) ? $emptyPinResult['error'] : null);
$relativePinResult = naab_test_run_driver('probe', 'relative/pinned/path', $builtFile, $driverPath);
t_same('relative pinned directory fails closed', false, isset($relativePinResult['ready']) ? $relativePinResult['ready'] : null);
t_same('relative pin error is pinned_invalid', 'pinned_invalid', isset($relativePinResult['error']) ? $relativePinResult['error'] : null);

/* 11. Parallel first-run setup race: exactly one initializer wins and the
      resulting state is valid (serialized by the setup lock). */
$pinRace = $tmpRoot . DIRECTORY_SEPARATOR . 'cases' . DIRECTORY_SEPARATOR . 'race';
$raceProcs = [];
$raceOuts = [];
for ($i = 1; $i <= 4; $i++) {
    $outFile = $tmpRoot . DIRECTORY_SEPARATOR . 'race-' . $i . '.json';
    $cmd = implode(' ', array_map('escapeshellarg', [PHP_BINARY, $driverPath, 'init', $pinRace, 'Race-Passphrase-2026', $builtFile]))
        . ' > ' . escapeshellarg($outFile) . ' 2>&1';
    $pipes = [];
    $proc = proc_open($cmd, [], $pipes);
    if (is_resource($proc)) {
        $raceProcs[] = $proc;
        $raceOuts[] = $outFile;
    }
}
foreach ($raceProcs as $proc) {
    proc_close($proc);
}
$raceWinners = 0;
foreach ($raceOuts as $outFile) {
    $decoded = json_decode((string) @file_get_contents($outFile), true);
    if (is_array($decoded) && !empty($decoded['initialized'])) {
        $raceWinners++;
    }
}
t_same('parallel setup race produced exactly one winner', 1, $raceWinners);
$raceVerify = naab_test_run_driver('verify', $pinRace, $builtFile, $driverPath, 'Race-Passphrase-2026');
t_true('race winner state verifies afterwards', !empty($raceVerify['initialized']) && !empty($raceVerify['hash_ok']), json_encode($raceVerify));

/* 12. Throttle global bucket: successes refund their reservation, refused
       burst attempts do not count, distributed failures still trip. */
$pinSuccess = $tmpRoot . DIRECTORY_SEPARATOR . 'cases' . DIRECTORY_SEPARATOR . 'throttle-success';
$successResult = naab_test_run_driver('throttle_success', $pinSuccess, $builtFile, $driverPath);
t_same('50 reserve+clear cycles never lock', 0, isset($successResult['remaining']) ? $successResult['remaining'] : null);
t_same('50 successes leave no bucket fails', 0, isset($successResult['max_fails']) ? $successResult['max_fails'] : null);
$pinBurstGlobal = $tmpRoot . DIRECTORY_SEPARATOR . 'cases' . DIRECTORY_SEPARATOR . 'throttle-burst-global';
$burstGlobalResult = naab_test_run_driver('throttle_burst_global', $pinBurstGlobal, $builtFile, $driverPath);
t_true('12-reserve burst leaves global fails at most 5',
    isset($burstGlobalResult['max_fails']) && $burstGlobalResult['max_fails'] <= 5, json_encode($burstGlobalResult));
$pinDistributed = $tmpRoot . DIRECTORY_SEPARATOR . 'cases' . DIRECTORY_SEPARATOR . 'throttle-distributed';
$distributedResult = naab_test_run_driver('throttle_distributed', $pinDistributed, $builtFile, $driverPath);
t_true('40 distributed failures trip the global lock',
    isset($distributedResult['fresh_remaining']) && $distributedResult['fresh_remaining'] > 0, json_encode($distributedResult));
$pinClamp = $tmpRoot . DIRECTORY_SEPARATOR . 'cases' . DIRECTORY_SEPARATOR . 'throttle-clamp';
$clampResult = naab_test_run_driver('throttle_until_clamp', $pinClamp, $builtFile, $driverPath);
t_true('far-future until is clamped to at most 24h',
    isset($clampResult['first_remaining']) && $clampResult['first_remaining'] <= 86400, json_encode($clampResult));
t_true('clamped until is written back under lock',
    isset($clampResult['max_until_ahead']) && $clampResult['max_until_ahead'] <= 86400, json_encode($clampResult));
t_true('clamp does not re-extend on repeated reads',
    isset($clampResult['second_remaining'], $clampResult['first_remaining'])
    && $clampResult['second_remaining'] <= $clampResult['first_remaining'], json_encode($clampResult));

/* 13. Session profile: insecure pre-active host session is restarted
       hardened; hostile ini cookie defaults do not leak into a fresh start. */
$pinSession = $tmpRoot . DIRECTORY_SEPARATOR . 'cases' . DIRECTORY_SEPARATOR . 'session';
@mkdir($pinSession, 0700, true);
$preactive = naab_test_run_driver('session_preactive', $pinSession, $builtFile, $driverPath);
t_same('pre-active insecure session is replaced', true, isset($preactive['ok']) ? $preactive['ok'] : null);
t_true('session name is the hardened NAAB name',
    isset($preactive['name']) && strpos((string) $preactive['name'], 'NAAB') === 0, json_encode($preactive));
t_same('cookie domain is empty after restart', '',
    isset($preactive['params']['domain']) ? $preactive['params']['domain'] : null);
t_same('cookie lifetime is 0 after restart', 0,
    isset($preactive['params']['lifetime']) ? $preactive['params']['lifetime'] : null);
t_same('use_trans_sid is off after restart', '0', isset($preactive['trans_sid']) ? $preactive['trans_sid'] : null);
t_same('use_only_cookies is on after restart', '1', isset($preactive['only_cookies']) ? $preactive['only_cookies'] : null);
t_same('use_strict_mode is on after restart', '1', isset($preactive['strict_mode']) ? $preactive['strict_mode'] : null);
$freshIni = naab_test_run_driver('session_fresh_ini', $pinSession, $builtFile, $driverPath);
t_same('fresh start ignores hostile ini cookie defaults', true, isset($freshIni['ok']) ? $freshIni['ok'] : null);
t_same('fresh cookie domain is empty', '',
    isset($freshIni['params']['domain']) ? $freshIni['params']['domain'] : null);
t_same('fresh cookie lifetime is 0', 0,
    isset($freshIni['params']['lifetime']) ? $freshIni['params']['lifetime'] : null);

/* 14. Setup must not resurrect when own storage is permission-inaccessible
       (container/key-dir chmod 000): fail closed, never ready+uninitialized.
       As root chmod does not restrict, so run the probe as nobody via
       setpriv when available; otherwise skip with a note. */
if (DIRECTORY_SEPARATOR !== '\\') {
    $euid = function_exists('posix_geteuid') ? posix_geteuid() : null;
    $canDrop = $euid === 0 && trim((string) @shell_exec('command -v setpriv 2>/dev/null')) !== '';
    if ($euid !== 0 || $canDrop) {
        $pinInacc = $tmpRoot . DIRECTORY_SEPARATOR . 'cases' . DIRECTORY_SEPARATOR . 'inaccessible';
        $builtCopy = $driverDir . DIRECTORY_SEPARATOR . 'built-copy.php';
        copy($builtFile, $builtCopy);
        @chmod($builtCopy, 0644);
        $inaccInit = naab_test_run_driver('init', $pinInacc, $builtCopy, $driverPath, $password);
        t_true('inaccessible scenario initializes first', !empty($inaccInit['initialized']), json_encode($inaccInit));
        $keyDir = isset($inaccInit['dir']) ? (string) $inaccInit['dir'] : '';
        $container = dirname($keyDir);
        $runInacc = function () use ($canDrop, $driverPath, $pinInacc, $builtCopy) {
            if (!$canDrop) {
                return naab_test_run_driver('probe', $pinInacc, $builtCopy, $driverPath);
            }
            $args = ['setpriv', '--reuid=65534', '--regid=65534', '--clear-groups',
                PHP_BINARY, $driverPath, 'probe', $pinInacc, '', $builtCopy];
            $cmd = implode(' ', array_map('escapeshellarg', $args));
            $output = [];
            $code = 0;
            exec($cmd . ' 2>&1', $output, $code);
            $decoded = json_decode(trim((string) end($output)), true);
            return is_array($decoded) ? $decoded : ['decode_failed' => true, 'raw' => implode("\n", $output)];
        };
        if ($canDrop) {
            // nobody must traverse to the driver/built copy and own the store.
            @chmod($tmpRoot, 0755);
            @chmod($driverDir, 0755);
            @chmod($tmpRoot . DIRECTORY_SEPARATOR . 'cases', 0755);
            @chmod($pinInacc, 0755);
            @chmod($driverPath, 0644);
            $chownTree = function ($path) use (&$chownTree) {
                @chown($path, 65534);
                @chgrp($path, 65534);
                if (is_dir($path)) {
                    foreach ((array) @scandir($path) as $entry) {
                        if ($entry !== '.' && $entry !== '..') {
                            $chownTree($path . DIRECTORY_SEPARATOR . $entry);
                        }
                    }
                }
            };
            $chownTree($container);
        }
        @chmod($container, 0000);
        $inaccResult = $runInacc();
        @chmod($container, 0700);
        t_same('own container chmod 000 does not resurrect setup', false,
            isset($inaccResult['ready']) ? $inaccResult['ready'] : null);
        t_true('own container chmod 000 fails closed with an error',
            isset($inaccResult['error']) && in_array($inaccResult['error'], ['not_writable', 'backend_changed'], true),
            json_encode($inaccResult));
        @chmod($container, 0500);
        $inacc0500 = $runInacc();
        @chmod($container, 0700);
        t_same('own container chmod 0500 with state does not resurrect setup', false,
            isset($inacc0500['ready']) ? $inacc0500['ready'] : null);
        @chmod($keyDir, 0000);
        $inaccKey = $runInacc();
        @chmod($keyDir, 0700);
        t_same('own key-dir chmod 000 does not resurrect setup', false,
            isset($inaccKey['ready']) ? $inaccKey['ready'] : null);
    } else {
        echo "SKIP: chmod-inaccessible storage scenario needs non-root or setpriv (running as root)\n";
    }
} else {
    echo "SKIP: chmod-inaccessible storage scenario is POSIX-only\n";
}


$cleanup();

echo "\nRESULT: $pass passed, $fail failed\n";
if ($fail > 0) {
    echo "Failures:\n";
    foreach ($failures as $failure) {
        echo ' - ' . $failure . "\n";
    }
    exit(1);
}
exit(0);
