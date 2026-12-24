<?php
/**
 * Build script for NaaB SysCheck.
 *
 * Concatenates src/*.php (pure PHP bodies, no opening tags) into the single
 * distributable naab-syscheck.php in an explicit, fixed order. No credentials
 * are ever embedded. The output is written to a temporary file, syntax-checked,
 * and renamed into place only after a complete write is verified.
 *
 * Line endings are normalized to LF so the artifact is byte-identical
 * regardless of how the sources were checked out or copied.
 *
 * Usage:
 *   php build.php
 */

$root = __DIR__;
$stderr = defined('STDERR') ? STDERR : fopen('php://stderr', 'w');

// Explicit manifest: alphabetical glob order is an accident waiting to
// happen (e.g. "06b_css.php" vs "06_report_php.php" ordering by byte value,
// or a future part landing after the bootstrap call in 08_js.php). A new
// source part must be added here deliberately, in the intended position.
$expectedParts = [
    '00_header.php',
    '01_config.php',
    '02_core.php',
    '02_storage.php',
    '03_collectors_system.php',
    '03_i18n.php',
    '03_lifecycle.php',
    '04_collectors_php.php',
    '05_report_core.php',
    '06_report_php.php',
    '06b_css.php',
    '07_render.php',
    '08_js.php',
];

$foundPaths = glob($root . '/src/*.php');
if ($foundPaths === false || $foundPaths === []) {
    fwrite($stderr, "No source parts found.\n");
    exit(1);
}
$found = [];
foreach ($foundPaths as $foundPath) {
    $found[] = basename($foundPath);
}
sort($found, SORT_STRING);
$expectedSorted = $expectedParts;
sort($expectedSorted, SORT_STRING);
if ($found !== $expectedSorted) {
    fwrite($stderr, "Source parts do not match the build manifest.\n");
    fwrite($stderr, "  expected: " . implode(', ', $expectedParts) . "\n");
    fwrite($stderr, "  found:    " . implode(', ', $found) . "\n");
    fwrite($stderr, "Update \$expectedParts in build.php deliberately (order matters).\n");
    exit(1);
}

$body = '';
foreach ($expectedParts as $partName) {
    $part = $root . '/src/' . $partName;
    $chunk = file_get_contents($part);
    if ($chunk === false) {
        fwrite($stderr, "Cannot read {$part}\n");
        exit(1);
    }
    $stripped = preg_replace('/^\s*<\?php\s*/', '', $chunk, 1);
    if ($stripped === null) {
        fwrite($stderr, "Cannot process {$part}\n");
        exit(1);
    }
    // Deterministic bytes: CRLF (and lone CR) become LF before assembly.
    $stripped = str_replace("\r\n", "\n", $stripped);
    $stripped = str_replace("\r", "\n", $stripped);
    $chunk = rtrim($stripped);
    if ($chunk === '') {
        fwrite($stderr, "Source part {$part} is empty after processing\n");
        exit(1);
    }
    if (function_exists('token_get_all')) {
        // Reject a real closing tag at token level; the same byte sequence
        // inside a string literal is data, not a tag, and must be allowed.
        $tokens = token_get_all("<?php\n" . $chunk);
        if (is_array($tokens)) {
            foreach ($tokens as $token) {
                if (is_array($token) && $token[0] === T_CLOSE_TAG) {
                    fwrite($stderr, "Source part {$part} contains a closing PHP tag\n");
                    exit(1);
                }
            }
        }
    }
    $body .= $chunk . "\n\n";
}

$output = "<?php\n" . $body;

if (function_exists('token_get_all')) {
    try {
        token_get_all($output, TOKEN_PARSE);
    } catch (Throwable $e) {
        fwrite($stderr, "Built output does not parse: " . $e->getMessage() . "\n");
        exit(1);
    }
}

$target = $root . '/naab-syscheck.php';
// Exclusive create ('xb') with a unique suffix: a pre-planted symlink at a
// predictable temp path must never be followed into an arbitrary file.
$tmp = null;
$fp = false;
for ($attempt = 0; $attempt < 20 && $fp === false; $attempt++) {
    $suffix = getmypid() . '-' . $attempt . '-'
        . (function_exists('random_bytes') ? bin2hex(random_bytes(6)) : uniqid('', true));
    $candidate = $target . '.tmp-' . $suffix;
    $fp = @fopen($candidate, 'xb');
    if ($fp !== false) {
        $tmp = $candidate;
    }
}
if ($fp === false || $tmp === null) {
    fwrite($stderr, "Cannot write {$target}\n");
    exit(1);
}
$written = @fwrite($fp, $output);
if (function_exists('fflush')) {
    @fflush($fp);
}
if ($written === strlen($output) && function_exists('fsync')) {
    // Durability: flush the temp file before the rename so an installation
    // never renames a partially-flushed artifact. (fsync needs PHP 8.1.)
    @fsync($fp);
}
$closed = @fclose($fp);
if ($written !== strlen($output) || $closed === false) {
    @unlink($tmp);
    fwrite($stderr, "Cannot write {$target} (" . ($written === false ? 0 : $written) . " of " . strlen($output) . " bytes)\n");
    exit(1);
}
// Preserve an existing artifact's POSIX mode (e.g. a deliberately
// restricted 0600 install) instead of resetting it to the umask default.
if (PHP_OS_FAMILY !== 'Windows' && file_exists($target)) {
    $existingMode = @fileperms($target);
    if ($existingMode !== false) {
        @chmod($tmp, $existingMode & 0777);
    }
}
if (!@rename($tmp, $target)) {
    @unlink($tmp);
    fwrite($stderr, "Cannot install {$target}\n");
    exit(1);
}
echo "Built naab-syscheck.php (" . strlen($output) . " bytes)\n";
