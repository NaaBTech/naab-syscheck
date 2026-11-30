<?php
/**
 * Development build script for NaaB SysCheck.
 *
 * Concatenates src/*.php (pure PHP bodies, no opening tags) into the single
 * distributable naab-syscheck.php and, with --dev, an identical copy under
 * dev/ for local testing. No credentials are ever injected into either build.
 *
 * Usage:
 *   php build.php                 # build naab-syscheck.php
 *   php build.php --dev           # also build dev/naab-syscheck-dev.php
 *
 * Development only. Never upload this file.
 */

$root = __DIR__;
$parts = glob($root . '/src/*.php');
sort($parts, SORT_STRING);

if (!$parts) {
    fwrite(STDERR, "No source parts found.\n");
    exit(1);
}

$body = '';
foreach ($parts as $part) {
    $chunk = file_get_contents($part);
    if ($chunk === false) {
        fwrite(STDERR, "Cannot read {$part}\n");
        exit(1);
    }
    $chunk = preg_replace('/^\s*<\?php\s*/', '', $chunk, 1);
    $body .= rtrim($chunk) . "\n\n";
}

$output = "<?php\n" . $body;
if (file_put_contents($root . '/naab-syscheck.php', $output) === false) {
    fwrite(STDERR, "Cannot write naab-syscheck.php\n");
    exit(1);
}
echo "Built naab-syscheck.php (" . strlen($output) . " bytes)\n";

if (in_array('--dev', $argv, true)) {
    if (!is_dir($root . '/dev')) {
        mkdir($root . '/dev', 0775, true);
    }
    if (file_put_contents($root . '/dev/naab-syscheck-dev.php', $output) === false) {
        fwrite(STDERR, "Cannot write dev copy\n");
        exit(1);
    }
    echo "Built dev/naab-syscheck-dev.php (identical build; no embedded credentials)\n";
}
