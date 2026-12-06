/* ============================================================================
 *  CLIENT SCRIPT — no dependencies, no network access
 * ==========================================================================*/

function naab_auth_js()
{
    return <<<'JS'
(function () {
    'use strict';
    var doc = document;
    function all(selector) {
        return Array.prototype.slice.call(doc.querySelectorAll(selector));
    }
    all('[data-toggle-password]').forEach(function (button) {
        var input = doc.getElementById(button.getAttribute('data-toggle-password'));
        if (!input) { return; }
        button.addEventListener('click', function () {
            var show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            button.textContent = show
                ? (button.getAttribute('data-label-hide') || 'Hide')
                : (button.getAttribute('data-label-show') || 'Show');
            button.setAttribute('aria-pressed', show ? 'true' : 'false');
        });
    });
    function score(value) {
        if (!value) { return 0; }
        var points = 0;
        if (value.length >= 12) { points++; }
        if (value.length >= 16) { points++; }
        if (/[a-z]/.test(value) && /[A-Z]/.test(value)) { points++; }
        if (/[0-9]/.test(value) || /[^A-Za-z0-9]/.test(value)) { points++; }
        return Math.min(4, Math.max(1, points));
    }
    all('[data-strength-for]').forEach(function (meter) {
        var input = doc.getElementById(meter.getAttribute('data-strength-for'));
        if (!input) { return; }
        var text = meter.querySelector('.strength-text');
        var labels = [
            '',
            meter.getAttribute('data-label-weak') || 'Weak',
            meter.getAttribute('data-label-fair') || 'Fair',
            meter.getAttribute('data-label-good') || 'Good',
            meter.getAttribute('data-label-strong') || 'Strong'
        ];
        function update() {
            var value = input.value || '';
            var level = score(value);
            meter.className = 'strength' + (level ? ' score-' + level : '');
            if (text) { text.textContent = level ? labels[level] : ''; }
        }
        input.addEventListener('input', update);
        update();
    });
})();
JS;
}


function naab_js()
{
    return <<<'JS'
(function () {
    'use strict';
    var doc = document;
    function all(selector, root) {
        return Array.prototype.slice.call((root || doc).querySelectorAll(selector));
    }
    function lower(value) {
        return (value || '').toString().toLowerCase();
    }

    /* ---------------- clipboard ---------------- */
    function legacyCopy(text) {
        var area = doc.createElement('textarea');
        area.value = text;
        area.setAttribute('readonly', 'readonly');
        area.style.position = 'fixed';
        area.style.top = '-1000px';
        area.style.opacity = '0';
        doc.body.appendChild(area);
        area.select();
        var ok = false;
        try {
            ok = doc.execCommand('copy');
        } catch (e) {
            ok = false;
        }
        doc.body.removeChild(area);
        return ok;
    }
    function legacyPromise(text) {
        return new Promise(function (resolve, reject) {
            legacyCopy(text) ? resolve() : reject(new Error('copy_failed'));
        });
    }
    function withTimeout(promise, ms) {
        return new Promise(function (resolve, reject) {
            var timer = window.setTimeout(function () { reject(new Error('copy_timeout')); }, ms);
            promise.then(function (value) {
                window.clearTimeout(timer);
                resolve(value);
            }, function (error) {
                window.clearTimeout(timer);
                reject(error);
            });
        });
    }
    function copyText(text) {
        if (navigator.clipboard && window.isSecureContext) {
            // A background tab can leave the clipboard promise pending forever.
            return withTimeout(navigator.clipboard.writeText(text), 1500).catch(function () {
                return legacyPromise(text);
            });
        }
        return legacyPromise(text);
    }
    function flashIcon(button) {
        var prevTimer = Number(button.getAttribute('data-copy-timer') || 0);
        if (prevTimer) {
            window.clearTimeout(prevTimer);
        }
        var original = button.getAttribute('data-original-html');
        if (!original) {
            original = button.innerHTML;
            button.setAttribute('data-original-html', original);
        }
        button.classList.add('ok');
        button.innerHTML = '<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6L9 17l-5-5"/></svg>';
        var timer = window.setTimeout(function () {
            button.innerHTML = original;
            button.removeAttribute('data-original-html');
            button.removeAttribute('data-copy-timer');
            button.classList.remove('ok');
        }, 1400);
        button.setAttribute('data-copy-timer', String(timer));
    }

    doc.addEventListener('click', function (event) {
        var button = event.target.closest ? event.target.closest('.js-copy') : null;
        if (!button) {
            return;
        }
        var text = button.getAttribute('data-copy') || '';
        copyText(text).then(function () {
            flashIcon(button);
        }).catch(function () {
            button.title = button.getAttribute('data-fail') || 'copy failed';
        });
    });

    /* ---------------- full report copy ---------------- */
    function buildReportText() {
        var lines = [];
        lines.push(doc.title);
        var meta = doc.querySelector('.hero-meta');
        if (meta) {
            lines.push(meta.textContent.replace(/\s+/g, ' ').trim());
        }
        all('section.section').forEach(function (section) {
            if (section.hidden) {
                return;
            }
            var heading = section.querySelector('.sec-title') || section.querySelector('h2');
            lines.push('', '## ' + (heading ? heading.textContent.trim() : ''));
            all('.group', section).forEach(function (group) {
                if (group.hidden) {
                    return;
                }
                var groupHeading = group.querySelector('h3');
                lines.push('### ' + (groupHeading ? groupHeading.textContent.trim() : ''));
                all('tr.row', group).forEach(function (row) {
                    if (row.hidden) {
                        return;
                    }
                    var cells = all('th,td', row).map(function (cell) {
                        return cell.textContent.replace(/\s+/g, ' ').trim();
                    }).filter(function (value) {
                        return value !== '';
                    });
                    if (cells.length) {
                        lines.push('- ' + cells.join(' | '));
                    }
                });
            });
        });
        return lines.join('\n');
    }

    var reportButton = doc.getElementById('copy-report');
    if (reportButton) {
        reportButton.addEventListener('click', function () {
            var label = reportButton.querySelector('.lbl');
            var copied = reportButton.getAttribute('data-copied') || 'Copied';
            var prevTimer = Number(reportButton.getAttribute('data-copy-timer') || 0);
            if (prevTimer) {
                window.clearTimeout(prevTimer);
            }
            var original = reportButton.getAttribute('data-original-label');
            if (label && original === null) {
                original = label.textContent;
                reportButton.setAttribute('data-original-label', original);
            }
            function restore(text) {
                if (!label) { return; }
                label.textContent = text;
                var timer = window.setTimeout(function () {
                    label.textContent = original || '';
                    reportButton.removeAttribute('data-original-label');
                    reportButton.removeAttribute('data-copy-timer');
                }, 1600);
                reportButton.setAttribute('data-copy-timer', String(timer));
            }
            copyText(buildReportText()).then(function () {
                restore(copied);
            }).catch(function () {
                restore('!');
            });
        });
    }

    /* ---------------- collapsible sections & search / filter ---------------- */
    var search = doc.getElementById('diagnostic-search');
    var issues = doc.getElementById('issues-only');
    var counter = doc.getElementById('result-count');
    var noResults = doc.getElementById('no-results');
    var sectionsBtn = doc.getElementById('toggle-sections');
    var rows = all('tr.row');
    var groups = all('[data-group]');
    var sections = all('section.section');
    var preFilterOpen = null;

    function isSectionOpen(section) {
        return !section.classList.contains('is-collapsed');
    }

    function setSectionOpen(section, open) {
        section.classList.toggle('is-collapsed', !open);
        var btn = section.querySelector('.section-toggle');
        if (btn) {
            btn.setAttribute('aria-expanded', open ? 'true' : 'false');
        }
    }

    function syncSectionsButton() {
        if (!sectionsBtn || !sections.length) {
            return;
        }
        var allOpen = sections.every(isSectionOpen);
        var label = sectionsBtn.querySelector('span');
        if (label) {
            label.textContent = allOpen
                ? (sectionsBtn.getAttribute('data-label-collapse') || 'Collapse all sections')
                : (sectionsBtn.getAttribute('data-label-expand') || 'Expand all sections');
        }
    }

    sections.forEach(function (section) {
        var toggle = section.querySelector('.section-toggle');
        if (toggle) {
            toggle.addEventListener('click', function () {
                setSectionOpen(section, !isSectionOpen(section));
                syncSectionsButton();
            });
        }
    });

    if (sectionsBtn) {
        sectionsBtn.addEventListener('click', function () {
            var targetOpen = !sections.every(isSectionOpen);
            sections.forEach(function (section) {
                setSectionOpen(section, targetOpen);
            });
            syncSectionsButton();
        });
        syncSectionsButton();
    }

    if (window.location.hash && window.location.hash.indexOf('#sec-') === 0) {
        var initialTarget = doc.getElementById(window.location.hash.slice(1));
        if (initialTarget) {
            setSectionOpen(initialTarget, true);
            syncSectionsButton();
        }
    }

    all('.nav a[href^="#sec-"]').forEach(function (link) {
        link.addEventListener('click', function () {
            var id = link.getAttribute('href').slice(1);
            var target = doc.getElementById(id);
            if (target) {
                setSectionOpen(target, true);
                syncSectionsButton();
            }
            all('.nav a.active').forEach(function (active) {
                active.classList.remove('active');
            });
            link.classList.add('active');
        });
    });

    function applyFilter() {
        var query = lower(search ? search.value.trim() : '');
        var onlyIssues = !!(issues && issues.checked);
        var filterActive = !!(query || onlyIssues);
        if (filterActive && preFilterOpen === null) {
            preFilterOpen = sections.map(isSectionOpen);
        }
        var visible = 0;
        rows.forEach(function (row) {
            var haystack = lower(row.getAttribute('data-search'));
            var status = row.getAttribute('data-status');
            var matchesQuery = !query || haystack.indexOf(query) !== -1;
            var matchesIssues = !onlyIssues || status === 'warning' || status === 'critical';
            var show = matchesQuery && matchesIssues;
            row.hidden = !show;
            if (show) {
                visible++;
            }
        });
        var anyVisible = false;
        groups.forEach(function (group) {
            var hasRow = group.querySelector('tr.row:not([hidden])');
            group.hidden = !hasRow;
            if (hasRow) {
                anyVisible = true;
            }
        });
        sections.forEach(function (section, index) {
            var hasRow = section.querySelector('tr.row:not([hidden])');
            section.hidden = !hasRow;
            if (filterActive && hasRow) {
                anyVisible = true;
                setSectionOpen(section, true);
            } else if (!filterActive && preFilterOpen !== null && index < preFilterOpen.length) {
                setSectionOpen(section, preFilterOpen[index]);
            }
        });
        if (!filterActive) {
            preFilterOpen = null;
        }
        syncSectionsButton();
        if (counter) {
            counter.textContent = filterActive ? String(visible) : '';
        }
        if (noResults) {
            noResults.hidden = anyVisible || !filterActive;
        }
    }
    var filterTimer = null;
    function scheduleFilter() {
        window.clearTimeout(filterTimer);
        filterTimer = window.setTimeout(applyFilter, 110);
    }
    if (search) {
        search.addEventListener('input', scheduleFilter);
        search.addEventListener('search', scheduleFilter);
    }
    if (issues) {
        issues.addEventListener('change', applyFilter);
    }

    /* ---------------- expand / collapse ---------------- */
    var expandButton = doc.getElementById('expand-all');
    var expanded = false;
    if (expandButton) {
        expandButton.addEventListener('click', function () {
            expanded = !expanded;
            all('details.det').forEach(function (detail) {
                detail.open = expanded;
            });
            var label = expandButton.querySelector('span');
            if (label) {
                label.textContent = expanded
                    ? (expandButton.getAttribute('data-label-collapse') || 'Collapse all')
                    : (expandButton.getAttribute('data-label-expand') || 'Expand all');
            }
        });
    }

    /* ---------------- navigation highlight ---------------- */
    if ('IntersectionObserver' in window && sections.length) {
        var links = {};
        all('.nav a').forEach(function (link) {
            var id = link.getAttribute('href');
            if (id && id.charAt(0) === '#') {
                links[id.slice(1)] = link;
            }
        });
        var observer = new IntersectionObserver(function (entries) {
            entries.forEach(function (entry) {
                if (!entry.isIntersecting) {
                    return;
                }
                all('.nav a.active').forEach(function (active) {
                    active.classList.remove('active');
                });
                var link = links[entry.target.id];
                if (link) {
                    link.classList.add('active');
                }
            });
        }, { rootMargin: '-45% 0px -50% 0px', threshold: 0 });
        sections.forEach(function (section) { observer.observe(section); });
    }

    /* ---------------- confirmations ---------------- */
    all('form[data-confirm]').forEach(function (form) {
        form.addEventListener('submit', function (event) {
            if (!window.confirm(form.getAttribute('data-confirm'))) {
                event.preventDefault();
            }
        });
    });

    /* ---------------- print helper ---------------- */
    window.addEventListener('beforeprint', function () {
        sections.forEach(function (section) { setSectionOpen(section, true); });
        all('details.det').forEach(function (detail) { detail.open = true; });
    });

    /* ---------------- keyboard shortcut ---------------- */
    doc.addEventListener('keydown', function (event) {
        if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey) {
            return;
        }
        var tag = (event.target && event.target.tagName ? event.target.tagName : '').toLowerCase();
        if (tag === 'input' || tag === 'textarea' || tag === 'select' || (event.target && event.target.isContentEditable)) {
            return;
        }
        if (search) {
            event.preventDefault();
            search.focus();
        }
    });
})();
JS;
}

/* ============================================================================
 *  BOOTSTRAP — routing, authentication gates and output
 * ==========================================================================*/

function naab_error_handler($errno, $errstr, $errfile, $errline)
{
    if (!(error_reporting() & $errno)) {
        return false;
    }
    $suppressed = E_NOTICE | E_USER_NOTICE | E_WARNING | E_USER_WARNING | E_DEPRECATED | E_USER_DEPRECATED;
    if ($errno & $suppressed) {
        error_log('NaaB SysCheck runtime: ' . $errstr);
        return true;
    }
    return false;
}

function naab_redirect($url)
{
    if (!headers_sent()) {
        header('Location: ' . $url, true, 303);
    }
    exit;
}

function naab_json_header($filename)
{
    header('Content-Type: application/json; charset=utf-8');
    header('Content-Disposition: attachment; filename="' . $filename . '"');
    header('X-Content-Type-Options: nosniff');
}

function naab_cli_entry()
{
    $args = isset($GLOBALS['argv']) && is_array($GLOBALS['argv']) ? $GLOBALS['argv'] : [];
    foreach ($args as $arg) {
        if ($arg === '--storage') {
            $diag = NaabStore::diagnostics();
            echo 'execution context: ' . $diag['context'] . ' (' . $diag['sapi'] . ')' . PHP_EOL;
            echo 'effective user: ' . $diag['effective_user'] . PHP_EOL;
            echo 'document root: ' . ($diag['document_root'] !== null ? $diag['document_root'] : 'unknown') . PHP_EOL;
            if (!$diag['available']) {
                echo 'storage backend: unavailable (' . (string) $diag['error'] . ')' . PHP_EOL;
                echo 'candidates:' . PHP_EOL;
                foreach ($diag['candidates'] as $candidate) {
                    echo '  ' . $candidate['path'] . '  [' . $candidate['kind'] . ', ' . $candidate['source'] . ']  ' . $candidate['result'] . PHP_EOL;
                }
                echo 'note: this is the ' . $diag['context'] . ' execution context only; a web server may run as a different user.' . PHP_EOL;
                exit(1);
            }
            echo 'storage backend: ' . $diag['kind'] . ($diag['kind'] === 'temporary' ? ' (may be cleared by the operating system)' : '') . PHP_EOL;
            echo 'storage source: ' . $diag['source'] . PHP_EOL;
            echo 'data directory: ' . $diag['dir'] . PHP_EOL;
            echo 'status: ' . (NaabStore::isInitialized() ? 'initialized' : 'not initialized') . PHP_EOL;
            echo 'outside web root: ' . ($diag['outside_root'] ? 'yes' : 'no') . PHP_EOL;
            echo 'directory mode: ' . (string) $diag['mode'] . PHP_EOL;
            echo 'candidates:' . PHP_EOL;
            foreach ($diag['candidates'] as $candidate) {
                echo '  ' . $candidate['path'] . '  [' . $candidate['kind'] . ', ' . $candidate['source'] . ']  ' . $candidate['result'] . PHP_EOL;
            }
            echo 'note: this is the ' . $diag['context'] . ' execution context only; a web server may run as a different user.' . PHP_EOL;
            exit(0);
        }
        if ($arg === '--report') {
            if (NaabStore::init()) {
                $GLOBALS['NAAB_CONFIG'] = naab_config_with_settings((array) $GLOBALS['NAAB_SYSCHECK_CONFIG'], NaabStore::settings());
            }
            $report = naab_build_report();
            $json = json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
            if ($json === false) {
                fwrite(STDERR, 'Error: failed to encode JSON report' . PHP_EOL);
                exit(1);
            }
            echo $json, PHP_EOL;
            exit(0);
        }
    }
    fwrite(STDERR, 'NaaB SysCheck ' . NAAB_SYSCHECK_VERSION . PHP_EOL);
    fwrite(STDERR, 'Upload this single file and open it in a browser to create your password.' . PHP_EOL);
    fwrite(STDERR, '  php naab-syscheck.php --report    Print a diagnostic JSON report (local CLI)' . PHP_EOL);
    fwrite(STDERR, '  php naab-syscheck.php --storage   Show the private data directory and status' . PHP_EOL);
    exit(1);
}

function naab_dispatch(array $config, $nonce)
{
    // Private storage is mandatory. The document root is never used, but a
    // verified private directory under the system temporary directory is an
    // acceptable last resort (see NaabStore::candidateBases()).
    if (!NaabStore::init()) {
        error_log('NaaB SysCheck storage unavailable: ' . NaabStore::error());
        http_response_code(500);
        echo naab_render_storage_error($nonce);
        return;
    }
    if (NaabStore::stateExists() && !NaabStore::isInitialized()) {
        error_log('NaaB SysCheck state rejected: ' . NaabStore::error());
        http_response_code(500);
        echo naab_render_storage_error($nonce);
        return;
    }

    // Persisted settings override file defaults. Load them before starting the
    // session so HTTPS detection can use the configured trusted proxies.
    $config = naab_config_with_settings((array) $GLOBALS['NAAB_SYSCHECK_CONFIG'], NaabStore::settings());
    $GLOBALS['NAAB_CONFIG'] = $config;

    if (!NaabSession::start($config)) {
        http_response_code(500);
        echo naab_render_error_page('ui.access_denied', 'ui.session_error', $nonce, 500);
        return;
    }

    $allowedIps = (array) $config['allowed_ips'];
    if ($allowedIps && !naab_ip_in_list(naab_client_ip(), $allowedIps)) {
        http_response_code(403);
        echo naab_render_error_page('ui.access_denied', 'ui.ip_denied', $nonce, 403);
        return;
    }

    $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string) $_SERVER['REQUEST_METHOD']) : 'GET';
    $action = naab_get('action');

    if (!NaabStore::isInitialized()) {
        if ($method === 'POST') {
            if (naab_post('action') === null || !naab_csrf_valid(naab_post('csrf'))) {
                http_response_code(403);
                echo naab_render_error_page('ui.access_denied', 'ui.csrf_error', $nonce, 403);
                return;
            }
            if (naab_post('action') === 'setup') {
                naab_handle_setup($nonce);
                return;
            }
            http_response_code(400);
            echo naab_render_error_page('ui.access_denied', 'setup.err_unavailable', $nonce, 400);
            return;
        }
        echo naab_render_setup(naab_csrf_token(), $nonce);
        return;
    }

    if ($method === 'POST') {
        $postAction = naab_post('action');
        if ($postAction === null) {
            http_response_code(400);
            echo naab_render_error_page('ui.access_denied', 'ui.csrf_error', $nonce, 400);
            return;
        }
        if (!naab_csrf_valid(naab_post('csrf'))) {
            http_response_code(403);
            echo naab_render_error_page('ui.access_denied', 'ui.csrf_error', $nonce, 403);
            return;
        }
        if ($postAction === 'login') {
            naab_handle_login($config, $nonce);
            return;
        }
        if ($postAction === 'logout') {
            NaabAuth::logout();
            naab_redirect(naab_self_url());
        }
        if ($postAction === 'refresh') {
            if (!NaabAuth::isAuthenticated()) {
                echo naab_render_login(naab_csrf_token(), $nonce);
                return;
            }
            naab_redirect(naab_self_url());
        }
        if ($postAction === 'export') {
            naab_handle_export($nonce);
            return;
        }
        if ($postAction === 'save_settings') {
            naab_handle_settings($nonce);
            return;
        }
        if ($postAction === 'change_password') {
            naab_handle_change_password($nonce);
            return;
        }
        if ($postAction === 'setup') {
            http_response_code(400);
            echo naab_render_error_page('ui.access_denied', 'setup.err_unavailable', $nonce, 400);
            return;
        }
        http_response_code(400);
        echo naab_render_error_page('ui.access_denied', 'ui.csrf_error', $nonce, 400);
        return;
    }

    if ($action === 'export') {
        http_response_code(405);
        header('Allow: POST');
        echo naab_render_error_page('ui.access_denied', 'ui.csrf_error', $nonce, 405);
        return;
    }

    if ($action === 'print') {
        if (!NaabAuth::isAuthenticated()) {
            echo naab_render_login(naab_csrf_token(), $nonce);
            return;
        }
        $report = naab_build_report();
        echo naab_render_dashboard($report, naab_csrf_token(), $nonce, true);
        return;
    }

    if (naab_get('view') === 'settings') {
        if (!NaabAuth::isAuthenticated()) {
            echo naab_render_login(naab_csrf_token(), $nonce);
            return;
        }
        $messages = [];
        if (isset($_SESSION['naab_flash']) && is_array($_SESSION['naab_flash'])) {
            $messages[] = $_SESSION['naab_flash'];
            unset($_SESSION['naab_flash']);
        }
        echo naab_render_settings(naab_csrf_token(), $nonce, naab_settings_view($config), $messages);
        return;
    }

    if (NaabAuth::isAuthenticated()) {
        $report = naab_build_report();
        echo naab_render_dashboard($report, naab_csrf_token(), $nonce, false);
        return;
    }

    echo naab_render_login(naab_csrf_token(), $nonce);
}

/** Settings values exposed to the Settings view. */
function naab_settings_view(array $config)
{
    return [
        'session_idle_timeout' => (int) $config['session_idle_timeout'],
        'command_probes'       => (bool) $config['command_probes'],
        'show_sensitive_paths' => (bool) $config['show_sensitive_paths'],
        'allowed_ips'          => (array) $config['allowed_ips'],
        'trusted_proxies'      => (array) $config['trusted_proxies'],
    ];
}

function naab_handle_setup($nonce)
{
    if (NaabStore::isInitialized()) {
        http_response_code(400);
        echo naab_render_error_page('ui.access_denied', 'setup.err_unavailable', $nonce, 400);
        return;
    }
    $throttle = new NaabThrottle('setup-' . NaabStore::installId(), 10, 300);
    $lockSeconds = $throttle->remainingLockSeconds();
    if ($lockSeconds > 0) {
        http_response_code(429);
        header('Retry-After: ' . $lockSeconds);
        echo naab_render_setup(naab_csrf_token(), $nonce, 'setup.err_locked');
        return;
    }
    $password = naab_post('password');
    $confirm  = naab_post('password_confirm');
    if (!is_string($password) || !is_string($confirm)) {
        $throttle->registerFailure();
        echo naab_render_setup(naab_csrf_token(), $nonce, 'setup.err_length');
        return;
    }
    $length = function_exists('mb_strlen') ? mb_strlen($password, 'UTF-8') : strlen($password);
    if ($length < 12 || strlen($password) > 1024) {
        $throttle->registerFailure();
        echo naab_render_setup(naab_csrf_token(), $nonce, 'setup.err_length');
        return;
    }
    if (!hash_equals($password, $confirm)) {
        $throttle->registerFailure();
        echo naab_render_setup(naab_csrf_token(), $nonce, 'setup.err_mismatch');
        return;
    }

    $hash = password_hash($password, PASSWORD_DEFAULT);
    if (!is_string($hash) || !NaabStore::initialize($hash)) {
        // A concurrent request may have completed setup first. Never overwrite
        // an existing installation; send the visitor to the login page instead.
        if (NaabStore::isInitialized()) {
            naab_redirect(naab_self_url());
        }
        $throttle->registerFailure();
        echo naab_render_setup(naab_csrf_token(), $nonce, 'setup.err_storage');
        return;
    }

    $throttle->clear();
    @session_regenerate_id(true);
    $_SESSION['naab_auth'] = true;
    $_SESSION['naab_auth_version'] = NaabStore::authVersion();
    $_SESSION['naab_last'] = time();
    $_SESSION['naab_fails'] = 0;
    naab_csrf_rotate();
    naab_redirect(naab_self_url());
}

function naab_handle_login(array $config, $nonce)
{
    if (NaabAuth::isAuthenticated()) {
        naab_redirect(naab_self_url());
    }
    $throttle = new NaabThrottle(NaabStore::installId(), (int) $config['login_max_attempts'], (int) $config['login_lockout_seconds']);

    $lockSeconds = $throttle->remainingLockSeconds();
    if ($lockSeconds > 0) {
        http_response_code(429);
        header('Retry-After: ' . $lockSeconds);
        echo naab_render_login(naab_csrf_token(), $nonce, null, $lockSeconds);
        return;
    }

    $password = naab_post('password');
    if (!is_string($password) || $password === '') {
        echo naab_render_login(naab_csrf_token(), $nonce, 'ui.login_missing');
        return;
    }

    if (!NaabAuth::login($password)) {
        $throttle->registerFailure();
        $lockSeconds = $throttle->remainingLockSeconds();
        if ($lockSeconds > 0) {
            http_response_code(429);
            header('Retry-After: ' . $lockSeconds);
            echo naab_render_login(naab_csrf_token(), $nonce, null, $lockSeconds);
            return;
        }
        echo naab_render_login(naab_csrf_token(), $nonce, 'ui.login_error');
        return;
    }

    $throttle->clear();
    naab_redirect(naab_self_url());
}

function naab_handle_settings($nonce)
{
    if (!NaabAuth::isAuthenticated()) {
        echo naab_render_login(naab_csrf_token(), $nonce);
        return;
    }
    $input = isset($_POST['settings']) && is_array($_POST['settings']) ? $_POST['settings'] : $_POST;
    $base = naab_settings_view((array) $GLOBALS['NAAB_CONFIG']);
    $timeoutStr = isset($input['session_idle_timeout']) ? trim((string) $input['session_idle_timeout']) : '';
    $rawTimeout = ctype_digit($timeoutStr) ? (int) $timeoutStr : 0;
    $messages = [];
    if ($rawTimeout < 300 || $rawTimeout > 86400) {
        $messages[] = ['type' => 'error', 'text' => 'settings.err_timeout'];
        echo naab_render_settings(naab_csrf_token(), $nonce, $base, $messages);
        return;
    }

    list($settings, $bad) = naab_settings_from_post($input, $base);
    if ($bad) {
        $messages[] = ['type' => 'error', 'text' => 'settings.err_ip', 'extra' => implode(', ', $bad)];
        echo naab_render_settings(naab_csrf_token(), $nonce, naab_settings_view($settings), $messages);
        return;
    }

    $stored = naab_settings_view($settings);
    if (!NaabStore::updateSettings($stored)) {
        $messages[] = ['type' => 'error', 'text' => 'settings.err_save'];
        echo naab_render_settings(naab_csrf_token(), $nonce, $stored, $messages);
        return;
    }

    $_SESSION['naab_flash'] = ['type' => 'ok', 'text' => 'settings.saved'];
    naab_redirect(naab_self_url() . '?view=settings');
}

function naab_handle_change_password($nonce)
{
    if (!NaabAuth::isAuthenticated()) {
        echo naab_render_login(naab_csrf_token(), $nonce);
        return;
    }
    $current = naab_post('current_password');
    $new     = naab_post('new_password');
    $confirm = naab_post('new_password_confirm');
    $settings = naab_settings_view((array) $GLOBALS['NAAB_CONFIG']);
    $messages = [];

    $length = is_string($new) ? (function_exists('mb_strlen') ? mb_strlen($new, 'UTF-8') : strlen($new)) : 0;
    if (!is_string($new) || $length < 12 || strlen((string) $new) > 1024) {
        $messages[] = ['type' => 'error', 'text' => 'settings.err_password_length'];
    } elseif (!is_string($confirm) || !hash_equals($new, $confirm)) {
        $messages[] = ['type' => 'error', 'text' => 'settings.err_password_mismatch'];
    } elseif (!NaabAuth::changePassword((string) $current, $new)) {
        $messages[] = ['type' => 'error', 'text' => 'settings.err_current'];
    }

    if ($messages) {
        echo naab_render_settings(naab_csrf_token(), $nonce, $settings, $messages);
        return;
    }

    $_SESSION['naab_flash'] = ['type' => 'ok', 'text' => 'settings.password_changed'];
    naab_redirect(naab_self_url() . '?view=settings');
}

function naab_handle_export($nonce)
{
    if (!NaabAuth::isAuthenticated()) {
        http_response_code(401);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo json_encode(['error' => 'unauthorized'], JSON_UNESCAPED_UNICODE);
        return;
    }
    $report = naab_build_report();
    $json = json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    if ($json === false) {
        http_response_code(500);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['error' => 'report_encoding_failed']);
        return;
    }
    naab_json_header('naab-syscheck-' . date('Ymd-His') . '.json');
    if (!naab_ini_bool(naab_safe_ini_get('zlib.output_compression'))) {
        header('Content-Length: ' . strlen($json));
    }
    echo $json;
}

function naab_bootstrap(array $rawConfig)
{
    if (defined('NAAB_SYSCHECK_NO_BOOT') && NAAB_SYSCHECK_NO_BOOT) {
        $GLOBALS['NAAB_CONFIG'] = naab_config_load($rawConfig);
        return;
    }

    $config = naab_config_load($rawConfig);
    $GLOBALS['NAAB_CONFIG'] = $config;

    if (PHP_SAPI === 'cli') {
        naab_cli_entry();
        return;
    }

    $nonce = naab_nonce();
    naab_send_security_headers($nonce, naab_is_https());
    ob_start();
    set_error_handler('naab_error_handler');
    try {
        naab_dispatch($config, $nonce);
    } catch (Throwable $e) {
        error_log('NaaB SysCheck failure: ' . $e->getMessage());
        if (ob_get_level() > 0) {
            ob_clean();
        }
        if (!headers_sent()) {
            http_response_code(500);
        }
        echo naab_render_error_page('ui.access_denied', 'ui.session_error', $nonce, 500);
    }
    restore_error_handler();
    if (ob_get_level() > 0) {
        ob_end_flush();
    }
}

naab_bootstrap($NAAB_SYSCHECK_CONFIG);
