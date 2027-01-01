/* ============================================================================
 *  CLIENT SCRIPT — no dependencies, no network access
 * ==========================================================================*/

function naab_auth_js()
{
    return <<<'JS'
(function () {
    'use strict';
    var doc = document;
    // Defence in depth, as on the dashboard: if the head flag script was
    // blocked but this script runs, JS-only controls must still appear.
    doc.documentElement.classList.add('has-js');
    function all(selector) {
        return Array.prototype.slice.call(doc.querySelectorAll(selector));
    }
    // Server-rendered form errors (setup/login/settings) take focus so
    // keyboard and screen-reader users land on the alert, not past it.
    var alertToFocus = doc.querySelector('[role="alert"][data-focus]');
    if (alertToFocus && alertToFocus.focus) {
        alertToFocus.focus();
    }
    all('[data-toggle-password]').forEach(function (button) {
        var input = doc.getElementById(button.getAttribute('data-toggle-password'));
        if (!input) { return; }
        button.addEventListener('click', function () {
            var show = input.type === 'password';
            input.type = show ? 'text' : 'password';
            // Name-change model: visible text and the unique accessible
            // name both flip; no aria-pressed (it would be redundant).
            button.textContent = show
                ? (button.getAttribute('data-label-hide') || 'Hide')
                : (button.getAttribute('data-label-show') || 'Show');
            var ariaName = button.getAttribute(show ? 'data-aria-hide' : 'data-aria-show');
            if (ariaName) {
                button.setAttribute('aria-label', ariaName);
            }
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
            meter.setAttribute('aria-valuenow', String(level));
            if (level) {
                meter.setAttribute('aria-valuetext', labels[level]);
            } else {
                meter.removeAttribute('aria-valuetext');
            }
            if (text) { text.textContent = level ? labels[level] : ''; }
        }
        input.addEventListener('input', update);
        input.addEventListener('change', update);
        update();
    });
    // Same confirmation contract as the dashboard script: forms carrying
    // data-confirm (e.g. settings-page logout) must ask before submitting.
    all('form[data-confirm]').forEach(function (form) {
        form.addEventListener('submit', function (event) {
            if (!window.confirm(form.getAttribute('data-confirm'))) {
                event.preventDefault();
            }
        });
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
    // Defence in depth for the collapse gating: if the inline head script
    // was blocked but this main script runs, sections must still become
    // collapsible (their toggles are wired below). Without any JS, the
    // sections simply stay expanded and readable.
    doc.documentElement.classList.add('has-js');
    function all(selector, root) {
        return Array.prototype.slice.call((root || doc).querySelectorAll(selector));
    }
    function lower(value) {
        return (value || '').toString().toLowerCase();
    }

    /* ---------------- clipboard ---------------- */
    function legacyCopy(text) {
        var previouslyFocused = doc.activeElement;
        var area = doc.createElement('textarea');
        area.value = text;
        area.setAttribute('readonly', 'readonly');
        area.style.position = 'fixed';
        area.style.top = '-1000px';
        area.style.opacity = '0';
        doc.body.appendChild(area);
        try { area.focus(); } catch (e) { /* focus is best-effort */ }
        area.select();
        try {
            // iOS Safari ignores select() alone for the copy command.
            area.setSelectionRange(0, text.length);
        } catch (e) { /* selection range is best-effort */ }
        var ok = false;
        try {
            ok = doc.execCommand('copy');
        } catch (e) {
            ok = false;
        }
        doc.body.removeChild(area);
        if (previouslyFocused && previouslyFocused !== area && doc.contains(previouslyFocused) && previouslyFocused.focus) {
            previouslyFocused.focus();
        }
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
            var pending;
            try {
                pending = navigator.clipboard.writeText(text);
            } catch (e) {
                pending = Promise.reject(e);
            }
            // A background tab can leave the clipboard promise pending forever.
            return withTimeout(pending, 1500).catch(function () {
                return legacyPromise(text);
            });
        }
        return legacyPromise(text);
    }
    function makeCheckIcon() {
        var svg = doc.createElementNS('http://www.w3.org/2000/svg', 'svg');
        svg.setAttribute('class', 'icon');
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '2.2');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        svg.setAttribute('aria-hidden', 'true');
        var path = doc.createElementNS('http://www.w3.org/2000/svg', 'path');
        path.setAttribute('d', 'M20 6L9 17l-5-5');
        svg.appendChild(path);
        return svg;
    }
    function flashIcon(button) {
        var prevTimer = Number(button.getAttribute('data-copy-timer') || 0);
        if (prevTimer) {
            window.clearTimeout(prevTimer);
        }
        // Keep the original DOM nodes (never serialized HTML) and restore
        // them afterwards; no innerHTML sink is involved.
        var originals = button._naabOriginals || null;
        if (!originals) {
            originals = Array.prototype.slice.call(button.childNodes);
            button._naabOriginals = originals;
        }
        button.classList.add('ok');
        button.textContent = '';
        button.appendChild(makeCheckIcon());
        var timer = window.setTimeout(function () {
            button.textContent = '';
            originals.forEach(function (node) { button.appendChild(node); });
            button.removeAttribute('data-copy-timer');
            button.classList.remove('ok');
        }, 1400);
        button.setAttribute('data-copy-timer', String(timer));
    }

    function announceCopy(message) {
        var feedback = doc.getElementById('copy-feedback');
        if (!feedback) {
            return;
        }
        // Clear first, then set on the next frame: re-setting the same
        // text ("Copied" twice in a row) is otherwise not re-announced.
        feedback.textContent = '';
        var set = function () { feedback.textContent = message; };
        if (window.requestAnimationFrame) {
            window.requestAnimationFrame(function () { window.setTimeout(set, 30); });
        } else {
            window.setTimeout(set, 30);
        }
    }

    doc.addEventListener('click', function (event) {
        var button = event.target.closest ? event.target.closest('.js-copy') : null;
        if (!button) {
            return;
        }
        var text = button.getAttribute('data-copy') || '';
        copyText(text).then(function () {
            flashIcon(button);
            if (button._naabOrigTitle) {
                button.title = button._naabOrigTitle;
            }
            announceCopy(button.getAttribute('data-copied') || 'Copied');
        }).catch(function () {
            if (!button._naabOrigTitle) {
                button._naabOrigTitle = button.title;
            }
            button.title = button.getAttribute('data-fail') || 'copy failed';
            announceCopy(button.getAttribute('data-fail') || 'copy failed');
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
            // In the icon-only topbar tier the label is display:none, so
            // swapping its text gives no visible feedback; flash the icon
            // (success) or a failure tint instead, like per-value copy.
            var labelHidden = !label || window.getComputedStyle(label).display === 'none';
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
                if (labelHidden) {
                    flashIcon(reportButton);
                }
                announceCopy(copied);
            }).catch(function () {
                var failed = reportButton.getAttribute('data-failed') || 'Copy failed';
                restore(failed);
                if (labelHidden) {
                    reportButton.classList.add('copy-failed');
                    window.setTimeout(function () {
                        reportButton.classList.remove('copy-failed');
                    }, 1600);
                }
                announceCopy(failed);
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
        sectionsBtn.setAttribute('aria-pressed', allOpen ? 'true' : 'false');
        var label = sectionsBtn.querySelector('span');
        if (label) {
            label.textContent = allOpen
                ? (sectionsBtn.getAttribute('data-label-collapse') || 'Collapse all sections')
                : (sectionsBtn.getAttribute('data-label-expand') || 'Expand all sections');
        }
    }

    // Upgrade the server-rendered static headings into toggle buttons.
    // Without JS there is no button at all (nothing dead-focusable) and
    // sections stay expanded; with JS the button carries the expanded
    // state and controls the section body.
    sections.forEach(function (section) {
        var placeholder = section.querySelector('[data-section-toggle]');
        if (!placeholder || !placeholder.parentNode) {
            return;
        }
        var button = doc.createElement('button');
        button.type = 'button';
        button.className = 'section-toggle';
        button.setAttribute('aria-expanded', isSectionOpen(section) ? 'true' : 'false');
        if (section.id && section.id.indexOf('sec-') === 0) {
            button.setAttribute('aria-controls', 'sec-body-' + section.id.slice(4));
        }
        while (placeholder.firstChild) {
            button.appendChild(placeholder.firstChild);
        }
        placeholder.parentNode.replaceChild(button, placeholder);
    });

    sections.forEach(function (section) {
        var toggle = section.querySelector('.section-toggle');
        if (toggle) {
            toggle.addEventListener('click', function () {
                setSectionOpen(section, !isSectionOpen(section));
                if (preFilterOpen !== null) {
                    // A manual toggle made while filtering must survive the
                    // filter being cleared, not be overwritten by the
                    // pre-filter snapshot.
                    var idx = sections.indexOf(section);
                    if (idx >= 0 && idx < preFilterOpen.length) {
                        preFilterOpen[idx] = isSectionOpen(section);
                    }
                }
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
            if (preFilterOpen !== null) {
                // Like manual toggles, an expand/collapse-all made while
                // filtering must survive the filter being cleared instead
                // of being silently undone by the snapshot restore.
                for (var i = 0; i < preFilterOpen.length; i++) {
                    preFilterOpen[i] = targetOpen;
                }
            }
            syncSectionsButton();
        });
        syncSectionsButton();
    }

    if (window.location.hash && window.location.hash.indexOf('#sec-') === 0) {
        var initialTarget = doc.getElementById(window.location.hash.slice(1));
        if (initialTarget) {
            initialTarget.hidden = false;
            setSectionOpen(initialTarget, true);
            syncSectionsButton();
        }
    }

    all('.nav a[href^="#sec-"]').forEach(function (link) {
        link.addEventListener('click', function () {
            var id = link.getAttribute('href').slice(1);
            var target = doc.getElementById(id);
            if (target) {
                // Jumping to a section is an explicit request to see it:
                // clear any active filter (which may have hidden it) first.
                if ((search && search.value.trim() !== '') || (issues && issues.checked)) {
                    if (search) {
                        search.value = '';
                    }
                    if (issues) {
                        issues.checked = false;
                    }
                    applyFilter();
                }
                target.hidden = false;
                setSectionOpen(target, true);
                syncSectionsButton();
            }
            all('.nav a.active').forEach(function (active) {
                active.classList.remove('active');
                active.removeAttribute('aria-current');
            });
            link.classList.add('active');
            link.setAttribute('aria-current', 'true');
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
            // Only an active filter may hide groups/sections. Clearing the
            // filter must always make everything visible again.
            group.hidden = filterActive && !hasRow;
            if (hasRow) {
                anyVisible = true;
            }
        });
        sections.forEach(function (section, index) {
            var hasRow = section.querySelector('tr.row:not([hidden])');
            // Row-less sections (e.g. the collector-errors notice) have no
            // row that can match, so an active filter hides them too;
            // leaving one visible next to "no results" would contradict it.
            section.hidden = filterActive && !hasRow;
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
            counter.textContent = filterActive
                ? String(visible) + ' ' + (counter.getAttribute('data-results-label') || 'results')
                : '';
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
    function syncExpandButton() {
        if (!expandButton) {
            return;
        }
        var details = all('details.det');
        expanded = details.length > 0 && details.every(function (detail) { return detail.open; });
        expandButton.setAttribute('aria-pressed', expanded ? 'true' : 'false');
        var label = expandButton.querySelector('span');
        if (label) {
            label.textContent = expanded
                ? (expandButton.getAttribute('data-label-collapse') || 'Collapse all')
                : (expandButton.getAttribute('data-label-expand') || 'Expand all');
        }
    }
    if (expandButton) {
        // Derive the target from the ACTUAL details state, so manual
        // toggles can never desync the button (first click always works).
        expandButton.addEventListener('click', function () {
            var details = all('details.det');
            expanded = !(details.length > 0 && details.every(function (detail) { return detail.open; }));
            details.forEach(function (detail) {
                detail.open = expanded;
            });
            syncExpandButton();
        });
        all('details.det').forEach(function (detail) {
            detail.addEventListener('toggle', syncExpandButton);
        });
        syncExpandButton();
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
                    active.removeAttribute('aria-current');
                });
                var link = links[entry.target.id];
                if (link) {
                    link.classList.add('active');
                    link.setAttribute('aria-current', 'true');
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
    var printSnapshot = null;
    window.addEventListener('beforeprint', function () {
        if (printSnapshot) {
            return; // double-fire without afterprint: keep the original snapshot
        }
        // Snapshot the dashboard state so printing (which expands
        // everything) does not permanently change it or desync the
        // expand/collapse-all button label.
        printSnapshot = {
            sectionsOpen: sections.map(isSectionOpen),
            sectionsHidden: sections.map(function (section) { return section.hidden; }),
            groupsHidden: groups.map(function (group) { return group.hidden; }),
            rowsHidden: rows.map(function (row) { return row.hidden; }),
            detailsOpen: all('details.det').map(function (detail) { return detail.open; }),
            expanded: expanded
        };
        sections.forEach(function (section) {
            section.hidden = false;
            setSectionOpen(section, true);
        });
        groups.forEach(function (group) { group.hidden = false; });
        rows.forEach(function (row) { row.hidden = false; });
        all('details.det').forEach(function (detail) { detail.open = true; });
        syncSectionsButton();
    });
    window.addEventListener('afterprint', function () {
        if (!printSnapshot) {
            return;
        }
        sections.forEach(function (section, index) {
            section.hidden = printSnapshot.sectionsHidden[index];
            setSectionOpen(section, printSnapshot.sectionsOpen[index]);
        });
        groups.forEach(function (group, index) { group.hidden = printSnapshot.groupsHidden[index]; });
        rows.forEach(function (row, index) { row.hidden = printSnapshot.rowsHidden[index]; });
        all('details.det').forEach(function (detail, index) { detail.open = printSnapshot.detailsOpen[index]; });
        expanded = printSnapshot.expanded;
        printSnapshot = null;
        syncExpandButton();
        syncSectionsButton();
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
        naab_log_error('NaaB SysCheck runtime: ' . $errstr);
        return true;
    }
    return false;
}

function naab_redirect($url)
{
    if (!naab_headers_sent() && function_exists('header')) {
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
    foreach ($args as $idx => $arg) {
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
            echo 'directory mode: ' . ($diag['mode'] !== null ? (string) $diag['mode'] : 'n/a (Windows ACLs are not exposed by PHP)') . PHP_EOL;
            echo 'candidates:' . PHP_EOL;
            foreach ($diag['candidates'] as $candidate) {
                echo '  ' . $candidate['path'] . '  [' . $candidate['kind'] . ', ' . $candidate['source'] . ']  ' . $candidate['result'] . PHP_EOL;
            }
            echo 'note: this is the ' . $diag['context'] . ' execution context only; a web server may run as a different user.' . PHP_EOL;
            exit(0);
        }
        if ($arg === '--diff') {
            $paths = array_slice($args, $idx + 1, 2);
            if (count($paths) !== 2) {
                fwrite(STDERR, 'Usage: php naab-syscheck.php --diff OLD.json NEW.json' . PHP_EOL);
                exit(1);
            }
            $reports = [];
            foreach ($paths as $path) {
                if (!is_string($path) || $path === '' || !is_file($path)) {
                    fwrite(STDERR, 'Error: report file missing or larger than 10 MB: ' . (string) $path . PHP_EOL);
                    exit(1);
                }
                $size = @filesize($path);
                if ($size === false || $size > 10 * 1024 * 1024) {
                    fwrite(STDERR, 'Error: report file missing or larger than 10 MB: ' . $path . PHP_EOL);
                    exit(1);
                }
                $raw = @file_get_contents($path);
                $decoded = is_string($raw) ? json_decode($raw, true) : null;
                if (!is_array($decoded) || !isset($decoded['schema'])
                    || strpos((string) $decoded['schema'], 'naab-syscheck.report/') !== 0
                    || !isset($decoded['sections']) || !is_array($decoded['sections'])) {
                    fwrite(STDERR, 'Error: not a NaaB SysCheck report JSON: ' . $path . PHP_EOL);
                    exit(1);
                }
                $reports[] = $decoded;
            }
            $json = json_encode(naab_diff_reports($reports[0], $reports[1]),
                JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
            if (!is_string($json)) {
                fwrite(STDERR, 'Error: failed to encode diff' . PHP_EOL);
                exit(1);
            }
            echo $json, PHP_EOL;
            exit(0);
        }
        if ($arg === '--report' || $arg === '--report-shareable') {
            try {
                if (NaabStore::init()) {
                    $GLOBALS['NAAB_CONFIG'] = naab_config_with_settings((array) $GLOBALS['NAAB_SYSCHECK_CONFIG'], NaabStore::settings());
                }
                $report = naab_build_report();
                if ($arg === '--report-shareable') {
                    $report = naab_redact_report_for_sharing($report);
                }
                $json = json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
            } catch (Throwable $e) {
                fwrite(STDERR, 'Error: failed to build JSON report' . PHP_EOL);
                exit(1);
            }
            if (!is_string($json)) {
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
    fwrite(STDERR, '  php naab-syscheck.php --report-shareable  Print a redacted shareable JSON report' . PHP_EOL);
    fwrite(STDERR, '  php naab-syscheck.php --diff OLD.json NEW.json  Compare two exported reports' . PHP_EOL);
    fwrite(STDERR, '  php naab-syscheck.php --storage   Show the private data directory and status' . PHP_EOL);
    exit(1);
}

/**
 * Same-origin check for POSTs when the browser sends Origin. The CSRF token
 * is the primary defence; this additionally defeats cookie-tossing from a
 * sibling subdomain (SameSite=Lax still sends cookies on same-site POSTs).
 * Absent Origin (older browsers, some proxies) is allowed: token still applies.
 */
function naab_origin_ok()
{
    $origin = isset($_SERVER['HTTP_ORIGIN']) ? trim((string) $_SERVER['HTTP_ORIGIN']) : '';
    if ($origin === '') {
        return true;
    }
    $host = isset($_SERVER['HTTP_HOST']) ? strtolower(trim((string) $_SERVER['HTTP_HOST'])) : '';
    if ($host === '' || strtolower($origin) === 'null') {
        return false;
    }
    $scheme = strtolower((string) parse_url($origin, PHP_URL_SCHEME));
    if (!in_array($scheme, ['http', 'https'], true)) {
        return false;
    }
    // On an HTTPS request, reject http:// Origins (cross-scheme downgrade).
    if (naab_is_https() && $scheme !== 'https') {
        return false;
    }
    $originHost = parse_url($origin, PHP_URL_HOST);
    if (!is_string($originHost) || $originHost === '') {
        return false;
    }
    $originPort = parse_url($origin, PHP_URL_PORT);
    $originAuthority = strtolower($originHost) . ($originPort !== null ? ':' . $originPort : '');
    if ($originAuthority === $host) {
        return true;
    }
    // Default-port spellings: Origin omits :80/:443, Host may include them.
    $defaultPort = $scheme === 'https' ? 443 : 80;
    return $originPort === null && $host === strtolower($originHost) . ':' . $defaultPort;
}

function naab_dispatch(array $config, $nonce)
{
    // Only GET/HEAD (read) and POST (state changes) exist here. Anything
    // else is refused before storage, session or routing, so e.g. an
    // authenticated PUT ?action=print can never reach the report. HEAD
    // follows the GET paths; the server strips the body.
    $requestMethod = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string) $_SERVER['REQUEST_METHOD']) : 'GET';
    if (!in_array($requestMethod, ['GET', 'HEAD', 'POST'], true)) {
        if (naab_is_https()) {
            naab_send_hsts_header();
        }
        http_response_code(405);
        header('Allow: GET, HEAD, POST');
        echo naab_render_error_page('ui.access_denied', 'ui.csrf_error', $nonce, 405);
        return;
    }

    // Private storage is mandatory. The document root is never used, but a
    // verified private directory under the system temporary directory is an
    // acceptable last resort (see NaabStore::candidateBases()).
    if (!NaabStore::init()) {
        naab_log_error('NaaB SysCheck storage unavailable: ' . NaabStore::error());
        // Persisted settings are unreachable in this state, so HSTS here
        // can only use the file-level trusted proxies (already loaded).
        if (naab_is_https()) {
            naab_send_hsts_header();
        }
        http_response_code(500);
        echo naab_render_storage_error($nonce);
        return;
    }
    if (NaabStore::stateExists() && !NaabStore::isInitialized()) {
        naab_log_error('NaaB SysCheck state rejected: ' . NaabStore::error());
        if (naab_is_https()) {
            naab_send_hsts_header();
        }
        http_response_code(500);
        echo naab_render_storage_error($nonce);
        return;
    }

    // Persisted settings override file defaults. Load them before starting the
    // session so HTTPS detection can use the configured trusted proxies.
    $config = naab_config_with_settings((array) $GLOBALS['NAAB_SYSCHECK_CONFIG'], NaabStore::settings());
    $GLOBALS['NAAB_CONFIG'] = $config;

    // HSTS is decided only now, with persisted trusted proxies applied, so
    // X-Forwarded-Proto from a Settings-configured proxy is honoured.
    if (naab_is_https()) {
        naab_send_hsts_header();
    }

    // The IP allowlist gate runs before any session is created: a denied
    // client receives no session cookie and consumes no session storage.
    $allowedIps = (array) $config['allowed_ips'];
    if ($allowedIps && !naab_ip_in_list(naab_client_ip(), $allowedIps)) {
        http_response_code(403);
        echo naab_render_error_page('ui.access_denied', 'ui.ip_denied', $nonce, 403);
        return;
    }

    if (!NaabSession::start($config)) {
        http_response_code(500);
        echo naab_render_error_page('ui.access_denied', 'ui.session_error', $nonce, 500);
        return;
    }

    $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string) $_SERVER['REQUEST_METHOD']) : 'GET';
    $action = naab_get('action');

    if (!NaabStore::isInitialized()) {
        if ($method === 'POST') {
            if (!naab_origin_ok()) {
                http_response_code(403);
                echo naab_render_error_page('ui.access_denied', 'ui.csrf_error', $nonce, 403);
                return;
            }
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
        if (!naab_origin_ok()) {
            http_response_code(403);
            echo naab_render_error_page('ui.access_denied', 'ui.csrf_error', $nonce, 403);
            return;
        }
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
        if ($postAction === 'export' || $postAction === 'export_shareable') {
            naab_handle_export($nonce, $postAction === 'export_shareable');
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
    $length = naab_text_length($password);
    if ($length < 12 || strlen($password) > 1024 || strpos($password, "\0") !== false) {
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
    if (!naab_session_regenerate()) {
        // The installation exists; send the visitor to login on a fresh
        // session instead of continuing on the pre-setup session ID.
        $_SESSION = [];
        naab_redirect(naab_self_url());
    }
    $_SESSION['naab_auth'] = true;
    $_SESSION['naab_auth_version'] = NaabStore::authVersion();
    $_SESSION['naab_created'] = time();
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
        // No guess was made: do not count empty submissions against the
        // throttle buckets (they would let an attacker farm the
        // install-wide lockout at zero cost).
        echo naab_render_login(naab_csrf_token(), $nonce, 'ui.login_missing');
        return;
    }

    // Count the attempt atomically before the expensive verification so
    // parallel requests cannot all slip past the lock check together. The
    // reservation itself decides: a burst member beyond the budget (or
    // arriving while already locked) is refused without verification.
    $reservedFails = $throttle->reserveAttempt();
    if ($throttle->reserveAttemptExhausted()) {
        $lockSeconds = $throttle->remainingLockSeconds();
        if ($lockSeconds <= 0) {
            $lockSeconds = (int) $config['login_lockout_seconds'];
        }
        http_response_code(429);
        header('Retry-After: ' . $lockSeconds);
        echo naab_render_login(naab_csrf_token(), $nonce, null, $lockSeconds);
        return;
    }
    if (!NaabAuth::login($password)) {
        $throttle->penaltyDelay($reservedFails);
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
    $timeoutStr = trim(naab_input_string($input, 'session_idle_timeout'));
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
    // Step-up authentication: widening network trust or enabling probes /
    // full-path display must not be possible from a bare hijacked session.
    $sensitiveChange = (!empty($stored['command_probes']) && empty($base['command_probes']))
        || (!empty($stored['show_sensitive_paths']) && empty($base['show_sensitive_paths']))
        || array_values($stored['allowed_ips']) !== array_values((array) $base['allowed_ips'])
        || array_values($stored['trusted_proxies']) !== array_values((array) $base['trusted_proxies'])
        || (int) $stored['session_idle_timeout'] > (int) $base['session_idle_timeout'];
    if ($sensitiveChange) {
        $currentPw = naab_post('current_password');
        if (!is_string($currentPw) || $currentPw === '') {
            $messages[] = ['type' => 'error', 'text' => 'settings.err_reauth'];
            echo naab_render_settings(naab_csrf_token(), $nonce, $stored, $messages);
            return;
        }
        $throttle = new NaabThrottle(
            NaabStore::installId(),
            (int) naab_config('login_max_attempts', 5),
            (int) naab_config('login_lockout_seconds', 300)
        );
        if ($throttle->remainingLockSeconds() > 0) {
            http_response_code(429);
            header('Retry-After: ' . $throttle->remainingLockSeconds());
            $messages[] = ['type' => 'error', 'text' => 'settings.err_locked'];
            echo naab_render_settings(naab_csrf_token(), $nonce, $stored, $messages);
            return;
        }
        $reservedFails = $throttle->reserveAttempt();
        if ($throttle->reserveAttemptExhausted()) {
            $lockSeconds = $throttle->remainingLockSeconds();
            http_response_code(429);
            header('Retry-After: ' . ($lockSeconds > 0 ? $lockSeconds : (int) naab_config('login_lockout_seconds', 300)));
            $messages[] = ['type' => 'error', 'text' => 'settings.err_locked'];
            echo naab_render_settings(naab_csrf_token(), $nonce, $stored, $messages);
            return;
        }
        $pwHash = NaabStore::passwordHash();
        if (!is_string($pwHash) || strlen($currentPw) > 4096 || !password_verify($currentPw, $pwHash)) {
            $throttle->penaltyDelay($reservedFails);
            $lockSeconds = $throttle->remainingLockSeconds();
            if ($lockSeconds > 0) {
                http_response_code(429);
                header('Retry-After: ' . $lockSeconds);
                $messages[] = ['type' => 'error', 'text' => 'settings.err_locked'];
            } else {
                $messages[] = ['type' => 'error', 'text' => 'settings.err_reauth'];
            }
            echo naab_render_settings(naab_csrf_token(), $nonce, $stored, $messages);
            return;
        }
        $throttle->clear();
    }
    // Never persist a configuration that would lock this client out on the
    // next request (the allowlist gate runs before the Settings page).
    if ($stored['allowed_ips']) {
        $proposedIp = naab_client_ip_from_list($stored['trusted_proxies']);
        if (!naab_ip_in_list($proposedIp, $stored['allowed_ips'])) {
            $messages[] = ['type' => 'error', 'text' => 'settings.err_lockout'];
            echo naab_render_settings(naab_csrf_token(), $nonce, $stored, $messages);
            return;
        }
    }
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

    // The current-password verification is a guessing oracle for anyone
    // holding a session; throttle it exactly like login.
    $throttle = new NaabThrottle(
        NaabStore::installId(),
        (int) naab_config('login_max_attempts', 5),
        (int) naab_config('login_lockout_seconds', 300)
    );
    if ($throttle->remainingLockSeconds() > 0) {
        http_response_code(429);
        header('Retry-After: ' . $throttle->remainingLockSeconds());
        $messages[] = ['type' => 'error', 'text' => 'settings.err_locked'];
        echo naab_render_settings(naab_csrf_token(), $nonce, $settings, $messages);
        return;
    }

    $length = is_string($new) ? naab_text_length($new) : 0;
    if (!is_string($new) || $length < 12 || strlen((string) $new) > 1024 || strpos((string) $new, "\0") !== false) {
        $messages[] = ['type' => 'error', 'text' => 'settings.err_password_length'];
    } elseif (!is_string($confirm) || !hash_equals($new, $confirm)) {
        $messages[] = ['type' => 'error', 'text' => 'settings.err_password_mismatch'];
    } else {
        $reservedFails = $throttle->reserveAttempt();
        if ($throttle->reserveAttemptExhausted()) {
            $lockSeconds = $throttle->remainingLockSeconds();
            http_response_code(429);
            header('Retry-After: ' . ($lockSeconds > 0 ? $lockSeconds : (int) naab_config('login_lockout_seconds', 300)));
            $messages[] = ['type' => 'error', 'text' => 'settings.err_locked'];
        } else {
            $changeResult = NaabAuth::changePasswordDetailed(is_string($current) ? $current : '', $new);
            if ($changeResult === 'saved_session_failed') {
                // The password already changed; only the session upgrade
                // failed. Never report this as a wrong current password.
                $throttle->clear();
                echo naab_render_login(naab_csrf_token(), $nonce, 'settings.err_password_changed_relogin');
                return;
            }
            if ($changeResult !== 'ok') {
                $throttle->penaltyDelay($reservedFails);
                if ($changeResult === 'save_failed') {
                    $errorKey = 'settings.err_save';
                } else {
                    $lockSeconds = $throttle->remainingLockSeconds();
                    if ($lockSeconds > 0) {
                        http_response_code(429);
                        header('Retry-After: ' . $lockSeconds);
                        $errorKey = 'settings.err_locked';
                    } else {
                        $errorKey = 'settings.err_current';
                    }
                }
                $messages[] = ['type' => 'error', 'text' => $errorKey];
            } else {
                $throttle->clear();
            }
        }
    }

    if ($messages) {
        echo naab_render_settings(naab_csrf_token(), $nonce, $settings, $messages);
        return;
    }

    $_SESSION['naab_flash'] = ['type' => 'ok', 'text' => 'settings.password_changed'];
    naab_redirect(naab_self_url() . '?view=settings');
}

function naab_handle_export($nonce, $shareable = false)
{
    if (!NaabAuth::isAuthenticated()) {
        http_response_code(401);
        header('Content-Type: application/json; charset=utf-8');
        header('Cache-Control: no-store');
        echo json_encode(['error' => 'unauthorized'], JSON_UNESCAPED_UNICODE);
        return;
    }
    $report = naab_build_report();
    if ($shareable) {
        $report = naab_redact_report_for_sharing($report);
    }
    $json = json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    if ($json === false) {
        http_response_code(500);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['error' => 'report_encoding_failed']);
        return;
    }
    naab_json_header('naab-syscheck-' . ($shareable ? 'shareable-' : '') . date('Ymd-His') . '.json');
    $outputHandler = naab_safe_ini_get('output_handler');
    if (!naab_ini_bool(naab_safe_ini_get('zlib.output_compression'))
        && (!is_string($outputHandler) || trim($outputHandler) === '')) {
        // A gzhandler output_handler would compress the body while this
        // header claimed the uncompressed length.
        header('Content-Length: ' . strlen($json));
    }
    echo $json;
}

/** Functions the tool cannot operate without at all (fail closed, plainly). */
function naab_prerequisites_missing()
{
    foreach (['json_encode', 'json_decode', 'password_hash', 'password_verify', 'password_get_info', 'random_bytes', 'hash', 'hash_equals'] as $fn) {
        if (!function_exists($fn)) {
            return true;
        }
    }
    return false;
}

function naab_bootstrap(array $rawConfig)
{
    if (defined('NAAB_SYSCHECK_NO_BOOT') && NAAB_SYSCHECK_NO_BOOT) {
        $GLOBALS['NAAB_CONFIG'] = naab_config_load($rawConfig);
        return;
    }

    if (naab_prerequisites_missing()) {
        $message = 'NaaB SysCheck requires PHP functions that are disabled by this server configuration (json, password hashing, random_bytes).';
        if (PHP_SAPI === 'cli') {
            fwrite(STDERR, 'Error: ' . $message . PHP_EOL);
        } else {
            if (function_exists('http_response_code')) {
                @http_response_code(500);
            }
            if (function_exists('header')) {
                @header('Content-Type: text/plain; charset=utf-8');
                @header('X-Content-Type-Options: nosniff');
                if (naab_is_https()) {
                    naab_send_hsts_header();
                }
            }
            echo $message;
        }
        exit(1);
    }

    $config = naab_config_load($rawConfig);
    $GLOBALS['NAAB_CONFIG'] = $config;

    if (PHP_SAPI === 'cli') {
        try {
            naab_cli_entry();
        } catch (Throwable $e) {
            fwrite(STDERR, 'Error: NaaB SysCheck failed (' . $e->getMessage() . ')' . PHP_EOL);
            exit(1);
        }
        return;
    }

    $nonce = '';
    try {
        $nonce = naab_nonce();
        // HSTS is deferred (null): HTTPS detection must first apply the
        // persisted trusted proxies, which happens in naab_dispatch().
        naab_send_security_headers($nonce, null);
        if (function_exists('ob_start')) {
            ob_start();
        }
        if (function_exists('set_error_handler')) {
            set_error_handler('naab_error_handler');
        }
        naab_dispatch($config, $nonce);
    } catch (Throwable $e) {
        naab_log_error('NaaB SysCheck failure: ' . $e->getMessage());
        if (function_exists('ob_get_level') && ob_get_level() > 0 && function_exists('ob_clean')) {
            ob_clean();
        }
        if (!naab_headers_sent() && function_exists('http_response_code')) {
            @http_response_code(500);
        }
        echo naab_render_error_page('ui.access_denied', 'ui.session_error', $nonce, 500);
    }
    if (function_exists('restore_error_handler')) {
        restore_error_handler();
    }
    if (function_exists('ob_get_level') && ob_get_level() > 0 && function_exists('ob_end_flush')) {
        ob_end_flush();
    }
}

naab_bootstrap($NAAB_SYSCHECK_CONFIG);
