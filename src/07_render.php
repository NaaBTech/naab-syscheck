/* ============================================================================
 *  RENDERER — HTML, CSS and presentation helpers
 * ==========================================================================*/

function naab_label($key, $fallback = null)
{
    if ($key === null || $key === '') {
        return '';
    }
    static $dict = null;
    if ($dict === null) {
        $dict = naab_dictionary();
    }
    if (isset($dict[$key]) && is_string($dict[$key])) {
        return $dict[$key];
    }
    return $fallback !== null ? (string) $fallback : (string) $key;
}

function naab_recommendation_text($rec)
{
    if (!$rec) {
        return null;
    }
    $parts = explode('|', $rec, 2);
    $key = $parts[0];
    $arg = isset($parts[1]) ? $parts[1] : '';
    $text = naab_label($key);
    if ($arg !== '') {
        $text = str_replace('{value}', $arg, $text);
    }
    return $text;
}

function naab_icon($name, $class = 'icon')
{
    static $icons = [];
    if ($icons === []) {
    $icons = [
        'grid' => '<rect x="3" y="3" width="7" height="7" rx="1.6"/><rect x="14" y="3" width="7" height="7" rx="1.6"/><rect x="3" y="14" width="7" height="7" rx="1.6"/><rect x="14" y="14" width="7" height="7" rx="1.6"/>',
        'cpu' => '<rect x="6" y="6" width="12" height="12" rx="2"/><rect x="9.5" y="9.5" width="5" height="5" rx="1"/><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/>',
        'server' => '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
        'memory' => '<rect x="3" y="7" width="18" height="10" rx="2"/><path d="M7 10v4M11 10v4M15 10v4M5 17v2M9 17v2M15 17v2M19 17v2"/>',
        'disk' => '<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
        'network' => '<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="2" y="16" width="6" height="5" rx="1"/><rect x="16" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M12 12H5v4M12 12h7v4"/>',
        'globe' => '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.7 3.8 6 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-6-3.8-9S9.5 5.7 12 3z"/>',
        'code' => '<path d="M9 18l-6-6 6-6M15 6l6 6-6 6"/>',
        'layers' => '<path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 13l9 5 9-5"/>',
        'sliders' => '<path d="M4 6h8M18 6h2M4 12h3M13 12h7M4 18h10M20 18h0"/><circle cx="15" cy="6" r="2.2"/><circle cx="10" cy="12" r="2.2"/><circle cx="17" cy="18" r="2.2"/>',
        'package' => '<path d="M21 8l-9-5-9 5v8l9 5 9-5V8z"/><path d="M3 8l9 5 9-5M12 13v8"/>',
        'database' => '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
        'bolt' => '<path d="M13 2L4 14h7l-1 8 9-12h-7l1-8z"/>',
        'shield' => '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z"/><path d="M9 12l2 2 4-4"/>',
        'lock' => '<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 018 0v3"/>',
        'clock' => '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
        'terminal' => '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M13 15h4"/>',
        'copy' => '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a1 1 0 01-1-1V4a1 1 0 011-1h10a1 1 0 011 1v1"/>',
        'search' => '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.6-3.6"/>',
        'refresh' => '<path d="M21 12a9 9 0 11-2.6-6.4M21 4v5h-5"/>',
        'download' => '<path d="M12 3v12M7 10l5 5 5-5M4 21h16"/>',
        'print' => '<path d="M6 9V3h12v6M6 18H4a1 1 0 01-1-1v-6a1 1 0 011-1h16a1 1 0 011 1v6a1 1 0 01-1 1h-2"/><rect x="6" y="14" width="12" height="7" rx="1"/>',
        'logout' => '<path d="M15 3h4a2 2 0 012 2v14a2 2 0 01-2 2h-4M10 17l5-5-5-5M15 12H3"/>',
        'chevron' => '<path d="M6 9l6 6 6-6"/>',
        'check' => '<path d="M20 6L9 17l-5-5"/>',
        'alert' => '<path d="M12 3l10 18H2L12 3z"/><path d="M12 9v5M12 17h.01"/>',
        'info' => '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
        'x' => '<path d="M18 6L6 18M6 6l12 12"/>',
        'filter' => '<path d="M3 5h18l-7 8v6l-4 2v-8L3 5z"/>',
        'key' => '<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 3h4v4"/>',
        'puzzle' => '<path d="M4 4h7v7H4zM13 4h7v4h-4v4h-3zM13 10h7v10h-7zM4 13h7v7H4z"/>',
    ];
    }
    $body = isset($icons[$name]) ? $icons[$name] : $icons['info'];
    return '<svg class="' . naab_e($class) . '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">' . $body . '</svg>';
}

function naab_brand_path()
{
    return 'M718.00,831.00C810.85,827.02 872.65,811.82 918.19,781.77C927.91,775.36 933.45,770.69 944.51,759.58C961.06,742.95 969.66,731.28 978.45,713.50C990.79,688.56 995.98,666.11 995.99,637.68C996.00,610.56 991.01,587.94 980.07,565.50C961.38,527.19 927.23,498.67 881.21,482.94C874.45,480.63 869.06,478.33 869.22,477.83C869.39,477.33 874.14,474.93 879.77,472.50C932.52,449.78 965.19,410.58 973.13,360.50C974.88,349.46 974.62,327.59 972.59,315.50C966.24,277.56 943.17,242.90 910.00,221.45C872.07,196.93 834.19,185.25 775.00,179.83C759.69,178.43 643.81,177.85 642.49,179.17C641.92,179.75 627.76,232.08 605.46,316.00C598.26,343.10 595.80,352.34 583.44,398.62C577.70,420.14 573.00,438.03 573.00,438.37C573.00,438.72 540.61,439.00 501.03,439.00L429.05,439.00L427.38,435.75C426.46,433.96 420.22,422.82 413.51,411.00C406.80,399.18 380.91,353.50 355.97,309.50C331.03,265.50 305.63,220.72 299.53,210.00L288.42,190.50L227.46,190.24C159.67,189.95 155.62,190.24 143.21,196.29C139.46,198.12 133.70,202.27 129.57,206.13C118.04,216.90 113.75,226.71 109.01,253.10C107.29,262.67 98.06,314.60 88.50,368.50C46.24,606.61 40.55,638.66 33.94,675.67L26.94,714.84L28.45,722.08C31.03,734.48 37.29,745.95 46.64,755.42C57.32,766.24 68.89,773.06 91.69,781.97C120.62,793.27 137.05,806.84 141.40,823.03C142.21,826.04 142.90,827.91 142.93,827.19C142.97,826.47 150.00,786.42 158.55,738.19C178.26,627.08 177.86,629.32 185.05,586.50C188.38,566.70 191.33,549.71 191.62,548.75C192.10,547.10 196.52,547.00 266.02,547.00L339.90,547.00L343.33,553.25C349.77,565.01 383.75,626.47 408.71,671.50C422.42,696.25 444.85,736.75 458.55,761.50C478.54,797.61 484.46,807.51 488.52,811.60C498.17,821.34 511.28,827.98 527.50,831.35C531.70,832.22 696.57,831.92 718.00,831.00ZM665.50,722.51C646.19,720.95 623.00,715.29 623.00,712.12C623.00,711.67 623.41,709.99 623.90,708.40C624.40,706.80 625.57,702.12 626.49,698.00C628.12,690.76 630.50,680.67 636.95,653.75C644.19,623.51 646.33,614.61 649.99,599.50C652.12,590.70 654.81,579.45 655.96,574.50C657.12,569.55 659.40,560.23 661.03,553.78C662.66,547.33 664.00,541.82 664.00,541.53C664.00,541.24 678.29,541.00 695.75,541.01C748.01,541.03 771.59,544.80 796.60,557.13C815.54,566.47 828.24,578.83 836.05,595.50C841.53,607.18 843.45,616.92 843.36,632.50C843.06,684.95 807.79,716.48 742.14,722.98C728.62,724.31 684.56,724.05 665.50,722.51ZM520.88,629.87C520.06,628.57 515.22,617.72 510.14,605.76C505.06,593.81 497.32,576.14 492.95,566.51C488.58,556.88 485.00,548.55 485.00,548.00C485.00,547.36 495.32,547.00 514.00,547.00C540.85,547.00 543.00,547.13 543.00,548.73C543.00,549.69 539.80,562.40 535.88,576.98C531.97,591.57 527.33,609.97 525.57,617.87C522.54,631.55 522.32,632.13 520.88,629.87ZM208.86,438.52C208.60,438.26 210.07,426.22 212.13,411.77C214.19,397.32 217.49,373.80 219.46,359.50C221.43,345.20 223.49,330.57 224.04,327.00C224.59,323.43 225.41,317.80 225.86,314.50L226.69,308.50L232.39,320.35C235.52,326.87 243.41,344.65 249.92,359.85C262.12,388.34 271.06,408.46 279.91,427.35C282.71,433.32 285.00,438.39 285.00,438.60C285.00,439.17 209.43,439.09 208.86,438.52ZM687.00,436.24C687.00,435.66 690.63,421.76 695.06,405.34C699.49,388.93 708.08,357.05 714.15,334.50C720.22,311.95 725.76,291.48 726.46,289.00L727.73,284.50L740.12,284.64C754.61,284.80 768.99,287.45 782.15,292.40C794.51,297.04 801.39,301.39 810.15,310.11C818.53,318.46 823.43,327.09 826.56,339.00C828.92,347.96 828.92,367.24 826.57,375.98C818.28,406.78 791.76,426.39 748.00,434.10C734.62,436.46 687.00,438.13 687.00,436.24Z';
}

function naab_logo_svg($idSuffix = 'brand')
{
    $gradId = 'naab-grad-' . preg_replace('/[^a-z0-9_-]/i', '', (string) $idSuffix);
    return '<svg class="naab-logo" viewBox="18 170 988 672" xmlns="http://www.w3.org/2000/svg" aria-hidden="true" focusable="false">'
        . '<defs><linearGradient id="' . $gradId . '" x1="0%" y1="0%" x2="100%" y2="100%">'
        . '<stop offset="0%" stop-color="#92b4ff"/>'
        . '<stop offset="55%" stop-color="#648ff0"/>'
        . '<stop offset="100%" stop-color="#46b8c5"/>'
        . '</linearGradient></defs>'
        . '<path fill="url(#' . $gradId . ')" fill-rule="evenodd" d="' . naab_brand_path() . '"/>'
        . '</svg>';
}

function naab_favicon_data_uri()
{
    static $uri = null;
    if ($uri === null) {
        $svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">'
            . '<defs><linearGradient id="g" x1="0%" y1="0%" x2="100%" y2="100%">'
            . '<stop offset="0%" stop-color="#92b4ff"/>'
            . '<stop offset="55%" stop-color="#648ff0"/>'
            . '<stop offset="100%" stop-color="#46b8c5"/>'
            . '</linearGradient></defs>'
            . '<rect width="1024" height="1024" rx="220" fill="#10141c"/>'
            . '<rect x="24" y="24" width="976" height="976" rx="196" fill="#151b26" stroke="#303b4a" stroke-width="24"/>'
            . '<g transform="translate(512 512) scale(0.76) translate(-512 -506)">'
            . '<path fill="url(#g)" fill-rule="evenodd" d="' . naab_brand_path() . '"/>'
            . '</g></svg>';
        $uri = 'data:image/svg+xml,' . rawurlencode($svg);
    }
    return $uri;
}

function naab_csrf_field($csrf)
{
    return '<input type="hidden" name="csrf" value="' . naab_e($csrf) . '">';
}

function naab_hidden_fields($csrf, $action)
{
    return '<input type="hidden" name="action" value="' . naab_e($action) . '">' . naab_csrf_field($csrf);
}

/**
 * Show/hide toggle for one password field. The accessible name is unique
 * per field ("Show: Create password") and changes with state, so no
 * aria-pressed is used (name-change and pressed state would be redundant).
 * data-aria-show/hide carry the full names for the JS toggle update; the
 * visible text stays the short Show/Hide.
 */
function naab_pw_toggle($fieldId, $fieldLabelKey)
{
    $fieldLabel = naab_label($fieldLabelKey);
    $showName = naab_label('ui.show_password') . ': ' . $fieldLabel;
    $hideName = naab_label('ui.hide_password') . ': ' . $fieldLabel;
    return '<button type="button" class="pw-toggle" aria-controls="' . naab_e($fieldId) . '"'
        . ' aria-label="' . naab_e($showName) . '"'
        . ' data-toggle-password="' . naab_e($fieldId) . '"'
        . ' data-label-show="' . naab_e(naab_label('ui.show_password')) . '"'
        . ' data-label-hide="' . naab_e(naab_label('ui.hide_password')) . '"'
        . ' data-aria-show="' . naab_e($showName) . '"'
        . ' data-aria-hide="' . naab_e($hideName) . '">'
        . naab_e(naab_label('ui.show_password')) . '</button>';
}

/** Strength meter markup: a real meter for AT, updated by JS. */
function naab_strength_meter($fieldId)
{
    return '<div class="strength" id="strength-' . naab_e($fieldId) . '" role="meter"'
        . ' aria-label="' . naab_e(naab_label('ui.password_strength')) . '"'
        . ' aria-valuemin="0" aria-valuemax="4" aria-valuenow="0"'
        . ' data-strength-for="' . naab_e($fieldId) . '"'
        . ' data-label-weak="' . naab_e(naab_label('setup.strength_weak')) . '"'
        . ' data-label-fair="' . naab_e(naab_label('setup.strength_fair')) . '"'
        . ' data-label-good="' . naab_e(naab_label('setup.strength_good')) . '"'
        . ' data-label-strong="' . naab_e(naab_label('setup.strength_strong')) . '">'
        . '<span class="strength-track"><i></i></span><span class="strength-text" aria-live="polite"></span></div>';
}

function naab_badge($status)
{
    $map = [
        NStatus::GOOD => 'good', NStatus::WARNING => 'warning', NStatus::CRITICAL => 'critical',
        NStatus::INFO => 'info', NStatus::UNKNOWN => 'unknown',
    ];
    $cls = isset($map[$status]) ? $map[$status] : 'unknown';
    return '<span class="badge ' . $cls . '">' . naab_e(naab_label('status.' . $cls)) . '</span>';
}

function naab_item_search_text(array $item)
{
    $bits = [naab_label($item['label']), (string) $item['value']];
    if ($item['desc']) {
        $bits[] = naab_label($item['desc']);
    }
    if ($item['source']) {
        $bits[] = $item['source'];
    }
    if ($item['rec']) {
        $bits[] = naab_recommendation_text($item['rec']);
    }
    foreach ($item['details'] as $detail) {
        $bits[] = naab_label($detail['label']) . ' ' . $detail['value'];
    }
    return naab_e(naab_lower(implode(' ', $bits)));
}

function naab_render_item_extras(array $item, $print = false)
{
    $html = '';
    if (!empty($item['rec'])) {
        $text = naab_recommendation_text($item['rec']);
        if ($text) {
            $html .= '<div class="rec">' . naab_icon('alert') . '<span>' . naab_e($text) . '</span></div>';
        }
    }
    if (!empty($item['details'])) {
        $html .= '<details class="det"' . ($print ? ' open' : '') . '><summary>' . naab_icon('chevron') . naab_e(naab_label('ui.details')) . '</summary><div class="det-body">';
        foreach ($item['details'] as $detail) {
            $html .= '<div class="det-row"><b>' . naab_e(naab_label($detail['label'])) . '</b><span>' . naab_e($detail['value']) . '</span></div>';
        }
        $html .= '</div></details>';
    }
    return $html;
}

function naab_render_item_row(array $item, $print = false)
{
    $status = $item['status'];
    $html = '<tr class="row" data-status="' . naab_e($status) . '" data-search="' . naab_item_search_text($item) . '">';
    $html .= '<th scope="row">' . naab_e(naab_label($item['label']));
    if (!empty($item['desc'])) {
        $html .= '<span class="k-desc">' . naab_e(naab_label($item['desc'])) . '</span>';
    }
    $html .= '</th>';

    $html .= '<td><div class="vline">';
    if ($item['value'] === null || $item['value'] === '') {
        $html .= '<span class="val v-null">— ' . naab_e(naab_label('ui.unknown')) . '</span>';
    } else {
        $html .= '<span class="val">' . naab_e($item['value']) . '</span>';
        if (!$print) {
            $html .= '<button type="button" class="copy js-copy js-only" data-copy="' . naab_e($item['value']) . '" data-fail="' . naab_e(naab_label('ui.copy_failed')) . '" data-copied="' . naab_e(naab_label('ui.copied')) . '" aria-label="' . naab_e(naab_label('ui.copy')) . ': ' . naab_e(naab_label($item['label'])) . '" title="' . naab_e(naab_label('ui.copy')) . '">' . naab_icon('copy') . '</button>';
        }
    }
    $html .= '</div>';

    if ($item['progress'] !== null) {
        $pct = (float) $item['progress'];
        $html .= '<div class="progress-line"><progress value="' . naab_e((string) $pct) . '" max="100" aria-label="' . naab_e(naab_label($item['label'])) . '"></progress><span class="pct">' . naab_e((string) $pct) . '%</span></div>';
    }

    if (!empty($item['source'])) {
        $html .= '<span class="meta-line">' . naab_e(naab_label('ui.source')) . ': ' . naab_e($item['source']) . '</span>';
    }
    $html .= naab_render_item_extras($item, $print);
    $html .= '</td>';
    $html .= '<td>' . naab_badge($status) . '</td>';
    $html .= '</tr>';
    return $html;
}

function naab_render_group(array $group, $print = false)
{
    $html = '<div class="group" data-group>';
    $html .= '<h3>' . naab_e(naab_label($group['label'])) . '</h3>';
    if (!empty($group['note'])) {
        $html .= '<div class="group-note">' . naab_icon('info') . '<span>' . naab_e(naab_label($group['note'])) . '</span></div>';
    }

    if (!empty($group['columns'])) {
        $html .= '<div class="table-wrap" tabindex="0" role="region" aria-label="' . naab_e(naab_label($group['label'])) . '">';
        $html .= '<table class="grid"><thead><tr>';
        foreach ($group['columns'] as $col) {
            $html .= '<th scope="col">' . naab_e(naab_label($col)) . '</th>';
        }
        $html .= '<th scope="col">' . naab_e(naab_label('ui.status')) . '</th>';
        $html .= '</tr></thead><tbody>';
        foreach ($group['items'] as $item) {
            $rowCells = isset($item['cells']) && is_array($item['cells']) ? $item['cells'] : [];
            $searchParts = [isset($item['search']) ? $item['search'] : '', implode(' ', $rowCells)];
            if (!empty($item['desc'])) {
                $searchParts[] = naab_label($item['desc']);
            }
            if (!empty($item['rec'])) {
                $searchParts[] = naab_recommendation_text($item['rec']);
            }
            if (!empty($item['details']) && is_array($item['details'])) {
                foreach ($item['details'] as $detail) {
                    $searchParts[] = naab_label($detail['label']) . ' ' . $detail['value'];
                }
            }
            $searchBase = implode(' ', $searchParts);
            $html .= '<tr class="row" data-status="' . naab_e($item['status']) . '" data-search="' . naab_e(naab_lower($searchBase)) . '">';
            $isIni = (isset($group['type']) && $group['type'] === 'ini');
            foreach ($rowCells as $i => $cell) {
                $html .= '<td>';
                if ($isIni && $i === 0) {
                    $html .= '<span class="ini-name">' . naab_e($cell) . '</span>';
                    if (!empty($item['overridden'])) {
                        $html .= '<span class="overridden" title="' . naab_e(naab_label('ini.overridden')) . '">' . naab_e(naab_label('ini.overridden')) . '</span>';
                    }
                    if (!empty($item['desc'])) {
                        $html .= '<span class="ini-desc">' . naab_e(naab_label($item['desc'])) . '</span>';
                    }
                } else {
                    $html .= naab_e($cell);
                }
                if ($i === 0) {
                    $html .= naab_render_item_extras($item, $print);
                }
                $html .= '</td>';
            }
            $html .= '<td>' . naab_badge($item['status']) . '</td>';
            $html .= '</tr>';
        }
        $html .= '</tbody></table></div>';
    } elseif (!empty($group['items'])) {
        $html .= '<table class="kv"><thead><tr><th scope="col">' . naab_e(naab_label('ui.item')) . '</th><th scope="col">' . naab_e(naab_label('ui.value')) . '</th><th scope="col">' . naab_e(naab_label('ui.status')) . '</th></tr></thead><tbody>';
        foreach ($group['items'] as $item) {
            $html .= naab_render_item_row($item, $print);
        }
        $html .= '</tbody></table>';
    } else {
        $html .= '<p class="empty">' . naab_e(naab_label('ui.not_available')) . '</p>';
    }

    $html .= '</div>';
    return $html;
}

function naab_section_counts(array $section)
{
    $counts = ['good' => 0, 'warning' => 0, 'critical' => 0, 'unknown' => 0, 'info' => 0, 'total' => 0];
    foreach ($section['groups'] as $group) {
        if (empty($group['items'])) {
            continue;
        }
        foreach ($group['items'] as $entry) {
            if (array_key_exists('counted', $entry) && !$entry['counted']) {
                continue;
            }
            $s = isset($entry['status']) ? $entry['status'] : NStatus::UNKNOWN;
            if (!isset($counts[$s])) {
                $s = NStatus::UNKNOWN;
            }
            $counts[$s]++;
            $counts['total']++;
        }
    }
    return $counts;
}

function naab_nav_dot(array $counts)
{
    if ($counts['critical'] > 0) {
        return 'critical';
    }
    if ($counts['warning'] > 0) {
        return 'warning';
    }
    if ($counts['good'] > 0) {
        return 'good';
    }
    return '';
}

function naab_render_section(array $section, $print = false)
{
    $counts = naab_section_counts($section);
    $secId = naab_e($section['id']);
    $isDefaultOpen = $print || $section['id'] === 'overview';
    $cls = 'section' . ($isDefaultOpen ? '' : ' is-collapsed');
    $html = '<section class="' . $cls . '" id="sec-' . $secId . '" aria-labelledby="h-' . $secId . '">';

    $metaHtml = '<span class="head-meta">';
    if ($counts['critical'] > 0) {
        $metaHtml .= '<span class="count-pill critical">' . $counts['critical'] . ' ' . naab_e(naab_label('ui.critical')) . '</span>';
    }
    if ($counts['warning'] > 0) {
        $metaHtml .= '<span class="count-pill warning">' . $counts['warning'] . ' ' . naab_e(naab_label('ui.warning')) . '</span>';
    }
    $metaHtml .= '<span class="count-pill">' . $counts['total'] . '</span>';
    $metaHtml .= '</span>';

    if ($print) {
        $html .= '<div class="section-head section-head-static"><span class="sec-icon">' . naab_icon($section['icon']) . '</span>';
        $html .= '<h2 id="h-' . $secId . '" class="sec-title">' . naab_e(naab_label($section['label'])) . '</h2>';
        $html .= $metaHtml . '</div>';
    } else {
        // No-JS: a plain heading, nothing dead-focusable. The dashboard
        // script upgrades this span into the toggle <button> (with
        // aria-expanded/aria-controls) when it runs.
        $html .= '<div class="section-head"><h2 id="h-' . $secId . '" class="sec-heading">';
        $html .= '<span class="section-toggle section-toggle-static" data-section-toggle>';
        $html .= '<span class="sec-icon">' . naab_icon($section['icon']) . '</span>';
        $html .= '<span class="sec-title">' . naab_e(naab_label($section['label'])) . '</span>';
        $html .= $metaHtml;
        $html .= '<span class="sec-chevron" aria-hidden="true">' . naab_icon('chevron') . '</span>';
        $html .= '</span></h2></div>';
    }

    $html .= '<div class="section-body" id="sec-body-' . $secId . '">';

    if (!empty($section['metrics'])) {
        $html .= '<div class="metric-grid">';
        foreach ($section['metrics'] as $metric) {
            $status = isset($metric['status']) ? $metric['status'] : NStatus::INFO;
            $html .= '<div class="metric" data-status="' . naab_e($status) . '">';
            $html .= '<span class="metric-label">' . naab_e(naab_label($metric['label'])) . '</span>';
            $html .= '<span class="metric-value' . ($metric['value'] === null || $metric['value'] === '' ? ' v-null' : '') . '">' . naab_e($metric['value'] !== null && $metric['value'] !== '' ? $metric['value'] : '— ' . naab_label('ui.unknown')) . '</span>';
            if ($metric['progress'] !== null) {
                $html .= '<span class="metric-progress"><progress value="' . naab_e((string) (float) $metric['progress']) . '" max="100" aria-label="' . naab_e(naab_label($metric['label'])) . '"></progress><span class="pct">' . naab_e((string) $metric['progress']) . '%</span></span>';
            }
            $html .= '</div>';
        }
        $html .= '</div>';
    }

    foreach ($section['groups'] as $group) {
        $html .= naab_render_group($group, $print);
    }

    if (!empty($section['notes'])) {
        $html .= '<div class="notes">' . naab_icon('info') . '<div>';
        foreach ($section['notes'] as $note) {
            $html .= '<p>' . naab_e(naab_label($note)) . '</p>';
        }
        $html .= '</div></div>';
    }

    $html .= '</div></section>';
    return $html;
}

function naab_render_document_head($title, $nonce, $extraClass = '', $withJsFlag = true)
{
    $html = '<!doctype html><html lang="en" dir="ltr"><head>';
    $html .= '<meta charset="utf-8">';
    $html .= '<meta name="viewport" content="width=device-width, initial-scale=1">';
    $html .= '<meta name="robots" content="noindex,nofollow,noarchive">';
    $html .= '<meta name="color-scheme" content="dark">';
    $html .= '<meta name="theme-color" content="#10141c">';
    $html .= '<meta name="application-name" content="NaaB SysCheck">';
    $html .= '<meta name="author" content="NaaB Tech">';
    $html .= '<link rel="icon" type="image/svg+xml" href="' . naab_e(naab_favicon_data_uri()) . '">';
    $html .= '<title>' . naab_e($title) . '</title>';
    $html .= '<style nonce="' . naab_e($nonce) . '">' . naab_css() . '</style>';
    if ($withJsFlag) {
        $html .= '<script nonce="' . naab_e($nonce) . '">document.documentElement.classList.add(\'has-js\');</script>';
    }
    $html .= '</head><body class="' . naab_e($extraClass) . '">';
    return $html;
}

function naab_render_footer_brand()
{
    return naab_e(naab_label('ui.footer'))
        . ' · <a href="https://naabtech.ir" target="_blank" rel="noopener noreferrer">NaaB Tech</a>'
        . ' · <a href="https://github.com/NaaBTech/naab-syscheck" target="_blank" rel="noopener noreferrer">GitHub</a>';
}

function naab_render_actions($csrf)
{
    $self = naab_self_url();
    $html = '<div class="top-actions">';

    $html .= '<a class="btn" href="' . naab_e($self . '?view=settings') . '" title="' . naab_e(naab_label('ui.settings')) . '" aria-label="' . naab_e(naab_label('ui.settings')) . '">' . naab_icon('sliders') . '<span class="lbl">' . naab_e(naab_label('ui.settings')) . '</span></a>';

    $html .= '<form class="inline" method="post" action="' . naab_e($self . '?action=refresh') . '">' . naab_hidden_fields($csrf, 'refresh');
    $html .= '<button class="btn" type="submit" title="' . naab_e(naab_label('ui.refresh')) . '" aria-label="' . naab_e(naab_label('ui.refresh')) . '">' . naab_icon('refresh') . '<span class="lbl">' . naab_e(naab_label('ui.refresh')) . '</span></button></form>';

    $html .= '<button class="btn js-only" type="button" id="copy-report" data-copied="' . naab_e(naab_label('ui.copied')) . '" data-failed="' . naab_e(naab_label('ui.copy_failed')) . '" title="' . naab_e(naab_label('ui.copy_report')) . '" aria-label="' . naab_e(naab_label('ui.copy_report')) . '">' . naab_icon('copy') . '<span class="lbl">' . naab_e(naab_label('ui.copy_report')) . '</span></button>';

    $html .= '<form class="inline" method="post" action="' . naab_e($self . '?action=export') . '">' . naab_hidden_fields($csrf, 'export');
    $html .= '<button class="btn" type="submit" title="' . naab_e(naab_label('ui.export_json')) . '" aria-label="' . naab_e(naab_label('ui.export_json')) . '">' . naab_icon('download') . '<span class="lbl">' . naab_e(naab_label('ui.export_json')) . '</span></button></form>';

    $html .= '<form class="inline" method="post" action="' . naab_e($self . '?action=export_shareable') . '">' . naab_hidden_fields($csrf, 'export_shareable');
    $html .= '<button class="btn" type="submit" title="' . naab_e(naab_label('ui.export_shareable')) . '" aria-label="' . naab_e(naab_label('ui.export_shareable')) . '">' . naab_icon('download') . '<span class="lbl">' . naab_e(naab_label('ui.export_shareable')) . '</span></button></form>';

    $html .= '<a class="btn" href="' . naab_e($self . '?action=print') . '" target="_blank" rel="noopener noreferrer" title="' . naab_e(naab_label('ui.print')) . '" aria-label="' . naab_e(naab_label('ui.print')) . '">' . naab_icon('print') . '<span class="lbl">' . naab_e(naab_label('ui.print')) . '</span></a>';

    $html .= '<form class="inline" method="post" action="' . naab_e($self . '?action=logout') . '" data-confirm="' . naab_e(naab_label('ui.logout_confirm')) . '">' . naab_hidden_fields($csrf, 'logout');
    $html .= '<button class="btn btn-quiet" type="submit" title="' . naab_e(naab_label('ui.logout')) . '" aria-label="' . naab_e(naab_label('ui.logout')) . '">' . naab_icon('logout') . '<span class="lbl">' . naab_e(naab_label('ui.logout')) . '</span></button></form>';
    $html .= '</div>';
    return $html;
}

function naab_render_dashboard(array $report, $csrf, $nonce, $print = false)
{
    $summary = $report['summary'];
    $env = $report['environment'];

    $html = naab_render_document_head('NaaB SysCheck — ' . naab_label($print ? 'ui.report' : 'ui.dashboard'), $nonce, $print ? 'print-view' : '', !$print);

    if (!$print) {
        $html .= '<a class="skip" href="#main">' . naab_e(naab_label('ui.skip')) . '</a>';
        $html .= '<header class="topbar"><div class="topbar-in">';
        $html .= '<div class="brand"><span class="brand-mark">' . naab_logo_svg('topbar') . '</span><div><div class="brand-name">' . naab_e(naab_label('app.name')) . '</div><div class="brand-sub">' . naab_e(naab_label('app.tagline')) . '</div></div></div>';
        $html .= naab_render_actions($csrf);
        $html .= '</div></header>';
    } else {
        $html .= '<div class="shell print-shell">';
        $html .= '<div class="print-head"><h1>' . naab_e(naab_label('app.name')) . '</h1><p>' . naab_e(naab_label('app.tagline')) . ' · v' . naab_e($report['app_version']) . ' · ' . naab_e(naab_label('ui.generated_at')) . ' ' . naab_e(date('Y-m-d H:i:s T', $report['generated_at'])) . '</p></div>';
    }

    if (!$print) {
        $html .= '<div class="shell">';
        $html .= '<aside class="sidebar" aria-label="' . naab_e(naab_label('ui.nav')) . '">';
        $html .= '<div class="side-title">' . naab_e(naab_label('ui.nav')) . '</div><nav class="nav">';
        foreach ($report['sections'] as $section) {
            $counts = naab_section_counts($section);
            $dot = naab_nav_dot($counts);
            $html .= '<a href="#sec-' . naab_e($section['id']) . '">' . naab_icon($section['icon']) . '<span>' . naab_e(naab_label($section['label'])) . '</span>';
            if ($dot !== '') {
                $html .= '<span class="nav-dot ' . $dot . '" aria-hidden="true"></span>';
                $srParts = [];
                if ($counts['critical'] > 0) {
                    $srParts[] = $counts['critical'] . ' ' . naab_label('ui.critical');
                }
                if ($counts['warning'] > 0) {
                    $srParts[] = $counts['warning'] . ' ' . naab_label('ui.warning');
                }
                $html .= '<span class="sr-only"> (' . naab_e(implode(', ', $srParts)) . ')</span>';
            }
            $html .= '</a>';
        }
        $html .= '<div class="nav-sep"></div>';
        $html .= '<a href="' . naab_e(naab_self_url() . '?view=settings') . '">' . naab_icon('sliders') . '<span>' . naab_e(naab_label('ui.settings')) . '</span></a>';
        $html .= '</nav>';
        $html .= '<div class="side-foot"><span>' . naab_e(naab_label('ui.generated_at')) . '</span><span>' . naab_e(date('Y-m-d H:i:s T', $report['generated_at'])) . '</span><span>v' . naab_e($report['app_version']) . '</span></div>';
        $html .= '</aside>';
    }

    $html .= '<main class="main" id="main" tabindex="-1">';

    if (!$print && NaabStore::isTemporary()) {
        $html .= '<div class="alert error" role="alert">' . naab_icon('alert') . '<span>' . naab_e(naab_label('ui.tmp_storage_banner')) . '</span></div>';
    }

    $html .= '<div class="hero">';
    // The server print view already has its own <h1> in .print-head; the
    // hero title must not become a second top-level heading there.
    $heroTag = $print ? 'span' : 'h1';
    $heroClassAttr = $print ? ' class="hero-h1"' : '';
    $html .= '<' . $heroTag . $heroClassAttr . '>' . naab_icon('grid') . naab_e(naab_label('ui.dashboard')) . '</' . $heroTag . '>';
    $html .= '<div class="hero-meta">';
    $html .= '<span>' . naab_icon('server') . naab_e($env['hostname'] !== null ? $env['hostname'] : naab_label('ui.unknown')) . '</span>';
    $html .= '<span>' . naab_icon('clock') . naab_e($report['generated_iso']) . '</span>';
    $html .= '<span>' . naab_icon('code') . 'PHP ' . naab_e(defined('PHP_VERSION') ? PHP_VERSION : '') . '</span>';
    $envContainerLabel = $env['container'] !== null
        ? naab_label('env.' . $env['container'], $env['container'])
        : naab_label('env.none_detected');
    $html .= '<span>' . naab_icon('layers') . naab_e(naab_label('ui.environment')) . ': ' . naab_e($envContainerLabel) . '</span>';
    $html .= '</div>';
    $html .= '<div class="hero-note">' . naab_e(naab_label('ui.snapshot_note')) . '</div>';
    $html .= '<div class="stats">';
    $statDefs = [
        ['good', 'ui.good_checks'],
        ['warning', 'ui.warning_checks'],
        ['critical', 'ui.critical_checks'],
        ['unknown', 'ui.unknown_checks'],
        ['total', 'ui.total_checks'],
    ];
    foreach ($statDefs as $def) {
        $count = isset($summary[$def[0]]) ? $summary[$def[0]] : 0;
        $html .= '<div class="stat ' . ($def[0] === 'total' ? '' : $def[0]) . '"><b>' . naab_e((string) $count) . '</b><span><i></i>' . naab_e(naab_label($def[1])) . '</span></div>';
    }
    $html .= '</div>';
    $uniqueChecks = isset($summary['unique_checks']) ? (int) $summary['unique_checks'] : (int) $summary['total'];
    $uniqueFindings = isset($summary['unique_findings']) ? (int) $summary['unique_findings'] : 0;
    $html .= '<div class="hero-note">' . naab_e(naab_label('ui.count_scope')) . ' <b>' . naab_e((string) $uniqueChecks) . '</b> ' . naab_e(naab_label('ui.unique_checks')) . ' · <b>' . naab_e((string) $uniqueFindings) . '</b> ' . naab_e(naab_label('ui.actionable_findings')) . '</div>';
    $html .= '</div>';

    if (!$print) {
        $html .= '<div class="toolbar">';
        $html .= '<label class="search js-only">' . naab_icon('search') . '<span class="sr-only">' . naab_e(naab_label('ui.search')) . '</span><input id="diagnostic-search" type="search" autocomplete="off" placeholder="' . naab_e(naab_label('ui.search_placeholder')) . '" aria-keyshortcuts="/"></label>';
        $html .= '<label class="toggle js-only"><input type="checkbox" id="issues-only">' . naab_e(naab_label('ui.issues_only')) . '</label>';
        $html .= '<button type="button" class="btn" id="toggle-sections" data-label-expand="' . naab_e(naab_label('ui.expand_sections')) . '" data-label-collapse="' . naab_e(naab_label('ui.collapse_sections')) . '">' . naab_icon('layers') . '<span>' . naab_e(naab_label('ui.expand_sections')) . '</span></button>';
        $html .= '<button type="button" class="btn" id="expand-all" data-label-expand="' . naab_e(naab_label('ui.expand_all')) . '" data-label-collapse="' . naab_e(naab_label('ui.collapse_all')) . '">' . naab_icon('chevron') . '<span>' . naab_e(naab_label('ui.expand_all')) . '</span></button>';
        $html .= '<span class="result-count" id="result-count" aria-live="polite" data-results-label="' . naab_e(naab_label('ui.results')) . '"></span>';
        $html .= '<span class="sr-only" id="copy-feedback" role="status" aria-live="polite"></span>';
        $html .= '</div>';
        $html .= '<div id="no-results" class="empty" hidden>' . naab_e(naab_label('ui.no_results')) . '</div>';
    }

    foreach ($report['sections'] as $section) {
        $html .= naab_render_section($section, $print);
    }

    if (!empty($report['collector_errors'])) {
        $html .= '<section class="section" id="sec-collector_errors" aria-labelledby="h-collector_errors"><div class="group"><h2 id="h-collector_errors">' . naab_e(naab_label('ui.collector_errors')) . '</h2><p class="empty">' . naab_e(naab_label('note.collector_errors')) . '</p></div></section>';
    }

    $html .= '</main>';

    if (!$print) {
        $html .= '</div>';
        $html .= '<footer class="page-foot"><span>' . naab_render_footer_brand() . '</span><span>' . naab_e(naab_label('ui.snapshot')) . ' · v' . naab_e($report['app_version']) . '</span></footer>';
    } else {
        $html .= '</div>';
    }

    if (!$print) {
        $html .= '<script nonce="' . naab_e($nonce) . '">' . naab_js() . '</script>';
    }
    $html .= '</body></html>';
    return $html;
}

/* ---------------------------------------------------------------------------
 * Authentication / setup / error pages
 * -------------------------------------------------------------------------*/

function naab_render_auth_layout($title, $nonce, $contentHtml)
{
    $html = naab_render_document_head($title, $nonce, 'auth-body', true);
    $html .= '<a class="skip" href="#main">' . naab_e(naab_label('ui.skip')) . '</a>';
    $html .= '<main class="auth-wrap" id="main" tabindex="-1">';
    $html .= '<div class="auth-card">';
    $html .= '<div class="auth-brand"><span class="brand-mark">' . naab_logo_svg('auth') . '</span><div><h1>' . naab_e(naab_label('app.name')) . '</h1><p>' . naab_e(naab_label('app.tagline')) . '</p></div></div>';
    $html .= $contentHtml;
    $html .= '</div>';
    $html .= '<p class="auth-foot">' . naab_render_footer_brand() . '</p>';
    $html .= '</main>';
    $html .= '<script nonce="' . naab_e($nonce) . '">' . naab_auth_js() . '</script>';
    $html .= '</body></html>';
    return $html;
}

function naab_http_warning_html()
{
    if (naab_is_https()) {
        return '';
    }
    // Suppress only for a genuinely local client: the resolved client IP
    // (trusted-proxy aware) is loopback AND no forwarding headers are
    // present. REMOTE_ADDR loopback alone is also true behind a local
    // reverse proxy serving remote users over plain HTTP, and a
    // SERVER_NAME of "localhost" proves nothing about the client.
    $forwarded = false;
    foreach (['HTTP_X_FORWARDED_FOR', 'HTTP_X_FORWARDED_PROTO', 'HTTP_X_FORWARDED_SSL', 'HTTP_FORWARDED', 'HTTP_X_REAL_IP'] as $header) {
        if (!empty($_SERVER[$header])) {
            $forwarded = true;
            break;
        }
    }
    if (!$forwarded && naab_ip_in_list(naab_client_ip(), ['127.0.0.0/8', '::1'])) {
        return '';
    }
    return '<div class="alert error" role="alert">' . naab_icon('alert') . '<span>' . naab_e(naab_label('ui.http_warning')) . '</span></div>';
}

function naab_render_login($csrf, $nonce, $errorKey = null, $lockedSeconds = 0)
{
    $content = naab_http_warning_html();
    $hasLoginError = $lockedSeconds > 0 || $errorKey !== null;
    if ($lockedSeconds > 0) {
        $content .= '<div class="alert error" id="login-error" role="alert" tabindex="-1" data-focus>' . naab_icon('lock') . '<span>' . naab_e(naab_label('ui.login_locked')) . ' ' . (int) $lockedSeconds . ' ' . naab_e(naab_label('ui.login_locked_wait')) . '</span></div>';
    } elseif ($errorKey !== null) {
        $content .= '<div class="alert error" id="login-error" role="alert" tabindex="-1" data-focus>' . naab_icon('alert') . '<span>' . naab_e(naab_label($errorKey)) . '</span></div>';
    }
    $content .= '<h2>' . naab_e(naab_label('ui.login')) . '</h2><p class="auth-sub">' . naab_e(naab_label('ui.login_hint')) . '</p>';
    $content .= '<form method="post" action="' . naab_e(naab_self_url() . '?action=login') . '" autocomplete="off">';
    $content .= naab_hidden_fields($csrf, 'login');
    $content .= '<div class="field"><label for="pw">' . naab_e(naab_label('ui.password')) . '</label>';
    // On error the alert (role=alert) must not be skipped: no autofocus,
    // and the field is programmatically associated with the message.
    $pwAttrs = $hasLoginError ? ' aria-invalid="true" aria-describedby="login-error"' : ' autofocus';
    $content .= '<div class="pw-wrap"><input id="pw" name="password" type="password" required' . $pwAttrs . ' maxlength="1024" autocomplete="current-password" spellcheck="false">';
    $content .= naab_pw_toggle('pw', 'ui.password') . '</div></div>';
    $content .= '<button class="btn btn-primary auth-btn" type="submit">' . naab_icon('lock') . naab_e(naab_label('ui.sign_in')) . '</button>';
    $content .= '</form>';
    $content .= '<details class="recovery"><summary>' . naab_e(naab_label('login.recovery_title')) . '</summary>';
    $content .= '<p>' . naab_e(naab_label('login.recovery_body')) . '</p><ol>';
    $content .= '<li>' . naab_e(naab_label('login.recovery_step_1')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('login.recovery_step_2')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('login.recovery_step_3')) . '</li>';
    $content .= '</ol><p>' . naab_e(naab_label('login.recovery_note')) . '</p></details>';
    return naab_render_auth_layout(naab_label('ui.login'), $nonce, $content);
}

function naab_render_setup($csrf, $nonce, $errorKey = null)
{
    $content = naab_http_warning_html();
    if ($errorKey !== null) {
        $content .= '<div class="alert error" role="alert" tabindex="-1" data-focus>' . naab_icon('alert') . '<span>' . naab_e(naab_label($errorKey)) . '</span></div>';
    }
    $content .= '<h2>' . naab_e(naab_label('setup.welcome')) . '</h2>';
    $content .= '<p class="auth-sub">' . naab_e(naab_label('setup.intro')) . '</p>';
    $content .= '<form method="post" action="' . naab_e(naab_self_url() . '?action=setup') . '" autocomplete="off">';
    $content .= naab_hidden_fields($csrf, 'setup');
    $content .= '<div class="field"><label for="setup-pw">' . naab_e(naab_label('setup.create_password')) . '</label>';
    // Autofocus only with no error, consistent with login: an error alert
    // (focused via data-focus) must not be skipped.
    $setupPwAttrs = $errorKey === null ? ' autofocus' : '';
    $content .= '<div class="pw-wrap"><input id="setup-pw" name="password" type="password" required' . $setupPwAttrs . ' minlength="12" maxlength="1024" autocomplete="new-password" spellcheck="false" aria-describedby="setup-pw-hint strength-setup-pw">';
    $content .= naab_pw_toggle('setup-pw', 'setup.create_password') . '</div>';
    $content .= '<p class="field-hint" id="setup-pw-hint">' . naab_e(naab_label('setup.password_hint')) . '</p>';
    $content .= naab_strength_meter('setup-pw') . '</div>';
    $content .= '<div class="field"><label for="setup-pw2">' . naab_e(naab_label('setup.confirm_password')) . '</label>';
    $content .= '<div class="pw-wrap"><input id="setup-pw2" name="password_confirm" type="password" required minlength="12" maxlength="1024" autocomplete="new-password" spellcheck="false">';
    $content .= naab_pw_toggle('setup-pw2', 'setup.confirm_password') . '</div></div>';
    $content .= '<button class="btn btn-primary auth-btn" type="submit">' . naab_icon('shield') . naab_e(naab_label('setup.submit')) . '</button>';
    $content .= '</form>';
    $content .= '<p class="auth-foot">' . naab_e(naab_label('setup.once_note')) . '</p>';
    $content .= '<p class="auth-foot">' . naab_e(naab_label('setup.deploy_note')) . '</p>';
    $content .= '<details class="recovery"><summary>' . naab_e(naab_label('login.recovery_title')) . '</summary>';
    $content .= '<p>' . naab_e(naab_label('login.recovery_body')) . '</p><ol>';
    $content .= '<li>' . naab_e(naab_label('login.recovery_step_1')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('login.recovery_step_2')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('login.recovery_step_3')) . '</li>';
    $content .= '</ol><p>' . naab_e(naab_label('login.recovery_note')) . '</p></details>';
    return naab_render_auth_layout(naab_label('setup.welcome'), $nonce, $content);
}

function naab_render_settings($csrf, $nonce, array $settings, array $messages = [])
{
    $self = naab_self_url();
    $html = naab_render_document_head(naab_label('settings.title') . ' — ' . naab_label('app.name'), $nonce, '', true);
    $html .= '<a class="skip" href="#main">' . naab_e(naab_label('ui.skip')) . '</a>';
    $html .= '<header class="topbar"><div class="topbar-in">';
    $html .= '<div class="brand"><span class="brand-mark">' . naab_logo_svg('settings') . '</span><div><div class="brand-name">' . naab_e(naab_label('app.name')) . '</div><div class="brand-sub">' . naab_e(naab_label('app.tagline')) . '</div></div></div>';
    $html .= '<div class="top-actions">';
    $html .= '<a class="btn" href="' . naab_e($self) . '" title="' . naab_e(naab_label('ui.dashboard')) . '" aria-label="' . naab_e(naab_label('ui.dashboard')) . '">' . naab_icon('grid') . '<span class="lbl">' . naab_e(naab_label('ui.dashboard')) . '</span></a>';
    $html .= '<form class="inline" method="post" action="' . naab_e($self . '?action=logout') . '" data-confirm="' . naab_e(naab_label('ui.logout_confirm')) . '">' . naab_hidden_fields($csrf, 'logout');
    $html .= '<button class="btn btn-quiet" type="submit" title="' . naab_e(naab_label('ui.logout')) . '" aria-label="' . naab_e(naab_label('ui.logout')) . '">' . naab_icon('logout') . '<span class="lbl">' . naab_e(naab_label('ui.logout')) . '</span></button></form>';
    $html .= '</div></div></header>';

    $html .= '<main class="settings-shell" id="main" tabindex="-1">';
    $html .= '<div class="settings-head"><h1>' . naab_icon('sliders') . naab_e(naab_label('settings.title')) . '</h1><p class="settings-sub">' . naab_e(naab_label('settings.subtitle')) . '</p></div>';

    foreach ($messages as $message) {
        $type = isset($message['type']) && in_array($message['type'], ['ok', 'error', 'warn', 'info'], true) ? $message['type'] : 'info';
        $icon = $type === 'ok' ? 'check' : ($type === 'error' ? 'alert' : 'info');
        $text = naab_label($message['text']);
        if (!empty($message['extra'])) {
            $text .= ' ' . $message['extra'];
        }
        $roleAttr = $type === 'error' ? ' role="alert" tabindex="-1" data-focus' : ($type === 'ok' ? ' role="status"' : '');
        $html .= '<div class="alert ' . $type . '"' . $roleAttr . '>' . naab_icon($icon) . '<span>' . naab_e($text) . '</span></div>';
    }

    $html .= '<form method="post" action="' . naab_e($self . '?action=save_settings') . '" autocomplete="off">';
    $html .= naab_hidden_fields($csrf, 'save_settings');

    $html .= '<section class="settings-card"><h2>' . naab_icon('globe') . naab_e(naab_label('settings.general')) . '</h2>';
    $html .= '<p class="card-desc">' . naab_e(naab_label('settings.general_desc')) . '</p>';
    $html .= '<div class="field"><label for="set-timeout">' . naab_e(naab_label('settings.session_timeout')) . '</label>';
    $html .= '<input id="set-timeout" name="session_idle_timeout" type="number" min="300" max="86400" step="60" aria-describedby="hint-timeout" value="' . naab_e((string) $settings['session_idle_timeout']) . '">';
    $html .= '<p class="field-hint" id="hint-timeout">' . naab_e(naab_label('settings.session_timeout_help')) . '</p></div>';
    $html .= '</section>';

    $html .= '<section class="settings-card"><h2>' . naab_icon('server') . naab_e(naab_label('settings.diagnostics')) . '</h2>';
    $html .= '<p class="card-desc">' . naab_e(naab_label('settings.diagnostics_desc')) . '</p>';
    $html .= '<div class="switch"><input id="set-probes" name="command_probes" type="checkbox" value="1"' . ($settings['command_probes'] ? ' checked' : '') . '>';
    $html .= '<label for="set-probes">' . naab_e(naab_label('settings.command_probes')) . '<span class="switch-help">' . naab_e(naab_label('settings.command_probes_help')) . '</span></label></div>';
    $html .= '<div class="switch"><input id="set-paths" name="show_sensitive_paths" type="checkbox" value="1"' . ($settings['show_sensitive_paths'] ? ' checked' : '') . '>';
    $html .= '<label for="set-paths">' . naab_e(naab_label('settings.sensitive_paths')) . '<span class="switch-help">' . naab_e(naab_label('settings.sensitive_paths_help')) . '</span></label></div>';
    if ($settings['command_probes']) {
        $html .= '<div class="note-box">' . naab_icon('alert') . '<span>' . naab_e(naab_label('settings.probes_warning')) . '</span></div>';
    }
    if ($settings['show_sensitive_paths']) {
        $html .= '<div class="note-box">' . naab_icon('alert') . '<span>' . naab_e(naab_label('settings.sensitive_paths_warning')) . '</span></div>';
    }
    $html .= '</section>';

    $html .= '<section class="settings-card"><h2>' . naab_icon('lock') . naab_e(naab_label('settings.access')) . '</h2>';
    $html .= '<p class="card-desc">' . naab_e(naab_label('settings.access_desc')) . '</p>';
    $html .= '<div class="field"><label for="set-ips">' . naab_e(naab_label('settings.allowed_ips')) . '</label>';
    $html .= '<textarea id="set-ips" name="allowed_ips" dir="ltr" spellcheck="false" aria-describedby="hint-ips" placeholder="203.0.113.7&#10;10.0.0.0/8">' . naab_e(implode("\n", (array) $settings['allowed_ips'])) . '</textarea>';
    $html .= '<p class="field-hint" id="hint-ips">' . naab_e(naab_label('settings.allowed_ips_help')) . '</p></div>';
    $html .= '<div class="field"><label for="set-proxies">' . naab_e(naab_label('settings.trusted_proxies')) . '</label>';
    $html .= '<textarea id="set-proxies" name="trusted_proxies" dir="ltr" spellcheck="false" aria-describedby="hint-proxies" placeholder="127.0.0.1">' . naab_e(implode("\n", (array) $settings['trusted_proxies'])) . '</textarea>';
    $html .= '<p class="field-hint" id="hint-proxies">' . naab_e(naab_label('settings.trusted_proxies_help')) . '</p></div>';
    $html .= '<p class="field-hint">' . naab_e(naab_label('settings.current_ip')) . ': <strong>' . naab_e(naab_client_ip() !== '' ? naab_client_ip() : naab_label('ui.unknown')) . '</strong></p>';
    if (!empty($settings['allowed_ips']) && !naab_ip_in_list(naab_client_ip(), (array) $settings['allowed_ips'])) {
        $html .= '<div class="note-box">' . naab_icon('alert') . '<span>' . naab_e(naab_label('settings.ip_lockout_warning')) . '</span></div>';
    }
    $html .= '</section>';

    $html .= '<section class="settings-card">';
    $html .= '<div class="field"><label for="set-confirm-pw">' . naab_e(naab_label('settings.current_password')) . '</label>';
    $html .= '<div class="pw-wrap"><input id="set-confirm-pw" name="current_password" type="password" maxlength="1024" autocomplete="current-password" spellcheck="false" aria-describedby="hint-stepup">';
    $html .= naab_pw_toggle('set-confirm-pw', 'settings.current_password_stepup') . '</div>';
    $html .= '<p class="field-hint" id="hint-stepup">' . naab_e(naab_label('settings.stepup_hint')) . '</p></div>';
    $html .= '</section>';

    $html .= '<div class="settings-actions"><button class="btn btn-primary" type="submit">' . naab_icon('check') . naab_e(naab_label('settings.save')) . '</button></div>';
    $html .= '</form>';

    $html .= '<section class="settings-card"><h2>' . naab_icon('key') . naab_e(naab_label('settings.security')) . '</h2>';
    $html .= '<p class="card-desc">' . naab_e(naab_label('settings.security_desc')) . '</p>';
    $html .= '<form method="post" action="' . naab_e($self . '?action=change_password') . '" autocomplete="off">';
    $html .= naab_hidden_fields($csrf, 'change_password');
    $html .= '<div class="settings-grid">';
    $html .= '<div class="field"><label for="cur-pw">' . naab_e(naab_label('settings.current_password')) . '</label>';
    $html .= '<div class="pw-wrap"><input id="cur-pw" name="current_password" type="password" required maxlength="1024" autocomplete="current-password" spellcheck="false">';
    $html .= naab_pw_toggle('cur-pw', 'settings.current_password_change') . '</div></div>';
    $html .= '<div class="field"><label for="new-pw">' . naab_e(naab_label('settings.new_password')) . '</label>';
    $html .= '<div class="pw-wrap"><input id="new-pw" name="new_password" type="password" required minlength="12" maxlength="1024" autocomplete="new-password" spellcheck="false" aria-describedby="strength-new-pw">';
    $html .= naab_pw_toggle('new-pw', 'settings.new_password') . '</div>';
    $html .= naab_strength_meter('new-pw') . '</div>';
    $html .= '<div class="field"><label for="new-pw2">' . naab_e(naab_label('setup.confirm_password')) . '</label>';
    $html .= '<div class="pw-wrap"><input id="new-pw2" name="new_password_confirm" type="password" required minlength="12" maxlength="1024" autocomplete="new-password" spellcheck="false">';
    $html .= naab_pw_toggle('new-pw2', 'setup.confirm_password') . '</div></div>';
    $html .= '</div>';
    $html .= '<div class="settings-actions"><button class="btn" type="submit">' . naab_icon('key') . naab_e(naab_label('settings.change_password')) . '</button></div>';
    $html .= '</form></section>';

    $html .= '<section class="settings-card"><h2>' . naab_icon('shield') . naab_e(naab_label('settings.storage')) . '</h2>';
    $html .= '<p class="card-desc">' . naab_e(naab_label('settings.storage_desc')) . '</p>';
    $html .= '<dl class="storage-list">';
    $html .= '<dt>' . naab_e(naab_label('settings.storage_path')) . '</dt><dd>' . naab_e((string) NaabStore::dir()) . '</dd>';
    $html .= '<dt>' . naab_e(naab_label('settings.storage_outside')) . '</dt><dd>' . naab_e(NaabStore::isOutsideWebRoot() ? naab_label('ui.yes') : naab_label('ui.no')) . '</dd>';
    $storageMode = NaabStore::fileMode(NaabStore::dir());
    $html .= '<dt>' . naab_e(naab_label('settings.storage_mode')) . '</dt><dd>' . naab_e($storageMode === null || $storageMode === false ? 'n/a' : (string) $storageMode) . '</dd>';
    $html .= '<dt>' . naab_e(naab_label('settings.storage_backend')) . '</dt><dd>' . naab_e(NaabStore::isTemporary() ? naab_label('settings.storage_temporary') : naab_label('settings.storage_persistent')) . '</dd>';
    $created = NaabStore::createdAt();
    $html .= '<dt>' . naab_e(naab_label('settings.installed_at')) . '</dt><dd>' . naab_e($created ? date('Y-m-d H:i:s', $created) : naab_label('ui.unknown')) . '</dd>';
    $html .= '</dl>';
    if (NaabStore::isTemporary()) {
        $html .= '<div class="note-box">' . naab_icon('alert') . '<span>' . naab_e(naab_label('settings.storage_tmp_notice')) . '</span></div>';
    }
    $html .= '<p class="field-hint">' . naab_e(naab_label('settings.recovery_hint')) . '</p>';
    $html .= '</section>';

    $html .= '</main>';
    $html .= '<script nonce="' . naab_e($nonce) . '">' . naab_auth_js() . '</script>';
    $html .= '</body></html>';
    return $html;
}

function naab_render_storage_error($nonce)
{
    $content = '<h2>' . naab_e(naab_label('storage.title')) . '</h2>';
    $content .= '<div class="alert error" role="alert">' . naab_icon('alert') . '<span>' . naab_e(naab_label('storage.body')) . '</span></div>';
    $content .= '<p class="auth-sub">' . naab_e(naab_label('storage.explain')) . '</p>';
    $content .= '<div class="auth-notes"><ul>';
    $content .= '<li>' . naab_e(naab_label('storage.fix_home')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('storage.fix_basedir')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('storage.fix_host')) . '</li>';
    $content .= '<li>' . naab_e(naab_label('storage.fix_temp')) . '</li>';
    $content .= '</ul></div>';
    $content .= '<p class="auth-foot">' . naab_e(naab_label('storage.detail')) . '</p>';
    return naab_render_auth_layout(naab_label('storage.title'), $nonce, $content);
}

function naab_render_error_page($titleKey, $messageKey, $nonce, $statusCode = 400)
{
    if (is_int($statusCode) && $statusCode >= 100 && $statusCode <= 599 && function_exists('http_response_code') && !naab_headers_sent()) {
        // Callers also set the status explicitly; setting it here too keeps
        // the parameter honest for any future caller that forgets.
        @http_response_code($statusCode);
    }
    $content = '<div class="alert error" role="alert">' . naab_icon('alert') . '<span>' . naab_e(naab_label($messageKey)) . '</span></div>';
    return naab_render_auth_layout(naab_label($titleKey), $nonce, $content);
}

function naab_self_url()
{
    $script = isset($_SERVER['SCRIPT_NAME']) ? str_replace(["\r", "\n", "\0", "\t"], '', (string) $_SERVER['SCRIPT_NAME']) : '';
    // Normalise Windows-style separators so a backslash-led path can never
    // be interpreted by a browser as a protocol-relative redirect.
    $script = str_replace('\\', '/', $script);
    if ($script === '' || $script[0] !== '/') {
        $script = '/' . basename(isset($_SERVER['SCRIPT_FILENAME']) ? str_replace(["\r", "\n", "\0", "\t"], '', (string) $_SERVER['SCRIPT_FILENAME']) : 'naab-syscheck.php');
    }
    if (strpos($script, '//') === 0) {
        $script = '/' . ltrim($script, '/');
    }
    return $script;
}
