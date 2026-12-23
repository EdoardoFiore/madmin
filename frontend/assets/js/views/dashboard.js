/**
 * MADMIN - Dashboard View
 * 
 * Widget-based dashboard with configurable visibility.
 * Each widget is a self-contained card with render + load functions.
 */

import { apiGet, apiPatch } from '../api.js';
import { checkPermission } from '../app.js';
import { formatRelativeTime, escapeHtml, chartLegend, bindChartLegend } from '../utils.js';
import { t, getLang } from '../i18n.js';

let autoRefreshInterval = null;
let netTrafficChart = null;
let fwActivityChart = null;
let cpuChart = null;
let ramChart = null;
let diskChart = null;

// ============== WIDGET REGISTRY ==============

/**
 * Core widget definitions.
 * Future: module widgets will be appended here by the module loader.
 * 
 * Each widget has:
 *  - id: unique identifier
 *  - title: display name
 *  - col: Bootstrap column width (12=full, 6=half)
 *  - fixed: if true, cannot be hidden
 *  - render: function returning HTML string
 *  - load: async function to populate data (null if static)
 *  - visible: optional () => boolean; when it returns false the widget is dropped
 *             entirely (grid + config modal). Mirrors ModuleDashboardWidget.permission,
 *             which the backend applies to module widgets.
 */
const CORE_WIDGETS = [
    { id: 'welcome', get title() { return t('dashboard.welcome'); }, col: 12, fixed: true, render: renderWelcome, load: loadWelcome },
    { id: 'system_stats', get title() { return t('dashboard.systemStats'); }, col: 12, fixed: false, render: renderSystemStats, load: loadSystemStats },
    { id: 'fw_activity', get title() { return t('dashboard.fwActivity'); }, col: 12, fixed: false, render: renderFwActivity, load: loadFwActivity, visible: () => checkPermission('firewall.view') },
    { id: 'resource_graphs', get title() { return t('dashboard.resourceTrend'); }, col: 12, fixed: false, render: renderResourceGraphs, load: loadResourceGraphs },
    { id: 'net_traffic', get title() { return t('dashboard.networkTraffic'); }, col: 6, fixed: false, render: renderNetTraffic, load: loadNetTraffic },
    { id: 'alerts', get title() { return t('dashboard.systemAlerts'); }, col: 6, fixed: false, render: renderAlerts, load: loadAlerts },
    { id: 'backup_status', get title() { return t('dashboard.backupStatus'); }, col: 6, fixed: false, render: renderBackupStatus, load: loadBackupStatus, visible: () => checkPermission('backup.view') },
    { id: 'quick_actions', get title() { return t('dashboard.quickActions'); }, col: 6, fixed: false, render: renderQuickActions, load: null, visible: () => visibleQuickActions().length > 0 },
    { id: 'stat_cards', get title() { return t('dashboard.counters'); }, col: 12, fixed: false, render: renderStatCards, load: loadStatCards },
];

// Build a lookup map for quick access
const WIDGET_MAP = Object.fromEntries(CORE_WIDGETS.map(w => [w.id, w]));

// Track loaded module widget IDs so we can include them in preferences
let _moduleWidgetIds = [];

/**
 * Load module widgets from API and register them in WIDGET_MAP.
 * Called once at dashboard startup.
 */
async function loadModuleWidgets() {
    try {
        const moduleWidgets = await apiGet('/modules/widgets');
        if (!Array.isArray(moduleWidgets) || moduleWidgets.length === 0) return;

        for (const mw of moduleWidgets) {
            // Skip if already registered
            if (WIDGET_MAP[mw.widget_id]) continue;

            try {
                // Dynamic import of the module's widgets.js
                const mod = await import(`/static/modules/${mw.module_id}/views/widgets.js`);
                const impl = mod.widgets?.[mw.widget_id];
                if (impl) {
                    const widget = {
                        id: mw.widget_id,
                        title: mw.title,
                        col: mw.col || 6,
                        fixed: false,
                        render: impl.render,
                        load: impl.load || null,
                    };
                    WIDGET_MAP[mw.widget_id] = widget;
                    _moduleWidgetIds.push(mw.widget_id);
                }
            } catch (e) {
                console.warn(`Module widget ${mw.widget_id} load error:`, e);
            }
        }
    } catch (e) {
        // Modules API not available or no modules — silently skip
        console.debug('No module widgets available:', e.message);
    }
}


// ============== WIDGET PREFERENCES ==============

// In-memory cache of prefs (loaded from DB on dashboard render)
let _widgetPrefsCache = null;

/**
 * Load widget preferences from the server (user.preferences JSON field).
 * Called once on dashboard render.
 */
async function loadWidgetPrefsFromServer() {
    try {
        const user = await apiGet('/auth/me');
        const allPrefs = JSON.parse(user.preferences || '{}');
        const raw = allPrefs.dashboard_widgets || null;
        if (Array.isArray(raw)) {
            // Deduplicate and validate
            const seen = new Set();
            const prefs = [];
            for (const p of raw) {
                // 2.30.0: the services status card became the firewall activity chart
                if (p.id === 'services') p.id = 'fw_activity';
                if (p.id && !seen.has(p.id) && WIDGET_MAP[p.id]) {
                    seen.add(p.id);
                    prefs.push(p);
                }
            }
            // Add any new widgets not yet in saved prefs (core + module)
            const allWidgetIds = [...CORE_WIDGETS.map(w => w.id), ..._moduleWidgetIds];
            for (const wid of allWidgetIds) {
                if (!seen.has(wid)) {
                    seen.add(wid);
                    prefs.push({ id: wid, enabled: true });
                }
            }
            _widgetPrefsCache = prefs;
        } else {
            const allWidgetIds = [...CORE_WIDGETS.map(w => w.id), ..._moduleWidgetIds];
            _widgetPrefsCache = allWidgetIds.map(id => ({ id, enabled: true }));
        }
    } catch (e) {
        console.error('Failed to load widget prefs from server:', e);
        const allWidgetIds = [...CORE_WIDGETS.map(w => w.id), ..._moduleWidgetIds];
        _widgetPrefsCache = allWidgetIds.map(id => ({ id, enabled: true }));
    }
}

/**
 * Get widget prefs from in-memory cache.
 */
function getWidgetPrefs() {
    if (!_widgetPrefsCache) {
        const allWidgetIds = [...CORE_WIDGETS.map(w => w.id), ..._moduleWidgetIds];
        return allWidgetIds.map(id => ({ id, enabled: true }));
    }
    return _widgetPrefsCache;
}

/**
 * Save widget prefs to cache and to the server (async, fire-and-forget).
 */
function saveWidgetPrefs(prefs) {
    _widgetPrefsCache = prefs;
    // Save to server in background
    (async () => {
        try {
            const user = await apiGet('/auth/me');
            const allPrefs = JSON.parse(user.preferences || '{}');
            allPrefs.dashboard_widgets = prefs;
            await apiPatch('/auth/me/preferences', { preferences: JSON.stringify(allPrefs) });
        } catch (e) {
            console.error('Failed to save widget prefs:', e);
        }
    })();
}

/**
 * A widget the current user has no permission for is not just empty: it must not
 * be rendered, loaded, or offered in the config modal.
 */
function isWidgetVisible(widget) {
    return !widget.visible || widget.visible();
}

/**
 * Get ordered list of widgets to render, respecting user prefs.
 * Fixed widgets (welcome) always come first regardless of order.
 */
function getOrderedWidgets() {
    const prefs = getWidgetPrefs();
    const ordered = [];

    // Fixed widgets first
    for (const w of CORE_WIDGETS) {
        if (w.fixed && isWidgetVisible(w)) ordered.push({ widget: w, enabled: true });
    }

    // Then user-ordered widgets
    for (const pref of prefs) {
        const w = WIDGET_MAP[pref.id];
        if (w && !w.fixed && isWidgetVisible(w)) {
            ordered.push({ widget: w, enabled: pref.enabled });
        }
    }

    return ordered;
}


// ============== MAIN RENDER ==============

function stopAutoRefresh() {
    if (autoRefreshInterval) {
        clearInterval(autoRefreshInterval);
        autoRefreshInterval = null;
    }
}

export async function render(container) {
    // The module is cached across navigations: an interval left by a previous
    // visit would keep polling (and stack with a new one)
    stopAutoRefresh();

    // Load module widgets first (registers them in WIDGET_MAP)
    await loadModuleWidgets();

    // Load prefs from server only on first render (when cache is empty)
    if (!_widgetPrefsCache) {
        await loadWidgetPrefsFromServer();
    }
    // Left the dashboard meanwhile: app.js gave the next page its own element
    if (!container.isConnected) return;

    const ordered = getOrderedWidgets();

    // Build widget HTML (only enabled)
    let widgetsHtml = '';
    for (const { widget, enabled } of ordered) {
        if (!enabled) continue;
        widgetsHtml += `
            <div class="col-lg-${escapeHtml(widget.col)}" data-widget-id="${escapeHtml(widget.id)}">
                ${widget.render()}
            </div>
        `;
    }

    container.innerHTML = `
        <div class="row row-deck row-cards" id="dashboard-widgets">
            ${widgetsHtml}
        </div>
    `;

    // Setup event listeners
    setupEventListeners();

    // Load company name
    await loadCompanyName();
    if (!container.isConnected) return;

    // Load data for all visible widgets
    const loadPromises = [];
    for (const { widget, enabled } of ordered) {
        if (!enabled || !widget.load) continue;
        loadPromises.push(widget.load().catch(e => console.error(`Widget ${widget.id} error:`, e)));
    }
    await Promise.all(loadPromises);
}


function renderWidgetConfigButton() {
    return `
        <button class="btn btn-sm px-2 py-1" style="background: rgba(255,255,255,0.2); color: white; border: 1px solid rgba(255,255,255,0.3);" 
                id="btn-widget-config" title="Configura widget">
            <i class="ti ti-layout-dashboard fs-3"></i>
        </button>
    `;
}

/**
 * Open or refresh the widget config modal.
 * Modal is appended to document.body so it persists across dashboard re-renders.
 */
function openWidgetConfigModal() {
    // Remove existing modal if any
    document.getElementById('widget-config-modal')?.remove();

    const prefs = getWidgetPrefs();
    const nonFixed = prefs.filter(p =>
        WIDGET_MAP[p.id] && !WIDGET_MAP[p.id].fixed && isWidgetVisible(WIDGET_MAP[p.id])
    );

    const modalHtml = `
        <div class="modal modal-blur" id="widget-config-modal" tabindex="-1">
            <div class="modal-dialog modal-sm modal-dialog-centered">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title"><i class="ti ti-layout-dashboard me-2"></i>${t('app.widgetManagement')}</h5>
                        <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                    </div>
                    <div class="modal-body p-0">
                        <div class="list-group list-group-flush" id="widget-sortable-list">
                            ${nonFixed.map(p => {
        const w = WIDGET_MAP[p.id];
        return `
                                    <div class="list-group-item d-flex align-items-center" data-widget-id="${escapeHtml(p.id)}">
                                        <i class="ti ti-grip-vertical text-muted me-2 drag-handle" style="cursor: grab;"></i>
                                        <label class="form-check form-switch mb-0 flex-fill">
                                            <input type="checkbox" class="form-check-input widget-modal-toggle" 
                                                   data-widget-id="${escapeHtml(p.id)}" ${p.enabled ? 'checked' : ''}>
                                            <span class="form-check-label">${escapeHtml(w.title)}</span>
                                        </label>
                                    </div>
                                `;
    }).join('')}
                        </div>
                    </div>
                </div>
            </div>
        </div>
    `;

    document.body.insertAdjacentHTML('beforeend', modalHtml);
    const modalEl = document.getElementById('widget-config-modal');
    const modal = new bootstrap.Modal(modalEl);

    // Initialize SortableJS on the list
    const listEl = document.getElementById('widget-sortable-list');
    if (listEl && typeof Sortable !== 'undefined') {
        Sortable.create(listEl, {
            handle: '.drag-handle',
            animation: 150,
            ghostClass: 'bg-blue-lt',
            onEnd: () => {
                saveOrderFromModal();
            }
        });
    }

    // Toggle listeners — save immediately but don't re-render yet
    modalEl.querySelectorAll('.widget-modal-toggle').forEach(cb => {
        cb.addEventListener('change', () => {
            saveOrderFromModal();
        });
    });

    // Refresh dashboard on modal close
    modalEl.addEventListener('hidden.bs.modal', () => {
        saveOrderFromModal();
        modalEl.remove();
        window.location.reload();
    });

    modal.show();
}

/**
 * Read current order and enabled state from the modal DOM and save to preferences.
 */
function saveOrderFromModal() {
    const listEl = document.getElementById('widget-sortable-list');
    if (!listEl) return;

    const fixedPrefs = CORE_WIDGETS.filter(w => w.fixed).map(w => ({ id: w.id, enabled: true }));
    const items = listEl.querySelectorAll('[data-widget-id]');
    const nonFixedPrefs = [];

    items.forEach(item => {
        const id = item.dataset.widgetId;
        const enabled = item.querySelector('.widget-modal-toggle')?.checked ?? true;
        nonFixedPrefs.push({ id, enabled });
    });

    // Widgets hidden by permission (or by a module being off) are absent from the modal:
    // carry their stored prefs over instead of dropping them.
    const inModal = new Set(nonFixedPrefs.map(p => p.id));
    const carriedOver = getWidgetPrefs().filter(p => !inModal.has(p.id) && !WIDGET_MAP[p.id]?.fixed);

    saveWidgetPrefs([...fixedPrefs, ...nonFixedPrefs, ...carriedOver]);
}

/**
 * Re-render the dashboard widgets.
 * Uses cached prefs (no server refetch).
 */
async function refreshDashboard() {
    const container = document.querySelector('[data-page="dashboard"]') || document.getElementById('page-content');
    if (container) await render(container);
}


// ============== WIDGET RENDERERS ==============

function renderWelcome() {
    return `
        <div class="card bg-primary text-white">
            <div class="card-body">
                <div class="d-flex align-items-center">
                    <div class="me-3">
                        <i class="ti ti-server-cog" style="font-size: 3rem;"></i>
                    </div>
                    <div class="flex-fill">
                        <h2 class="mb-1" id="dashboard-welcome">${t('dashboard.welcomeTitle')}</h2>
                        <p class="mb-0 opacity-75">${t('dashboard.welcomeSubtitle')}</p>
                    </div>
                    <div class="d-flex align-items-center gap-3">
                        <div class="text-end" id="uptime-display">
                            <span class="spinner-border spinner-border-sm"></span>
                        </div>
                        ${renderWidgetConfigButton()}
                    </div>
                </div>
            </div>
        </div>
    `;
}

function renderSystemStats() {
    return `
        <div class="card">
            <div class="card-header">
                <h3 class="card-title">
                    <i class="ti ti-cpu me-2"></i>${t('dashboard.systemStats')}
                </h3>
                <div class="card-actions">
                    <div class="form-check form-switch me-3">
                        <input class="form-check-input" type="checkbox" id="auto-refresh-toggle">
                        <label class="form-check-label" for="auto-refresh-toggle">${t('dashboard.auto30s')}</label>
                    </div>
                    <button class="btn btn-ghost-primary" id="btn-refresh-stats" title="${t('common.refresh')}">
                        <i class="ti ti-refresh"></i>
                    </button>
                </div>
            </div>
            <div class="card-body">
                <div class="row" id="system-stats-container">
                    <div class="col-md-4 mb-3">
                        <div class="d-flex align-items-center mb-2">
                            <i class="ti ti-cpu me-2 text-blue"></i>
                            <span class="fw-bold">CPU</span>
                            <span class="ms-auto text-muted" id="cpu-percent">--</span>
                        </div>
                        <div class="progress progress-sm">
                            <div class="progress-bar bg-blue" id="cpu-bar" style="width: 0%"></div>
                        </div>
                    </div>
                    <div class="col-md-4 mb-3">
                        <div class="d-flex align-items-center mb-2">
                            <i class="ti ti-device-desktop me-2 text-green"></i>
                            <span class="fw-bold">RAM</span>
                            <span class="ms-auto text-muted" id="ram-info">--</span>
                        </div>
                        <div class="progress progress-sm">
                            <div class="progress-bar bg-green" id="ram-bar" style="width: 0%"></div>
                        </div>
                    </div>
                    <div class="col-md-4 mb-3">
                        <div class="d-flex align-items-center mb-2">
                            <i class="ti ti-database me-2 text-orange"></i>
                            <span class="fw-bold">${t('dashboard.disk')}</span>
                            <span class="ms-auto text-muted" id="disk-info">--</span>
                        </div>
                        <div class="progress progress-sm">
                            <div class="progress-bar bg-orange" id="disk-bar" style="width: 0%"></div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
    `;
}

function renderFwActivity() {
    return `
        <div class="card">
            <div class="card-header">
                <h3 class="card-title">
                    <i class="ti ti-shield-check me-2"></i>${t('dashboard.fwActivity')}
                </h3>
                <div class="card-actions">
                    <div class="btn-group" role="group">
                        <input type="radio" class="btn-check" name="fw-range" id="fw-1h" value="1" checked>
                        <label class="btn btn-sm" for="fw-1h">1h</label>
                        <input type="radio" class="btn-check" name="fw-range" id="fw-6h" value="6">
                        <label class="btn btn-sm" for="fw-6h">6h</label>
                        <input type="radio" class="btn-check" name="fw-range" id="fw-24h" value="24">
                        <label class="btn btn-sm" for="fw-24h">24h</label>
                    </div>
                </div>
            </div>
            <div class="card-body">
                <div id="fw-activity-legend" class="mb-2"></div>
                <div id="chart-fw-activity" style="height: 220px;">
                    <div class="text-muted text-center py-5">
                        <span class="spinner-border spinner-border-sm"></span> ${t('common.loading')}
                    </div>
                </div>
            </div>
        </div>
    `;
}

function renderResourceGraphs() {
    return `
        <div class="card">
            <div class="card-header">
                <h3 class="card-title">
                    <i class="ti ti-chart-line me-2"></i>${t('dashboard.resourceTrend')}
                </h3>
                <div class="card-actions">
                    <div class="btn-group" role="group">
                        <input type="radio" class="btn-check" name="graph-range" id="graph-1h" value="1" checked>
                        <label class="btn btn-sm" for="graph-1h">1h</label>
                        <input type="radio" class="btn-check" name="graph-range" id="graph-6h" value="6">
                        <label class="btn btn-sm" for="graph-6h">6h</label>
                        <input type="radio" class="btn-check" name="graph-range" id="graph-24h" value="24">
                        <label class="btn btn-sm" for="graph-24h">24h</label>
                    </div>
                </div>
            </div>
            <div class="card-body">
                <div class="row">
                    <div class="col-md-4">
                        <h4 class="subheader">CPU</h4>
                        <div id="chart-cpu" style="height: 150px;"></div>
                    </div>
                    <div class="col-md-4">
                        <h4 class="subheader">RAM</h4>
                        <div id="chart-ram" style="height: 150px;"></div>
                    </div>
                    <div class="col-md-4">
                        <h4 class="subheader">${t('dashboard.disk')}</h4>
                        <div id="chart-disk" style="height: 150px;"></div>
                    </div>
                </div>
            </div>
        </div>
    `;
}

function renderNetTraffic() {
    return `
        <div class="card">
            <div class="card-header">
                <h3 class="card-title">
                    <i class="ti ti-arrows-transfer-down me-2"></i>${t('dashboard.networkTraffic')}
                </h3>
                <div class="card-actions d-flex align-items-center gap-2">
                    <select class="form-select form-select-sm" id="net-interface-select" style="width: auto; min-width: 120px;">
                        <option value="">${t('common.loading')}</option>
                    </select>
                    <div class="btn-group" role="group">
                        <input type="radio" class="btn-check" name="net-range" id="net-1h" value="1" checked>
                        <label class="btn btn-sm" for="net-1h">1h</label>
                        <input type="radio" class="btn-check" name="net-range" id="net-6h" value="6">
                        <label class="btn btn-sm" for="net-6h">6h</label>
                        <input type="radio" class="btn-check" name="net-range" id="net-24h" value="24">
                        <label class="btn btn-sm" for="net-24h">24h</label>
                    </div>
                </div>
            </div>
            <div class="card-body">
                <div id="net-traffic-legend" class="mb-2"></div>
                <div id="chart-net-traffic" style="height: 200px;">
                    <div class="text-muted text-center py-5">
                        <span class="spinner-border spinner-border-sm"></span> ${t('common.loading')}
                    </div>
                </div>
            </div>
        </div>
    `;
}

function renderAlerts() {
    return `
        <div class="card">
            <div class="card-header">
                <h3 class="card-title">
                    <i class="ti ti-bell me-2"></i>${t('dashboard.systemAlerts')}
                </h3>
            </div>
            <div class="card-body" id="alerts-container">
                <div class="text-muted text-center py-3">
                    <span class="spinner-border spinner-border-sm"></span> ${t('common.loading')}
                </div>
            </div>
        </div>
    `;
}

function renderBackupStatus() {
    return `
        <div class="card">
            <div class="card-header">
                <h3 class="card-title">
                    <i class="ti ti-archive me-2"></i>${t('dashboard.backupStatus')}
                </h3>
                <div class="card-actions" id="backup-icons">
                </div>
            </div>
            <div class="card-body" id="backup-status-container">
                <div class="text-muted text-center py-3">
                    <span class="spinner-border spinner-border-sm"></span> ${t('common.loading')}
                </div>
            </div>
        </div>
    `;
}



/**
 * Counter cards. Each one is backed by a permission-gated endpoint, so a card the
 * user cannot read is dropped rather than left showing a dash.
 */
const STAT_CARDS = [
    { id: 'system-status', get title() { return t('dashboard.systemStatus'); }, get sub() { return t('dashboard.database'); }, subId: 'db-status', permission: null },
    { id: 'firewall-count', get title() { return t('dashboard.firewallRules'); }, get sub() { return t('dashboard.activeRules'); }, subId: null, permission: 'firewall.view' },
    { id: 'modules-count', get title() { return t('dashboard.installedModules'); }, get sub() { return t('dashboard.activeModules'); }, subId: null, permission: 'modules.view' },
    { id: 'users-count', get title() { return t('dashboard.usersCount'); }, get sub() { return t('dashboard.registeredUsers'); }, subId: null, permission: 'users.view' },
];

function visibleStatCards() {
    return STAT_CARDS.filter(c => !c.permission || checkPermission(c.permission));
}

function renderStatCards() {
    return `
        <div class="card">
            <div class="card-header">
                <h3 class="card-title">
                    <i class="ti ti-chart-bar me-2"></i>${t('dashboard.counters')}
                </h3>
            </div>
            <div class="card-body">
                <div class="row g-3">
                    ${visibleStatCards().map(c => `
                        <div class="col-sm-6 col-lg-3">
                            <div class="card card-sm">
                                <div class="card-body">
                                    <div class="d-flex align-items-center">
                                        <div class="subheader">${escapeHtml(c.title)}</div>
                                    </div>
                                    <div class="h1 mb-3" id="${escapeHtml(c.id)}">
                                        <span class="spinner-border spinner-border-sm"></span>
                                    </div>
                                    <div class="d-flex mb-2">
                                        <div class="text-muted">${escapeHtml(c.sub)}</div>
                                        ${c.subId ? `<div class="ms-auto" id="${escapeHtml(c.subId)}"><span class="spinner-border spinner-border-sm"></span></div>` : ''}
                                    </div>
                                </div>
                            </div>
                        </div>
                    `).join('')}
                </div>
            </div>
        </div>
    `;
}

/**
 * Quick action buttons. Permission slugs match the sidebar entries served by
 * /api/ui/menu, so a button never points at a page the user cannot open.
 */
const QUICK_ACTIONS = [
    { href: '#users', icon: 'ti-user-plus', labelKey: 'dashboard.newUser', permission: 'users.view' },
    { href: '#firewall', icon: 'ti-shield-plus', labelKey: 'dashboard.newRule', permission: 'firewall.view' },
    { href: '#settings', icon: 'ti-settings', labelKey: 'dashboard.settings', permission: ['settings.view', 'smtp.view', 'backup.view', 'services.manage'] },
    { href: '#modules', icon: 'ti-puzzle', labelKey: 'dashboard.modules', permission: 'modules.view' },
];

function visibleQuickActions() {
    return QUICK_ACTIONS.filter(a => !a.permission || checkPermission(a.permission));
}

function renderQuickActions() {
    const actions = visibleQuickActions();

    return `
        <div class="card">
            <div class="card-header">
                <h3 class="card-title">
                    <i class="ti ti-bolt me-2"></i>${t('dashboard.quickActions')}
                </h3>
            </div>
            <div class="card-body">
                <div class="row g-3">
                    ${actions.map(a => `
                    <div class="col-6">
                        <a href="${escapeHtml(a.href)}" class="btn btn-outline-primary w-100">
                            <i class="ti ${escapeHtml(a.icon)} me-2"></i>${t(a.labelKey)}
                        </a>
                    </div>
                    `).join('')}
                </div>
            </div>
        </div>
    `;
}


// ============== WIDGET LOADERS ==============

async function loadWelcome() {
    // Uptime
    try {
        const uptime = await apiGet('/system/uptime');
        const el = document.getElementById('uptime-display');
        if (el && uptime.available) {
            el.innerHTML = `
                <div class="text-white opacity-75" style="font-size: 0.85rem;">
                    <i class="ti ti-clock me-1"></i>${t('dashboard.onlineSince')} <strong>${escapeHtml(uptime.uptime_formatted)}</strong>
                </div>
            `;
        }
    } catch (e) {
        console.error('Failed to load uptime:', e);
    }
}

async function loadSystemStats() {
    try {
        const stats = await apiGet('/system/stats');
        // The user may have left the dashboard while the request was in flight
        if (!document.getElementById('system-stats-container')) return;

        if (!stats.available) {
            document.getElementById('system-stats-container').innerHTML = `
                <div class="col-12 text-center text-muted">
                    <i class="ti ti-alert-circle me-2"></i>
                    ${t('dashboard.statsNotAvailable', { error: escapeHtml(stats.error || 'psutil') })}
                </div>
            `;
            return;
        }

        // CPU
        const cpuPercent = stats.cpu.percent;
        document.getElementById('cpu-percent').textContent = `${cpuPercent.toFixed(1)}%`;
        document.getElementById('cpu-bar').style.width = `${cpuPercent}%`;
        document.getElementById('cpu-bar').className = `progress-bar ${getProgressColor(cpuPercent)}`;

        // RAM
        const ramPercent = stats.memory.percent;
        const ramUsed = formatBytes(stats.memory.used);
        const ramTotal = formatBytes(stats.memory.total);
        document.getElementById('ram-info').textContent = `${ramPercent.toFixed(1)}% (${ramUsed} / ${ramTotal})`;
        document.getElementById('ram-bar').style.width = `${ramPercent}%`;
        document.getElementById('ram-bar').className = `progress-bar ${getProgressColor(ramPercent)}`;

        // Disk
        const diskPercent = stats.disk.percent;
        const diskUsed = formatBytes(stats.disk.used);
        const diskTotal = formatBytes(stats.disk.total);
        document.getElementById('disk-info').textContent = `${diskPercent.toFixed(1)}% (${diskUsed} / ${diskTotal})`;
        document.getElementById('disk-bar').style.width = `${diskPercent}%`;
        document.getElementById('disk-bar').className = `progress-bar ${getProgressColor(diskPercent)}`;

    } catch (error) {
        console.error('Error loading system stats:', error);
        const el = document.getElementById('system-stats-container');
        if (el) el.innerHTML = `
            <div class="col-12 text-center text-danger">
                <i class="ti ti-alert-circle me-2"></i>${t('dashboard.statsLoadError')}
            </div>
        `;
    }
}

/**
 * Firewall activity: connections tracked by the kernel (sessions) on the left
 * axis, connections logged and packets blocked per minute on the right.
 */
async function loadFwActivity(hours) {
    if (typeof hours !== 'number') hours = parseInt(document.querySelector('input[name="fw-range"]:checked')?.value || '1');
    const container = document.getElementById('chart-fw-activity');
    const legendEl = document.getElementById('fw-activity-legend');
    if (!container) return;
    try {
        const history = await apiGet(`/system/firewall/history?hours=${hours}`);
        if (!container.isConnected) return;
        if (history.length === 0) {
            if (legendEl) legendEl.innerHTML = '';
            container.innerHTML = `<div class="text-muted text-center py-4"><i class="ti ti-clock me-2"></i>${t('dashboard.waitingForTrafficData')}</div>`;
            return;
        }
        const times = history.map(h => new Date(h.timestamp).getTime());
        const series = [
            { name: t('dashboard.fwSessions'), type: 'area', data: history.map((h, i) => [times[i], h.sessions]) },
            { name: t('dashboard.fwLogged'), type: 'line', data: history.map((h, i) => [times[i], h.logged]) },
            { name: t('dashboard.fwBlocked'), type: 'line', data: history.map((h, i) => [times[i], h.blocked]) },
        ];
        const colors = ['#206bc4', '#2fb344', '#d63939'];
        const fmt = v => Math.round(v).toLocaleString();
        const options = {
            series,
            chart: { height: 210, toolbar: { show: false }, zoom: { enabled: false }, animations: { enabled: false } },
            dataLabels: { enabled: false },
            stroke: { curve: 'smooth', width: [2, 2, 2] },
            fill: { type: ['gradient', 'solid', 'solid'], gradient: { shadeIntensity: 1, opacityFrom: 0.3, opacityTo: 0.05 } },
            colors,
            xaxis: { type: 'datetime', labels: { datetimeUTC: false }, axisBorder: { show: false }, axisTicks: { show: false } },
            yaxis: [
                { seriesName: series[0].name, min: 0, labels: { formatter: fmt }, title: { text: t('dashboard.fwSessions') } },
                { seriesName: series[1].name, opposite: true, min: 0, labels: { formatter: fmt }, title: { text: t('dashboard.fwPerMinute') } },
                { seriesName: series[1].name, show: false, min: 0 },
            ],
            tooltip: { shared: true, x: { format: 'HH:mm' }, y: { formatter: fmt } },
            grid: { show: true, borderColor: '#e0e0e0', strokeDashArray: 3 },
            legend: { show: false },
        };
        if (fwActivityChart) fwActivityChart.destroy();
        container.innerHTML = '';
        fwActivityChart = new ApexCharts(container, options);
        fwActivityChart.render();
        const last = history.at(-1);
        if (legendEl) {
            legendEl.innerHTML = chartLegend([
                { label: t('dashboard.fwSessions'), color: colors[0],
                  value: last.sessions_max ? `${fmt(last.sessions)} / ${fmt(last.sessions_max)}` : fmt(last.sessions) },
                { label: t('dashboard.fwLogged'), color: colors[1], value: `${fmt(last.logged)}/min` },
                { label: t('dashboard.fwBlocked'), color: colors[2], value: `${fmt(last.blocked)}/min` },
            ]);
        }
    } catch (error) {
        console.error('Error loading firewall activity:', error);
        container.innerHTML = `<div class="text-muted text-center py-4">${t('dashboard.loadingError')}</div>`;
    }
}

async function loadResourceGraphs(hours) {
    if (typeof hours !== 'number') hours = 1;
    try {
        const [history, currentStats] = await Promise.all([
            apiGet(`/system/stats/history?hours=${hours}`),
            apiGet('/system/stats')
        ]);

        if (history.length === 0) {
            ['chart-cpu', 'chart-ram', 'chart-disk'].forEach(id => {
                const el = document.getElementById(id);
                if (el) el.innerHTML = `<div class="text-muted text-center py-4">${t('dashboard.dataNotYetAvailable')}</div>`;
            });
            return;
        }

        const timestamps = history.map(h => new Date(h.timestamp).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }));
        const cpuData = history.map(h => parseFloat(h.cpu.toFixed(1)));

        const ramTotalGB = currentStats.available ? (currentStats.memory.total / (1024 ** 3)) : 2;
        const diskTotalGB = currentStats.available ? (currentStats.disk.total / (1024 ** 3)) : 50;
        const ramDataGB = history.map(h => parseFloat(((h.ram_used || 0) / (1024 ** 3)).toFixed(2)));
        const diskDataGB = history.map(h => parseFloat(((h.disk_used || 0) / (1024 ** 3)).toFixed(2)));

        const cpuMinMax = { min: Math.min(...cpuData).toFixed(1), max: Math.max(...cpuData).toFixed(1) };
        const ramMinMax = { min: Math.min(...ramDataGB).toFixed(1), max: Math.max(...ramDataGB).toFixed(1) };
        const diskMinMax = { min: Math.min(...diskDataGB).toFixed(1), max: Math.max(...diskDataGB).toFixed(1) };

        const baseOptions = (data, color, categories) => ({
            series: [{ data }],
            chart: { type: 'area', height: 120, sparkline: { enabled: false }, animations: { enabled: false }, toolbar: { show: false }, zoom: { enabled: false } },
            dataLabels: { enabled: false },
            stroke: { curve: 'smooth', width: 2 },
            fill: { type: 'gradient', gradient: { shadeIntensity: 1, opacityFrom: 0.4, opacityTo: 0.1 } },
            colors: [color],
            xaxis: { categories, labels: { show: false }, axisBorder: { show: false }, axisTicks: { show: false } },
            grid: { show: true, borderColor: '#e0e0e0', strokeDashArray: 3, padding: { left: 5, right: 5 } }
        });

        const cpuOptions = { ...baseOptions(cpuData, '#206bc4', timestamps), yaxis: { min: 0, max: 100, labels: { show: true, formatter: v => v.toFixed(0) + '%' } }, tooltip: { y: { formatter: v => v.toFixed(1) + '%' } } };
        const ramOptions = { ...baseOptions(ramDataGB, '#2fb344', timestamps), yaxis: { min: 0, max: Math.ceil(ramTotalGB), labels: { show: true, formatter: v => v.toFixed(0) + ' GB' } }, tooltip: { y: { formatter: v => v.toFixed(1) + ' GB' } } };
        const diskOptions = { ...baseOptions(diskDataGB, '#f76707', timestamps), yaxis: { min: 0, max: Math.ceil(diskTotalGB), labels: { show: true, formatter: v => v.toFixed(0) + ' GB' } }, tooltip: { y: { formatter: v => v.toFixed(1) + ' GB' } } };

        if (cpuChart) cpuChart.destroy();
        if (ramChart) ramChart.destroy();
        if (diskChart) diskChart.destroy();

        // Left the dashboard while loading: ApexCharts would throw "Element not found"
        if (!document.getElementById('chart-cpu')) return;
        cpuChart = new ApexCharts(document.getElementById('chart-cpu'), cpuOptions);
        ramChart = new ApexCharts(document.getElementById('chart-ram'), ramOptions);
        diskChart = new ApexCharts(document.getElementById('chart-disk'), diskOptions);

        cpuChart.render();
        ramChart.render();
        diskChart.render();

        // Min/max labels
        document.getElementById('cpu-minmax')?.remove();
        document.getElementById('ram-minmax')?.remove();
        document.getElementById('disk-minmax')?.remove();

        document.getElementById('chart-cpu')?.insertAdjacentHTML('afterend',
            `<div id="cpu-minmax" class="text-muted small mt-1">Min: ${escapeHtml(cpuMinMax.min)}% | Max: ${escapeHtml(cpuMinMax.max)}%</div>`);
        document.getElementById('chart-ram')?.insertAdjacentHTML('afterend',
            `<div id="ram-minmax" class="text-muted small mt-1">Min: ${escapeHtml(ramMinMax.min)} GB | Max: ${escapeHtml(ramMinMax.max)} GB (${ramTotalGB.toFixed(0)} GB tot)</div>`);
        document.getElementById('chart-disk')?.insertAdjacentHTML('afterend',
            `<div id="disk-minmax" class="text-muted small mt-1">Min: ${escapeHtml(diskMinMax.min)} GB | Max: ${escapeHtml(diskMinMax.max)} GB (${diskTotalGB.toFixed(0)} GB tot)</div>`);

    } catch (error) {
        console.error('Error loading resource graphs:', error);
        ['chart-cpu', 'chart-ram', 'chart-disk'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.innerHTML = `<div class="text-muted text-center py-4">${t('dashboard.errorLoadingData')}</div>`;
        });
    }
}

async function loadNetTraffic() {
    const select = document.getElementById('net-interface-select');
    if (!select) return;

    try {
        // Populate interface dropdown
        const netData = await apiGet('/system/network');
        if (!netData.available) {
            document.getElementById('chart-net-traffic').innerHTML = `<div class="text-muted text-center py-4">${t('dashboard.dataNotAvailable')}</div>`;
            return;
        }

        const interfaces = Object.keys(netData.interfaces);
        select.innerHTML = interfaces.map((iface, i) =>
            `<option value="${escapeHtml(iface)}" ${i === 0 ? 'selected' : ''}>${escapeHtml(iface)}</option>`
        ).join('');

        // Load graph for first interface
        if (interfaces.length > 0) {
            await loadNetTrafficGraph(interfaces[0], 1);
        }
    } catch (error) {
        console.error('Error loading net traffic:', error);
        document.getElementById('chart-net-traffic').innerHTML = `<div class="text-muted text-center py-4">${t('dashboard.loadingError')}</div>`;
    }
}

async function loadNetTrafficGraph(iface, hours) {
    const container = document.getElementById('chart-net-traffic');
    const legendEl = document.getElementById('net-traffic-legend');
    if (!container) return;

    try {
        const history = await apiGet(`/system/network/history?hours=${hours}&interface=${iface}`);

        if (history.length === 0) {
            if (legendEl) legendEl.innerHTML = '';
            container.innerHTML = `<div class="text-muted text-center py-4"><i class="ti ti-clock me-2"></i>${t('dashboard.waitingForTrafficData')}</div>`;
            return;
        }

        const timestamps = history.map(h => new Date(h.timestamp).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }));

        // Convert bytes/s → Mbit/s  (bytes × 8 ÷ 1,000,000)
        const toBits = v => parseFloat(((v * 8) / 1_000_000).toFixed(3));
        let txData = history.map(h => toBits(h.tx_rate));
        let rxData = history.map(h => toBits(h.rx_rate));

        // Auto-scale: if values are very small, fall back to Kb/s
        const maxVal = Math.max(...txData, ...rxData);
        let unit = 'Mb/s';
        let txDisplay = txData;
        let rxDisplay = rxData;
        if (maxVal < 0.01) {
            // Show in Kb/s instead
            unit = 'Kb/s';
            txDisplay = txData.map(v => parseFloat((v * 1000).toFixed(2)));
            rxDisplay = rxData.map(v => parseFloat((v * 1000).toFixed(2)));
        }

        if (netTrafficChart) netTrafficChart.destroy();
        container.innerHTML = '';

        const options = {
            series: [
                { name: `TX (${unit})`, data: txDisplay },
                { name: `RX (${unit})`, data: rxDisplay }
            ],
            chart: { type: 'area', height: 180, toolbar: { show: false }, zoom: { enabled: false }, animations: { enabled: false } },
            dataLabels: { enabled: false },
            stroke: { curve: 'smooth', width: 2 },
            fill: { type: 'gradient', gradient: { shadeIntensity: 1, opacityFrom: 0.3, opacityTo: 0.05 } },
            colors: ['#f76707', '#206bc4'],
            xaxis: { categories: timestamps, labels: { show: false }, axisBorder: { show: false }, axisTicks: { show: false } },
            yaxis: { min: 0, labels: { show: true, formatter: v => v.toFixed(0) + ' ' + unit } },
            tooltip: { y: { formatter: v => v.toFixed(2) + ' ' + unit } },
            grid: { show: true, borderColor: '#e0e0e0', strokeDashArray: 3 },
            // Tabler legend above the chart instead: it also shows the latest rate
            legend: { show: false }
        };

        if (!container || !container.isConnected) return;
        netTrafficChart = new ApexCharts(container, options);
        netTrafficChart.render();

        // A new chart shows every series, so the legend is rebuilt all on
        if (legendEl) {
            legendEl.innerHTML = chartLegend([
                { label: 'TX', color: options.colors[0], value: `${txDisplay.at(-1)} ${unit}` },
                { label: 'RX', color: options.colors[1], value: `${rxDisplay.at(-1)} ${unit}` },
            ]);
        }

    } catch (error) {
        console.error('Error loading net traffic graph:', error);
        if (legendEl) legendEl.innerHTML = '';
        container.innerHTML = `<div class="text-muted text-center py-4">${t('dashboard.errorLoadingData')}</div>`;
    }
}

async function loadAlerts() {
    const container = document.getElementById('alerts-container');
    if (!container) return;

    try {
        const alerts = await apiGet('/system/alerts');

        if (alerts.length === 0) {
            container.innerHTML = `
                <div class="d-flex align-items-center text-success py-2">
                    <i class="ti ti-circle-check me-2 fs-2"></i>
                    <div>
                        <div class="fw-bold">${t('dashboard.allOk')}</div>
                        <div class="text-muted small">${t('dashboard.noActiveAlerts')}</div>
                    </div>
                </div>
            `;
            return;
        }

        container.innerHTML = alerts.map(alert => `
            <div class="d-flex align-items-center py-2 ${alerts.indexOf(alert) > 0 ? 'border-top' : ''}">
                <span class="avatar avatar-sm bg-${alert.severity === 'danger' ? 'danger' : 'warning'}-lt me-3">
                    <i class="ti ${escapeHtml(alert.icon)}"></i>
                </span>
                <div>
                    <div class="fw-bold text-${alert.severity === 'danger' ? 'danger' : 'warning'}">${escapeHtml(alert.message)}</div>
                </div>
            </div>
        `).join('');

    } catch (error) {
        console.error('Error loading alerts:', error);
        container.innerHTML = `<div class="text-muted">${t('dashboard.alertLoadError')}</div>`;
    }
}

async function loadBackupStatus() {
    const container = document.getElementById('backup-status-container');
    const iconsEl = document.getElementById('backup-icons');
    if (!container) return;

    try {
        const [history, settings] = await Promise.all([
            apiGet('/backup/history').catch(() => []),
            apiGet('/settings/backup').catch(() => null)
        ]);

        let icons = '';
        let content = '';

        if (history && history.length > 0) {
            const latest = history[0];
            const backupDate = new Date(latest.created_at);
            const now = new Date();
            const daysOld = Math.floor((now - backupDate) / (1000 * 60 * 60 * 24));

            let timeStr;
            const timeFormatted = backupDate.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
            if (daysOld === 0) {
                timeStr = t('dashboard.todayAt', { time: timeFormatted });
            } else if (daysOld === 1) {
                timeStr = t('dashboard.yesterdayAt', { time: timeFormatted });
            } else {
                timeStr = t('dashboard.daysAgo', { days: daysOld, date: backupDate.toLocaleDateString() });
            }

            // Check for failures
            let status = 'success';
            if (settings && settings.last_run_status) {
                const runTime = new Date(settings.last_run_time);
                if (runTime >= backupDate) {
                    status = settings.last_run_status; // success, upload_failed, or failed
                }
            }

            let badge, avatarColor, avatarIcon;
            if (status === 'failed') {
                badge = `<span class="badge bg-danger-lt">${t('dashboard.failed')}</span>`;
                avatarColor = 'danger'; avatarIcon = 'x';
            } else if (status === 'upload_failed') {
                badge = `<span class="badge bg-warning-lt">${t('dashboard.uploadFailed')}</span>`;
                avatarColor = 'warning'; avatarIcon = 'cloud-off';
            } else {
                badge = `<span class="badge bg-success-lt">${t('common.success')}</span>`;
                avatarColor = 'blue'; avatarIcon = 'check';
            }

            content = `
                <div class="d-flex align-items-center">
                    <span class="avatar bg-${avatarColor} text-white me-3">
                        <i class="ti ti-${avatarIcon}"></i>
                    </span>
                    <div>
                        <div class="fw-bold">${timeStr}</div>
                        <div class="mt-1">${badge}</div>
                    </div>
                </div>
            `;

            // Warning icons
            if (daysOld > 7) {
                icons += `<i class="ti ti-clock text-warning fs-3 ms-2" title="${t('dashboard.backupOlderThan7d')}"></i>`;
            }
        } else {
            content = `
                <div class="d-flex align-items-center text-muted">
                    <span class="avatar bg-secondary-lt me-3"><i class="ti ti-archive-off"></i></span>
                    <div>${t('dashboard.noBackupFound')}</div>
                </div>
            `;
            icons += `<i class="ti ti-clock text-warning fs-3 ms-2" title="${t('dashboard.noBackupEverRun')}"></i>`;
        }

        // Periodic backup not enabled
        if (!settings || !settings.enabled) {
            icons += `<i class="ti ti-settings text-warning fs-3 ms-2" title="${t('dashboard.periodicBackupNotEnabled')}"></i>`;
        }

        if (iconsEl) iconsEl.innerHTML = icons;
        container.innerHTML = content;

    } catch (error) {
        console.error('Error loading backup status:', error);
        container.innerHTML = `<div class="text-muted">${t('dashboard.backupStatusLoadError')}</div>`;
    }
}



async function loadStatCards() {
    // Health check → system status
    try {
        const health = await apiGet('/health');
        const [dot, label] = {
            healthy: ['status-dot-active', 'dashboard.operational'],
            warmup: ['bg-info', 'dashboard.warmup'],
        }[health.status] || ['status-dot-warning', 'dashboard.degraded'];
        document.getElementById('system-status').innerHTML = `
            <span class="status-dot ${dot} me-2"></span>
            ${t(label)}
        `;
        document.getElementById('db-status').innerHTML = `
            <span class="badge bg-${health.database === 'connected' ? 'success' : 'danger'}">
                ${health.database === 'connected' ? t('dashboard.connected') : t('dashboard.disconnected')}
            </span>
        `;
    } catch (e) {
        // /health answers 503 when the database is unreachable
        const el = document.getElementById('system-status');
        if (el) el.innerHTML = `<span class="status-dot status-dot-warning me-2"></span>${t(e.status === 503 ? 'dashboard.degraded' : 'dashboard.loadingError')}`;
        const db = document.getElementById('db-status');
        if (db && e.status === 503) db.innerHTML = `<span class="badge bg-danger">${t('dashboard.disconnected')}</span>`;
    }

    // The remaining cards are only rendered when permitted: skip their calls otherwise,
    // instead of firing a request that comes back 403.

    // Firewall
    if (checkPermission('firewall.view')) {
        try {
            const rules = await apiGet('/firewall/rules');
            document.getElementById('firewall-count').textContent = rules.filter(r => r.enabled).length;
        } catch (e) {
            const el = document.getElementById('firewall-count');
            if (el) el.textContent = '-';
        }
    }

    // Modules
    if (checkPermission('modules.view')) {
        try {
            const modules = await apiGet('/modules/available');
            document.getElementById('modules-count').textContent = modules.filter(m => m.enabled).length;
        } catch (e) {
            const el = document.getElementById('modules-count');
            if (el) el.textContent = '-';
        }
    }

    // Users
    if (checkPermission('users.view')) {
        try {
            const users = await apiGet('/auth/users');
            document.getElementById('users-count').textContent = users.length;
        } catch (e) {
            const el = document.getElementById('users-count');
            if (el) el.textContent = '-';
        }
    }
}


// ============== UTILITY FUNCTIONS ==============

function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

function getProgressColor(percent) {
    if (percent < 60) return 'bg-green';
    if (percent < 80) return 'bg-yellow';
    return 'bg-red';
}

async function loadCompanyName() {
    try {
        const response = await fetch('/api/settings/system', {
            headers: { 'Authorization': `Bearer ${localStorage.getItem('madmin_token')}` }
        });
        if (response.ok) {
            const settings = await response.json();
            if (settings.company_name) {
                const welcomeEl = document.getElementById('dashboard-welcome');
                if (welcomeEl) welcomeEl.textContent = t('dashboard.welcomeTo', { name: settings.company_name });
            }
        }
    } catch (e) {
        console.error('Failed to load company name:', e);
    }
}


// ============== EVENT LISTENERS ==============

function setupEventListeners() {
    // Refresh stats
    document.getElementById('btn-refresh-stats')?.addEventListener('click', async () => {
        const btn = document.getElementById('btn-refresh-stats');
        btn.innerHTML = '<i class="ti ti-loader ti-spin"></i>';
        await loadSystemStats();
        btn.innerHTML = '<i class="ti ti-refresh"></i>';
    });

    // Auto-refresh toggle
    document.getElementById('auto-refresh-toggle')?.addEventListener('change', (e) => {
        stopAutoRefresh();
        if (e.target.checked) {
            autoRefreshInterval = setInterval(() => {
                // Left the dashboard: stop instead of polling for elements that are gone
                if (!document.getElementById('auto-refresh-toggle')) {
                    stopAutoRefresh();
                    return;
                }
                loadSystemStats();
            }, 30000);
        }
    });

    // Resource graph range
    document.querySelectorAll('input[name="graph-range"]').forEach(radio => {
        radio.addEventListener('change', (e) => {
            loadResourceGraphs(parseInt(e.target.value));
        });
    });

    // Network traffic interface selector
    document.getElementById('net-interface-select')?.addEventListener('change', (e) => {
        const hours = parseInt(document.querySelector('input[name="net-range"]:checked')?.value || '1');
        loadNetTrafficGraph(e.target.value, hours);
    });

    // Firewall activity: range and legend
    document.querySelectorAll('input[name="fw-range"]').forEach(radio => {
        radio.addEventListener('change', (e) => loadFwActivity(parseInt(e.target.value)));
    });
    bindChartLegend(document.getElementById('fw-activity-legend'), () => fwActivityChart);

    // Network traffic legend: click a series to hide or show it
    bindChartLegend(document.getElementById('net-traffic-legend'), () => netTrafficChart);

    // Network traffic range
    document.querySelectorAll('input[name="net-range"]').forEach(radio => {
        radio.addEventListener('change', (e) => {
            const iface = document.getElementById('net-interface-select')?.value;
            if (iface) loadNetTrafficGraph(iface, parseInt(e.target.value));
        });
    });

    // Widget config button -> open modal
    document.getElementById('btn-widget-config')?.addEventListener('click', () => {
        openWidgetConfigModal();
    });
}
