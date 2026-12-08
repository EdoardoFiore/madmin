/**
 * MADMIN - Firewall View
 * 
 * Machine firewall management with multiple tables support.
 * Displays rules with drag-and-drop ordering and nftables preview.
 */

import { apiGet, apiPost, apiPatch, apiDelete, apiPut, apiFetch } from '../../api.js';
import { showToast, confirmDialog, actionBadge, emptyState, escapeHtml, codeBlock } from '../../utils.js';
import { setPageActions, checkPermission } from '../../app.js';
import { t } from '../../i18n.js';
import { combobox } from '../../combobox.js';
import { buildAddressPicker, rulePickerItems, objectPickerItem } from './addresses.js';
import { MANAGED_NAT_SENTINEL, validateRuleConstraints, groupBySections, terminateSessions, closeRevokedSessions, shadowBadge, natBadge, portForwardWarnings,
    natChanged, trafficEndHtml, syncTrafficEnd, trafficEndPayload } from './shared.js';
import { loadInterfaces, natSourceOptions, natSourcePayload } from './interfaces.js';
import { nftIface, nftPorts, nftRate } from './nft-text.js';

let rules = [];
let natPools = [];  // GET /firewall/nat-pools, for the NAT address selects
let sections = []; // forward groups in evaluation order (GET /firewall/sections)
let editingRule = null;
let currentTable = 'filter';
let currentChain = 'INPUT';
let userPreferences = {};
let visibleColumns = [];

// Address objects & groups (loaded once, reused by the rule modal picker)
let addressObjects = [];
let addressGroups = [];
// Per-direction picker state: getSelected() functions injected by buildAddressPicker
const _pickerGet = { source: null, destination: null };

// Column definitions
const ALL_COLUMNS = {
    protocol: { get label() { return t('firewall.columnLabels.protocol'); } },
    source: { get label() { return t('firewall.columnLabels.source'); } },
    destination: { get label() { return t('firewall.columnLabels.destination'); } },
    port: { get label() { return t('firewall.columnLabels.port'); } },
    state: { get label() { return t('firewall.columnLabels.state'); } },
    in_interface: { get label() { return t('firewall.columnLabels.in_interface'); } },
    out_interface: { get label() { return t('firewall.columnLabels.out_interface'); } },
    to_destination: { get label() { return t('firewall.columnLabels.to_destination'); }, tables: ['nat'] },
    to_source: { get label() { return t('firewall.columnLabels.to_source'); }, tables: ['nat'] },
    to_ports: { get label() { return t('firewall.columnLabels.to_ports'); }, tables: ['nat'] },
    log_prefix: { get label() { return t('firewall.columnLabels.log_prefix'); } },
    limit_rate: { get label() { return t('firewall.columnLabels.limit_rate'); } },
    policy_nat: { get label() { return t('firewall.columnLabels.policy_nat'); }, tables: ['filter'] },
    comment: { get label() { return t('firewall.columnLabels.comment'); } }
};

const DEFAULT_COLUMNS = {
    filter: ['protocol', 'source', 'destination', 'port', 'state', 'in_interface', 'out_interface', 'policy_nat', 'comment'],
    nat: ['protocol', 'source', 'destination', 'port', 'in_interface', 'out_interface', 'to_destination', 'to_source', 'comment'],
};

// Table definitions with their chains: only the managed ones (backend
// surface.MANAGED_CHAINS; filter OUTPUT, nat OUTPUT, mangle and raw were
// retired in 2.7.0). INPUT is the reachability of the machine itself; its
// loopback accept and final drop are the engine's.
const TABLES = {
    filter: { label: 'Filter', chains: ['INPUT', 'FORWARD'], icon: 'shield' },
    nat: { label: 'NAT', chains: ['PREROUTING', 'POSTROUTING'], icon: 'arrows-exchange' },
};

// Actions available per table, mirrors the backend _TABLE_ACTIONS. No
// MARK/TOS/TTL: the rule model has no field for their value.
const TABLE_ACTIONS = {
    filter: ['ACCEPT', 'DROP', 'REJECT', 'LOG', 'RETURN'],
    nat: ['SNAT', 'DNAT', 'MASQUERADE', 'REDIRECT', 'ACCEPT', 'RETURN'],
};

/**
 * Select `value` in a <select>, adding it as an option when the list lacks
 * it. A value the backend accepts but the modal does not list (a protocol
 * like esp/gre, state INVALID, reject-with set through the API, an import or
 * a restore) would otherwise read back as '' and the save would drop it:
 * "esp" would become every protocol, "DROP state INVALID" a DROP of everything.
 */
function setSelectValue(id, value) {
    const sel = document.getElementById(id);
    if (!sel) return;
    sel.querySelectorAll('option[data-preserved]').forEach(o => o.remove());
    const v = value || '';
    if (v && ![...sel.options].some(o => o.value === v)) {
        const opt = document.createElement('option');
        opt.value = v;
        opt.textContent = v;
        opt.dataset.preserved = '1';
        sel.appendChild(opt);
    }
    sel.value = v;
}

/**
 * Render the firewall view
 */
export async function render(container) {
    if (checkPermission('firewall.manage')) {
        setPageActions(`
            <div class="btn-list">
                <button class="btn btn-primary" id="btn-add-rule">
                    <i class="ti ti-plus me-2"></i>${t('firewall.newRule')}
                </button>
                <div class="dropdown">
                    <button type="button" class="btn btn-outline-secondary btn-icon" id="btn-rules-menu"
                            data-bs-toggle="dropdown" aria-expanded="false"
                            title="${t('firewall.moreActions')}" aria-label="${t('firewall.moreActions')}">
                        <i class="ti ti-dots-vertical"></i>
                    </button>
                    <div class="dropdown-menu dropdown-menu-end">
                        <button type="button" class="dropdown-item" id="btn-gw-access">
                            <i class="ti ti-network me-2"></i>${t('firewall.gatewayAccess')}
                        </button>
                        <div class="dropdown-divider"></div>
                        <button type="button" class="dropdown-item" id="btn-export">
                            <i class="ti ti-download me-2"></i>${t('firewall.exportBtn')}
                        </button>
                        <button type="button" class="dropdown-item" id="btn-import">
                            <i class="ti ti-upload me-2"></i>${t('firewall.importBtn')}
                        </button>
                    </div>
                </div>
            </div>
        `);
    }

    container.innerHTML = `
        <div class="row">
            <div class="col-12">
                <!-- Table Selection -->
                <div class="card mb-3">
                    <div class="card-body py-2">
                        <div class="d-flex gap-2">
                            <div class="btn-group flex-grow-1" role="group">
                                ${Object.entries(TABLES).map(([key, t]) => `
                                    <input type="radio" class="btn-check" name="fw-table" id="table-${key}" 
                                           value="${key}" ${key === 'filter' ? 'checked' : ''}>
                                    <label class="btn btn-outline-primary" for="table-${key}">
                                        <i class="ti ti-${escapeHtml(t.icon)} me-1"></i>${escapeHtml(t.label)}
                                    </label>
                                `).join('')}
                            </div>
                            <div class="dropdown">
                                <button class="btn btn-outline-secondary dropdown-toggle" type="button" data-bs-toggle="dropdown" data-bs-auto-close="outside">
                                    <i class="ti ti-columns me-2"></i>${t('common.columns')}
                                </button>
                                <div class="dropdown-menu dropdown-menu-end" id="column-selector">
                                    <!-- Populated dynamically -->
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
                
                <!-- Chain Tabs -->
                <div class="card">
                    <div class="card-header">
                        <ul class="nav nav-tabs card-header-tabs" role="tablist" id="chain-tabs">
                            <!-- Tabs will be rendered dynamically -->
                        </ul>
                    </div>
                    <div class="card-body">
                        <div class="tab-content" id="chain-content">
                            <!-- Content will be rendered dynamically -->
                        </div>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Rule Modal -->
        <div class="modal modal-blur fade" id="rule-modal" tabindex="-1">
            <div class="modal-dialog modal-lg">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title" id="rule-modal-title">${t('firewall.newRule')}</h5>
                        <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                    </div>
                    <form id="rule-form">
                        <div class="modal-body">
                            <div class="row g-3">
                                <div class="col-md-4">
                                    <label class="form-label required">${t('firewall.table')}</label>
                                    <select class="form-select" id="rule-table" required>
                                        ${Object.entries(TABLES).map(([k, tbl]) => `<option value="${k}">${escapeHtml(tbl.label)}</option>`).join('')}
                                    </select>
                                </div>
                                <div class="col-md-4">
                                    <label class="form-label required">${t('firewall.chain')}</label>
                                    <select class="form-select" id="rule-chain" required>
                                        <!-- Populated dynamically -->
                                    </select>
                                </div>
                                <div class="col-md-4">
                                    <label class="form-label required">${t('firewall.action')}</label>
                                    <select class="form-select" id="rule-action" required>
                                        <!-- Populated dynamically -->
                                    </select>
                                </div>
                                <div class="col-md-6">
                                    <label class="form-label">${t('firewall.protocol')}</label>
                                    <select class="form-select" id="rule-protocol">
                                        <option value="">${t('firewall.allProtocols')}</option>
                                        <option value="tcp">TCP</option>
                                        <option value="udp">UDP</option>
                                        <option value="icmp">ICMP</option>
                                    </select>
                                </div>
                                <div class="col-md-6" id="port-group">
                                    <label class="form-label">${t('firewall.port')}</label>
                                    <input type="text" class="form-control" id="rule-port" placeholder="80, 443, 8000:8080">
                                    <small class="form-hint">${t('firewall.portHint')}</small>
                                </div>
                                <div class="col-md-6">
                                    <label class="form-label">${t('firewall.source')}</label>
                                    <div id="rule-source-picker"></div>
                                </div>
                                <div class="col-md-6">
                                    <label class="form-label">${t('firewall.destination')}</label>
                                    <div id="rule-destination-picker"></div>
                                </div>
                                <div class="col-md-6">
                                    <label class="form-label">${t('firewall.inInterface')}</label>
                                    <input type="text" class="form-control" id="rule-in-interface"
                                           placeholder="es. eth0, wg0">
                                </div>
                                <div class="col-md-6">
                                    <label class="form-label">${t('firewall.outInterface')}</label>
                                    <input type="text" class="form-control" id="rule-out-interface"
                                           placeholder="es. eth0, wg0">
                                </div>

                                <!-- Action Specific Fields -->
                                <div class="col-md-6 field-dnat" style="display:none">
                                    <label class="form-label">
                                        To Destination 
                                        <i class="ti ti-help text-muted" data-bs-toggle="tooltip" title="Address to redirect to, e.g. 192.168.1.50:80"></i>
                                    </label>
                                    <input type="text" class="form-control" id="rule-to-destination" placeholder="192.168.1.50:80">
                                </div>
                                <div class="col-md-6 field-dnat" style="display:none">
                                    <label class="form-label">${t('firewall.editor.intObj')}</label>
                                    <div class="input-group">
                                        <select class="form-select" id="rule-to-destination-object"></select>
                                        <input type="text" class="form-control" id="rule-to-destination-port"
                                               style="max-width:110px" placeholder="${escapeHtml(t('firewall.editor.intPort'))}">
                                    </div>
                                    <small class="form-hint">${t('firewall.editor.intObjHint')}</small>
                                </div>
                                <div class="col-12 field-dnat" style="display:none">
                                    <label class="form-check form-switch mb-0">
                                        <input class="form-check-input" type="checkbox" id="rule-hairpin">
                                        <span class="form-check-label">${t('firewall.editor.hairpin')}</span>
                                    </label>
                                    <small class="form-hint">${t('firewall.editor.hairpinHint')}</small>
                                </div>
                                <div class="col-md-6 field-snat" style="display:none">
                                    <label class="form-label">
                                        To Source
                                        <i class="ti ti-help text-muted" data-bs-toggle="tooltip" title="Source address to map to, e.g. 1.2.3.4"></i>
                                    </label>
                                    <select class="form-select mb-2" id="rule-snat-pool"></select>
                                    <input type="text" class="form-control" id="rule-to-source" placeholder="1.2.3.4">
                                </div>
                                <div class="col-md-6 field-redirect" style="display:none">
                                    <label class="form-label">
                                        To Ports
                                        <i class="ti ti-help text-muted" data-bs-toggle="tooltip" title="Port range to map to, e.g. 8080"></i>
                                    </label>
                                    <input type="text" class="form-control" id="rule-to-ports" placeholder="8080">
                                </div>
                                <div class="col-md-6 field-log" style="display:none">
                                    <label class="form-label">
                                        Log Prefix
                                        <i class="ti ti-help text-muted" data-bs-toggle="tooltip" title="Prefix for log messages, max 29 chars"></i>
                                    </label>
                                    <input type="text" class="form-control" id="rule-log-prefix" placeholder="[DROP_SSH] ">
                                </div>
                                <div class="col-md-6 field-log" style="display:none">
                                    <label class="form-label">Log Level</label>
                                    <select class="form-select" id="rule-log-level">
                                        <option value="">Default</option>
                                        <option value="emerg">Emerg</option>
                                        <option value="alert">Alert</option>
                                        <option value="crit">Crit</option>
                                        <option value="error">Error</option>
                                        <option value="warning">Warning</option>
                                        <option value="notice">Notice</option>
                                        <option value="info">Info</option>
                                        <option value="debug">Debug</option>
                                    </select>
                                </div>
                                <div class="col-md-6 field-reject" style="display:none">
                                    <label class="form-label">
                                        Reject With
                                        <i class="ti ti-help text-muted" data-bs-toggle="tooltip" title="ICMP Error message to send back"></i>
                                    </label>
                                    <select class="form-select" id="rule-reject-with">
                                        <option value="">Default (icmp-port-unreachable)</option>
                                        <option value="icmp-net-unreachable">icmp-net-unreachable</option>
                                        <option value="icmp-host-unreachable">icmp-host-unreachable</option>
                                        <option value="icmp-port-unreachable">icmp-port-unreachable</option>
                                        <option value="icmp-proto-unreachable">icmp-proto-unreachable</option>
                                        <option value="icmp-net-prohibited">icmp-net-prohibited</option>
                                        <option value="icmp-host-prohibited">icmp-host-prohibited</option>
                                        <option value="icmp-admin-prohibited">icmp-admin-prohibited</option>
                                        <option value="tcp-reset">tcp-reset</option>
                                    </select>
                                </div>
                                <div class="col-md-6 field-traffic" style="display:none">
                                    <label class="form-label">${t('firewall.editor.logTrafficLabel')}</label>
                                    <label class="form-check form-switch">
                                        <input class="form-check-input" type="checkbox" id="rule-log-traffic">
                                        <span class="form-check-label">${t('firewall.editor.logTraffic')}</span>
                                    </label>
                                    <small class="form-hint text-warning d-none" id="rule-traffic-warn"><i class="ti ti-alert-triangle me-1"></i>${t('firewall.editor.logTrafficBroad')}</small>
                                    <div id="rule-traffic-end"></div>
                                </div>
                                <div class="col-md-6 field-blocking" style="display:none">
                                    <label class="form-label">${t('firewall.editor.logBlocked')}</label>
                                    <label class="form-check form-switch">
                                        <input class="form-check-input" type="checkbox" id="rule-log-blocked">
                                        <span class="form-check-label">${t('firewall.editor.logBlockedHint')}</span>
                                    </label>
                                </div>
                                <div class="col-md-6">
                                    <label class="form-label">${t('firewall.connectionState')}</label>
                                    <select class="form-select" id="rule-state">
                                        <option value="">${t('common.none')}</option>
                                        <option value="NEW">NEW</option>
                                        <option value="ESTABLISHED">ESTABLISHED</option>
                                        <option value="RELATED">RELATED</option>
                                        <option value="ESTABLISHED,RELATED">ESTABLISHED,RELATED</option>
                                        <option value="NEW,ESTABLISHED,RELATED">NEW,ESTABLISHED,RELATED</option>
                                        <option value="INVALID">INVALID</option>
                                    </select>
                                </div>
                                <div class="col-md-4">
                                    <label class="form-label">${t('firewall.rateLimit')}</label>
                                    <input type="text" class="form-control" id="rule-limit-rate"
                                           placeholder="es. 10/second, 100/minute">
                                    <small class="form-hint">${t('firewall.rateLimitHint')}</small>
                                </div>
                                <div class="col-md-2">
                                    <label class="form-label">${t('firewall.burst')}</label>
                                    <input type="number" class="form-control" id="rule-limit-burst" 
                                           placeholder="es. 5" min="1">
                                </div>
                                <div class="col-md-6">
                                    <label class="form-label">${t('firewall.enabledLabel')}</label>
                                    <label class="form-check form-switch mt-2">
                                        <input class="form-check-input" type="checkbox" id="rule-enabled" checked>
                                        <span class="form-check-label">${t('firewall.ruleActive')}</span>
                                    </label>
                                </div>
                                <div class="col-md-6 field-policy-nat" style="display:none">
                                    <label class="form-label">${t('firewall.columnLabels.policy_nat')}</label>
                                    <label class="form-check form-switch mt-2">
                                        <input class="form-check-input" type="checkbox" id="rule-policy-nat">
                                        <span class="form-check-label">${t('firewall.policyNatLabel')}</span>
                                    </label>
                                    <small class="form-hint">${t('firewall.policyNatHint')}</small>
                                </div>
                                <div class="col-md-6 field-policy-nat-src" style="display:none">
                                    <label class="form-label">${t('firewall.nat.sourceLabel')}</label>
                                    <select class="form-select" id="rule-nat-source"></select>
                                    <input type="text" class="form-control mt-2 d-none" id="rule-nat-custom" placeholder="203.0.113.10">
                                    <small class="form-hint">${t('firewall.nat.advancedHint')}</small>
                                </div>
                                <div class="col-12">
                                    <label class="form-label">${t('firewall.comment')}</label>
                                    <input type="text" class="form-control" id="rule-comment"
                                           placeholder="${t('firewall.commentPlaceholder')}">
                                </div>
                                <!-- nftables preview of the rule -->
                                <div class="col-12">
                                    <label class="form-label">${t('firewall.rulePreview')}</label>
                                    ${codeBlock({ id: 'rule-preview', title: 'nftables', lang: 'nft', wrap: true })}
                                </div>
                            </div>
                            <div class="field-drop-info mt-3" style="display:none">
                                <div class="alert alert-info py-2 mb-0" style="font-size:0.82rem">
                                    <div class="d-flex">
                                        <i class="ti ti-info-circle me-2 mt-1 flex-shrink-0"></i>
                                        <div>${t('firewall.dropInfo')}</div>
                                    </div>
                                </div>
                            </div>
                        </div>
                        <div class="modal-footer">
                            <button type="button" class="btn btn-link" data-bs-dismiss="modal">${t('common.cancel')}</button>
                            <button type="submit" class="btn btn-primary" id="rule-submit-btn">${t('common.save')}</button>
                        </div>
                    </form>
                </div>
            </div>
        </div>
        <!-- Import Modal -->
        <div class="modal modal-blur fade" id="import-modal" tabindex="-1">
            <div class="modal-dialog">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title">${t('firewall.importRules')}</h5>
                        <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                    </div>
                    <form id="import-form">
                        <div class="modal-body">
                            <div class="mb-3">
                                <label class="form-label required">${t('firewall.importFile')}</label>
                                <input type="file" class="form-control" id="import-file" accept=".json" required>
                            </div>
                            <div class="mb-3">
                                <label class="form-label required">${t('firewall.importMode')}</label>
                                <div class="form-selectgroup">
                                    <label class="form-selectgroup-item">
                                        <input type="radio" name="import-mode" value="append" class="form-selectgroup-input" checked>
                                        <span class="form-selectgroup-label d-flex align-items-center p-3">
                                            <span class="me-3">
                                                <span class="form-selectgroup-check"></span>
                                            </span>
                                            <span class="form-selectgroup-label-content">
                                                <span class="form-selectgroup-title strong mb-1">${t('firewall.importAppend')}</span>
                                                <span class="d-block text-muted">${t('firewall.importAppendDesc')}</span>
                                            </span>
                                        </span>
                                    </label>
                                    <label class="form-selectgroup-item">
                                        <input type="radio" name="import-mode" value="replace" class="form-selectgroup-input">
                                        <span class="form-selectgroup-label d-flex align-items-center p-3">
                                            <span class="me-3">
                                                <span class="form-selectgroup-check"></span>
                                            </span>
                                            <span class="form-selectgroup-label-content">
                                                <span class="form-selectgroup-title strong mb-1">${t('firewall.importReplace')}</span>
                                                <span class="d-block text-muted">${t('firewall.importReplaceDesc')}</span>
                                            </span>
                                        </span>
                                    </label>
                                </div>
                            </div>
                            <div class="alert alert-warning">
                                <i class="ti ti-alert-triangle me-2"></i>
                                ${t('firewall.importWarning')}
                            </div>
                        </div>
                        <div class="modal-footer">
                            <button type="button" class="btn btn-link" data-bs-dismiss="modal">${t('common.cancel')}</button>
                            <button type="submit" class="btn btn-primary">${t('firewall.importBtn')}</button>
                        </div>
                    </form>
                </div>
            </div>
        </div>

        <!-- Gateway Access Modal -->
        <div class="modal modal-blur fade" id="gw-access-modal" tabindex="-1">
            <div class="modal-dialog modal-lg">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title">
                            <i class="ti ti-network me-2"></i>${t('firewall.gatewayAccess')}
                        </h5>
                        <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                    </div>
                    <div class="modal-body">
                        <div class="alert alert-info mb-3">
                            <div class="d-flex">
                                <i class="ti ti-info-circle me-2 mt-1 flex-shrink-0"></i>
                                <div>
                                    ${t('firewall.isolationInfo')}
                                    <br><small class="text-muted mt-1 d-block">
                                        ${t('firewall.isolationNote')}
                                    </small>
                                </div>
                            </div>
                        </div>
                        <div id="gw-matrix-content">
                            <div class="text-center py-4">
                                <div class="spinner-border text-primary"></div>
                            </div>
                        </div>
                    </div>
                    <div class="modal-footer">
                        <button type="button" class="btn btn-link" data-bs-dismiss="modal">${t('common.close')}</button>
                    </div>
                </div>
            </div>
        </div>

    `;

    setupEventListeners();
    renderChainTabs();
    await Promise.all([loadUserPreferences(), loadInterfaces()]); // preferences before rules; interfaces for the NAT address select
    await loadAddresses();       // Load address objects/groups (rule chips + refs)
    await loadRules();
}

/**
 * Handle export rules
 */
async function handleExport() {
    try {
        const response = await apiFetch('/firewall/export');
        if (!response.ok) throw new Error('Export failed');

        const blob = await response.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'firewall_rules.json';
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(url);
        a.remove();
    } catch (error) {
        showToast(t('firewall.exportError', { error: error.message }), 'error');
    }
}

/**
 * Handle import rules
 */
async function handleImportSubmit(e) {
    e.preventDefault();

    const fileInput = document.getElementById('import-file');
    const file = fileInput.files[0];
    if (!file) return;

    const mode = document.querySelector('input[name="import-mode"]:checked').value;

    const formData = new FormData();
    formData.append('file', file);

    try {
        // Use apiFetch directly to handle FormData (apiPost forces JSON)
        const response = await apiFetch(`/firewall/import?mode=${mode}`, {
            method: 'POST',
            body: formData
        });

        if (!response.ok) {
            const error = await response.json().catch(() => ({ detail: 'Import failed' }));
            throw new Error(error.detail || 'Import failed');
        }

        const result = await response.json();

        showToast(result.message || t('firewall.importSuccess'), 'success');

        if (result.errors && result.errors.length > 0) {
            console.warn('Import warnings:', result.errors);
            showToast(t('firewall.importWithErrors', { count: result.errors.length }), 'warning');
        }

        bootstrap.Modal.getInstance(document.getElementById('import-modal')).hide();
        await loadRules();
    } catch (error) {
        showToast(t('firewall.importError', { error: error.message }), 'error');
    }
}



/**
 * Load user preferences from API
 */
async function loadUserPreferences() {
    try {
        const user = await apiGet('/auth/me');
        if (user.preferences) {
            userPreferences = JSON.parse(user.preferences);
        }
    } catch (e) {
        console.error('Failed to load preferences:', e);
        userPreferences = {};
    }
    updateVisibleColumns();
}

/**
 * Save user preferences to API
 */
async function saveUserPreferences() {
    try {
        await apiPatch('/auth/me/preferences', {
            preferences: JSON.stringify(userPreferences)
        });
    } catch (e) {
        showToast(t('firewall.savePrefError'), 'error');
    }
}

/**
 * Get visible columns ordered by definition and filtered by current table
 */
function getOrderedVisibleColumns() {
    return Object.keys(ALL_COLUMNS).filter(key => {
        // Must be enabled by user
        if (!visibleColumns.includes(key)) return false;

        // Must be valid for current table
        const colDef = ALL_COLUMNS[key];
        if (colDef.tables && !colDef.tables.includes(currentTable)) return false;

        return true;
    });
}

/**
 * Render the column selector dropdown
 */
function renderColumnSelector() {
    const container = document.getElementById('column-selector');
    if (!container) return;

    // Filter columns valid for current table
    const validColumns = Object.entries(ALL_COLUMNS).filter(([key, col]) => {
        if (col.tables && !col.tables.includes(currentTable)) return false;
        return true;
    });

    container.innerHTML = validColumns.map(([key, col]) => `
        <label class="dropdown-item">
            <input class="form-check-input m-0 me-2 column-toggle" type="checkbox" 
                   value="${key}" ${visibleColumns.includes(key) ? 'checked' : ''}>
            ${col.label}
        </label>
    `).join('');

    // Re-attach listeners
    container.querySelectorAll('.column-toggle').forEach(chk => {
        chk.addEventListener('change', handleColumnToggle);
    });
}

/**
 * Handle column visibility toggle
 */
async function handleColumnToggle(e) {
    const column = e.target.value;
    const checked = e.target.checked;

    if (checked) {
        if (!visibleColumns.includes(column)) visibleColumns.push(column);
    } else {
        visibleColumns = visibleColumns.filter(c => c !== column);
    }

    // Save to user preferences
    if (!userPreferences.firewall_columns) userPreferences.firewall_columns = {};
    userPreferences.firewall_columns[currentTable] = visibleColumns;

    // Save to backend (fire and forget)
    saveUserPreferences();

    // Re-render
    renderRules();
}

/**
 * Update visible columns based on current table and preferences
 */
function updateVisibleColumns() {
    const tablePrefs = userPreferences.firewall_columns || {};
    // Ensure we start with a copy of defaults if nothing saved
    visibleColumns = [...(tablePrefs[currentTable] || DEFAULT_COLUMNS[currentTable])];
    renderColumnSelector();
}

/**
 * Setup event listeners
 */
function setupEventListeners() {
    // Export/Import buttons
    document.getElementById('btn-export')?.addEventListener('click', handleExport);
    document.getElementById('btn-import')?.addEventListener('click', () => {
        new bootstrap.Modal(document.getElementById('import-modal')).show();
    });

    // Gateway access button
    document.getElementById('btn-gw-access')?.addEventListener('click', openGatewayModal);

    // Import form submit
    document.getElementById('import-form')?.addEventListener('submit', handleImportSubmit);

    // Add rule button
    document.getElementById('btn-add-rule')?.addEventListener('click', () => openRuleModal());

    // Rule form submit
    document.getElementById('rule-form')?.addEventListener('submit', handleRuleSubmit);


    // Table selection
    document.querySelectorAll('input[name="fw-table"]').forEach(radio => {
        radio.addEventListener('change', (e) => {
            currentTable = e.target.value;
            updateVisibleColumns(); // Update columns for new table
            renderChainTabs();
            renderRules();
        });
    });

    // Modal table change - update chains and actions
    document.getElementById('rule-table')?.addEventListener('change', (e) => {
        updateModalChains(e.target.value);
        updateModalActions(e.target.value);
        toggleActionFields();
        togglePolicyNatField();
        updateRulePreview();
    });

    // Modal chain change - policy_nat is only meaningful on filter/FORWARD
    document.getElementById('rule-chain')?.addEventListener('change', () => {
        togglePolicyNatField();
        toggleActionFields();
    });
    document.getElementById('rule-policy-nat')?.addEventListener('change', () => {
        togglePolicyNatField();
        updateRulePreview();
    });
    // The NAT address select offers the addresses of the outgoing interface
    document.getElementById('rule-out-interface')?.addEventListener('input', () => fillNatSource());
    document.getElementById('rule-nat-source')?.addEventListener('change', (e) => {
        document.getElementById('rule-nat-custom')?.classList.toggle('d-none', e.target.value !== 'custom');
        updateRulePreview();
    });
    document.getElementById('rule-nat-custom')?.addEventListener('input', updateRulePreview);
    // DNAT target: a literal ip[:port] or an address object (+ optional port),
    // never both (the object would win on the backend)
    document.getElementById('rule-to-destination-object')?.addEventListener('change', () => {
        if (document.getElementById('rule-to-destination-object').value) {
            document.getElementById('rule-to-destination').value = '';
        }
        syncDnatTargetFields();
        updateRulePreview();
    });
    document.getElementById('rule-to-destination')?.addEventListener('input', (e) => {
        const obj = document.getElementById('rule-to-destination-object');
        if (e.target.value && obj?.value) {
            obj.value = '';
            combobox(obj);
            syncDnatTargetFields();
        }
    });
    document.getElementById('rule-to-destination-port')?.addEventListener('input', updateRulePreview);
    document.getElementById('rule-snat-pool')?.addEventListener('change', (e) => {
        document.getElementById('rule-to-source').classList.toggle('d-none', !!e.target.value);
        updateRulePreview();
    });

    // Action change - show/hide specific fields
    document.getElementById('rule-action')?.addEventListener('change', () => {
        toggleActionFields();
        togglePolicyNatField();
        updateRulePreview();
    });

    // Protocol change - show/hide port field
    document.getElementById('rule-protocol')?.addEventListener('change', (e) => {
        const portGroup = document.getElementById('port-group');
        const proto = e.target.value;
        // Hide port for ICMP or no protocol
        portGroup.style.display = (proto === 'tcp' || proto === 'udp') ? 'block' : 'none';
        if (proto !== 'tcp' && proto !== 'udp') {
            document.getElementById('rule-port').value = '';
        }
        updateRulePreview();
    });

    // Update preview on any field change
    ['rule-log-traffic', 'rule-chain', 'rule-action', 'rule-protocol', 'rule-port', 'rule-in-interface', 'rule-out-interface', 'rule-state',
        'rule-limit-rate', 'rule-limit-burst', 'rule-to-destination', 'rule-to-source',
        'rule-to-ports', 'rule-log-prefix', 'rule-log-level', 'rule-reject-with', 'rule-log-blocked']
        .forEach(id => {
            document.getElementById(id)?.addEventListener('change', updateRulePreview);
            document.getElementById(id)?.addEventListener('input', updateRulePreview);
        });
}

/**
 * Render chain tabs for current table
 */
function renderChainTabs() {
    const tabsContainer = document.getElementById('chain-tabs');
    const contentContainer = document.getElementById('chain-content');
    if (!tabsContainer || !contentContainer) return;

    const chains = TABLES[currentTable].chains;
    currentChain = chains[0];

    tabsContainer.innerHTML = chains.map((chain, i) => `
        <li class="nav-item" role="presentation">
            <button class="nav-link ${i === 0 ? 'active' : ''}" data-bs-toggle="tab"
                    data-bs-target="#tab-${chain.toLowerCase()}" type="button"
                    data-chain="${chain}">
                ${chain}
                <span class="badge bg-azure-lt ms-2" id="count-${chain.toLowerCase()}">0</span>
            </button>
        </li>
    `).join('');

    contentContainer.innerHTML = chains.map((chain, i) => `
        <div class="tab-pane ${i === 0 ? 'active show' : ''}" id="tab-${chain.toLowerCase()}" role="tabpanel">
            <div id="rules-${chain.toLowerCase()}"></div>
        </div>
    `).join('');

    tabsContainer.querySelectorAll('button[data-bs-toggle="tab"]').forEach(btn => {
        btn.addEventListener('shown.bs.tab', () => {
            currentChain = btn.dataset.chain;
        });
    });
}

/**
 * Update modal chain options based on selected table
 */
function updateModalChains(table) {
    const chainSelect = document.getElementById('rule-chain');
    const chains = (TABLES[table] || TABLES.filter).chains;
    chainSelect.innerHTML = chains.map(c => `<option value="${c}">${c}</option>`).join('');
}

/**
 * Update modal action options based on selected table
 */
function updateModalActions(table) {
    const actionSelect = document.getElementById('rule-action');
    const actions = TABLE_ACTIONS[table];
    actionSelect.innerHTML = actions.map(a => `<option value="${a}">${a}</option>`).join('');
}

/**
 * Show the outbound-NAT switch only for filter/FORWARD rules (the only chain
 * apply_rules will honor policy_nat on, see backend policy_nat_fields).
 * Uncheck when hidden so a stale checked value never rides along after a
 * table/chain switch.
 */
function togglePolicyNatField() {
    const wrap = document.querySelector('.field-policy-nat');
    if (!wrap) return;
    const table = document.getElementById('rule-table')?.value;
    const chain = document.getElementById('rule-chain')?.value;
    // NAT belongs to accepting forward policies only
    const show = table === 'filter' && chain === 'FORWARD'
        && document.getElementById('rule-action')?.value === 'ACCEPT';
    wrap.style.display = show ? 'block' : 'none';
    if (!show) {
        const cb = document.getElementById('rule-policy-nat');
        if (cb) cb.checked = false;
    }
    const src = document.querySelector('.field-policy-nat-src');
    if (src) src.style.display = show && document.getElementById('rule-policy-nat')?.checked ? 'block' : 'none';
}

/**
 * (Re)build the NAT address select for the typed outgoing interface:
 * interface address (MASQUERADE), one of its addresses, or a typed one.
 * current: '' | 'ip:<addr>' | 'custom' (keeps the selection when possible).
 */
function fillNatSource(current) {
    const sel = document.getElementById('rule-nat-source');
    if (!sel) return;
    const outIf = document.getElementById('rule-out-interface')?.value.trim() || '';
    sel.innerHTML = natSourceOptions(outIf, current ?? sel.value, { custom: true, pools: natPools });
    document.getElementById('rule-nat-custom')?.classList.toggle('d-none', sel.value !== 'custom');
}

/** {to_source, nat_pool_id} of a filter/FORWARD policy with NAT (both null = MASQUERADE). */
function policyNatPayload() {
    const v = document.getElementById('rule-nat-source')?.value || '';
    if (v === 'custom') return { to_source: document.getElementById('rule-nat-custom').value.trim() || null, nat_pool_id: null };
    return natSourcePayload(v);
}

/**
 * DNAT target object select: host objects (CIDR /32, the only kind a DNAT can
 * rewrite to), plus the rule's saved one whatever its state, so it is never
 * dropped by an edit.
 */
function fillDnatObject(current = '') {
    const sel = document.getElementById('rule-to-destination-object');
    if (!sel) return;
    const opts = addressObjects.filter(o =>
        (o.enabled && o.type === 'cidr' && o.value.endsWith('/32')) || o.id === current);
    sel.dataset.placeholder = t('firewall.addr.pickerNone');
    sel.innerHTML = '<option value=""></option>' + opts.map(o =>
        `<option value="${escapeHtml(o.id)}" ${o.id === current ? 'selected' : ''}
            data-custom-properties="<i class='ti ti-network text-secondary'></i>"
            data-hint="${escapeHtml(o.value)}">${escapeHtml(o.name)}</option>`
    ).join('');
    sel.value = opts.some(o => o.id === current) ? current : '';
    combobox(sel);
    syncDnatTargetFields();
}

/** The object's port only with an object (typing a literal target clears the object). */
function syncDnatTargetFields() {
    const withObj = !!document.getElementById('rule-to-destination-object')?.value;
    const port = document.getElementById('rule-to-destination-port');
    if (port) {
        port.disabled = !withObj;
        if (!withObj) port.value = '';
    }
}

/** {to_destination, to_destination_object_id, to_destination_port} of a DNAT; all null otherwise. */
function dnatTargetPayload(action) {
    if (action !== 'DNAT') {
        return { to_destination: null, to_destination_object_id: null, to_destination_port: null };
    }
    const objId = document.getElementById('rule-to-destination-object')?.value || '';
    if (objId) {
        return {
            to_destination: null,
            to_destination_object_id: objId,
            to_destination_port: document.getElementById('rule-to-destination-port').value.trim() || null,
        };
    }
    return {
        to_destination: document.getElementById('rule-to-destination').value.trim() || null,
        to_destination_object_id: null,
        to_destination_port: null,
    };
}

/** {to_source, nat_pool_id} of an SNAT rule. */
function snatPayload() {
    const pool = document.getElementById('rule-snat-pool')?.value || '';
    return pool ? { to_source: null, nat_pool_id: pool }
        : { to_source: document.getElementById('rule-to-source').value.trim() || null, nat_pool_id: null };
}

/** SNAT rule (nat/POSTROUTING): a pool, or the typed address below it. */
function fillSnatPool(current = '') {
    const sel = document.getElementById('rule-snat-pool');
    if (!sel) return;
    sel.innerHTML = `<option value="">${escapeHtml(t('firewall.pools.snatTyped'))}</option>`
        + natPools.map(p => `<option value="${escapeHtml(p.id)}" ${p.id === current ? 'selected' : ''}>${escapeHtml(
            `${t('firewall.pools.badge', { name: p.name })} (${p.value})`)}</option>`).join('');
    document.getElementById('rule-to-source').classList.toggle('d-none', !!sel.value);
}

/** Text of the NAT target in the live preview: the pool's range or the typed address. */
function previewNatTarget(payload) {
    if (payload.nat_pool_id) {
        const p = natPools.find(x => x.id === payload.nat_pool_id);
        if (!p) return ' snat ip to <pool>';
        return p.type === 'one_to_one' ? ` snat ip prefix to ${p.value}`
            : ` snat ip to ${p.value}${p.value.includes('-') ? ' persistent' : ''}`;
    }
    return payload.to_source ? ` snat ip to ${payload.to_source}` : ' masquerade';
}

/**
 * Show/Hide fields based on selected action
 */
function toggleActionFields() {
    const action = document.getElementById('rule-action').value;

    // Hide all first
    document.querySelectorAll('.field-dnat, .field-snat, .field-redirect, .field-log, .field-reject')
        .forEach(el => el.style.display = 'none');

    // Show specific
    if (action === 'DNAT') document.querySelectorAll('.field-dnat').forEach(el => el.style.display = 'block');
    if (action === 'SNAT') document.querySelectorAll('.field-snat').forEach(el => el.style.display = 'block');
    if (['REDIRECT', 'MASQUERADE'].includes(action)) document.querySelectorAll('.field-redirect').forEach(el => el.style.display = 'block');
    if (action === 'LOG') document.querySelectorAll('.field-log').forEach(el => el.style.display = 'block');
    if (action === 'REJECT') document.querySelectorAll('.field-reject').forEach(el => el.style.display = 'block');

    // Show informational banner for blocking actions
    const isBlocking = ['DROP', 'REJECT'].includes(action);
    document.querySelectorAll('.field-drop-info').forEach(el => {
        el.style.display = isBlocking ? 'block' : 'none';
    });
    const table = document.getElementById('rule-table')?.value || 'filter';
    document.querySelectorAll('.field-blocking').forEach(el => {
        el.style.display = isBlocking && table === 'filter' ? 'block' : 'none';
    });
    const chainNow = document.getElementById('rule-chain')?.value;
    const traffic = (action === 'ACCEPT' && table === 'filter') || (action === 'DNAT' && table === 'nat' && chainNow === 'PREROUTING');
    document.querySelectorAll('.field-traffic').forEach(el => {
        el.style.display = traffic ? 'block' : 'none';
    });
}

/**
 * Preview of the rule as nft (table inet madmin), as madmind compiles it.
 */
function updateRulePreview() {
    const preview = document.getElementById('rule-preview');
    if (!preview) return;

    const chain = (document.getElementById('rule-chain')?.value || 'INPUT').toLowerCase();
    const action = document.getElementById('rule-action')?.value || 'ACCEPT';
    const protocol = document.getElementById('rule-protocol')?.value;
    const port = document.getElementById('rule-port')?.value;
    const inIface = document.getElementById('rule-in-interface')?.value;
    const outIface = document.getElementById('rule-out-interface')?.value;
    const state = document.getElementById('rule-state')?.value;
    const limitRate = document.getElementById('rule-limit-rate')?.value;
    const limitBurst = document.getElementById('rule-limit-burst')?.value;
    const table = document.getElementById('rule-table')?.value || 'filter';

    const toDest = document.getElementById('rule-to-destination')?.value;
    const toSource = document.getElementById('rule-to-source')?.value;
    const toPorts = document.getElementById('rule-to-ports')?.value;
    const logPrefix = document.getElementById('rule-log-prefix')?.value;
    const logLevel = document.getElementById('rule-log-level')?.value;
    const rejectWith = document.getElementById('rule-reject-with')?.value;

    let cmd = `add rule inet madmin ${chain}`;
    if (inIface) cmd += ` iifname ${nftIface(inIface)}`;
    if (outIface) cmd += ` oifname ${nftIface(outIface)}`;
    cmd += directionPreview('source', 'saddr');
    cmd += directionPreview('destination', 'daddr');
    const withPort = port && (protocol === 'tcp' || protocol === 'udp');
    if (withPort) cmd += ` ${protocol} dport ${nftPorts(port)}`;
    else if (protocol) cmd += ` meta l4proto ${protocol}`;
    if (state) cmd += ` ct state ${state.toLowerCase()}`;
    if (limitRate) {
        cmd += ` limit rate ${nftRate(limitRate)}`;
        if (limitBurst) cmd += ` burst ${limitBurst} packets`;
    }

    // Blocked packets logged: a rate-limited NFLOG copy of the match goes first
    const logLine = ['DROP', 'REJECT'].includes(action) && table === 'filter'
        && document.getElementById('rule-log-blocked')?.checked
        ? `${cmd.replace(/ limit rate .*$/, '')} limit rate <n>/second log prefix "MB ID_<regola> " group 1\n` : '';

    if (action === 'DNAT') {
        const objId = document.getElementById('rule-to-destination-object')?.value;
        const obj = objId ? addressObjects.find(o => o.id === objId) : null;
        let target = toDest;
        if (obj) {
            const objPort = document.getElementById('rule-to-destination-port')?.value.trim();
            target = `${obj.value.replace(/\/32$/, '')}${objPort ? ':' + objPort : ''}`;
        }
        cmd += ` dnat ip to ${target || '<destinazione>'}`;
    } else if (action === 'SNAT') {
        const pool = document.getElementById('rule-snat-pool')?.value;
        cmd += pool ? previewNatTarget({ nat_pool_id: pool }) : ` snat ip to ${toSource || '<sorgente>'}`;
    } else if (action === 'MASQUERADE') {
        cmd += ` masquerade${toPorts ? ` to :${toPorts}` : ''}`;
    } else if (action === 'REDIRECT') {
        cmd += ` redirect${toPorts ? ` to :${toPorts}` : ''}`;
    } else if (action === 'LOG') {
        if (logPrefix) cmd += ` log prefix "${logPrefix}"`;
        else cmd += ' log';
        if (logLevel) cmd += ` level ${logLevel === 'warning' ? 'warn' : logLevel}`;
    } else if (action === 'REJECT') {
        cmd += ' reject';
        if (rejectWith === 'tcp-reset') cmd += ' with tcp reset';
        else if (rejectWith) cmd += ` with icmp type ${rejectWith.replace(/^icmp-/, '').replace('proto-', 'prot-')}`;
    } else {
        cmd += ` ${action.toLowerCase()}`;
    }

    // A policy with NAT also owns its postrouting companion, scoped by the
    // connection mark the policy sets (see backend policy_nat_target)
    if (table === 'filter' && chain === 'forward' && document.getElementById('rule-policy-nat')?.checked) {
        cmd += `\nadd rule inet madmin postrouting${outIface ? ` oifname ${nftIface(outIface)}` : ''} ct mark and 0x00ff0000 == <policy>`
            + previewNatTarget(policyNatPayload());
    }

    preview.textContent = logLine + cmd;
    updateTrafficWarn();
}

/**
 * Traffic log on an accept with neither port nor destination: one row per
 * connection of everything the rule lets through.
 */
function updateTrafficWarn() {
    const warn = document.getElementById('rule-traffic-warn');
    if (!warn) return;
    const on = !!document.getElementById('rule-log-traffic')?.checked;
    const action = document.getElementById('rule-action')?.value || 'ACCEPT';
    const protocol = document.getElementById('rule-protocol')?.value;
    const port = (protocol === 'tcp' || protocol === 'udp') ? document.getElementById('rule-port')?.value.trim() : '';
    const dst = (_pickerGet.destination?.() || []).length > 0;
    warn.classList.toggle('d-none', !(on && action === 'ACCEPT' && !port && !dst));
    syncTrafficEnd(document.getElementById('rule-traffic-hours'), on, action === 'ACCEPT' && !port && !dst);
}

/**
 * Load rules from API
 */
async function loadRules() {
    try {
        [rules, sections, natPools] = await Promise.all([
            apiGet('/firewall/rules'),
            apiGet('/firewall/sections').catch(() => []),
            apiGet('/firewall/nat-pools').catch(() => []),
        ]);
        renderRules();
    } catch (error) {
        showToast(t('firewall.loadRulesError', { error: error.message }), 'error');
    }
}

/**
 * Render rules in tables
 */
function renderRules() {
    const chains = TABLES[currentTable].chains;

    for (const chain of chains) {
        const chainRules = rules
            .filter(r => r.table_name === currentTable && r.chain === chain)
            .sort((a, b) => a.order - b.order);
        const containerId = `rules-${chain.toLowerCase()}`;
        const container = document.getElementById(containerId);

        // Update count
        const countEl = document.getElementById(`count-${chain.toLowerCase()}`);
        if (countEl) {
            countEl.textContent = chainRules.length;
        }

        if (!container) continue;

        if (chainRules.length === 0) {
            container.innerHTML = emptyState('ti-shield-off', t('firewall.noRules'), t('firewall.noRulesInChain', { chain }));
            continue;
        }

        const orderedColumns = getOrderedVisibleColumns();

        // filter/FORWARD: the engine puts every interface pair in its own
        // subchain and jumps to them in section order (ForwardSection), so a
        // flat order-sorted table would misrepresent it. Group the same way
        // standard.js's Policy section does, so both views show what runs.
        if (currentTable === 'filter' && chain === 'FORWARD') {
            const userRules = chainRules.filter(r => !r.auto_generated);
            const autoRules = chainRules.filter(r => r.auto_generated);

            const groups = groupBySections(userRules, sections);

            const theadHtml = `
                <thead>
                    <tr>
                        <th class="rule-order" style="width: 60px;">#</th>
                        <th>${t('firewall.action')}</th>
                        ${orderedColumns.map(col => `<th>${ALL_COLUMNS[col].label}</th>`).join('')}
                        <th class="rule-actions"></th>
                    </tr>
                </thead>`;

            let groupsHtml = '';
            for (const [key, list] of groups) {
                const [inIf, outIf] = key.split('|');
                const pairLabel = `${inIf === '*' ? t('firewall.editor.anyInterface') : escapeHtml(inIf)}
                    <i class="ti ti-arrow-right mx-1 text-muted"></i>
                    ${outIf === '*' ? t('firewall.editor.anyInterface') : escapeHtml(outIf)}`;
                groupsHtml += `
                    <div class="mb-3">
                        <div class="px-2 py-1 bg-light border-bottom d-flex align-items-center">
                            <i class="ti ti-arrows-right-left me-2 text-muted"></i>
                            <strong>${pairLabel}</strong>
                            <span class="badge bg-secondary-lt ms-2">${list.length}</span>
                        </div>
                        <div class="table-responsive">
                            <table class="table table-vcenter firewall-table mb-0">
                                ${theadHtml}
                                <tbody class="sortable-container" data-chain="${chain}" data-pair="${escapeHtml(key)}">
                                    ${list.map(rule => renderRuleRow(rule, orderedColumns)).join('')}
                                </tbody>
                            </table>
                        </div>
                    </div>`;
            }

            const autoHtml = autoRules.length ? `
                <div class="table-responsive">
                    <table class="table table-vcenter firewall-table mb-0">
                        ${theadHtml}
                        <tbody>
                            ${autoRules.map(rule => renderRuleRow(rule, orderedColumns)).join('')}
                        </tbody>
                    </table>
                </div>` : '';

            container.innerHTML = `
                <div class="text-muted small mb-2"><i class="ti ti-info-circle me-1"></i>${t('firewall.forwardGroupHint')}</div>
                ${groupsHtml}
                ${autoHtml}
            `;

            setupRowEvents(container);
            container.querySelectorAll('.sortable-container').forEach(tbody => setupDragDrop(tbody));

            container.querySelectorAll('.addr-ref-chip[data-bs-toggle="popover"]').forEach(el => {
                bootstrap.Popover.getOrCreateInstance(el, {
                    html: true, trigger: 'hover focus', placement: 'top', container: 'body',
                    delay: { show: 500, hide: 100 },
                });
            });
            continue;
        }

        container.innerHTML = `
            <div class="table-responsive">
                <table class="table table-vcenter firewall-table" id="table-${chain.toLowerCase()}">
                    <thead>
                        <tr>
                            <th class="rule-order" style="width: 60px;">#</th>
                            <th>${t('firewall.action')}</th>
                            ${orderedColumns.map(col => `<th>${ALL_COLUMNS[col].label}</th>`).join('')}
                            <th class="rule-actions"></th>
                        </tr>
                    </thead>
                    <tbody class="sortable-container" data-chain="${chain}">
                        ${chainRules.map(rule => renderRuleRow(rule, orderedColumns)).join('')}
                    </tbody>
                </table>
            </div>
        `;

        // Setup row event listeners and drag-drop
        setupRowEvents(container);
        setupDragDrop(container.querySelector('.sortable-container'));

        // Init popovers on address ref chips
        container.querySelectorAll('.addr-ref-chip[data-bs-toggle="popover"]').forEach(el => {
            bootstrap.Popover.getOrCreateInstance(el, {
                html: true, trigger: 'hover focus', placement: 'top', container: 'body',
                delay: { show: 500, hide: 100 },
            });
        });
    }
}

/**
 * Render a single rule row
 */
function renderRuleRow(rule, orderedColumns) {
    const canManage = checkPermission('firewall.manage');
    const disabledClass = rule.enabled ? '' : 'disabled';

    // If orderedColumns not provided (legacy call?), fallback
    const columns = orderedColumns || getOrderedVisibleColumns();

    // Auto-generated companion rules (e.g. DNAT forward): read-only, no drag/edit/delete
    if (rule.auto_generated) {
        return `
            <tr class="auto-rule" data-id="${escapeHtml(rule.id)}">
                <td class="rule-order">
                    <span class="text-muted"><i class="ti ti-lock"></i></span>
                </td>
                <td>${actionBadge(rule.action)} <span class="badge bg-azure-lt" title="${t('firewall.autoRuleHint')}">${t('firewall.autoRule')}</span>${shadowBadge(rule)}</td>
                ${columns.map(col => `<td>${renderCell(rule, col)}</td>`).join('')}
                <td class="rule-actions"></td>
            </tr>
        `;
    }

    // Managed LAN NAT rule: protected (needed for VM navigation), read-only
    if (rule.comment === MANAGED_NAT_SENTINEL) {
        return `
            <tr class="auto-rule" data-id="${escapeHtml(rule.id)}">
                <td class="rule-order">
                    <span class="text-muted"><i class="ti ti-lock"></i></span>
                </td>
                <td>${actionBadge(rule.action)} <span class="badge bg-azure-lt" title="${t('firewall.managedNatHint')}"><i class="ti ti-lock me-1"></i>${t('firewall.managedNat')}</span></td>
                ${columns.map(col => `<td>${renderCell(rule, col)}</td>`).join('')}
                <td class="rule-actions"></td>
            </tr>
        `;
    }

    return `
        <tr class="${disabledClass} draggable-row" data-id="${escapeHtml(rule.id)}" draggable="${canManage}">
            <td class="rule-order">
                <div style="display:flex;align-items:center;gap:4px;white-space:nowrap;">
                    ${canManage ? '<i class="ti ti-grip-vertical drag-handle" style="cursor: grab;"></i>' : ''}
                    <span>${rule.seq ?? rule.order + 1}</span>
                </div>
            </td>
            <td class="text-nowrap">${actionBadge(rule.action)}${shadowBadge(rule)}${portForwardWarnings(rule)}</td>
            ${columns.map(col => `<td>${renderCell(rule, col)}</td>`).join('')}
            <td class="rule-actions">
                ${canManage ? `
                    <div class="btn-group btn-group-sm">
                        <button class="btn btn-ghost-primary btn-edit" title="${t('common.edit')}">
                            <i class="ti ti-edit"></i>
                        </button>
                        <div class="dropdown">
                            <button class="btn btn-ghost-secondary btn-sm" data-bs-toggle="dropdown"
                                    data-bs-popper-config='{"strategy":"fixed"}'
                                    aria-label="${escapeHtml(t('firewall.moreActions'))}"><i class="ti ti-dots-vertical"></i></button>
                            <div class="dropdown-menu dropdown-menu-end">
                                ${['DROP', 'REJECT'].includes(rule.action) ? `
                                <button class="dropdown-item btn-flush-conntrack" title="${t('firewall.terminateSessionsHint')}">
                                    <i class="ti ti-plug-x me-2"></i>${t('firewall.terminateSessions')}
                                </button>` : ''}
                                <button class="dropdown-item btn-capture">
                                    <i class="ti ti-radar me-2"></i>${t('firewall.capture.fromRule')}
                                </button>
                                <button class="dropdown-item btn-duplicate">
                                    <i class="ti ti-copy me-2"></i>${t('common.copy')}
                                </button>
                                <div class="dropdown-divider"></div>
                                <button class="dropdown-item text-danger btn-delete">
                                    <i class="ti ti-trash me-2"></i>${t('common.delete')}
                                </button>
                            </div>
                        </div>
                    </div>
                ` : ''}
            </td>
        </tr>
    `;
}

/**
 * Build Bootstrap popover content for an address ref chip.
 */
function _addrRefPopover(r) {
    if (r.kind === 'group') {
        const grp = addressGroups.find(g => g.id === r.group_id);
        const members = grp?.members || [];
        if (!members.length)
            return `<b>${escapeHtml(r.name)}</b> <span class="badge bg-azure-lt">gruppo</span><br><small class="text-muted">nessun membro</small>`;
        const typeIcon = { cidr: '🌐', range: '↔', fqdn: '🔗', geo: '🌍' };
        const lines = members.slice(0, 6).map(m => {
            const ico = typeIcon[m.type] || '•';
            const obj = m.object_id ? addressObjects.find(o => o.id === m.object_id) : null;
            let line = `${ico} <b>${escapeHtml(m.name)}</b>`;
            if (obj?.value) line += ` — <code>${escapeHtml(obj.value)}</code>`;
            if (obj?.resolved_ips && obj.resolved_ips.length) {
                const ips = obj.resolved_ips.slice(0, 3).map(ip => escapeHtml(ip)).join(', ');
                const plus = obj.resolved_ips.length > 3 ? ` +${obj.resolved_ips.length - 3}` : '';
                line += `<br><small class="text-muted ms-2">→ ${ips}${plus}</small>`;
            }
            return line;
        }).join('<br>');
        const more = members.length > 6 ? `<br><small class="text-muted">…e altri ${members.length - 6}</small>` : '';
        return `<b>${escapeHtml(r.name)}</b> <span class="badge bg-azure-lt">gruppo</span><br>${lines}${more}`;
    }
    const typeLabel = { cidr: 'CIDR', range: 'Range', fqdn: 'FQDN', geo: 'Geo' }[r.type] || r.type;
    let body = `<b>${escapeHtml(r.name)}</b> <span class="badge bg-secondary-lt">${typeLabel}</span><br>`;
    if (r.value) body += `<code>${escapeHtml(r.value)}</code>`;
    if ((r.type === 'fqdn' || r.type === 'geo') && r.resolved_ips && r.resolved_ips.length) {
        const preview = r.resolved_ips.slice(0, 5).map(ip => escapeHtml(ip)).join(', ');
        const more = r.resolved_ips.length > 5 ? ` <small>+${r.resolved_ips.length - 5}</small>` : '';
        body += `<br><small class="text-muted">→ ${preview}${more}</small>`;
    }
    return body;
}

function _escAttr(s) {
    return String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

/**
 * Render a source/destination cell. Shows object/group references as chips when
 * present, otherwise the literal IP/CIDR.
 */
function renderAddrCellMulti(literal, refs) {
    if (refs && refs.length) {
        return refs.map(r => {
            const icon = r.kind === 'group' ? 'ti-stack-2' : 'ti-box';
            const pop  = _escAttr(_addrRefPopover(r));
            return `<span class="badge bg-azure-lt me-1 addr-ref-chip" style="cursor:help"
                         data-bs-toggle="popover" data-bs-html="true"
                         data-bs-trigger="hover focus" data-bs-placement="top"
                         data-bs-content="${pop}">
                        <i class="ti ${icon} me-1"></i>${escapeHtml(r.name)}
                    </span>`;
        }).join(' ');
    }
    if (literal) return `<code>${escapeHtml(literal)}</code>`;
    return '<span class="text-muted">-</span>';
}

/**
 * Render a cell based on column type
 */
function renderCell(rule, column) {
    const esc = escapeHtml;
    switch (column) {
        case 'protocol': return rule.protocol ? `<code>${escapeHtml(rule.protocol)}</code>` : `<span class="text-muted">${t('firewall.allProtocols').toLowerCase()}</span>`;
        case 'source': return renderAddrCellMulti(rule.source, rule.source_refs);
        case 'destination': return renderAddrCellMulti(rule.destination, rule.destination_refs);
        case 'port': return rule.port ? `<code>${esc(rule.port)}</code>` : '<span class="text-muted">-</span>';
        case 'state': return rule.state ? `<span class="badge bg-secondary-lt">${escapeHtml(rule.state)}</span>` : '-';
        case 'comment': return `<span class="text-muted">${rule.comment ? esc(rule.comment) : '-'}</span>`;
        case 'in_interface': return rule.in_interface ? `<code>${esc(rule.in_interface)}</code>` : '-';
        case 'out_interface': return rule.out_interface ? `<code>${esc(rule.out_interface)}</code>` : '-';
        case 'to_destination':
            if (rule.to_destination_object_id) {
                const port = rule.to_destination_port ? `:${esc(rule.to_destination_port)}` : '';
                return `<span class="badge bg-azure-lt"><i class="ti ti-box me-1"></i>${esc(rule.to_destination_object_name || rule.to_destination_object_id)}</span><code class="ms-1">${port}</code>`;
            }
            return rule.to_destination ? `<code>${esc(rule.to_destination)}</code>` : '-';
        case 'to_source':
            if (rule.nat_pool_id) return `<span class="badge bg-green-lt"><i class="ti ti-world-share me-1"></i>${esc(rule.nat_pool_name || '?')}</span>`;
            return rule.to_source ? `<code>${esc(rule.to_source)}</code>` : '-';
        case 'to_ports': return rule.to_ports ? `<code>${esc(rule.to_ports)}</code>` : '-';
        case 'log_prefix': return rule.log_prefix ? `<code>${esc(rule.log_prefix)}</code>` : '-';
        case 'limit_rate': return rule.limit_rate ? `${esc(rule.limit_rate)}${rule.limit_burst ? ` (burst: ${rule.limit_burst})` : ''}` : '-';
        case 'policy_nat': return natBadge(rule);
        default: return '-';
    }
}

/**
 * Setup drag and drop for rule ordering
 */
function setupDragDrop(tbody) {
    if (!tbody || !checkPermission('firewall.manage')) return;

    let draggedRow = null;

    tbody.querySelectorAll('.draggable-row').forEach(row => {
        row.addEventListener('dragstart', (e) => {
            draggedRow = row;
            row.classList.add('dragging');
            e.dataTransfer.effectAllowed = 'move';
            e.dataTransfer.setData('text/plain', row.dataset.id);
        });

        row.addEventListener('dragend', () => {
            row.classList.remove('dragging');
            draggedRow = null;
            // Remove all drag-over states
            tbody.querySelectorAll('.drag-over').forEach(r => r.classList.remove('drag-over'));
        });

        row.addEventListener('dragover', (e) => {
            e.preventDefault();
            e.dataTransfer.dropEffect = 'move';
            if (row !== draggedRow) {
                row.classList.add('drag-over');
            }
        });

        row.addEventListener('dragleave', () => {
            row.classList.remove('drag-over');
        });

        row.addEventListener('drop', async (e) => {
            e.preventDefault();
            row.classList.remove('drag-over');

            if (draggedRow && row !== draggedRow) {
                const draggedId = draggedRow.dataset.id;
                const targetId = row.dataset.id;

                // Find indices
                const draggedRule = rules.find(r => r.id === draggedId);
                const targetRule = rules.find(r => r.id === targetId);

                if (draggedRule && targetRule) {
                    try {
                        await apiPatch(`/firewall/rules/${draggedId}/reorder`, {
                            new_order: targetRule.order
                        });
                        showToast(t('firewall.orderUpdated'), 'success');
                        await loadRules();
                    } catch (error) {
                        showToast(t('common.errorPrefix') + error.message, 'error');
                    }
                }
            }
        });
    });
}

/**
 * Setup row event listeners
 */
function setupRowEvents(container) {
    // Flush conntrack buttons
    container.querySelectorAll('.btn-flush-conntrack').forEach(btn => {
        btn.addEventListener('click', async (e) => {
            const row = e.target.closest('tr');
            const ruleId = row.dataset.id;
            const rule = rules.find(r => r.id === ruleId);

            if (!rule) return;
            btn.disabled = true;
            const icon = btn.querySelector('i');
            icon.className = 'ti ti-loader-2 spin me-2';
            try {
                await terminateSessions(rule);
            } finally {
                btn.disabled = false;
                icon.className = 'ti ti-plug-x me-2';
            }
        });
    });

    // Edit buttons
    container.querySelectorAll('.btn-edit').forEach(btn => {
        btn.addEventListener('click', (e) => {
            const row = e.target.closest('tr');
            const ruleId = row.dataset.id;
            const rule = rules.find(r => r.id === ruleId);
            if (rule) {
                openRuleModal(rule);
            }
        });
    });

    // Duplicate buttons
    // Traffic capture prefilled with the rule's match
    container.querySelectorAll('.btn-capture').forEach(btn => {
        btn.addEventListener('click', async (e) => {
            const rule = rules.find(r => r.id === e.target.closest('tr').dataset.id);
            if (!rule) return;
            const { openCapture, prefillFromRule } = await import('./capture.js');
            openCapture({ prefill: prefillFromRule(rule) });
        });
    });

    container.querySelectorAll('.btn-duplicate').forEach(btn => {
        btn.addEventListener('click', (e) => {
            const ruleId = e.target.closest('tr').dataset.id;
            const rule = rules.find(r => r.id === ruleId);
            if (rule) openRuleModal(rule, true);   // apre modale create pre-compilata
        });
    });

    // Delete buttons
    container.querySelectorAll('.btn-delete').forEach(btn => {
        btn.addEventListener('click', async (e) => {
            const row = e.target.closest('tr');
            const ruleId = row.dataset.id;

            const confirmed = await confirmDialog(
                t('firewall.deleteRule'),
                t('firewall.deleteRuleConfirm'),
                t('common.delete'),
                'btn-danger'
            );

            if (confirmed) {
                await deleteRule(ruleId);
            }
        });
    });
}

/**
 * Open rule modal for create/edit
 */

/**
 * Mount the address-object picker for a rule-modal direction.
 * selectedRefs is the rule's existing refs array (RuleAddressRefResponse[]).
 */
function mountDirectionPicker(field, selectedRefs) {
    const container = document.getElementById(`rule-${field}-picker`);
    if (!container) return;

    const items = rulePickerItems(addressObjects, addressGroups);
    const preselected = new Set(
        (selectedRefs || []).map(r => r.object_id ? `obj:${r.object_id}` : `grp:${r.group_id}`)
    );

    _pickerGet[field] = buildAddressPicker(container, items, preselected, updateRulePreview, {
        placeholder: t('firewall.editor.addrAny'),
        create: {
            toItem: (obj) => objectPickerItem(obj, 'obj:'),
            onCreated: (obj, item) => {
                addressObjects.push(obj);
                const other = field === 'source' ? 'destination' : 'source';
                _pickerGet[other]?.add(item, false);
            },
        },
    });
}

/**
 * A direction's payload from the modal: objects and groups only (the backend
 * refuses written addresses).
 */
function getDirectionPayload(field) {
    const refs = (_pickerGet[field]?.() || []).map(compositeId => {
        const [kind, id] = compositeId.split(':');
        return kind === 'obj' ? { object_id: id } : { group_id: id };
    });
    return { literal: null, refs };
}

/** Initialise a direction from a stored rule's references. */
function setDirectionFromRule(field, rule) {
    mountDirectionPicker(field, rule ? rule[`${field}_refs`] : []);
}

function openRuleModal(rule = null, isDuplicate = false) {
    editingRule = isDuplicate ? null : rule;   // duplica => submit fa POST (nuova regola)

    const title = document.getElementById('rule-modal-title');
    title.textContent = (rule && !isDuplicate) ? t('firewall.editRule') : t('firewall.newRule');

    // Set table first, then update chains/actions
    const tableSelect = document.getElementById('rule-table');
    tableSelect.value = rule?.table_name || currentTable;
    updateModalChains(tableSelect.value);
    updateModalActions(tableSelect.value);

    // Reset form fields
    document.getElementById('rule-chain').value = rule?.chain || currentChain;
    setSelectValue('rule-action', rule?.action || TABLE_ACTIONS[tableSelect.value][0]);
    setSelectValue('rule-protocol', rule?.protocol || '');
    document.getElementById('rule-port').value = rule?.port || '';
    setDirectionFromRule('source', rule);
    setDirectionFromRule('destination', rule);
    document.getElementById('rule-in-interface').value = rule?.in_interface || '';
    document.getElementById('rule-out-interface').value = rule?.out_interface || '';
    setSelectValue('rule-state', rule?.state || '');
    document.getElementById('rule-limit-rate').value = rule?.limit_rate || '';
    document.getElementById('rule-limit-burst').value = rule?.limit_burst || '';
    document.getElementById('rule-enabled').checked = rule?.enabled !== false;
    document.getElementById('rule-policy-nat').checked = rule?.policy_nat || false;
    // A policy's NAT address: listed when on the interface, typed otherwise
    const isPolicy = rule?.table_name === 'filter';
    const natAddr = (isPolicy && rule?.to_source) ? rule.to_source : '';
    document.getElementById('rule-nat-custom').value = natAddr;
    fillNatSource(isPolicy && rule?.nat_pool_id ? `pool:${rule.nat_pool_id}` : (natAddr ? `ip:${natAddr}` : ''));
    fillSnatPool(rule?.table_name === 'nat' ? (rule?.nat_pool_id || '') : '');
    togglePolicyNatField();
    document.getElementById('rule-comment').value = rule?.comment || '';

    // New fields
    document.getElementById('rule-to-destination').value = rule?.to_destination || '';
    fillDnatObject(rule?.to_destination_object_id || '');
    document.getElementById('rule-to-destination-port').value =
        rule?.to_destination_object_id ? (rule?.to_destination_port || '') : '';
    document.getElementById('rule-hairpin').checked = !!rule?.hairpin;
    document.getElementById('rule-to-source').value = (rule?.table_name === 'nat' && rule?.to_source) || '';
    document.getElementById('rule-to-ports').value = rule?.to_ports || '';
    document.getElementById('rule-log-prefix').value = rule?.log_prefix || '';
    setSelectValue('rule-log-level', rule?.log_level || '');
    setSelectValue('rule-reject-with', rule?.reject_with || '');
    document.getElementById('rule-log-blocked').checked = !!rule?.log_blocked;
    document.getElementById('rule-log-traffic').checked = !!rule?.log_traffic;
    // the end select is made again for each rule (its 'keep' option)
    const end = document.getElementById('rule-traffic-end');
    if (end) {
        end.innerHTML = trafficEndHtml('rule-traffic-hours', rule);
        document.getElementById('rule-traffic-hours')?.addEventListener('change', (e) => { e.target.dataset.touched = '1'; });
    }

    // Trigger visibility update (handles action-specific fields and drop info banner)
    toggleActionFields();

    // Show/hide port field based on protocol
    const proto = rule?.protocol || '';
    document.getElementById('port-group').style.display = (proto === 'tcp' || proto === 'udp') ? 'block' : 'none';

    // Update preview
    updateRulePreview();

    new bootstrap.Modal(document.getElementById('rule-modal')).show();
}

/**
 * Handle rule form submit
 */
async function handleRuleSubmit(e) {
    e.preventDefault();

    const srcDir = getDirectionPayload('source');
    const dstDir = getDirectionPayload('destination');
    const table_name = document.getElementById('rule-table').value;
    const chain = document.getElementById('rule-chain').value;
    const protocol = document.getElementById('rule-protocol').value || null;
    const action = document.getElementById('rule-action').value;
    const policyNat = (table_name === 'filter' && chain === 'FORWARD')
        && (document.getElementById('rule-policy-nat')?.checked || false);
    const data = {
        table_name,
        chain,
        action,
        protocol,
        // The engine only matches --dport for tcp/udp (build_rule_args); a port
        // left in the (possibly hidden, e.g. after loading a legacy rule) field
        // under any other protocol is dead data — never send it.
        port: (protocol === 'tcp' || protocol === 'udp') ? (document.getElementById('rule-port').value || null) : null,
        source: srcDir.literal,
        destination: dstDir.literal,
        source_refs: srcDir.refs,
        destination_refs: dstDir.refs,
        in_interface: document.getElementById('rule-in-interface').value || null,
        out_interface: document.getElementById('rule-out-interface').value || null,
        state: document.getElementById('rule-state').value || null,
        limit_rate: document.getElementById('rule-limit-rate').value || null,
        limit_burst: parseInt(document.getElementById('rule-limit-burst').value) || null,
        enabled: document.getElementById('rule-enabled').checked,
        comment: document.getElementById('rule-comment').value || null,
        // Only meaningful on filter/FORWARD (backend router rejects it elsewhere);
        // gating here mirrors togglePolicyNatField and keeps duplicate-from-Advanced
        // from silently dropping the flag (previously omitted entirely).
        policy_nat: policyNat,

        // DNAT target (literal or address object) and hairpin: sent on every
        // save so an edit or a duplicate never drops them
        ...dnatTargetPayload(action),
        hairpin: action === 'DNAT' && chain === 'PREROUTING' && table_name === 'nat'
            && document.getElementById('rule-hairpin').checked,
        // SNAT target on nat rules (a pool or a typed address), the NAT
        // address on a policy; nothing elsewhere
        ...(action === 'SNAT' ? snatPayload()
            : policyNat ? policyNatPayload() : { to_source: null, nat_pool_id: null }),
        to_ports: document.getElementById('rule-to-ports').value || null,
        log_prefix: document.getElementById('rule-log-prefix').value || null,
        log_level: document.getElementById('rule-log-level').value || null,
        reject_with: document.getElementById('rule-reject-with').value || null,
        log_blocked: ['DROP', 'REJECT'].includes(action) && table_name === 'filter'
            && document.getElementById('rule-log-blocked').checked,
        log_traffic: ((action === 'ACCEPT' && table_name === 'filter')
            || (action === 'DNAT' && table_name === 'nat' && chain === 'PREROUTING'))
            && document.getElementById('rule-log-traffic').checked,
    };
    Object.assign(data, trafficEndPayload(document.getElementById('rule-traffic-hours'), data.log_traffic));

    const constraintError = validateRuleConstraints(data);
    if (constraintError) {
        showToast(constraintError, 'error');
        return;
    }

    const before = editingRule;
    try {
        if (editingRule) {
            await apiPatch(`/firewall/rules/${editingRule.id}`, data);
            showToast(t('firewall.ruleUpdated'), 'success');
        } else {
            await apiPost('/firewall/rules', data);
            showToast(t('firewall.ruleCreated'), 'success');
        }

        bootstrap.Modal.getInstance(document.getElementById('rule-modal')).hide();
        await loadRules();

    } catch (error) {
        showToast(t('common.errorPrefix') + error.message, 'error');
        return;
    }
    // An enabled ACCEPT disabled or narrowed: offer to close the open
    // connections no rule accepts any more (silent when there are none)
    if (before) await closeRevokedSessions(before);
    // NAT is decided on a connection's first packet: open ones keep the old address
    if (before && data.enabled && data.action === 'ACCEPT' && table_name === 'filter' && chain === 'FORWARD'
            && natChanged(before, data)) {
        await terminateSessions({ id: before.id, action: data.action }, { reason: 'nat' });
    }
}

/**
 * Delete a rule
 */
async function deleteRule(ruleId) {
    const before = rules.find(r => r.id === ruleId);
    try {
        await apiDelete(`/firewall/rules/${ruleId}`);
        showToast(t('firewall.ruleDeleted'), 'success');
        await loadRules();
    } catch (error) {
        showToast(t('common.errorPrefix') + error.message, 'error');
        return;
    }
    // A deleted ACCEPT stops new connections only
    await closeRevokedSessions(before);
}


// =============================================================================
// GATEWAY ACCESS MODAL
// =============================================================================

// Virtual interface prefixes to exclude from LAN list (mirrors backend filter)
const GW_VIRTUAL_PREFIXES = ['lo', 'wg', 'veth', 'docker', 'br-', 'virbr', 'tun', 'tap'];
const GW_WAN_IFACE = 'eth0';

/**
 * Open the Gateway Access modal and render the badge matrix.
 */
async function openGatewayModal() {
    const modal = new bootstrap.Modal(document.getElementById('gw-access-modal'));
    modal.show();
    await renderGatewayMatrix();
}

/**
 * Load interfaces and current GW_EXCEPTIONS rules, then render the badge matrix.
 */
async function renderGatewayMatrix() {
    const content = document.getElementById('gw-matrix-content');
    content.innerHTML = `<div class="text-center py-4"><div class="spinner-border text-primary"></div></div>`;

    try {
        const [ifaceData, exceptionsData] = await Promise.all([
            apiGet('/network/interfaces'),
            apiGet('/firewall/rules?chain=GW_EXCEPTIONS')
        ]);

        const lanIfaces = (ifaceData.interfaces || []).filter(i =>
            i.ipv4 &&
            !GW_VIRTUAL_PREFIXES.some(p => i.name.startsWith(p)) &&
            i.name !== GW_WAN_IFACE
        );

        const exceptions = exceptionsData || [];

        if (lanIfaces.length < 2) {
            content.innerHTML = `
                <div class="empty">
                    <p class="empty-title">${t('firewall.lessThan2Lans')}</p>
                    <p class="empty-subtitle text-muted">${t('firewall.add2LansHint')}</p>
                </div>`;
            return;
        }

        content.innerHTML = `
            <table class="table table-sm table-hover">
                <thead>
                    <tr>
                        <th style="width:200px">${t('firewall.sourceNetwork')}</th>
                        <th>${t('firewall.canReach')}</th>
                    </tr>
                </thead>
                <tbody>
                    ${lanIfaces.map(src => {
                        const targets = lanIfaces.filter(dst => dst.name !== src.name);
                        const badges = targets.map(dst => {
                            const existing = exceptions.find(r =>
                                r.in_interface === src.name &&
                                r.destination === dst.ipv4
                            );
                            const active = !!existing;
                            return `<span
                                class="badge ${active ? 'bg-success-lt' : 'bg-secondary-lt'} me-1 mb-1 gw-badge"
                                style="cursor:pointer;font-size:.8rem;padding:.4em .7em"
                                data-src="${escapeHtml(src.name)}"
                                data-dst="${escapeHtml(dst.ipv4)}"
                                data-dst-name="${escapeHtml(dst.name)}"
                                data-rule-id="${existing ? existing.id : ''}"
                                data-active="${active}"
                                title="${active ? t('firewall.clickToBlock') : t('firewall.clickToEnable')}"
                            >${escapeHtml(dst.name)} <small>${escapeHtml(dst.ipv4)}</small></span>`;
                        }).join('');

                        return `<tr>
                            <td class="align-middle">
                                <strong>${escapeHtml(src.name)}</strong>
                                <br><small class="text-muted">${escapeHtml(src.ipv4)}</small>
                            </td>
                            <td class="align-middle">${badges}</td>
                        </tr>`;
                    }).join('')}
                </tbody>
            </table>
            <small class="text-muted">
                ${t('firewall.legendEnabled')} &nbsp;&nbsp; ${t('firewall.legendBlocked')}
            </small>`;

        // Bind badge clicks
        content.querySelectorAll('.gw-badge').forEach(badge => {
            badge.addEventListener('click', handleGatewayBadgeToggle);
        });

    } catch (error) {
        content.innerHTML = `<div class="alert alert-danger">${t('firewall.gatewayLoadError', { error: escapeHtml(error.message) })}</div>`;
    }
}

/**
 * Toggle a gateway exception on badge click.
 */
async function handleGatewayBadgeToggle(e) {
    const badge = e.currentTarget;
    const src = badge.dataset.src;
    const dst = badge.dataset.dst;
    const dstName = badge.dataset.dstName;
    const ruleId = badge.dataset.ruleId;
    const active = badge.dataset.active === 'true';

    badge.style.opacity = '0.5';
    badge.style.pointerEvents = 'none';

    try {
        if (active) {
            await apiDelete(`/firewall/rules/${ruleId}`);
            badge.classList.remove('bg-success-lt');
            badge.classList.add('bg-secondary-lt');
            badge.dataset.active = 'false';
            badge.dataset.ruleId = '';
            badge.title = t('firewall.clickToEnable');
        } else {
            const result = await apiPost('/firewall/rules', {
                chain: 'GW_EXCEPTIONS',
                table_name: 'filter',
                action: 'ACCEPT',
                in_interface: src,
                destination: dst,
                comment: `${src} → ${dstName} gateway`
            });
            badge.classList.remove('bg-secondary-lt');
            badge.classList.add('bg-success-lt');
            badge.dataset.active = 'true';
            badge.dataset.ruleId = result.id;
            badge.title = t('firewall.clickToBlock');
        }
    } catch (error) {
        showToast(t('common.errorPrefix') + error.message, 'error');
    } finally {
        badge.style.opacity = '';
        badge.style.pointerEvents = '';
    }
}


// =============================================================================
// ADDRESS OBJECTS & GROUPS
// =============================================================================

/**
 * Load address objects and groups (once / on demand) into the module caches.
 */
async function loadAddresses() {
    try {
        const [objs, grps] = await Promise.all([
            apiGet('/firewall/addresses'),
            apiGet('/firewall/address-groups'),
        ]);
        addressObjects = objs || [];
        addressGroups = grps || [];
    } catch (e) {
        addressObjects = [];
        addressGroups = [];
    }
}

/**
 * nft preview fragment for a rule direction (object/group refs).
 */
function directionPreview(field, flag) {
    const ids = _pickerGet[field]?.() || [];
    if (!ids.length) return '';
    const names = ids.map(compositeId => {
        const [kind, id] = compositeId.split(':');
        const item = kind === 'obj'
            ? addressObjects.find(o => o.id === id)
            : addressGroups.find(g => g.id === id);
        return item?.name || (kind === 'obj' ? 'oggetto' : 'gruppo');
    });
    return ` ip ${flag} @«${names.join('», «')}»`;
}

