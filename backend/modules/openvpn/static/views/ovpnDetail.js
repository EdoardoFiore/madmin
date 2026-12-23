/**
 * OpenVPN Module - Instance Detail View
 *
 * Displays instance details, clients, PKI status, and firewall tab.
 */

import { t } from '/static/js/i18n.js';
import { apiGet, apiPost, apiPatch, apiPut, apiDelete } from '/static/js/api.js';
import { showToast, confirmDialog, escapeHtml, isValidCIDR, collapsibleCard } from '/static/js/utils.js';
import { actionAttrs, registerActions } from '/static/js/utils.js';
import { pickFromDirectory, accountStateBadge } from '/static/js/directory-picker.js';
import { combobox } from '/static/js/combobox.js';

const MODULE_API = '/modules/openvpn';

let currentInstanceId = null;
let currentContainer = null;
let networkInterfaces = [];
let clientsInterval = null;
let currentCanClients = false;
let currentAuthMode = 'cert';
let currentTotp = false;
let currentClients = [];

let hasDirectory = false;

const IDENTITY_PATHS = {
    sources: `${MODULE_API}/identity/sources`,
    users: `${MODULE_API}/identity/users`,
    groups: `${MODULE_API}/identity/groups`,
};

// openvpn rewrites its status file every 10s (see the generated server config),
// so polling faster would just re-read the same snapshot.
const CLIENTS_POLL_MS = 15000;

export async function renderOvpnDetail(container, instanceId, canManage, canClients) {
    // The previous detail view may still be polling; its interval outlives the
    // DOM it was updating.
    if (clientsInterval) {
        clearInterval(clientsInterval);
        clientsInterval = null;
    }
    currentInstanceId = instanceId;
    currentContainer = container;
    currentCanClients = canClients;
    await renderInstanceDetail(container, canManage, canClients);
}

async function loadNetworkInterfaces() {
    try {
        const data = await apiGet(`${MODULE_API}/system/interfaces`);
        networkInterfaces = data.interfaces || [];
    } catch (err) {
        console.warn('Could not load interfaces:', err);
        networkInterfaces = [];
    }
}

function populateInterfaceSelects() {
    document.querySelectorAll('.route-interface').forEach(select => {
        const currentVal = select.value;
        select.innerHTML = `<option value="">Auto</option>` +
            networkInterfaces.map(iface => `<option value="${escapeHtml(iface.name)}">${escapeHtml(iface.name)}</option>`).join('');
        if (currentVal) select.value = currentVal;
    });
}

function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

function formatTimeAgo(isoString) {
    if (!isoString) return t('openvpn.never');
    const date = new Date(isoString);
    const now = new Date();
    const diffMs = now - date;
    const diffSec = Math.floor(diffMs / 1000);
    if (diffSec < 60) return t('openvpn.justNow');
    if (diffSec < 3600) return t('openvpn.minutesAgo').replace('{n}', Math.floor(diffSec / 60));
    if (diffSec < 86400) return t('openvpn.hoursAgo').replace('{n}', Math.floor(diffSec / 3600));
    return t('openvpn.daysAgo').replace('{n}', Math.floor(diffSec / 86400));
}

function renderCertStatus(daysRemaining, revoked) {
    if (revoked) return `<span class="badge bg-danger-lt">${t('openvpn.revoked')}</span>`;
    if (daysRemaining === null || daysRemaining === undefined) return '<span class="badge bg-secondary-lt">N/A</span>';
    if (daysRemaining < 0) return `<span class="badge bg-danger-lt">${t('openvpn.expired')}</span>`;
    if (daysRemaining < 30) return `<span class="badge bg-warning-lt">${daysRemaining} ${t('openvpn.days')}</span>`;
    if (daysRemaining < 90) return `<span class="badge bg-info-lt">${daysRemaining} ${t('openvpn.days')}</span>`;
    return `<span class="badge bg-success-lt">${daysRemaining} ${t('openvpn.days')}</span>`;
}

/** Whose client it is, and why it would be refused on a server with passwords. */
function renderClientAccount(c) {
    if (c.account) {
        return `<div class="text-muted small"><i class="ti ti-user me-1"></i>${escapeHtml(c.account.display_name || c.account.login)}
            (${escapeHtml(c.account.login)}) ${accountStateBadge(c.account.state)}
            ${currentTotp && !c.revoked && c.account.totp !== 'on'
                ? `<span class="badge bg-orange-lt" title="${escapeHtml(t('openvpn.totp.notReadyHint'))}">${t('openvpn.totp.notReady')}</span>` : ''}</div>`;
    }
    return currentAuthMode === 'cert_password' && !c.revoked
        ? `<div><span class="badge bg-orange-lt" title="${escapeHtml(t('openvpn.noAccountHint'))}">${t('openvpn.noAccount')}</span></div>` : '';
}

function renderClientRows(clients, canClients) {
    currentClients = clients;
    return clients.map(c => `
        <tr class="${c.revoked ? 'text-muted' : ''}">
            <td>
                ${c.is_connected === true
                    ? `<span class="status-dot status-dot-animated bg-success" title="${t('openvpn.connected')}"></span>`
                    : `<span class="status-dot bg-secondary" title="${t('openvpn.offline')}"></span>`}
            </td>
            <td>
                <strong>${escapeHtml(c.name)}</strong>
                ${c.revoked ? `<span class="badge bg-danger-lt ms-1">${t('openvpn.revoked')}</span>` : ''}
                ${c.suspended ? `<span class="badge bg-orange-lt ms-1" title="${escapeHtml(t('openvpn.access.suspendedHint'))}">${t('openvpn.access.suspended')}</span>`
                    : c.managed ? `<span class="badge bg-azure-lt ms-1" title="${escapeHtml(t('openvpn.access.managedHint'))}">${t('openvpn.access.managed')}</span>` : ''}
                ${renderClientAccount(c)}
            </td>
            <td><code>${escapeHtml(c.allocated_ip)}</code></td>
            <td>${renderCertStatus(c.cert_days_remaining, c.revoked)}</td>
            <td>
                ${c.is_connected === true ? `
                <small class="text-muted">
                    <i class="ti ti-arrow-down text-success"></i> ${formatBytes(c.bytes_received || 0)}
                    <i class="ti ti-arrow-up text-primary ms-2"></i> ${formatBytes(c.bytes_sent || 0)}
                </small>
                ` : '<small class="text-muted">-</small>'}
            </td>
            <td>
                ${c.last_connection
                    ? `<small class="text-muted">${formatTimeAgo(c.last_connection)}</small>`
                    : '<small class="text-muted">-</small>'}
            </td>
            <td>
                <div class="btn-group">
                    ${c.suspended && !c.revoked && canClients ? `
                    <button class="btn btn-sm btn-outline-success" ${actionAttrs('ovpnKeepClient', c.name)} title="${t('openvpn.access.keep')}">
                        <i class="ti ti-user-check"></i>
                    </button>` : ''}
                    ${!c.revoked && canClients ? `
                    <button class="btn btn-sm btn-outline-primary" ${actionAttrs('downloadConfig', c.name)} title="${t('openvpn.downloadConfig')}">
                        <i class="ti ti-download"></i>
                    </button>
                    <button class="btn btn-sm btn-outline-success" ${actionAttrs('openSendEmailModal', c.name)} title="${t('openvpn.sendEmail')}">
                        <i class="ti ti-mail"></i>
                    </button>
                    <button class="btn btn-sm btn-outline-secondary" ${actionAttrs('ovpnClientAccount', c.name)} title="${t('openvpn.setAccount')}">
                        <i class="ti ti-user-cog"></i>
                    </button>
                    <button class="btn btn-sm btn-outline-warning" ${actionAttrs('renewClientCert', c.name)} title="${t('openvpn.renewCert')}">
                        <i class="ti ti-refresh"></i>
                    </button>
                    <button class="btn btn-sm btn-outline-danger" ${actionAttrs('revokeClient', c.name)} title="${t('openvpn.revoke')}">
                        <i class="ti ti-ban"></i>
                    </button>` : ''}
                    ${c.revoked && canClients ? `
                    <button class="btn btn-sm btn-outline-success" ${actionAttrs('restoreClient', c.name)} title="${t('openvpn.restore')}">
                        <i class="ti ti-restore"></i>
                    </button>
                    <button class="btn btn-sm btn-outline-danger" ${actionAttrs('deleteClientPermanent', c.name)} title="${t('openvpn.deletePermanent')}">
                        <i class="ti ti-trash"></i>
                    </button>` : ''}
                </div>
            </td>
        </tr>
    `).join('');
}

/**
 * Repaint just the client rows with live status. Deliberately not a full
 * re-render: that would drop scroll position and close any open modal.
 */
async function refreshClients() {
    const tbody = document.getElementById('ovpn-clients-tbody');
    if (!tbody) return;

    const clients = await apiGet(`${MODULE_API}/instances/${currentInstanceId}/clients`);
    tbody.innerHTML = renderClientRows(clients, currentCanClients);
}

function startClientsPolling() {
    if (clientsInterval) clearInterval(clientsInterval);

    clientsInterval = setInterval(async () => {
        // The router swaps container.innerHTML without telling us, so the
        // disappearance of our tbody is what signals the view is gone.
        if (!document.getElementById('ovpn-clients-tbody')) {
            clearInterval(clientsInterval);
            clientsInterval = null;
            return;
        }
        if (document.hidden) return;

        try {
            await refreshClients();
        } catch (err) {
            console.warn('Client status refresh failed:', err);
        }
    }, CLIENTS_POLL_MS);
}

async function renderInstanceDetail(container, canManage, canClients) {
    try {
        const instance = await apiGet(`${MODULE_API}/instances/${currentInstanceId}`);

        if (instance.direction === 'client') {
            await renderClientModeDetail(container, instance, canManage);
            return;
        }

        currentAuthMode = instance.auth_mode;
        currentTotp = instance.require_totp;
        const clients = await apiGet(`${MODULE_API}/instances/${currentInstanceId}/clients`);
        currentClients = clients;
        // without a directory there is nobody to look for in one
        hasDirectory = canClients && await apiGet(IDENTITY_PATHS.sources)
            .then(sources => sources.some(s => s.enabled)).catch(() => false);

        container.innerHTML = `
            <div class="mb-3">
                <a href="#openvpn" class="text-muted">
                    <i class="ti ti-arrow-left me-1"></i>${t('openvpn.backToInstances')}
                </a>
            </div>

            <!-- Instance Info Card -->
            <div class="card mb-3">
                <div class="card-header">
                    <div class="d-flex justify-content-between align-items-center w-100">
                        <div>
                            <h3 class="card-title mb-0">${escapeHtml(instance.name)}</h3>
                            <small class="text-muted">${t('openvpn.interfaceLabel')}: ${escapeHtml(instance.interface)}</small>
                        </div>
                        <div class="btn-group">
                            ${canManage ? `
                            <button class="btn ${instance.status === 'running' ? 'btn-warning' : 'btn-success'}"
                                    ${actionAttrs(instance.status === 'running' ? 'stopInstance' : 'startInstance', instance.id)}>
                                <i class="ti ti-player-${instance.status === 'running' ? 'stop' : 'play'} me-1"></i>
                                ${instance.status === 'running' ? t('openvpn.stop') : t('openvpn.start')}
                            </button>
                            <button class="btn btn-outline-danger" ${actionAttrs('deleteInstance', instance.id)}>
                                <i class="ti ti-trash"></i>
                            </button>` : ''}
                        </div>
                    </div>
                </div>
                <div class="card-body">
                    <div class="row mb-3">
                        <div class="col-md-3">
                            <span class="text-muted">${t('openvpn.status')}</span><br>
                            <span class="badge ${instance.status === 'running' ? 'bg-success-lt' : 'bg-secondary-lt'} fs-6">
                                ${instance.status === 'running' ? t('openvpn.statusRunning') : t('openvpn.statusStopped')}
                            </span>
                        </div>
                        <div class="col-md-3">
                            <span class="text-muted">${t('openvpn.port')}</span><br>
                            <strong>${escapeHtml(instance.port)}/${instance.protocol.toUpperCase()}</strong>
                        </div>
                        <div class="col-md-3">
                            <span class="text-muted">${t('openvpn.subnet')}</span><br>
                            <code>${escapeHtml(instance.subnet)}</code>
                        </div>
                        <div class="col-md-3">
                            <span class="text-muted">${t('openvpn.activeClients')}</span><br>
                            <strong>${escapeHtml(instance.client_count)}</strong>
                        </div>
                    </div>

                    <hr>

                    <div class="d-flex justify-content-between align-items-center mb-3">
                        <h4 class="mb-0"><i class="ti ti-settings me-2"></i>${t('openvpn.defaultSettings')}</h4>
                        ${canManage ? `<button class="btn btn-sm btn-outline-primary" id="btn-edit-defaults">
                            <i class="ti ti-edit me-1"></i>${t('openvpn.edit')}
                        </button>` : ''}
                    </div>

                    <div class="row">
                        <div class="col-md-4">
                            <div class="mb-2">
                                <span class="text-muted">${t('openvpn.routingMode')}</span><br>
                                <span id="display-tunnel-mode" class="badge ${instance.tunnel_mode === 'full' ? 'bg-blue' : 'bg-purple'}-lt fs-6">
                                    ${instance.tunnel_mode === 'full' ? t('openvpn.fullTunnel') : t('openvpn.splitTunnel')}
                                </span>
                            </div>
                            ${instance.tunnel_mode === 'split' && instance.routes?.length ? `
                            <div class="mt-2">
                                <small class="text-muted">${t('openvpn.routes')}</small><br>
                                <div class="d-flex flex-wrap gap-1 mt-1">
                                    ${instance.routes.map(r => `<code class="badge bg-light text-dark">${r.network || r}</code>`).join('')}
                                </div>
                            </div>
                            ` : ''}
                        </div>
                        <div class="col-md-4">
                            <span class="text-muted">${t('openvpn.defaultDns')}</span><br>
                            <code id="display-dns">${instance.dns_servers?.join(', ') || 'N/A'}</code>
                        </div>
                        <div class="col-md-4">
                            <span class="text-muted">${t('openvpn.publicEndpointLabel')}</span><br>
                            <code id="display-endpoint">${instance.endpoint || t('openvpn.autoDetect')}</code>
                        </div>
                    </div>
                </div>
            </div>

            <!-- Tabs -->
            <ul class="nav nav-tabs" role="tablist">
                <li class="nav-item" role="presentation">
                    <button class="nav-link active" id="tab-clients" data-bs-toggle="tab" data-bs-target="#pane-clients" type="button">
                        <i class="ti ti-users me-1"></i>${t('openvpn.clientsTab').replace('{n}', clients.length)}
                    </button>
                </li>
                <li class="nav-item" role="presentation">
                    <button class="nav-link" id="tab-pki" data-bs-toggle="tab" data-bs-target="#pane-pki" type="button">
                        <i class="ti ti-certificate me-1"></i>${t('openvpn.pkiTab')}
                    </button>
                </li>
                <li class="nav-item" role="presentation">
                    <button class="nav-link" id="tab-firewall" data-bs-toggle="tab" data-bs-target="#pane-firewall" type="button">
                        <i class="ti ti-shield me-1"></i>${t('openvpn.firewallTab')}
                    </button>
                </li>
            </ul>

            <div class="tab-content">
                <!-- Clients Tab -->
                <div class="tab-pane fade show active" id="pane-clients" role="tabpanel">
                    <div class="card card-body border-top-0 rounded-top-0">
                        <div class="d-flex justify-content-between align-items-center mb-3">
                            <h4 class="mb-0">${t('openvpn.vpnClients')}</h4>
                            <div class="btn-list">
                                <button class="btn btn-outline-secondary" id="btn-refresh-clients" title="${t('openvpn.refreshClients')}">
                                    <i class="ti ti-refresh"></i>
                                </button>
                                ${canClients ? `
                                ${hasDirectory ? `
                                <button class="btn btn-outline-primary" id="btn-clients-from-directory">
                                    <i class="ti ti-address-book me-1"></i>${t('openvpn.fromDirectory')}
                                </button>` : ''}
                                <button class="btn btn-primary" id="btn-new-client">
                                    <i class="ti ti-user-plus me-1"></i>${t('openvpn.newClient')}
                                </button>` : ''}
                            </div>
                        </div>
                        ${clients.length === 0 ? `
                            <div class="text-center py-4 text-muted">
                                <i class="ti ti-users-minus" style="font-size: 2rem;"></i>
                                <p class="mt-2">${t('openvpn.noClients')}</p>
                                <small>${t('openvpn.noClientsHint')}</small>
                            </div>
                        ` : `
                            <div class="table-responsive">
                                <table class="table table-vcenter">
                                    <thead>
                                        <tr>
                                            <th>${t('openvpn.clientStatus')}</th>
                                            <th>${t('openvpn.clientName')}</th>
                                            <th>${t('openvpn.assignedIp')}</th>
                                            <th>${t('openvpn.certificate')}</th>
                                            <th>${t('openvpn.traffic')}</th>
                                            <th>${t('openvpn.connectedSince')}</th>
                                            <th class="w-1">${t('openvpn.actions')}</th>
                                        </tr>
                                    </thead>
                                    <tbody id="ovpn-clients-tbody">
                                        ${renderClientRows(clients, canClients)}
                                    </tbody>
                                </table>
                            </div>
                        `}
                    </div>
                </div>

                <!-- PKI Tab -->
                <div class="tab-pane fade" id="pane-pki" role="tabpanel">
                    <div class="card card-body border-top-0 rounded-top-0" id="pki-content">
                        <div class="text-center py-4 text-muted">
                            <i class="ti ti-loader ti-spin" style="font-size: 2rem;"></i>
                            <p class="mt-2">${t('openvpn.loading')}</p>
                        </div>
                    </div>
                </div>

                <!-- Firewall Tab -->
                <div class="tab-pane fade" id="pane-firewall" role="tabpanel">
                    <div class="card card-body border-top-0 rounded-top-0" id="firewall-content">
                        <div class="text-center py-4 text-muted">
                            <i class="ti ti-loader ti-spin" style="font-size: 2rem;"></i>
                            <p class="mt-2">${t('openvpn.loading')}</p>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <!-- New Client Modal -->
        <div class="modal" id="modal-new-client" tabindex="-1">
            <div class="modal-dialog modal-sm">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title">${t('openvpn.newClientTitle')}</h5>
                        <button class="btn-close" data-bs-dismiss="modal"></button>
                    </div>
                    <div class="modal-body">
                        <div class="mb-3">
                            <label class="form-label required" for="new-client-name">${t('openvpn.clientNameLabel')}</label>
                            <input type="text" class="form-control" id="new-client-name" placeholder="${t('openvpn.clientNamePlaceholder')}">
                            <small class="form-hint">${t('openvpn.clientNameHint')}</small>
                        </div>
                        <div class="mb-3">
                            <label class="form-label ${instance.auth_mode === 'cert_password' ? 'required' : ''}" for="new-client-account">${t('openvpn.account')}</label>
                            <select class="form-select" id="new-client-account"></select>
                            <small class="form-hint">${t('openvpn.accountHint')}</small>
                        </div>
                        <div class="mb-3">
                            <label class="form-label">${t('openvpn.clientCertDays')}</label>
                            <input type="number" class="form-control" id="new-client-cert-days" placeholder="${t('openvpn.clientCertDaysPlaceholder')}">
                        </div>
                        <div class="mb-3">
                            <label class="form-label">${t('openvpn.firewallGroup')}</label>
                            <select class="form-select" id="new-client-group">
                                <option value="">${t('openvpn.noGroup')}</option>
                            </select>
                            <small class="form-hint">${t('openvpn.firewallGroupHint')}</small>
                        </div>
                    </div>
                    <div class="modal-footer">
                        <button class="btn btn-secondary" data-bs-dismiss="modal">${t('openvpn.cancel')}</button>
                        <button class="btn btn-primary" id="btn-confirm-new-client">${t('openvpn.create')}</button>
                    </div>
                </div>
            </div>
        </div>

        <!-- Edit Defaults Modal -->
        <div class="modal" id="modal-edit-defaults" tabindex="-1">
            <div class="modal-dialog modal-lg">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title"><i class="ti ti-settings me-2"></i>${t('openvpn.editDefaultSettings')}</h5>
                        <button class="btn-close" data-bs-dismiss="modal"></button>
                    </div>
                    <div class="modal-body">
                        <div class="mb-3">
                            <label class="form-label">${t('openvpn.tunnelMode')}</label>
                            <div class="row g-2">
                                <div class="col-6">
                                    <input type="radio" class="btn-check" name="defaults-tunnel-mode" id="defaults-tunnel-full" value="full" ${instance.tunnel_mode === 'full' ? 'checked' : ''}>
                                    <label class="btn btn-outline-primary w-100 text-start py-2 d-block" for="defaults-tunnel-full">
                                        <i class="ti ti-world me-2"></i><strong>${t('openvpn.fullTunnel')}</strong><br>
                                        <small class="opacity-75">${t('openvpn.fullTunnelDesc')}</small>
                                    </label>
                                </div>
                                <div class="col-6">
                                    <input type="radio" class="btn-check" name="defaults-tunnel-mode" id="defaults-tunnel-split" value="split" ${instance.tunnel_mode === 'split' ? 'checked' : ''}>
                                    <label class="btn btn-outline-primary w-100 text-start py-2 d-block" for="defaults-tunnel-split">
                                        <i class="ti ti-route me-2"></i><strong>${t('openvpn.splitTunnel')}</strong><br>
                                        <small class="opacity-75">${t('openvpn.splitTunnelDesc')}</small>
                                    </label>
                                </div>
                            </div>
                        </div>

                        <div id="defaults-routes-section" class="${instance.tunnel_mode === 'full' ? 'd-none' : ''}">
                            <div class="mb-3">
                                <label class="form-label">${t('openvpn.splitRoutesLabel')}</label>
                                <div id="defaults-routes-list">
                                    ${(instance.routes || []).length > 0
                                        ? (instance.routes || []).map(r => `
                                            <div class="defaults-route-row mb-2 d-flex gap-2 align-items-center">
                                                <input type="text" class="form-control defaults-route-input" value="${r.network || r}" placeholder="es. 192.168.1.0/24" style="flex: 2">
                                                <select class="form-select defaults-route-interface route-interface" style="flex: 1">
                                                    <option value="">Auto</option>
                                                    ${networkInterfaces.map(iface => `<option value="${escapeHtml(iface.name)}" ${r.interface === iface.name ? 'selected' : ''}>${escapeHtml(iface.name)}</option>`).join('')}
                                                </select>
                                                <button class="btn btn-outline-danger defaults-remove-route" type="button"><i class="ti ti-minus"></i></button>
                                            </div>
                                        `).join('')
                                        : ''}
                                    <div class="defaults-route-row mb-2 d-flex gap-2 align-items-center defaults-add-row">
                                        <input type="text" class="form-control defaults-route-input" placeholder="es. 192.168.1.0/24" style="flex: 2">
                                        <select class="form-select defaults-route-interface route-interface" style="flex: 1">
                                            <option value="">Auto</option>
                                            ${networkInterfaces.map(iface => `<option value="${escapeHtml(iface.name)}">${escapeHtml(iface.name)}</option>`).join('')}
                                        </select>
                                        <button class="btn btn-outline-success btn-add-defaults-route" type="button"><i class="ti ti-plus"></i></button>
                                    </div>
                                </div>
                                <small class="form-hint d-block mt-2">${t('openvpn.splitRoutesHint')}</small>
                            </div>
                        </div>

                        <hr>

                        <div class="mb-3">
                            <label class="form-label">${t('openvpn.dnsServers')}</label>
                            <input type="text" class="form-control" id="edit-default-dns"
                                   value="${(instance.dns_servers || []).join(', ')}"
                                   placeholder="1.1.1.1, 8.8.8.8">
                            <small class="form-hint">${t('openvpn.dnsHintAdvanced')}</small>
                        </div>

                        <div class="mb-3">
                            <label class="form-label">${t('openvpn.endpointPublic')}</label>
                            <input type="text" class="form-control" id="edit-default-endpoint"
                                   value="${escapeHtml(instance.endpoint || '')}"
                                   placeholder="vpn.example.com">
                            <small class="form-hint">${t('openvpn.endpointHint')}</small>
                        </div>
                    </div>
                    <div class="modal-footer">
                        <button class="btn btn-outline-secondary" data-bs-dismiss="modal">${t('openvpn.cancel')}</button>
                        <button class="btn btn-primary" id="btn-save-defaults">
                            <i class="ti ti-device-floppy me-1"></i>${t('openvpn.saveChanges')}
                        </button>
                    </div>
                </div>
            </div>
        </div>

        <!-- Send Email Modal -->
        <div class="modal" id="modal-send-email" tabindex="-1">
            <div class="modal-dialog modal-sm">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title">${t('openvpn.sendConfigEmail')}</h5>
                        <button class="btn-close" data-bs-dismiss="modal"></button>
                    </div>
                    <div class="modal-body">
                        <input type="hidden" id="send-email-client-name">
                        <div class="mb-3">
                            <label class="form-label required" for="send-email-address">${t('openvpn.emailRecipient')}</label>
                            <input type="email" class="form-control" id="send-email-address" placeholder="${t('openvpn.emailRecipientPlaceholder')}">
                            <small class="form-hint">${t('openvpn.emailHint')}</small>
                        </div>
                    </div>
                    <div class="modal-footer">
                        <button class="btn btn-secondary" data-bs-dismiss="modal">${t('openvpn.cancel')}</button>
                        <button class="btn btn-success" id="btn-send-email">
                            <i class="ti ti-mail me-1"></i>${t('openvpn.send')}
                        </button>
                    </div>
                </div>
            </div>
        </div>
        `;

        // The advanced settings go before the tabs (server mode)
        const tabsEl = container.querySelector('.nav.nav-tabs');
        if (tabsEl) {
            tabsEl.parentNode.insertBefore(collapsibleCard({
                id: 'advanced-settings', key: `openvpn:${instance.id}`, title: t('openvpn.advancedSettings'),
                summary: advancedSummary(instance),
                sections: [createAuthPanel(instance, canManage), createNatLanPanel(instance, canManage),
                    createS2SPanel(instance, canManage)],
            }), tabsEl);
            setupAuthHandler(instance, () => renderInstanceDetail(container, canManage, canClients));
            setupNatLanHandler(instance);
            setupS2SHandlers(instance, canManage, canClients);
        }

        document.getElementById('btn-refresh-clients')?.addEventListener('click', async (e) => {
            const btn = e.currentTarget;
            btn.disabled = true;
            try {
                await refreshClients();
            } catch (err) {
                showToast(err.message, 'error');
            } finally {
                btn.disabled = false;
            }
        });

        startClientsPolling();

        document.getElementById('btn-clients-from-directory')?.addEventListener('click',
            () => clientsFromDirectory(() => renderInstanceDetail(container, canManage, canClients)));

        // New client - open modal and load groups
        document.getElementById('btn-new-client')?.addEventListener('click', async () => {
            document.getElementById('new-client-name').value = '';
            document.getElementById('new-client-cert-days').value = '';
            const groupSelect = document.getElementById('new-client-group');
            groupSelect.innerHTML = `<option value="">${t('openvpn.noGroup')}</option>`;
            try {
                const groups = await apiGet(`${MODULE_API}/instances/${currentInstanceId}/groups`);
                groups.forEach(g => {
                    groupSelect.innerHTML += `<option value="${escapeHtml(g.id)}">${escapeHtml(g.name)}</option>`;
                });
            } catch (e) { /* Groups not available */ }
            await fillAccounts(document.getElementById('new-client-account'), null);
            new bootstrap.Modal(document.getElementById('modal-new-client')).show();
        });

        // Confirm new client
        document.getElementById('btn-confirm-new-client')?.addEventListener('click', async () => {
            const name = document.getElementById('new-client-name').value.trim();
            const certDays = document.getElementById('new-client-cert-days').value;
            const groupId = document.getElementById('new-client-group').value || null;
            const accountId = document.getElementById('new-client-account').value || null;
            if (!name) {
                showToast(t('openvpn.clientNameLabel') + ' ' + t('openvpn.insertName'), 'error');
                return;
            }
            if (!accountId && instance.auth_mode === 'cert_password') {
                showToast(t('openvpn.accountRequired'), 'error');
                return;
            }
            try {
                await apiPost(`${MODULE_API}/instances/${currentInstanceId}/clients`, {
                    name,
                    cert_duration_days: certDays ? parseInt(certDays) : null,
                    group_id: groupId,
                    account_id: accountId
                });
                showToast(t('openvpn.clientCreated'), 'success');
                bootstrap.Modal.getInstance(document.getElementById('modal-new-client'))?.hide();
                renderInstanceDetail(container, canManage, canClients);
            } catch (err) {
                showToast(err.message, 'error');
            }
        });

        // Edit defaults
        document.getElementById('btn-edit-defaults')?.addEventListener('click', async () => {
            await loadNetworkInterfaces();
            populateInterfaceSelects();
            new bootstrap.Modal(document.getElementById('modal-edit-defaults')).show();
        });

        // Toggle routes section
        document.querySelectorAll('input[name="defaults-tunnel-mode"]').forEach(radio => {
            radio.addEventListener('change', () => {
                const routesSection = document.getElementById('defaults-routes-section');
                if (document.getElementById('defaults-tunnel-split').checked) {
                    routesSection.classList.remove('d-none');
                } else {
                    routesSection.classList.add('d-none');
                }
            });
        });

        // Route add/remove event delegation
        document.getElementById('defaults-routes-list')?.addEventListener('click', (e) => {
            const addBtn = e.target.closest('.btn-add-defaults-route');
            const removeBtn = e.target.closest('.defaults-remove-route');

            if (addBtn) {
                const addRow = addBtn.closest('.defaults-add-row');
                const input = addRow.querySelector('.defaults-route-input');
                const select = addRow.querySelector('.defaults-route-interface');
                const network = input.value.trim();
                if (!network) return;
                if (!isValidCIDR(network)) { input.classList.add('is-invalid'); return; }
                input.classList.remove('is-invalid');
                const row = document.createElement('div');
                row.className = 'defaults-route-row mb-2 d-flex gap-2 align-items-center';
                row.innerHTML = `
                    <input type="text" class="form-control defaults-route-input" value="${escapeHtml(network)}" placeholder="es. 192.168.1.0/24" style="flex: 2">
                    <select class="form-select defaults-route-interface route-interface" style="flex: 1">
                        <option value="">Auto</option>
                        ${networkInterfaces.map(iface => `<option value="${escapeHtml(iface.name)}" ${select.value === iface.name ? 'selected' : ''}>${escapeHtml(iface.name)}</option>`).join('')}
                    </select>
                    <button class="btn btn-outline-danger defaults-remove-route" type="button"><i class="ti ti-minus"></i></button>
                `;
                addRow.parentNode.insertBefore(row, addRow);
                input.value = '';
                select.value = '';
            }

            if (removeBtn && !removeBtn.closest('.defaults-add-row')) {
                removeBtn.closest('.defaults-route-row').remove();
            }
        });

        // Save defaults
        document.getElementById('btn-save-defaults')?.addEventListener('click', async () => {
            const btn = document.getElementById('btn-save-defaults');
            const originalHtml = btn.innerHTML;
            btn.disabled = true;
            btn.innerHTML = `<span class="spinner-border spinner-border-sm me-1"></span>${t('openvpn.saving')}`;

            try {
                const tunnelMode = document.querySelector('input[name="defaults-tunnel-mode"]:checked')?.value || 'full';
                const dnsInput = document.getElementById('edit-default-dns').value.trim();
                const dnsServers = dnsInput ? dnsInput.split(',').map(s => s.trim()).filter(s => s) : [];
                const endpoint = document.getElementById('edit-default-endpoint').value.trim() || null;

                let routes = [];
                let hasInvalidCidr = false;
                if (tunnelMode === 'split') {
                    document.querySelectorAll('.defaults-route-row:not(.defaults-add-row)').forEach(row => {
                        const input = row.querySelector('.defaults-route-input');
                        const network = input?.value.trim();
                        const iface = row.querySelector('.defaults-route-interface')?.value;
                        if (network) {
                            if (!isValidCIDR(network)) { hasInvalidCidr = true; input.classList.add('is-invalid'); }
                            else { input.classList.remove('is-invalid'); routes.push({ network, interface: iface || null }); }
                        }
                    });
                    const addRowInput = document.querySelector('.defaults-add-row .defaults-route-input');
                    const addRowNetwork = addRowInput?.value.trim();
                    if (addRowNetwork) {
                        if (!isValidCIDR(addRowNetwork)) { hasInvalidCidr = true; addRowInput.classList.add('is-invalid'); }
                        else {
                            addRowInput.classList.remove('is-invalid');
                            const addRowIface = document.querySelector('.defaults-add-row .defaults-route-interface')?.value;
                            routes.push({ network: addRowNetwork, interface: addRowIface || null });
                        }
                    }
                    if (hasInvalidCidr) { showToast(t('openvpn.invalidCIDR'), 'error'); btn.disabled = false; btn.innerHTML = originalHtml; return; }
                    if (routes.length === 0) { showToast(t('openvpn.splitTunnelRequiresRoute'), 'error'); btn.disabled = false; btn.innerHTML = originalHtml; return; }
                }

                const result = await apiPatch(`${MODULE_API}/instances/${currentInstanceId}/routing`, {
                    tunnel_mode: tunnelMode, routes, dns_servers: dnsServers
                });
                if (endpoint !== instance.endpoint) {
                    await apiPatch(`${MODULE_API}/instances/${currentInstanceId}`, { endpoint });
                }
                bootstrap.Modal.getInstance(document.getElementById('modal-edit-defaults'))?.hide();
                showToast(result.message || t('openvpn.defaultsUpdated'), 'success');
                if (result.warning) setTimeout(() => showToast(result.warning, 'warning'), 1500);
                renderInstanceDetail(container, canManage, canClients);
            } catch (err) {
                showToast(err.message, 'error');
            } finally {
                btn.disabled = false;
                btn.innerHTML = originalHtml;
            }
        });

        registerGlobalFunctions(container, canManage, canClients);

        // Load PKI tab on click
        document.getElementById('tab-pki')?.addEventListener('shown.bs.tab', async () => {
            await loadPKIStatus(canManage);
        });

        // Load firewall tab on click
        document.getElementById('tab-firewall')?.addEventListener('shown.bs.tab', async () => {
            try {
                const firewallModule = await import('./firewall.js');
                await firewallModule.init(document.getElementById('firewall-content'), currentInstanceId);
            } catch (err) {
                document.getElementById('firewall-content').innerHTML = `<div class="alert alert-danger">${escapeHtml(err.message)}</div>`;
            }
        });
    } catch (err) {
        container.innerHTML = `<div class="alert alert-danger"><i class="ti ti-alert-circle me-2"></i>${escapeHtml(err.message)}</div>`;
    }
}

async function loadPKIStatus(canManage) {
    const pkiContent = document.getElementById('pki-content');
    try {
        const [instance, pkiStatus] = await Promise.all([
            apiGet(`${MODULE_API}/instances/${currentInstanceId}`),
            apiGet(`${MODULE_API}/instances/${currentInstanceId}/pki/status`)
        ]);
        pkiContent.innerHTML = `
            <div class="row">
                <div class="col-md-6">
                    <div class="card">
                        <div class="card-header"><h4 class="card-title">${t('openvpn.serverCertTitle')}</h4></div>
                        <div class="card-body">
                            <div class="datagrid">
                                <div class="datagrid-item">
                                    <div class="datagrid-title">${t('openvpn.certExpiry')}</div>
                                    <div class="datagrid-content">
                                        ${instance.server_cert_expiry ? new Date(instance.server_cert_expiry).toLocaleDateString(undefined) : 'N/A'}
                                    </div>
                                </div>
                                <div class="datagrid-item">
                                    <div class="datagrid-title">${t('openvpn.daysRemaining')}</div>
                                    <div class="datagrid-content">${renderCertStatus(pkiStatus.server_cert_days_remaining, false)}</div>
                                </div>
                            </div>
                            ${canManage ? `
                            <button class="btn btn-warning mt-3" ${actionAttrs('renewServerCert')}>
                                <i class="ti ti-refresh me-1"></i>${t('openvpn.renewServerCert')}
                            </button>` : ''}
                        </div>
                    </div>
                </div>
                <div class="col-md-6">
                    <div class="card">
                        <div class="card-header"><h4 class="card-title">${t('openvpn.caTitle')}</h4></div>
                        <div class="card-body">
                            <div class="datagrid">
                                <div class="datagrid-item">
                                    <div class="datagrid-title">${t('openvpn.caExpiry')}</div>
                                    <div class="datagrid-content">
                                        ${pkiStatus.ca_expiry ? new Date(pkiStatus.ca_expiry).toLocaleDateString(undefined) : 'N/A'}
                                    </div>
                                </div>
                                <div class="datagrid-item">
                                    <div class="datagrid-title">${t('openvpn.revokedClients')}</div>
                                    <div class="datagrid-content">${escapeHtml(pkiStatus.revoked_clients_count)}</div>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        `;
    } catch (err) {
        pkiContent.innerHTML = `<div class="alert alert-danger">${escapeHtml(err.message)}</div>`;
    }
}

function registerGlobalFunctions(container, canManage, canClients) {
    window.startInstance = async (id) => {
        try {
            await apiPost(`${MODULE_API}/instances/${id}/start`);
            showToast(t('openvpn.instanceStarted'), 'success');
            if (currentContainer) renderInstanceDetail(currentContainer, canManage, canClients);
        } catch (err) { showToast(err.message, 'error'); }
    };

    window.stopInstance = async (id) => {
        try {
            await apiPost(`${MODULE_API}/instances/${id}/stop`);
            showToast(t('openvpn.instanceStopped'), 'success');
            if (currentContainer) renderInstanceDetail(currentContainer, canManage, canClients);
        } catch (err) { showToast(err.message, 'error'); }
    };

    window.deleteInstance = async (id) => {
        if (await confirmDialog(t('openvpn.confirmDeleteInstance'), t('openvpn.confirmDeleteInstanceMsg'))) {
            try {
                await apiDelete(`${MODULE_API}/instances/${id}`);
                showToast(t('openvpn.instanceDeleted'), 'success');
                location.href = '#openvpn';
            } catch (err) { showToast(err.message, 'error'); }
        }
    };

    window.downloadConfig = async (name) => {
        try {
            const token = localStorage.getItem('madmin_token');
            const res = await fetch(`/api${MODULE_API}/instances/${currentInstanceId}/clients/${name}/config`, {
                headers: { 'Authorization': `Bearer ${token}` }
            });
            if (!res.ok) throw new Error(t('openvpn.downloadFailed') + ': ' + res.statusText);
            const blob = await res.blob();
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url; a.download = `${name}.ovpn`;
            document.body.appendChild(a); a.click();
            window.URL.revokeObjectURL(url); document.body.removeChild(a);
        } catch (err) { showToast(err.message, 'error'); }
    };

    window.showQR = async (name) => {
        try {
            const token = localStorage.getItem('madmin_token');
            const res = await fetch(`/api${MODULE_API}/instances/${currentInstanceId}/clients/${name}/qr`, {
                headers: { 'Authorization': `Bearer ${token}` }
            });
            if (!res.ok) throw new Error(t('openvpn.loadQRFailed') + ': ' + res.statusText);
            const blob = await res.blob();
            const url = window.URL.createObjectURL(blob);
            const modal = document.createElement('div');
            modal.innerHTML = `
                <div class="modal fade" tabindex="-1">
                    <div class="modal-dialog modal-sm">
                        <div class="modal-content">
                            <div class="modal-header">
                                <h5 class="modal-title">${t('openvpn.qrTitle').replace('{name}', escapeHtml(name))}</h5>
                                <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                            </div>
                            <div class="modal-body text-center p-4">
                                <img src="${url}" class="img-fluid" alt="QR Code">
                                <p class="mt-3 mb-0 text-muted small">${t('openvpn.qrHint')}</p>
                            </div>
                        </div>
                    </div>
                </div>
            `;
            document.body.appendChild(modal);
            const bsModal = new bootstrap.Modal(modal.querySelector('.modal'));
            bsModal.show();
            modal.querySelector('.modal').addEventListener('hidden.bs.modal', () => { modal.remove(); window.URL.revokeObjectURL(url); });
        } catch (err) { showToast(err.message, 'error'); }
    };

    window.revokeClient = async (name) => {
        if (await confirmDialog(t('openvpn.confirmRevoke'), t('openvpn.confirmRevokeMsg').replace('{name}', name), 'Revoca')) {
            try {
                await apiDelete(`${MODULE_API}/instances/${currentInstanceId}/clients/${name}`);
                showToast(t('openvpn.clientRevoked'), 'success');
                showToast(t('openvpn.clientRevokedRestartHint'), 'warning');
                if (currentContainer) renderInstanceDetail(currentContainer, canManage, canClients);
            } catch (err) { showToast(err.message, 'error'); }
        }
    };

    window.renewClientCert = async (name) => {
        if (await confirmDialog(t('openvpn.confirmRenewCert'), t('openvpn.confirmRenewCertMsg').replace('{name}', name))) {
            try {
                await apiPost(`${MODULE_API}/instances/${currentInstanceId}/clients/${name}/renew`);
                showToast(t('openvpn.certRenewed'), 'success');
                if (currentContainer) renderInstanceDetail(currentContainer, canManage, canClients);
            } catch (err) { showToast(err.message, 'error'); }
        }
    };

    window.restoreClient = async (name) => {
        if (await confirmDialog(t('openvpn.confirmRestoreClient'), t('openvpn.confirmRestoreClientMsg').replace('{name}', name), t('openvpn.confirmRestoreBtn'))) {
            try {
                await apiPost(`${MODULE_API}/instances/${currentInstanceId}/clients/${name}/restore`);
                showToast(t('openvpn.clientRestored'), 'success');
                if (currentContainer) renderInstanceDetail(currentContainer, canManage, canClients);
            } catch (err) { showToast(err.message, 'error'); }
        }
    };

    window.deleteClientPermanent = async (name) => {
        if (await confirmDialog(t('openvpn.confirmDeleteClient'), t('openvpn.confirmDeleteClientMsg').replace('{name}', name))) {
            try {
                await apiDelete(`${MODULE_API}/instances/${currentInstanceId}/clients/${name}/permanent`);
                showToast(t('openvpn.clientDeleted'), 'success');
                if (currentContainer) renderInstanceDetail(currentContainer, canManage, canClients);
            } catch (err) { showToast(err.message, 'error'); }
        }
    };

    window.renewServerCert = async () => {
        if (await confirmDialog(t('openvpn.confirmRenewServer'), t('openvpn.confirmRenewServerMsg'))) {
            try {
                await apiPost(`${MODULE_API}/instances/${currentInstanceId}/pki/renew-server`);
                showToast(t('openvpn.serverCertRenewed'), 'success');
                if (currentContainer) renderInstanceDetail(currentContainer, canManage, canClients);
            } catch (err) { showToast(err.message, 'error'); }
        }
    };

    window.openSendEmailModal = (clientName) => {
        document.getElementById('send-email-client-name').value = clientName;
        document.getElementById('send-email-address').value = '';
        new bootstrap.Modal(document.getElementById('modal-send-email')).show();
    };
}

// Send email button handler
document.addEventListener('click', async (e) => {
    if (e.target.id === 'btn-send-email' || e.target.closest('#btn-send-email')) {
        const clientName = document.getElementById('send-email-client-name')?.value;
        const email = document.getElementById('send-email-address')?.value.trim();
        if (!email) { showToast(t('openvpn.fillEmailField'), 'error'); return; }
        const btn = document.getElementById('btn-send-email');
        const originalHtml = btn.innerHTML;
        btn.innerHTML = `<span class="spinner-border spinner-border-sm me-1"></span>${t('openvpn.sending')}`;
        btn.disabled = true;
        try {
            await apiPost(`${MODULE_API}/instances/${currentInstanceId}/clients/${clientName}/send-config`, { email });
            showToast(t('openvpn.emailSent').replace('{email}', email), 'success');
            bootstrap.Modal.getInstance(document.getElementById('modal-send-email'))?.hide();
        } catch (err) {
            showToast(err.message, 'error');
        } finally {
            btn.innerHTML = originalHtml;
            btn.disabled = false;
        }
    }
});

// ============================================================
//  CLIENT MODE DETAIL VIEW
// ============================================================

async function renderClientModeDetail(container, instance, canManage) {
    const isRunning = instance.status === 'running';

    container.innerHTML = `
        <div class="mb-3">
            <a href="#openvpn" class="text-muted">
                <i class="ti ti-arrow-left me-1"></i>${t('openvpn.backToInstances')}
            </a>
        </div>

        <div class="card mb-3">
            <div class="card-header">
                <div class="d-flex justify-content-between align-items-center w-100">
                    <div>
                        <h3 class="card-title mb-0">
                            <span class="badge bg-orange-lt me-2">Client</span>${escapeHtml(instance.name)}
                        </h3>
                        <small class="text-muted">${t('openvpn.interfaceLabel')}: ${escapeHtml(instance.interface)}</small>
                    </div>
                    <div class="btn-group">
                        ${canManage ? `
                        <button class="btn ${isRunning ? 'btn-warning' : 'btn-success'}"
                                ${actionAttrs(isRunning ? 'stopInstance' : 'startInstance', instance.id)}>
                            <i class="ti ti-player-${isRunning ? 'stop' : 'play'} me-1"></i>
                            ${isRunning ? t('openvpn.stop') : t('openvpn.start')}
                        </button>
                        <button class="btn btn-outline-secondary" id="btn-reconnect" title="${t('openvpn.clientModeReconnect')}">
                            <i class="ti ti-refresh me-1"></i>${t('openvpn.clientModeReconnect')}
                        </button>
                        <button class="btn btn-outline-danger" ${actionAttrs('deleteInstance', instance.id)}>
                            <i class="ti ti-trash"></i>
                        </button>` : ''}
                    </div>
                </div>
            </div>
            <div class="card-body">
                <div class="row mb-3">
                    <div class="col-md-3">
                        <span class="text-muted">${t('openvpn.status')}</span><br>
                        <span class="badge ${isRunning ? 'bg-success-lt' : 'bg-secondary-lt'} fs-6">
                            ${isRunning ? t('openvpn.statusRunning') : t('openvpn.statusStopped')}
                        </span>
                    </div>
                    <div class="col-md-3">
                        <span class="text-muted">${t('openvpn.clientModeUpstreamTunnel')}</span><br>
                        <span id="upstream-status-badge" class="badge ${instance.upstream_status === 'connected' ? 'bg-success-lt' : 'bg-secondary-lt'} fs-6">
                            ${escapeHtml(instance.upstream_status || t('openvpn.statusUnknown'))}
                        </span>
                    </div>
                    <div class="col-md-3">
                        <span class="text-muted">${t('openvpn.clientModeEndpoint')}</span><br>
                        <code>${escapeHtml(instance.upstream_endpoint || '–')}</code>
                    </div>
                    <div class="col-md-3">
                        <span class="text-muted">${t('openvpn.clientModeLastHandshake')}</span><br>
                        <span id="upstream-last-handshake" class="text-muted small">
                            ${instance.upstream_last_handshake ? formatTimeAgo(instance.upstream_last_handshake) : '–'}
                        </span>
                    </div>
                </div>
                <hr>
                <div class="row">
                    <div class="col-md-6">
                        <span class="text-muted">${t('openvpn.clientModeLanInterfaces')}</span><br>
                        ${(instance.client_lan_interfaces || []).length
                            ? instance.client_lan_interfaces.map(i => `<code class="badge bg-azure-lt me-1">${escapeHtml(i)}</code>`).join('')
                            : `<span class="text-muted small">${t('openvpn.clientModeNoLan')}</span>`}
                    </div>
                    <div class="col-md-3">
                        <span class="text-muted">${t('openvpn.clientModeTunnelMode')}</span><br>
                        <span class="badge ${instance.tunnel_mode === 'full' ? 'bg-blue' : 'bg-purple'}-lt">
                            ${instance.tunnel_mode === 'full' ? t('openvpn.fullTunnel') : t('openvpn.splitTunnel')}
                        </span>
                    </div>
                    <div class="col-md-3">
                        <span class="text-muted">${t('openvpn.clientModeAutoRestart')}</span><br>
                        <span class="badge ${instance.auto_restart ? 'bg-success-lt' : 'bg-secondary-lt'}">
                            ${instance.auto_restart ? t('openvpn.clientModeActive') : t('openvpn.clientModeInactive')}
                        </span>
                    </div>
                </div>
            </div>
        </div>

        <!-- Live status card (refreshable) -->
        <div class="card mb-3" id="upstream-live-card">
            <div class="card-header d-flex justify-content-between align-items-center">
                <h4 class="card-title mb-0"><i class="ti ti-activity me-2"></i>${t('openvpn.clientModeConnectionStatus')}</h4>
                <button class="btn btn-sm btn-outline-secondary" id="btn-refresh-status">
                    <i class="ti ti-refresh"></i>
                </button>
            </div>
            <div class="card-body" id="upstream-live-content">
                <div class="text-muted text-center py-3">${t('openvpn.clientModeClickRefresh')}</div>
            </div>
        </div>
    `;

    // Reconnect button
    document.getElementById('btn-reconnect')?.addEventListener('click', async () => {
        const btn = document.getElementById('btn-reconnect');
        btn.disabled = true;
        btn.innerHTML = `<span class="spinner-border spinner-border-sm me-1"></span>${t('openvpn.clientModeReconnecting')}`;
        try {
            await apiPost(`${MODULE_API}/instances/${instance.id}/reconnect`);
            showToast(t('openvpn.clientModeReconnectStarted'), 'success');
            setTimeout(() => renderClientModeDetail(container, { ...instance }, canManage), 2000);
        } catch (err) {
            showToast(err.message, 'error');
            btn.disabled = false;
            btn.innerHTML = `<i class="ti ti-refresh me-1"></i>${t('openvpn.clientModeReconnect')}`;
        }
    });

    // Refresh upstream status
    document.getElementById('btn-refresh-status')?.addEventListener('click', async () => {
        const liveContent = document.getElementById('upstream-live-content');
        liveContent.innerHTML = '<div class="text-center py-3"><span class="spinner-border spinner-border-sm"></span></div>';
        try {
            const status = await apiGet(`${MODULE_API}/instances/${instance.id}/upstream-status`);
            document.getElementById('upstream-status-badge').textContent = status.state || t('openvpn.statusUnknown');
            document.getElementById('upstream-status-badge').className =
                `badge ${status.connected ? 'bg-success-lt' : 'bg-secondary-lt'} fs-6`;
            liveContent.innerHTML = `
                <div class="row">
                    <div class="col-md-3">
                        <span class="text-muted">${t('openvpn.clientModeStatus')}</span><br>
                        <span class="badge ${status.connected ? 'bg-success-lt' : 'bg-secondary-lt'}">
                            ${escapeHtml(status.state || '–')}
                        </span>
                    </div>
                    ${status.tunnel_ip ? `<div class="col-md-3">
                        <span class="text-muted">${t('openvpn.clientModeTunnelIp')}</span><br><code>${escapeHtml(status.tunnel_ip)}</code>
                    </div>` : ''}
                    ${status.bytes_in != null ? `<div class="col-md-3">
                        <span class="text-muted">${t('openvpn.clientModeTrafficIn')}</span><br>
                        <span class="text-success"><i class="ti ti-arrow-down me-1"></i>${formatBytes(status.bytes_in)}</span>
                    </div>
                    <div class="col-md-3">
                        <span class="text-muted">${t('openvpn.clientModeTrafficOut')}</span><br>
                        <span class="text-primary"><i class="ti ti-arrow-up me-1"></i>${formatBytes(status.bytes_out || 0)}</span>
                    </div>` : ''}
                </div>
            `;
        } catch (err) {
            liveContent.innerHTML = `<div class="alert alert-danger">${escapeHtml(err.message)}</div>`;
        }
    });

    // Setup window.* functions for start/stop/delete (same as server)
    window.startInstance = async (id) => {
        try {
            await apiPost(`${MODULE_API}/instances/${id}/start`);
            showToast(t('openvpn.instanceStarted'), 'success');
            renderClientModeDetail(container, { ...instance, status: 'running' }, canManage);
        } catch (err) { showToast(err.message, 'error'); }
    };
    window.stopInstance = async (id) => {
        try {
            await apiPost(`${MODULE_API}/instances/${id}/stop`);
            showToast(t('openvpn.instanceStopped'), 'success');
            renderClientModeDetail(container, { ...instance, status: 'stopped' }, canManage);
        } catch (err) { showToast(err.message, 'error'); }
    };
    window.deleteInstance = async (id) => {
        if (!await confirmDialog(t('openvpn.confirmDeleteInstance'), t('openvpn.confirmDeleteInstanceMsg'))) return;
        try {
            await apiDelete(`${MODULE_API}/instances/${id}`);
            showToast(t('openvpn.instanceDeleted'), 'success');
            window.location.hash = '#openvpn';
        } catch (err) { showToast(err.message, 'error'); }
    };
}

/** What is on, readable while the advanced settings are closed. */
function advancedSummary(instance) {
    const on = [
        instance.auth_mode === 'cert_password' && t('openvpn.advancedUsers'),
        instance.auth_mode === 'cert_password' && instance.require_totp && '2FA',
        instance.nat_lan && t('openvpn.natLanLabel'),
        instance.site_to_site && 'Site-to-Site',
    ].filter(Boolean).map(name => `<span class="badge bg-green-lt">${escapeHtml(name)}</span>`);
    const without = instance.auth_mode === 'cert_password' ? clientsWithoutAccount().length : 0;
    if (without) on.push(`<span class="badge bg-orange-lt">${escapeHtml(t('openvpn.advancedWithout', { n: without }))}</span>`);
    return on.join('');
}

// ============================================================
//  NAT TOWARDS THE LANS (server mode)
// ============================================================

function createNatLanPanel(instance, canManage) {
    const panel = document.createElement('div');
    panel.id = 'nat-lan-panel';
    panel.innerHTML = `
        <div class="card-body d-flex align-items-start">
            <div class="form-check form-switch me-3 mt-1">
                <input class="form-check-input" type="checkbox" id="nat-lan-enabled" ${instance.nat_lan ? 'checked' : ''} ${!canManage ? 'disabled' : ''}>
            </div>
            <div>
                <label for="nat-lan-enabled"><strong>${t('openvpn.natLanLabel')}</strong></label>
                <i class="ti ti-info-circle text-muted ms-1" data-bs-toggle="tooltip" title="${escapeHtml(t('openvpn.natLanInfo'))}"></i><br>
                <small class="text-muted">${t('openvpn.natLanDesc')}</small>
            </div>
        </div>
    `;
    new bootstrap.Tooltip(panel.querySelector('[data-bs-toggle="tooltip"]'));
    return panel;
}

function setupNatLanHandler(instance) {
    document.getElementById('nat-lan-enabled')?.addEventListener('change', async (e) => {
        const box = e.currentTarget;
        box.disabled = true;
        try {
            await apiPatch(`${MODULE_API}/instances/${instance.id}`, { nat_lan: box.checked });
            instance.nat_lan = box.checked;
            document.querySelector('#advanced-settings .collapse-summary').innerHTML = advancedSummary(instance);
            showToast(t('openvpn.natLanUpdated'), 'success');
        } catch (err) {
            box.checked = !box.checked;
            showToast(err.message, 'error');
        } finally {
            box.disabled = false;
        }
    });
}

// ============================================================
//  USER LOGINS (server mode)
// ============================================================

function createAuthPanel(instance, canManage) {
    const panel = document.createElement('div');
    panel.id = 'user-auth-panel';
    const on = instance.auth_mode === 'cert_password';
    const without = clientsWithoutAccount();
    panel.innerHTML = `
        <div class="card-body d-flex align-items-start">
            <div class="form-check form-switch me-3 mt-1">
                <input class="form-check-input" type="checkbox" id="user-auth-enabled" ${on ? 'checked' : ''} ${!canManage ? 'disabled' : ''}>
            </div>
            <div>
                <label for="user-auth-enabled"><strong>${t('openvpn.userAuthLabel')}</strong></label><br>
                <small class="text-muted">${t('openvpn.userAuthDesc')}</small>
                ${on && without.length ? `<div class="text-warning mt-1"><i class="ti ti-alert-triangle me-1"></i>
                    ${escapeHtml(t('openvpn.userAuthMissing', { names: nameList(without) }))}</div>` : ''}
            </div>
        </div>
        ${on ? `
        <div class="card-body d-flex align-items-start">
            <div class="form-check form-switch me-3 mt-1">
                <input class="form-check-input" type="checkbox" id="user-totp-required" ${instance.require_totp ? 'checked' : ''} ${!canManage ? 'disabled' : ''}>
            </div>
            <div>
                <label for="user-totp-required"><strong>${t('openvpn.totp.label')}</strong></label><br>
                <small class="text-muted">${t('openvpn.totp.desc')}</small>
            </div>
        </div>` : ''}
    `;
    return panel;
}

const clientsWithoutAccount = () => currentClients.filter(c => !c.revoked && !c.account).map(c => c.name);
const nameList = (names) => names.slice(0, 10).join(', ') + (names.length > 10 ? ` (+${names.length - 10})` : '');

function setupAuthHandler(instance, rerender) {
    document.getElementById('user-totp-required')?.addEventListener('change', async (e) => {
        const box = e.currentTarget;
        const on = box.checked;
        box.disabled = true;
        if (await confirmDialog(t('openvpn.totp.label'), t(on ? 'openvpn.totp.onConfirm' : 'openvpn.totp.offConfirm'),
            t('common.confirm'), on ? 'btn-primary' : 'btn-danger', false, '')) {
            try {
                await apiPatch(`${MODULE_API}/instances/${instance.id}`, { require_totp: on });
                showToast(t('openvpn.userAuthUpdated'), 'success');
            } catch (err) {
                showToast(err.message, 'error');
            }
            rerender();
            return;
        }
        box.checked = !on;
        box.disabled = false;
    });
    document.getElementById('user-auth-enabled')?.addEventListener('change', async (e) => {
        const box = e.currentTarget;
        const on = box.checked;
        const without = clientsWithoutAccount();
        const message = `<p>${t(on ? 'openvpn.userAuthOnConfirm' : 'openvpn.userAuthOffConfirm')}</p>`
            + (on && without.length
                ? `<div class="alert alert-warning mb-0">${escapeHtml(t('openvpn.userAuthMissing', { names: nameList(without) }))}</div>` : '');
        box.disabled = true;
        if (!await confirmDialog(t('openvpn.userAuthLabel'), message, t('common.confirm'), on ? 'btn-primary' : 'btn-danger', true, '')) {
            box.checked = !on;
            box.disabled = false;
            return;
        }
        try {
            await apiPatch(`${MODULE_API}/instances/${instance.id}`, { auth_mode: on ? 'cert_password' : 'cert' });
            showToast(t('openvpn.userAuthUpdated'), 'success');
        } catch (err) {
            showToast(err.message, 'error');
        }
        // also after an error: it may be saved and not applied yet
        rerender();
    });
}

/** Fill a select with the people MADMIN knows ("" = nobody). */
async function fillAccounts(select, chosen) {
    let accounts = [];
    try {
        accounts = await apiGet(`${MODULE_API}/identity/accounts`);
    } catch (err) {
        showToast(err.message, 'error');
    }
    select.innerHTML = `<option value="">${escapeHtml(t('openvpn.noAccount'))}</option>` + accounts.map(a => `
        <option value="${escapeHtml(a.id)}" ${a.id === chosen ? 'selected' : ''}>${escapeHtml(
            `${a.display_name || a.login} (${a.login}${a.provider ? ` · ${a.provider}` : ''})`)}</option>`).join('');
    combobox(select);
}

function setClientAccount(name) {
    const client = currentClients.find(c => c.name === name);
    if (!client) return;
    const el = document.createElement('div');
    el.className = 'modal modal-blur fade';
    el.id = 'modal-client-account';
    el.tabIndex = -1;
    el.innerHTML = `
        <div class="modal-dialog">
            <div class="modal-content">
                <div class="modal-header">
                    <h5 class="modal-title">${escapeHtml(t('openvpn.accountOf', { name }))}</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body">
                    <select class="form-select" id="client-account" aria-label="${escapeHtml(t('openvpn.account'))}"></select>
                    <small class="form-hint">${t('openvpn.accountHint')}</small>
                    ${hasDirectory ? `
                    <button type="button" class="btn btn-sm mt-3" id="client-account-search">
                        <i class="ti ti-address-book me-1"></i>${t('openvpn.fromDirectory')}</button>` : ''}
                </div>
                <div class="modal-footer">
                    ${client.account ? `<button type="button" class="btn btn-outline-danger me-auto" id="client-account-clear">${t('openvpn.accountRemove')}</button>` : ''}
                    <button type="button" class="btn btn-link" data-bs-dismiss="modal">${t('openvpn.cancel')}</button>
                    <button type="button" class="btn btn-primary" id="client-account-save">${t('common.save')}</button>
                </div>
            </div>
        </div>`;
    document.body.appendChild(el);
    const modal = new bootstrap.Modal(el);
    const save = async (accountId) => {
        await apiPut(`${MODULE_API}/instances/${currentInstanceId}/clients/${encodeURIComponent(name)}/account`,
            { account_id: accountId });
        showToast(t('openvpn.accountSaved'), 'success');
        await refreshClients();
    };
    const saveAndClose = async (accountId) => {
        try {
            await save(accountId);
            modal.hide();
        } catch (err) { showToast(err.message, 'error'); }
    };
    el.querySelector('#client-account-save').addEventListener('click',
        () => saveAndClose(el.querySelector('#client-account').value || null));
    el.querySelector('#client-account-clear')?.addEventListener('click', () => saveAndClose(null));
    el.querySelector('#client-account-search')?.addEventListener('click', () => {
        modal.hide();
        pickFromDirectory({
            paths: IDENTITY_PATHS, single: true,
            title: t('openvpn.accountOf', { name }), submitLabel: t('common.save'),
            submit: async (choice) => {
                const [account] = await apiPost(`${MODULE_API}/identity/accounts`, choice);
                await save(account.id);
            },
        });
    });
    el.addEventListener('hidden.bs.modal', () => el.remove());
    modal.show();
    fillAccounts(el.querySelector('#client-account'), client.account?.id);
}

async function keepClient(name) {
    if (!await confirmDialog(t('openvpn.access.keep'), t('openvpn.access.keepConfirm', { name }), t('common.confirm'))) return;
    try {
        await apiPost(`${MODULE_API}/instances/${currentInstanceId}/clients/${encodeURIComponent(name)}/keep`);
        showToast(t('openvpn.access.kept'), 'success');
    } catch (err) {
        showToast(err.message, 'error');
    }
    await refreshClients();
}

async function clientsFromDirectory(rerender) {
    let groups = [];
    try {
        groups = await apiGet(`${MODULE_API}/instances/${currentInstanceId}/groups`);
    } catch { /* without a group */ }
    pickFromDirectory({
        paths: IDENTITY_PATHS,
        title: t('openvpn.fromDirectoryTitle'),
        submitLabel: t('openvpn.create'),
        extra: `
            <div class="mt-3">
                <label class="form-label" for="dp-ovpn-group">${t('openvpn.firewallGroup')}</label>
                <select class="form-select" id="dp-ovpn-group">
                    <option value="">${t('openvpn.noGroup')}</option>
                    ${groups.map(g => `<option value="${escapeHtml(g.id)}">${escapeHtml(g.name)}</option>`).join('')}
                </select>
            </div>`,
        submit: async (choice, el) => {
            const done = await apiPost(`${MODULE_API}/instances/${currentInstanceId}/clients/from-directory`,
                { ...choice, group_id: el.querySelector('#dp-ovpn-group').value || null });
            showToast(t('openvpn.fromDirectoryDone', { n: done.created.length }), 'success');
            if (done.skipped.length) {
                showToast(t('openvpn.fromDirectorySkipped', { names: nameList(done.skipped) }), 'info');
            }
            if (done.error) showToast(done.error, 'error');
            rerender();
        },
    });
}

// ============================================================
//  SITE-TO-SITE PANEL (server mode)
// ============================================================

function createS2SPanel(instance, canManage) {
    const panel = document.createElement('div');
    panel.id = 'site-to-site-panel';
    const isEnabled = !!instance.site_to_site;
    const lans = (instance.site_to_site_lans || []).join('\n');
    panel.innerHTML = `
        <div class="card-body">
            <h4><i class="ti ti-network me-2"></i>${t('openvpn.s2sTitle')}</h4>
            <div class="d-flex align-items-start mb-3">
                <div class="form-check form-switch me-3 mt-1">
                    <input class="form-check-input" type="checkbox" id="s2s-enabled" ${isEnabled ? 'checked' : ''} ${!canManage ? 'disabled' : ''}>
                </div>
                <div>
                    <strong>${t('openvpn.s2sNatExemptLabel')}</strong><br>
                    <small class="text-muted">${t('openvpn.s2sNatExemptDesc')}</small>
                </div>
            </div>
            <div id="s2s-config" ${!isEnabled ? 'style="display:none;"' : ''}>
                <div class="mb-3">
                    <label class="form-label required" for="s2s-lans">${t('openvpn.s2sLanCidrLabel')}</label>
                    <textarea class="form-control" id="s2s-lans" rows="3" placeholder="${t('openvpn.s2sLanCidrPlaceholder')}" ${!canManage ? 'readonly' : ''}>${escapeHtml(lans)}</textarea>
                    <small class="form-hint">${t('openvpn.s2sLanCidrHint')}</small>
                </div>
            </div>
            ${canManage ? `<button class="btn btn-primary mt-2" id="btn-save-s2s">
                <i class="ti ti-device-floppy me-1"></i>${t('openvpn.s2sSave')}
            </button>` : ''}
        </div>
    `;
    return panel;
}

function setupS2SHandlers(instance, canManage, canClients) {
    const checkbox = document.getElementById('s2s-enabled');
    const config = document.getElementById('s2s-config');
    if (!checkbox || !config) return;

    checkbox.addEventListener('change', () => {
        config.style.display = checkbox.checked ? '' : 'none';
    });

    document.getElementById('btn-save-s2s')?.addEventListener('click', async () => {
        const enabled = document.getElementById('s2s-enabled').checked;
        const lans = document.getElementById('s2s-lans').value
            .split('\n').map(s => s.trim()).filter(s => s);
        const btn = document.getElementById('btn-save-s2s');
        btn.disabled = true;
        btn.innerHTML = `<span class="spinner-border spinner-border-sm me-1"></span>${t('openvpn.s2sSaving')}`;
        try {
            await apiPatch(`${MODULE_API}/instances/${instance.id}/site-to-site`, { enabled, lans });
            showToast(t('openvpn.s2sUpdated'), 'success');
            if (currentContainer) renderInstanceDetail(currentContainer, canManage, canClients);
        } catch (err) {
            showToast(err.message, 'error');
            btn.disabled = false;
            btn.innerHTML = `<i class="ti ti-device-floppy me-1"></i>${t('openvpn.s2sSave')}`;
        }
    });
}

// Handlers called from markup (data-action); resolved on window at call time.
registerActions({
    deleteClientPermanent: (...a) => window.deleteClientPermanent(...a),
    deleteInstance: (...a) => window.deleteInstance(...a),
    downloadConfig: (...a) => window.downloadConfig(...a),
    ovpnClientAccount: setClientAccount,
    ovpnKeepClient: keepClient,
    openSendEmailModal: (...a) => window.openSendEmailModal(...a),
    renewClientCert: (...a) => window.renewClientCert(...a),
    renewServerCert: (...a) => window.renewServerCert(...a),
    restoreClient: (...a) => window.restoreClient(...a),
    revokeClient: (...a) => window.revokeClient(...a),
    startInstance: (...a) => window.startInstance(...a),
    stopInstance: (...a) => window.stopInstance(...a),
});
