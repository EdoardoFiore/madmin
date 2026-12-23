/**
 * OpenVPN Module - Firewall View
 * 
 * Manages client groups and firewall rules for OpenVPN instances.
 * Layout matches WireGuard firewall module for consistency.
 */

import { t } from '/static/js/i18n.js';
import { apiGet, apiPost, apiPatch, apiDelete, apiPut } from '/static/js/api.js';
import { showToast, confirmDialog, loadingSpinner, isValidCIDR, escapeHtml } from '/static/js/utils.js';
import { checkPermission } from '/static/js/app.js';
import { actionAttrs, registerActions } from '/static/js/utils.js';

const MODULE_API = '/modules/openvpn';

let currentInstanceId = null;
let currentGroupId = null;
let groups = [];
let clients = [];
let instance = null;  // Current instance data including firewall_default_policy
let canManageGroups = false;  // openvpn.groups permission
let firewallContainer = null;

/**
 * Initialize the firewall view for an instance
 */
export async function init(container, instanceId) {
    currentInstanceId = instanceId;
    firewallContainer = container;
    canManageGroups = checkPermission('openvpn.groups');
    container.innerHTML = loadingSpinner();

    try {
        // Load instance, groups, and clients
        [instance, groups, clients] = await Promise.all([
            apiGet(`${MODULE_API}/instances/${instanceId}`),
            apiGet(`${MODULE_API}/instances/${instanceId}/groups`),
            apiGet(`${MODULE_API}/instances/${instanceId}/clients`)
        ]);

        // Auto-select first group if available
        if (groups.length > 0 && !currentGroupId) {
            currentGroupId = groups[0].id;
        }

        render(container);
        setupGroupOrdering();

        // Load group details if a group is selected
        if (currentGroupId) {
            loadGroupDetails();
        }
    } catch (err) {
        container.innerHTML = `<div class="alert alert-danger">${escapeHtml(err.message)}</div>`;
    }
}

function render(container) {
    container.innerHTML = `
        <!-- Instance Default Policy -->
        <div class="card mb-3">
            <div class="card-body py-2 d-flex align-items-center gap-3">
                <strong>Default Policy</strong>
                ${canManageGroups ? `
                <div class="btn-group" role="group">
                    <input type="radio" class="btn-check" name="default-policy" id="policy-accept" value="ACCEPT" 
                           ${instance?.firewall_default_policy !== 'DROP' ? 'checked' : ''}>
                    <label class="btn btn-outline-success btn-sm" for="policy-accept">ACCEPT</label>
                    <input type="radio" class="btn-check" name="default-policy" id="policy-drop" value="DROP"
                           ${instance?.firewall_default_policy === 'DROP' ? 'checked' : ''}>
                    <label class="btn btn-outline-danger btn-sm" for="policy-drop">DROP</label>
                </div>` : `
                <span class="badge ${instance?.firewall_default_policy === 'DROP' ? 'bg-danger-lt' : 'bg-success-lt'} fs-6">
                    ${escapeHtml(instance?.firewall_default_policy || 'ACCEPT')}
                </span>`}
            </div>
        </div>
        
        <div class="row">
            <!-- Groups List -->
            <div class="col-md-4">
                <div class="card">
                    <div class="card-header d-flex justify-content-between align-items-center">
                        <div class="d-flex align-items-center gap-2">
                            <h4 class="card-title mb-0">${t('openvpn.groups')}</h4>
                            <i class="ti ti-info-circle text-muted" data-bs-toggle="tooltip"
                               title="${t('openvpn.groupTooltip')}"></i>
                        </div>
                        ${canManageGroups ? `
                        <button class="btn btn-sm btn-primary" id="btn-new-group">
                            <i class="ti ti-plus me-1"></i>${t('openvpn.newGroup')}
                        </button>` : ''}
                    </div>
                    <div class="list-group list-group-flush" id="groups-list">
                        ${renderGroupsList()}
                    </div>
                </div>
            </div>
            
            <!-- Group Details -->
            <div class="col-md-8">
                <div id="group-details">
                    ${currentGroupId ? renderGroupDetails() : renderNoGroupSelected()}
                </div>
            </div>
        </div>
        
        <!-- Create Group Modal -->
        <div class="modal fade" id="modal-new-group" tabindex="-1">
            <div class="modal-dialog">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title">${t('openvpn.newGroupTitle')}</h5>
                        <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                    </div>
                    <div class="modal-body">
                        <div class="mb-3">
                            <label class="form-label required">${t('openvpn.groupName')}</label>
                            <input type="text" class="form-control" id="new-group-name" placeholder="${t('openvpn.groupNamePlaceholder')}">
                        </div>
                        <div class="mb-3">
                            <label class="form-label">${t('openvpn.groupDescription')}</label>
                            <input type="text" class="form-control" id="new-group-desc" placeholder="${t('openvpn.groupDescPlaceholder')}">
                        </div>
                    </div>
                    <div class="modal-footer">
                        <button class="btn btn-secondary" data-bs-dismiss="modal">${t('openvpn.cancel')}</button>
                        <button class="btn btn-primary" id="btn-create-group">${t('openvpn.create')}</button>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Add Member Modal -->
        <div class="modal fade" id="modal-add-member" tabindex="-1">
            <div class="modal-dialog">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title">${t('openvpn.addMemberTitle')}</h5>
                        <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                    </div>
                    <div class="modal-body">
                        <select class="form-select" id="member-client-select">
                            <option value="">${t('openvpn.selectClient')}</option>
                            ${clients.filter(c => !c.revoked).map(c => `<option value="${escapeHtml(c.id)}">${escapeHtml(c.name)} (${escapeHtml(c.allocated_ip)})</option>`).join('')}
                        </select>
                    </div>
                    <div class="modal-footer">
                        <button class="btn btn-secondary" data-bs-dismiss="modal">${t('openvpn.cancel')}</button>
                        <button class="btn btn-primary" id="btn-confirm-add-member">${t('openvpn.addMember')}</button>
                    </div>
                </div>
            </div>
        </div>
        
        <!-- Add Rule Modal -->
        <div class="modal fade" id="modal-add-rule" tabindex="-1">
            <div class="modal-dialog">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title">${t('openvpn.newRuleTitle')}</h5>
                        <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                    </div>
                    <div class="modal-body">
                        <div class="row mb-3">
                            <div class="col-6">
                                <label class="form-label">${t('openvpn.ruleAction')}</label>
                                <select class="form-select" id="rule-action">
                                    <option value="ACCEPT">ACCEPT</option>
                                    <option value="DROP">DROP</option>
                                </select>
                            </div>
                            <div class="col-6">
                                <label class="form-label">${t('openvpn.ruleProtocol')}</label>
                                <select class="form-select" id="rule-protocol">
                                    <option value="all">${t('openvpn.allProtocols')}</option>
                                    <option value="tcp">TCP</option>
                                    <option value="udp">UDP</option>
                                    <option value="icmp">ICMP</option>
                                </select>
                            </div>
                        </div>
                        <div class="row mb-3">
                            <div class="col-8">
                                <label class="form-label">${t('openvpn.destination')}</label>
                                <input type="text" class="form-control" id="rule-destination" placeholder="0.0.0.0/0">
                            </div>
                            <div class="col-4" id="port-field-container">
                                <label class="form-label">${t('openvpn.rulePort')}</label>
                                <input type="text" class="form-control" id="rule-port" placeholder="80">
                            </div>
                        </div>
                        <div class="mb-3">
                            <label class="form-label">${t('openvpn.ruleDescription')}</label>
                            <input type="text" class="form-control" id="rule-description" placeholder="${t('openvpn.groupDescPlaceholder')}">
                        </div>
                    </div>
                    <div class="modal-footer">
                        <button class="btn btn-secondary" data-bs-dismiss="modal">${t('openvpn.cancel')}</button>
                        <button class="btn btn-primary" id="btn-create-rule">${t('openvpn.create')}</button>
                    </div>
                </div>
            </div>
        </div>
    `;

    setupEventHandlers(container);
}

function renderGroupsList() {
    if (groups.length === 0) {
        return `<div class="list-group-item text-muted text-center py-3">${t('openvpn.noGroups')}</div>`;
    }

    return groups.map(g => `
        <div class="list-group-item list-group-item-action ${g.id === currentGroupId ? 'active' : ''} d-flex align-items-center p-0" data-group-id="${escapeHtml(g.id)}">
            ${canManageGroups ? `<div class="px-2 py-3 cursor-move group-drag-handle ${g.id === currentGroupId ? 'text-reset' : 'text-muted'}"><i class="ti ti-grip-vertical"></i></div>` : ''}
            <a href="#" class="flex-grow-1 p-3 text-decoration-none text-reset" ${actionAttrs('selectGroup', g.id)}>
                <div class="d-flex justify-content-between align-items-center">
                    <div>
                        <strong>${escapeHtml(g.name)}</strong>
                        <small class="d-block ${g.id === currentGroupId ? 'text-reset opacity-75' : 'text-muted'}">${g.description ? escapeHtml(g.description) : t('openvpn.noDescription')}</small>
                    </div>
                    <div class="d-flex gap-1">
                        <span class="badge ${g.id === currentGroupId ? 'bg-white text-primary' : 'bg-blue-lt text-blue'}">${escapeHtml(g.member_count)} <i class="ti ti-users"></i></span>
                        <span class="badge ${g.id === currentGroupId ? 'bg-white text-primary' : 'bg-green-lt text-green'}">${escapeHtml(g.rule_count)} <i class="ti ti-shield"></i></span>
                    </div>
                </div>
            </a>
        </div>
    `).join('');
}

function renderNoGroupSelected() {
    return `
        <div class="card">
            <div class="card-body text-center py-5 text-muted">
                <i class="ti ti-users-group" style="font-size: 3rem;"></i>
                <p class="mt-3 mb-0">${t('openvpn.selectGroup')}</p>
            </div>
        </div>
    `;
}

function renderGroupDetails() {
    const group = groups.find(g => g.id === currentGroupId);
    if (!group) return renderNoGroupSelected();

    return `
        <div class="card mb-3">
            <div class="card-header d-flex justify-content-between align-items-center">
                <div>
                    <h4 class="card-title mb-0">${escapeHtml(group.name)}</h4>
                    <small class="text-muted">${escapeHtml(group.description || '')}</small>
                </div>
                ${canManageGroups ? `
                <button class="btn btn-sm btn-outline-danger" id="btn-delete-group">
                    <i class="ti ti-trash"></i>
                </button>` : ''}
            </div>
        </div>
        
        <!-- Members -->
        <div class="card mb-3">
            <div class="card-header d-flex justify-content-between align-items-center">
                <h5 class="card-title mb-0"><i class="ti ti-users me-2"></i>${t('openvpn.members')}</h5>
                ${canManageGroups ? `
                <button class="btn btn-sm btn-primary" id="btn-show-add-member">
                    <i class="ti ti-user-plus me-1"></i>${t('openvpn.addMember')}
                </button>` : ''}
            </div>
            <div class="card-body" id="members-container">${loadingSpinner()}</div>
        </div>
        
        <!-- Rules -->
        <div class="card">
            <div class="card-header d-flex justify-content-between align-items-center">
                <h5 class="card-title mb-0"><i class="ti ti-shield me-2"></i>${t('openvpn.firewallRules')}</h5>
                ${canManageGroups ? `
                <button class="btn btn-sm btn-primary" id="btn-add-rule">
                    <i class="ti ti-plus me-1"></i>${t('openvpn.newRule')}
                </button>` : ''}
            </div>
            <div class="card-body" id="rules-container">${loadingSpinner()}</div>
        </div>
    `;
}

async function loadGroupDetails() {
    if (!currentGroupId) return;

    try {
        const [members, rules] = await Promise.all([
            apiGet(`${MODULE_API}/instances/${currentInstanceId}/groups/${currentGroupId}/members`),
            apiGet(`${MODULE_API}/instances/${currentInstanceId}/groups/${currentGroupId}/rules`)
        ]);

        renderMembers(members);
        renderRules(rules);
    } catch (err) {
        showToast(err.message, 'error');
    }
}

function renderMembers(members) {
    const container = document.getElementById('members-container');
    if (!container) return;

    if (members.length === 0) {
        container.innerHTML = `<p class="text-muted mb-0">${t('openvpn.noMembers')}</p>`;
        return;
    }

    container.innerHTML = `
        <div class="d-flex flex-wrap gap-2">
            ${members.map(m => `
                <span class="badge bg-primary-lt d-inline-flex align-items-center gap-2">
                    ${escapeHtml(m.client_name)} <small class="opacity-75">(${escapeHtml(m.client_ip)})</small>
                    ${m.managed ? `<i class="ti ti-users-group" title="${escapeHtml(t('openvpn.access.managedHint'))}"></i>` : ''}
                    ${canManageGroups && !m.managed ? `
                    <button class="btn btn-ghost-danger btn-sm p-0" ${actionAttrs('removeMember', m.client_id)}>
                        <i class="ti ti-x"></i>
                    </button>` : ''}
                </span>
            `).join('')}
        </div>
    `;
}

function renderRules(rules) {
    const container = document.getElementById('rules-container');
    if (!container) return;

    if (rules.length === 0) {
        container.innerHTML = `<p class="text-muted mb-0">${t('openvpn.noRules')}</p>`;
        return;
    }

    container.innerHTML = `
        <table class="table table-vcenter table-sm">
            <thead>
                <tr>
                    ${canManageGroups ? '<th style="width: 30px"></th>' : ''}
                    <th style="width: 40px">#</th>
                    <th>${t('openvpn.action')}</th>
                    <th>${t('openvpn.proto')}</th>
                    <th>${t('openvpn.destination')}</th>
                    <th>${t('openvpn.rulePort')}</th>
                    <th>${t('openvpn.notes')}</th>
                    ${canManageGroups ? '<th class="w-1"></th>' : ''}
                </tr>
            </thead>
            <tbody id="rules-tbody">
                ${rules.map((r, i) => `
                    <tr data-rule-id="${escapeHtml(r.id)}" data-order="${escapeHtml(r.order)}">
                        ${canManageGroups ? '<td class="cursor-move text-muted" style="cursor: grab;"><i class="ti ti-grip-vertical"></i></td>' : ''}
                        <td class="text-muted">${i + 1}</td>
                        <td><span class="badge ${r.action === 'ACCEPT' ? 'bg-success-lt' : 'bg-danger-lt'}">${escapeHtml(r.action)}</span></td>
                        <td><code>${escapeHtml(r.protocol)}</code></td>
                        <td><code>${escapeHtml(r.destination)}</code></td>
                        <td>${escapeHtml(r.port || '*')}</td>
                        <td class="text-muted">${escapeHtml(r.description || '')}</td>
                        ${canManageGroups ? `
                        <td>
                            <div class="btn-group btn-group-sm">
                                <button class="btn btn-ghost-primary" ${actionAttrs('editRule', r.id)}>
                                    <i class="ti ti-pencil"></i>
                                </button>
                                <button class="btn btn-ghost-danger" ${actionAttrs('deleteRule', r.id)}>
                                    <i class="ti ti-trash"></i>
                                </button>
                            </div>
                        </td>` : ''}
                    </tr>
                `).join('')}
            </tbody>
        </table>
    `;

    // Initialize drag-drop sorting
    initRuleSorting();
}

function setupEventHandlers(container) {
    // New group button
    document.getElementById('btn-new-group')?.addEventListener('click', () => {
        new bootstrap.Modal(document.getElementById('modal-new-group')).show();
    });

    // Create group
    document.getElementById('btn-create-group')?.addEventListener('click', async () => {
        const name = document.getElementById('new-group-name').value.trim();
        const description = document.getElementById('new-group-desc').value.trim();

        if (!name) {
            showToast(t('openvpn.insertName'), 'error');
            return;
        }

        try {
            await apiPost(`${MODULE_API}/instances/${currentInstanceId}/groups`, { name, description });
            showToast(t('openvpn.groupCreated'), 'success');
            bootstrap.Modal.getInstance(document.getElementById('modal-new-group'))?.hide();

            groups = await apiGet(`${MODULE_API}/instances/${currentInstanceId}/groups`);
            render(container);
            setupGroupOrdering();
            if (currentGroupId) loadGroupDetails();
        } catch (err) {
            showToast(err.message, 'error');
        }
    });

    // Delete group
    document.getElementById('btn-delete-group')?.addEventListener('click', async () => {
        if (await confirmDialog(t('openvpn.confirmDeleteGroup'), t('openvpn.confirmDeleteGroupMsg'))) {
            try {
                await apiDelete(`${MODULE_API}/instances/${currentInstanceId}/groups/${currentGroupId}`);
                showToast(t('openvpn.groupDeleted'), 'success');
                currentGroupId = null;
                groups = await apiGet(`${MODULE_API}/instances/${currentInstanceId}/groups`);
                render(container);
                setupGroupOrdering();
            } catch (err) {
                showToast(err.message, 'error');
            }
        }
    });

    // Show add member modal
    document.getElementById('btn-show-add-member')?.addEventListener('click', () => {
        new bootstrap.Modal(document.getElementById('modal-add-member')).show();
    });

    // Confirm add member (in modal)
    document.getElementById('btn-confirm-add-member')?.addEventListener('click', async () => {
        const clientId = document.getElementById('member-client-select').value;
        if (!clientId) {
            showToast(t('openvpn.selectClientFirst'), 'error');
            return;
        }

        try {
            await apiPost(`${MODULE_API}/instances/${currentInstanceId}/groups/${currentGroupId}/members?client_id=${clientId}`);
            showToast(t('openvpn.memberAdded'), 'success');
            bootstrap.Modal.getInstance(document.getElementById('modal-add-member'))?.hide();
            loadGroupDetails();
        } catch (err) {
            showToast(err.message, 'error');
        }
    });

    // Add rule button
    document.getElementById('btn-add-rule')?.addEventListener('click', () => {
        // Reset port field visibility
        document.getElementById('port-field-container').style.display = 'block';
        document.getElementById('rule-protocol').value = 'all';
        document.getElementById('port-field-container').style.display = 'none';
        new bootstrap.Modal(document.getElementById('modal-add-rule')).show();
    });

    // Protocol change - toggle port field visibility
    document.getElementById('rule-protocol')?.addEventListener('change', (e) => {
        const portContainer = document.getElementById('port-field-container');
        if (e.target.value === 'all' || e.target.value === 'icmp') {
            portContainer.style.display = 'none';
            document.getElementById('rule-port').value = '';
        } else {
            portContainer.style.display = 'block';
        }
    });

    // Create/Edit rule
    document.getElementById('btn-create-rule')?.addEventListener('click', async () => {
        const modal = document.getElementById('modal-add-rule');
        const editRuleId = modal?.dataset.editRuleId;
        const protocol = document.getElementById('rule-protocol').value;
        const destRaw = document.getElementById('rule-destination').value.trim();
        if (destRaw && !isValidCIDR(destRaw)) {
            showToast(t('openvpn.invalidDestination'), 'error');
            return;
        }
        const data = {
            action: document.getElementById('rule-action').value,
            protocol: protocol,
            destination: destRaw || '0.0.0.0/0',
            port: (protocol === 'tcp' || protocol === 'udp') ? (document.getElementById('rule-port').value.trim() || null) : null,
            description: document.getElementById('rule-description').value.trim()
        };

        try {
            if (editRuleId) {
                // Edit existing rule
                await apiPatch(`${MODULE_API}/instances/${currentInstanceId}/groups/${currentGroupId}/rules/${editRuleId}`, data);
                showToast(t('openvpn.ruleUpdated'), 'success');
            } else {
                // Create new rule
                await apiPost(`${MODULE_API}/instances/${currentInstanceId}/groups/${currentGroupId}/rules`, data);
                showToast(t('openvpn.ruleCreated'), 'success');
            }
            bootstrap.Modal.getInstance(modal)?.hide();
            loadGroupDetails();
            refreshGroupsList();
        } catch (err) {
            showToast(err.message, 'error');
        }
    });

    // Reset modal when closed
    document.getElementById('modal-add-rule')?.addEventListener('hidden.bs.modal', () => {
        const modal = document.getElementById('modal-add-rule');
        delete modal.dataset.editRuleId;
        modal.querySelector('.modal-title').textContent = t('openvpn.newRuleTitle');
        document.getElementById('btn-create-rule').textContent = t('openvpn.create');
        // Reset form
        document.getElementById('rule-action').value = 'DROP';
        document.getElementById('rule-protocol').value = 'all';
        document.getElementById('rule-destination').value = '';
        document.getElementById('rule-port').value = '';
        document.getElementById('rule-description').value = '';
        document.getElementById('port-field-container').style.display = 'none';
    });
}

// Global functions for inline handlers
window.removeMember = async (clientId) => {
    if (await confirmDialog(t('openvpn.confirmRemoveMember'), t('openvpn.confirmRemoveMemberMsg'), t('openvpn.confirmRemoveMemberBtn'))) {
        try {
            await apiDelete(`${MODULE_API}/instances/${currentInstanceId}/groups/${currentGroupId}/members/${clientId}`);
            showToast(t('openvpn.memberRemoved'), 'success');
            loadGroupDetails();
            refreshGroupsList();
        } catch (err) {
            showToast(err.message, 'error');
        }
    }
};

window.deleteRule = async (ruleId) => {
    if (await confirmDialog(t('openvpn.confirmDeleteRule'), t('openvpn.confirmDeleteRuleMsg'))) {
        try {
            await apiDelete(`${MODULE_API}/instances/${currentInstanceId}/groups/${currentGroupId}/rules/${ruleId}`);
            showToast(t('openvpn.ruleDeleted'), 'success');
            loadGroupDetails();
            refreshGroupsList();
        } catch (err) {
            showToast(err.message, 'error');
        }
    }
};

window.editRule = async (ruleId) => {
    // Find rule data
    const rulesData = await apiGet(`${MODULE_API}/instances/${currentInstanceId}/groups/${currentGroupId}/rules`);
    const rule = rulesData.find(r => r.id === ruleId);
    if (!rule) return;

    // Populate modal fields
    document.getElementById('rule-action').value = rule.action;
    document.getElementById('rule-protocol').value = rule.protocol;
    document.getElementById('rule-destination').value = rule.destination || '';
    document.getElementById('rule-port').value = rule.port || '';
    document.getElementById('rule-description').value = rule.description || '';

    // Show/hide port field based on protocol
    const portContainer = document.getElementById('port-field-container');
    if (portContainer) {
        portContainer.style.display = (rule.protocol === 'tcp' || rule.protocol === 'udp') ? '' : 'none';
    }

    // Mark as editing
    const modal = document.getElementById('modal-add-rule');
    modal.dataset.editRuleId = ruleId;
    modal.querySelector('.modal-title').textContent = t('openvpn.editRuleTitle');
    document.getElementById('btn-create-rule').textContent = t('openvpn.save');

    new bootstrap.Modal(modal).show();
};

window.selectGroup = (groupId) => {
    currentGroupId = groupId;
    if (firewallContainer) {
        render(firewallContainer);
        setupGroupOrdering();
    }
    loadGroupDetails();
};

function setupGroupOrdering() {
    const listEl = document.getElementById('groups-list');
    if (!listEl || typeof Sortable === 'undefined' || !canManageGroups) return;

    new Sortable(listEl, {
        animation: 150,
        handle: '.group-drag-handle',
        onEnd: async function (evt) {
            // Collect new order
            const items = listEl.querySelectorAll('[data-group-id]');
            const orders = [];
            items.forEach((item, index) => {
                orders.push({
                    group_id: item.dataset.groupId,
                    order: index
                });
            });

            // Save to API
            try {
                await apiPut(`${MODULE_API}/instances/${currentInstanceId}/groups/order`, orders);
                showToast(t('openvpn.groupOrderUpdated'), 'success');
                // Update local groups array order
                const newGroups = [];
                items.forEach(item => {
                    const group = groups.find(g => g.id === item.dataset.groupId);
                    if (group) newGroups.push(group);
                });
                groups = newGroups;
            } catch (err) {
                showToast(err.message, 'error');
                refreshGroupsList(); // Reset UI on error
            }
        }
    });
}

// Refresh groups list (updates member/rule counts)
async function refreshGroupsList() {
    try {
        groups = await apiGet(`${MODULE_API}/instances/${currentInstanceId}/groups`);
        const listEl = document.getElementById('groups-list');
        if (listEl) {
            listEl.innerHTML = renderGroupsList();
            setupGroupOrdering();
        }
    } catch (err) {
        console.error('Failed to refresh groups list:', err);
    }
}

// Initialize drag-drop sorting for rules
function initRuleSorting() {
    const tbody = document.getElementById('rules-tbody');
    if (!tbody || typeof Sortable === 'undefined') return;

    new Sortable(tbody, {
        animation: 150,
        handle: 'td.cursor-move',
        ghostClass: 'table-active',
        onEnd: async function (evt) {
            // Collect new order
            const rows = tbody.querySelectorAll('tr[data-rule-id]');
            const orders = [];
            rows.forEach((row, index) => {
                orders.push({
                    id: row.dataset.ruleId,
                    order: index
                });
            });

            // Update order numbers in UI
            rows.forEach((row, index) => {
                row.querySelector('td:nth-child(2)').textContent = index + 1;
            });

            // Save to API
            try {
                await apiPut(`${MODULE_API}/instances/${currentInstanceId}/groups/${currentGroupId}/rules/order`, orders);
                showToast(t('openvpn.orderUpdated'), 'success');
            } catch (err) {
                showToast(err.message, 'error');
                loadGroupDetails(); // Reload on error
            }
        }
    });
}

// Handle policy change
document.addEventListener('change', async (e) => {
    if (e.target.name === 'default-policy') {
        const newPolicy = e.target.value;
        try {
            await apiPatch(`${MODULE_API}/instances/${currentInstanceId}/firewall-policy`, { policy: newPolicy });
            instance.firewall_default_policy = newPolicy;
            showToast(t('openvpn.policyUpdated').replace('{policy}', newPolicy), 'success');
        } catch (err) {
            showToast(err.message, 'error');
        }
    }
});

// Add CSS for cursor
const style = document.createElement('style');
style.textContent = '.cursor-move { cursor: move; }';
document.head.appendChild(style);

// Handlers called from markup (data-action); resolved on window at call time.
registerActions({
    deleteRule: (...a) => window.deleteRule(...a),
    editRule: (...a) => window.editRule(...a),
    removeMember: (...a) => window.removeMember(...a),
    selectGroup: (...a) => window.selectGroup(...a),
});
