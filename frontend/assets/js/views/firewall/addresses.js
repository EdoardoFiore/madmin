/**
 * MADMIN - Address Objects & Groups View
 *
 * FortiGate-style dedicated page for managing reusable address objects and groups.
 * Three tabs: Addresses (single objects), Groups and IP pools (natpools.js).
 */

import { apiGet, apiPost, apiPatch, apiDelete } from '../../api.js';
import { showToast, confirmDialog, emptyState, escapeHtml, escapeAttr } from '../../utils.js';
import { setPageActions, checkPermission } from '../../app.js';
import { t } from '../../i18n.js';
import { combobox } from '../../combobox.js';
import { openObjectCreate } from './object-create.js';

let addressObjects = [];
let addressGroups = [];
let geoCountries = null;
let editingObject = null;
let editingGroup = null;
let groupPickerGetSelected = null;

const TYPE_COLOR = {
    cidr:  'bg-blue-lt',
    range: 'bg-cyan-lt',
    fqdn:  'bg-orange-lt',
    geo:   'bg-green-lt',
};

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

export async function render(container) {
    const canManage = checkPermission('firewall.manage');

    if (canManage) {
        setPageActions(`
            <div class="btn-list">
                <button class="btn btn-primary" id="btn-new-addr">
                    <i class="ti ti-plus me-2"></i>${t('firewall.addr.newObject')}
                </button>
            </div>
        `);
    }

    container.innerHTML = `
        <div class="card">
            <div class="card-header">
                <ul class="nav nav-tabs card-header-tabs" id="addr-page-tabs" role="tablist">
                    <li class="nav-item" role="presentation">
                        <button class="nav-link active" data-bs-toggle="tab"
                                data-bs-target="#addr-page-objects" type="button" role="tab">
                            <i class="ti ti-box me-1"></i>${t('firewall.addr.tabObjects')}
                        </button>
                    </li>
                    <li class="nav-item" role="presentation">
                        <button class="nav-link" data-bs-toggle="tab"
                                data-bs-target="#addr-page-groups" type="button" role="tab">
                            <i class="ti ti-stack-2 me-1"></i>${t('firewall.addr.tabGroups')}
                        </button>
                    </li>
                    <li class="nav-item" role="presentation">
                        <button class="nav-link" data-bs-toggle="tab"
                                data-bs-target="#addr-page-pools" type="button" role="tab">
                            <i class="ti ti-world-share me-1"></i>${t('firewall.pools.tab')}
                        </button>
                    </li>
                </ul>
            </div>
            <div class="card-body p-0">
                <div class="tab-content">
                    <div class="tab-pane active show p-3" id="addr-page-objects">
                        <div id="objects-table-wrap"></div>
                    </div>
                    <div class="tab-pane p-3" id="addr-page-groups">
                        <div class="d-flex justify-content-end mb-3">
                            ${canManage ? `
                            <button class="btn btn-primary btn-sm" id="btn-new-group">
                                <i class="ti ti-plus me-1"></i>${t('firewall.addr.newGroup')}
                            </button>` : ''}
                        </div>
                        <div id="groups-table-wrap"></div>
                    </div>
                    <div class="tab-pane p-3" id="addr-page-pools"></div>
                </div>
            </div>
        </div>

        <!-- Address Object Modal -->
        <div class="modal modal-blur fade" id="ao-modal" tabindex="-1">
            <div class="modal-dialog">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title" id="ao-modal-title">${t('firewall.addr.newObject')}</h5>
                        <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                    </div>
                    <form id="ao-form">
                        <div class="modal-body">
                            <div class="mb-3">
                                <label class="form-label required">${t('firewall.addr.labelName')}</label>
                                <input type="text" class="form-control" id="ao-name" required>
                            </div>
                            <div class="mb-3">
                                <label class="form-label required">${t('firewall.addr.labelType')}</label>
                                <select class="form-select" id="ao-type" required>
                                    <option value="cidr">${t('firewall.addr.typeCidr')}</option>
                                    <option value="range">${t('firewall.addr.typeRange')}</option>
                                    <option value="fqdn">${t('firewall.addr.typeFqdn')}</option>
                                    <option value="geo">${t('firewall.addr.typeGeo')}</option>
                                </select>
                            </div>
                            <div class="mb-3" id="ao-value-group">
                                <label class="form-label required">${t('firewall.addr.labelValue')}</label>
                                <input type="text" class="form-control" id="ao-value"
                                       placeholder="es. 192.168.1.0/24">
                                <select class="form-select" id="ao-value-geo" style="display:none;"></select>
                                <small class="form-hint" id="ao-value-hint">
                                    ${t('firewall.addr.hintCidr')}
                                </small>
                            </div>
                            <div class="mb-3">
                                <label class="form-label">${t('common.description')}</label>
                                <input type="text" class="form-control" id="ao-description">
                            </div>
                        </div>
                        <div class="modal-footer">
                            <button type="button" class="btn btn-link"
                                    data-bs-dismiss="modal">${t('common.cancel')}</button>
                            <button type="submit" class="btn btn-primary">${t('common.save')}</button>
                        </div>
                    </form>
                </div>
            </div>
        </div>

        <!-- Address Group Modal -->
        <div class="modal modal-blur fade" id="ag-modal" tabindex="-1">
            <div class="modal-dialog modal-lg">
                <div class="modal-content">
                    <div class="modal-header">
                        <h5 class="modal-title" id="ag-modal-title">${t('firewall.addr.newGroup')}</h5>
                        <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                    </div>
                    <form id="ag-form">
                        <div class="modal-body">
                            <div class="mb-3">
                                <label class="form-label required">${t('firewall.addr.labelName')}</label>
                                <input type="text" class="form-control" id="ag-name" required>
                            </div>
                            <div class="mb-3">
                                <label class="form-label">${t('common.description')}</label>
                                <input type="text" class="form-control" id="ag-description">
                            </div>
                            <div class="mb-3">
                                <label class="form-label">${t('firewall.addr.labelMembers')}</label>
                                <div id="ag-picker"></div>
                            </div>
                        </div>
                        <div class="modal-footer">
                            <button type="button" class="btn btn-link"
                                    data-bs-dismiss="modal">${t('common.cancel')}</button>
                            <button type="submit" class="btn btn-primary">${t('common.save')}</button>
                        </div>
                    </form>
                </div>
            </div>
        </div>
    `;

    setupListeners();
    await loadAll();
    renderObjects();
    renderGroups();
    await (await import('./natpools.js')).mountPools(document.getElementById('addr-page-pools'));
}

// ---------------------------------------------------------------------------
// Data loading
// ---------------------------------------------------------------------------

async function loadAll() {
    try {
        const [objs, grps] = await Promise.all([
            apiGet('/firewall/addresses'),
            apiGet('/firewall/address-groups'),
        ]);
        addressObjects = objs || [];
        addressGroups  = grps || [];
    } catch {
        addressObjects = [];
        addressGroups  = [];
    }
}

async function loadGeoCountries() {
    if (geoCountries) return;
    try {
        geoCountries = await apiGet('/firewall/geo/countries');
    } catch {
        geoCountries = [];
    }
}

// ---------------------------------------------------------------------------
// Render tables
// ---------------------------------------------------------------------------

function typeLabel(type) {
    const keys = { cidr: 'typeCidr', range: 'typeRange', fqdn: 'typeFqdn', geo: 'typeGeo' };
    return t(`firewall.addr.${keys[type] || 'typeCidr'}`);
}

function renderObjects() {
    const wrap = document.getElementById('objects-table-wrap');
    if (!wrap) return;
    const canManage = checkPermission('firewall.manage');

    if (!addressObjects.length) {
        wrap.innerHTML = emptyState('ti-box',
            t('firewall.addr.emptyObjects'),
            t('firewall.addr.emptyObjectsHint'));
        return;
    }

    wrap.innerHTML = `
        <table class="table table-vcenter table-hover card-table">
            <thead>
                <tr>
                    <th>${t('firewall.addr.colName')}</th>
                    <th>${t('firewall.addr.colType')}</th>
                    <th>${t('firewall.addr.colValue')}</th>
                    <th>${t('firewall.addr.colResolved')}</th>
                    <th></th>
                </tr>
            </thead>
            <tbody>
                ${addressObjects.map(o => objectRow(o, canManage)).join('')}
            </tbody>
        </table>
    `;

    wrap.querySelectorAll('[data-bs-toggle="popover"]').forEach(el => {
        bootstrap.Popover.getOrCreateInstance(el, {
            trigger: 'hover focus',
            html: true,
            placement: 'left',
            container: 'body',
        });
    });

    wrap.querySelectorAll('.ao-edit').forEach(btn =>
        btn.addEventListener('click', () => {
            const obj = addressObjects.find(x => x.id === btn.dataset.id);
            if (obj) openObjectModal(obj);
        })
    );
    wrap.querySelectorAll('.ao-refresh').forEach(btn =>
        btn.addEventListener('click', () => refreshObject(btn.dataset.id, btn))
    );
    wrap.querySelectorAll('.ao-del').forEach(btn =>
        btn.addEventListener('click', () => deleteObject(btn.dataset.id))
    );
}

function objectRow(o, canManage) {
    const color = TYPE_COLOR[o.type] || 'bg-secondary-lt';

    const isDynamic = o.type === 'fqdn' || o.type === 'geo';
    let resolvedCell = '<span class="text-muted small">—</span>';
    if (isDynamic && o.resolved_ips && o.resolved_ips.length) {
        const when = o.resolved_at
            ? `<small class="text-muted">${t('firewall.addr.resolvedAt')}: ${relativeTime(o.resolved_at)}</small>`
            : '';
        const ipList = o.resolved_ips.slice(0, 8).map(ip => `<code>${escapeHtml(ip)}</code>`).join('<br>');
        const more = o.resolved_ips.length > 8
            ? `<br><small class="text-muted">${t('firewall.addr.andMore', { n: o.resolved_ips.length - 8 })}</small>`
            : '';
        const popContent = `${ipList}${more}<br>${when}`;
        resolvedCell = `
            <span class="badge bg-secondary-lt" style="cursor:help"
                  data-bs-toggle="popover"
                  data-bs-title="${escapeHtml(t('firewall.addr.resolvedIps'))}"
                  data-bs-content="${escapeAttr(popContent)}">
                ${o.resolved_ips.length} IP
            </span>`;
    } else if (o.type === 'fqdn') {
        // Real warning: an FQDN with no resolved A records (DNS failure).
        resolvedCell = `<span class="badge bg-warning-lt">
                <i class="ti ti-alert-triangle me-1"></i>${t('firewall.addr.notResolved')}
            </span>`;
    } else if (o.type === 'geo') {
        // geo CIDR list lives in the geoip disk cache (not the DB), so an empty
        // resolved_ips is NOT a failure — show a neutral "from cache" status.
        resolvedCell = o.resolved_at
            ? `<span class="badge bg-green-lt"><i class="ti ti-check me-1"></i>${relativeTime(o.resolved_at)}</span>`
            : `<span class="badge bg-secondary-lt">${t('firewall.addr.geoCached')}</span>`;
    }

    const actions = canManage ? `
        <div class="btn-group btn-group-sm">
            ${isDynamic ? `
            <button class="btn btn-ghost-secondary ao-refresh" data-id="${escapeHtml(o.id)}"
                    title="${t('firewall.addr.refresh')}">
                <i class="ti ti-refresh"></i>
            </button>` : ''}
            <button class="btn btn-ghost-primary ao-edit" data-id="${escapeHtml(o.id)}"
                    title="${t('common.edit')}">
                <i class="ti ti-edit"></i>
            </button>
            <button class="btn btn-ghost-danger ao-del" data-id="${escapeHtml(o.id)}"
                    title="${t('common.delete')}">
                <i class="ti ti-trash"></i>
            </button>
        </div>` : '';

    return `
        <tr>
            <td>
                <strong>${escapeHtml(o.name)}</strong>
                ${o.description ? `<br><small class="text-muted">${escapeHtml(o.description)}</small>` : ''}
            </td>
            <td><span class="badge ${color}">${typeLabel(o.type)}</span></td>
            <td><code>${escapeHtml(o.value)}</code></td>
            <td>${resolvedCell}</td>
            <td class="text-end">${actions}</td>
        </tr>
    `;
}

function renderGroups() {
    const wrap = document.getElementById('groups-table-wrap');
    if (!wrap) return;
    const canManage = checkPermission('firewall.manage');

    if (!addressGroups.length) {
        wrap.innerHTML = emptyState('ti-stack-2',
            t('firewall.addr.emptyGroups'),
            t('firewall.addr.emptyGroupsHint'));
        return;
    }

    wrap.innerHTML = `
        <table class="table table-vcenter table-hover card-table">
            <thead>
                <tr>
                    <th>${t('firewall.addr.colName')}</th>
                    <th>${t('common.description')}</th>
                    <th>${t('firewall.addr.colMembers')}</th>
                    <th></th>
                </tr>
            </thead>
            <tbody>
                ${addressGroups.map(g => groupRow(g, canManage)).join('')}
            </tbody>
        </table>
    `;

    wrap.querySelectorAll('.grp-member-chip[data-bs-toggle="popover"]').forEach(el =>
        bootstrap.Popover.getOrCreateInstance(el, {
            html: true, trigger: 'hover focus', placement: 'top', container: 'body',
            delay: { show: 500, hide: 100 },
        })
    );

    wrap.querySelectorAll('.ag-edit').forEach(btn =>
        btn.addEventListener('click', () => {
            const grp = addressGroups.find(x => x.id === btn.dataset.id);
            if (grp) openGroupModal(grp);
        })
    );
    wrap.querySelectorAll('.ag-del').forEach(btn =>
        btn.addEventListener('click', () => deleteGroup(btn.dataset.id))
    );
}

function _memberChipPopover(m) {
    const obj = m.object_id ? addressObjects.find(o => o.id === m.object_id) : null;
    const labels = { cidr: 'CIDR', range: 'Range', fqdn: 'FQDN', geo: 'Geo' };
    let body = `<b>${escapeHtml(m.name)}</b>`;
    if (m.type) body += ` <span class="badge bg-secondary-lt">${escapeHtml(labels[m.type] || m.type)}</span>`;
    if (obj?.value) body += `<br><code>${escapeHtml(obj.value)}</code>`;
    if (obj?.resolved_ips && obj.resolved_ips.length) {
        const ips = obj.resolved_ips.slice(0, 4).map(ip => escapeHtml(ip)).join(', ');
        const more = obj.resolved_ips.length > 4 ? ` <small>+${obj.resolved_ips.length - 4}</small>` : '';
        body += `<br><small class="text-muted">→ ${ips}${more}</small>`;
    }
    return body;
}

function groupRow(g, canManage) {
    const members = (g.members || [])
        .map(m => `<span class="badge bg-azure-lt me-1 grp-member-chip" style="cursor:help"
                        data-bs-toggle="popover" data-bs-html="true"
                        data-bs-trigger="hover focus" data-bs-placement="top"
                        data-bs-content="${escapeAttr(_memberChipPopover(m))}">
                       ${escapeHtml(m.name)}
                   </span>`)
        .join(' ') || '<span class="text-muted">—</span>';
    const actions = canManage ? `
        <div class="btn-group btn-group-sm">
            <button class="btn btn-ghost-primary ag-edit" data-id="${escapeHtml(g.id)}"
                    title="${t('common.edit')}">
                <i class="ti ti-edit"></i>
            </button>
            <button class="btn btn-ghost-danger ag-del" data-id="${escapeHtml(g.id)}"
                    title="${t('common.delete')}">
                <i class="ti ti-trash"></i>
            </button>
        </div>` : '';

    return `
        <tr>
            <td><strong>${escapeHtml(g.name)}</strong></td>
            <td><span class="text-muted">${g.description ? escapeHtml(g.description) : '—'}</span></td>
            <td>${members}</td>
            <td class="text-end">${actions}</td>
        </tr>
    `;
}

// ---------------------------------------------------------------------------
// Object modal
// ---------------------------------------------------------------------------

async function openObjectModal(obj = null) {
    editingObject = obj;
    document.getElementById('ao-modal-title').textContent =
        obj ? t('firewall.addr.editObject') : t('firewall.addr.newObject');
    document.getElementById('ao-name').value = obj?.name || '';
    document.getElementById('ao-description').value = obj?.description || '';

    const type = obj?.type || 'cidr';
    document.getElementById('ao-type').value = type;
    applyTypeUI(type);

    if (type === 'geo') {
        await loadGeoCountries();
        populateGeoSelect();
        document.getElementById('ao-value-geo').value = obj?.value || '';
    } else {
        document.getElementById('ao-value').value = obj?.value || '';
    }

    new bootstrap.Modal(document.getElementById('ao-modal')).show();
}

function applyTypeUI(type) {
    const input = document.getElementById('ao-value');
    const geo   = document.getElementById('ao-value-geo');
    const hint  = document.getElementById('ao-value-hint');
    const isGeo = type === 'geo';
    if (input) input.style.display = isGeo ? 'none' : '';
    if (geo)   geo.style.display   = isGeo ? ''     : 'none';
    const hintKeys = { cidr: 'hintCidr', range: 'hintRange', fqdn: 'hintFqdn', geo: 'hintGeo' };
    if (hint)  hint.textContent = t(`firewall.addr.${hintKeys[type] || 'hintCidr'}`);
    const placeholders = {
        range: 'es. 10.0.0.10-10.0.0.50',
        fqdn:  'es. example.com',
        cidr:  'es. 192.168.1.0/24',
        geo:   '',
    };
    if (input) input.placeholder = placeholders[type] || '';
}

function populateGeoSelect() {
    const sel = document.getElementById('ao-value-geo');
    if (!sel || !geoCountries) return;
    sel.innerHTML = geoCountries
        .map(c => `<option value="${escapeHtml(c.code)}">${escapeHtml(c.name)} (${escapeHtml((c.code || "").toUpperCase())})</option>`)
        .join('');
}

async function handleObjectSubmit(e) {
    e.preventDefault();
    const type = document.getElementById('ao-type').value;
    const value = type === 'geo'
        ? document.getElementById('ao-value-geo').value
        : document.getElementById('ao-value').value.trim();
    const payload = {
        name:        document.getElementById('ao-name').value.trim(),
        type,
        value,
        description: document.getElementById('ao-description').value.trim() || null,
    };
    try {
        if (editingObject) {
            await apiPatch(`/firewall/addresses/${editingObject.id}`, payload);
            showToast(t('firewall.addr.objectUpdated'), 'success');
        } else {
            await apiPost('/firewall/addresses', payload);
            showToast(t('firewall.addr.objectCreated'), 'success');
        }
        bootstrap.Modal.getInstance(document.getElementById('ao-modal')).hide();
        await loadAll();
        renderObjects();
        renderGroups();
    } catch (err) {
        showToast(t('common.errorPrefix') + err.message, 'error');
    }
}

async function refreshObject(id, btn = null) {
    const icon = btn?.querySelector('i');
    if (btn) btn.disabled = true;
    if (icon) icon.classList.add('spin');
    try {
        await apiPost(`/firewall/addresses/${id}/refresh`, {});
        showToast(t('firewall.addr.refreshDone'), 'success');
        await loadAll();
        renderObjects();   // re-render rebuilds the row; spinner cleared with it
        renderGroups();
    } catch (err) {
        showToast(t('common.errorPrefix') + err.message, 'error');
        if (btn) btn.disabled = false;
        if (icon) icon.classList.remove('spin');
    }
}

async function deleteObject(id) {
    const obj = addressObjects.find(x => x.id === id);
    const ok = await confirmDialog(
        t('firewall.addr.deleteObjectTitle'),
        t('firewall.addr.deleteObjectConfirm', { name: obj?.name || '' }),
        t('common.delete'), 'btn-danger');
    if (!ok) return;
    try {
        await apiDelete(`/firewall/addresses/${id}`);
        showToast(t('firewall.addr.objectDeleted'), 'success');
        await loadAll();
        renderObjects();
        renderGroups();
    } catch (err) {
        showToast(t('common.errorPrefix') + err.message, 'error');
    }
}

// ---------------------------------------------------------------------------
// Group modal
// ---------------------------------------------------------------------------

function openGroupModal(group = null) {
    editingGroup = group;
    document.getElementById('ag-modal-title').textContent =
        group ? t('firewall.addr.editGroup') : t('firewall.addr.newGroup');
    document.getElementById('ag-name').value = group?.name || '';
    document.getElementById('ag-description').value = group?.description || '';

    const items = addressObjects.map(o => objectPickerItem(o));
    const selected = new Set(
        (group?.members || []).filter(m => m.object_id).map(m => m.object_id)
    );

    groupPickerGetSelected = buildAddressPicker(
        document.getElementById('ag-picker'), items, selected, null, {
            create: {
                toItem: (obj) => objectPickerItem(obj),
                onCreated: (obj) => { addressObjects.push(obj); renderObjects(); },
            },
        },
    );

    new bootstrap.Modal(document.getElementById('ag-modal')).show();
}

async function handleGroupSubmit(e) {
    e.preventDefault();
    const members = (groupPickerGetSelected?.() || []).map(id => ({ object_id: id }));
    const payload = {
        name:        document.getElementById('ag-name').value.trim(),
        description: document.getElementById('ag-description').value.trim() || null,
        members,
    };
    try {
        if (editingGroup) {
            await apiPatch(`/firewall/address-groups/${editingGroup.id}`, payload);
            showToast(t('firewall.addr.groupUpdated'), 'success');
        } else {
            await apiPost('/firewall/address-groups', payload);
            showToast(t('firewall.addr.groupCreated'), 'success');
        }
        bootstrap.Modal.getInstance(document.getElementById('ag-modal')).hide();
        await loadAll();
        renderObjects();
        renderGroups();
    } catch (err) {
        showToast(t('common.errorPrefix') + err.message, 'error');
    }
}

async function deleteGroup(id) {
    const grp = addressGroups.find(x => x.id === id);
    const ok = await confirmDialog(
        t('firewall.addr.deleteGroupTitle'),
        t('firewall.addr.deleteGroupConfirm', { name: grp?.name || '' }),
        t('common.delete'), 'btn-danger');
    if (!ok) return;
    try {
        await apiDelete(`/firewall/address-groups/${id}`);
        showToast(t('firewall.addr.groupDeleted'), 'success');
        await loadAll();
        renderGroups();
    } catch (err) {
        showToast(t('common.errorPrefix') + err.message, 'error');
    }
}

// ---------------------------------------------------------------------------
// Address picker component (Tabler Combobox, multiple)
// items: [{id, label, subtitle, icon, kind, value?, members?}]
// onChange: optional callback fired on every selection change
// ---------------------------------------------------------------------------

const _PICKER_ICONS = { cidr: 'ti-network', range: 'ti-arrows-left-right', fqdn: 'ti-link', geo: 'ti-world' };

/** "a, b, c +N" */
function _shortList(values, max = 3) {
    const more = values.length > max ? ` +${values.length - max}` : '';
    return values.slice(0, max).join(', ') + more;
}

/** Text beside a picker entry: the address, what an FQDN resolves to, a group's members. */
function _pickerHint(item) {
    if (item.kind === 'group') {
        const names = (item.members || []).map(m => m.name).filter(Boolean);
        const count = t('firewall.addr.pickerMembers', { n: (item.members || []).length });
        return names.length ? `${count}: ${_shortList(names)}` : count;
    }
    if (item.icon === 'fqdn') {
        const ips = item.resolved_ips || [];
        return `${item.value} → ${ips.length ? _shortList(ips) : t('firewall.addr.unresolved')}`;
    }
    return item.value || item.subtitle || '';
}

function _pickerOption(item, selected) {
    const icon = item.kind === 'group'
        ? "<i class='ti ti-stack-2 text-azure'></i>"
        : `<i class='ti ${_PICKER_ICONS[item.icon] || 'ti-box'} text-secondary'></i>`;
    return `<option value="${escapeAttr(item.id)}" ${selected.has(item.id) ? 'selected' : ''}
                data-custom-properties="${escapeAttr(icon)}"
                data-hint="${escapeAttr(_pickerHint(item))}">${escapeHtml(item.label)}</option>`;
}

/** Picker entry of an address object; prefix '' (plain id) or 'obj:' (composite). */
export function objectPickerItem(o, prefix = '') {
    return {
        id: `${prefix}${o.id}`, label: o.name, subtitle: typeLabel(o.type), icon: o.type,
        kind: 'object', value: o.value, resolved_ips: o.resolved_ips,
    };
}

/** Picker entries (composite ids) of every object and group, for a rule direction. */
export function rulePickerItems(objects, groups) {
    return [
        ...objects.map(o => objectPickerItem(o, 'obj:')),
        ...groups.map(g => ({
            id: `grp:${g.id}`, label: g.name, subtitle: 'gruppo', icon: 'group', kind: 'group',
            members: (g.members || []).map(m => {
                const obj = m.object_id ? objects.find(o => o.id === m.object_id) : null;
                return { ...m, name: m.name || obj?.name, value: obj?.value, resolved_ips: obj?.resolved_ips };
            }),
        })),
    ];
}

/**
 * Multiple Tabler Combobox: search, tags, objects and groups in two sections.
 *
 * opts.placeholder: text of the empty field.
 * opts.create: { toItem(obj) → item, onCreated(obj, item), prefill() → value }
 *   adds a "+" button that opens the new-object modal on top of the editor and
 *   selects the object it creates.
 *
 * Returns a function giving the selected ids; get.add(item, selected) lists a
 * new entry (an object created from another picker).
 */
export function buildAddressPicker(container, items, selectedIds = new Set(), onChange = null, opts = {}) {
    const selected = new Set(selectedIds);
    const all = [...items];
    const html = () => {
        const objects = all.filter(i => i.kind !== 'group');
        const groups = all.filter(i => i.kind === 'group');
        const section = (label, list) => `<optgroup label="${escapeAttr(label)}">${list.map(i => _pickerOption(i, selected)).join('')}</optgroup>`;
        return groups.length
            ? (objects.length ? section(t('firewall.addr.tabObjects'), objects) : '') + section(t('firewall.addr.tabGroups'), groups)
            : objects.map(i => _pickerOption(i, selected)).join('');
    };

    const placeholder = opts.placeholder || t('firewall.addr.pickerPlaceholder');
    const selectHtml = `<select class="form-select" multiple data-bs-tags-overflow="wrap"
                data-placeholder="${escapeAttr(placeholder)}">${html()}</select>`;
    container.innerHTML = opts.create
        ? `<div class="d-flex gap-2 align-items-start">
               <div class="flex-grow-1" style="min-width:0">${selectHtml}</div>
               <button type="button" class="btn btn-icon btn-outline-primary flex-shrink-0 addr-picker-new"
                       title="${escapeAttr(t('firewall.addr.newObjectHint'))}" aria-label="${escapeAttr(t('firewall.addr.newObjectHint'))}">
                   <i class="ti ti-plus"></i>
               </button>
           </div>`
        : selectHtml;
    const select = container.querySelector('select');
    const cbOpts = { searchPlaceholder: t('firewall.addr.pickerSearch'), noResultsText: t('common.noResults') };
    combobox(select, cbOpts);

    const readSelection = () => {
        selected.clear();
        for (const o of select.selectedOptions) selected.add(o.value);
    };
    select.addEventListener('change', () => { readSelection(); onChange?.(); });

    const get = () => Array.from(select.selectedOptions, o => o.value);
    get.add = (item, pick = false) => {
        readSelection();
        if (!all.some(i => i.id === item.id)) all.push(item);
        if (pick) selected.add(item.id);
        select.innerHTML = html();
        combobox(select, cbOpts);
        if (pick) onChange?.();
    };

    container.querySelector('.addr-picker-new')?.addEventListener('click', async () => {
        const obj = await openObjectCreate({ value: opts.create.prefill?.() || '' });
        if (!obj) return;
        const item = opts.create.toItem(obj);
        opts.create.onCreated?.(obj, item);   // first: onChange may look the object up
        get.add(item, true);
    });

    return get;
}

// ---------------------------------------------------------------------------
// Event listeners
// ---------------------------------------------------------------------------

function setupListeners() {
    document.getElementById('btn-new-addr')?.addEventListener('click', () => openObjectModal());
    document.getElementById('btn-new-group')?.addEventListener('click', () => openGroupModal());
    document.getElementById('ao-form')?.addEventListener('submit', handleObjectSubmit);
    document.getElementById('ag-form')?.addEventListener('submit', handleGroupSubmit);
    document.getElementById('ao-type')?.addEventListener('change', async (e) => {
        applyTypeUI(e.target.value);
        if (e.target.value === 'geo') {
            await loadGeoCountries();
            populateGeoSelect();
        }
    });
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function relativeTime(isoString) {
    if (!isoString) return '';
    const diff = Date.now() - new Date(isoString).getTime();
    const mins = Math.floor(diff / 60000);
    if (mins < 2)   return t('firewall.addr.timeNow');
    if (mins < 60)  return t('firewall.addr.timeMinAgo', { n: mins });
    const hrs = Math.floor(mins / 60);
    if (hrs < 24)   return t('firewall.addr.timeHoursAgo', { n: hrs });
    return t('firewall.addr.timeDaysAgo', { n: Math.floor(hrs / 24) });
}
