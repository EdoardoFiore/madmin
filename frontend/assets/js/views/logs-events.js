/**
 * MADMIN - Logs: Events tab (2.28.0)
 *
 * Events by category (user actions, system, module services), recorded by
 * the backend and read from madmind. A message is shown translated from its
 * kind (`logs.events.kinds.<kind>`, with the event's data) when the locale
 * has it, otherwise as recorded.
 */

import { apiGet, apiPatch } from '../api.js';
import { showToast, escapeHtml, escapeAttr } from '../utils.js';
import { t } from '../i18n.js';
import { checkPermission } from '../app.js';

const CATEGORIES = ['user', 'system', 'module'];
const LEVEL_BADGE = { info: 'bg-blue-lt', warning: 'bg-yellow-lt', error: 'bg-red-lt' };
const CATEGORY_ICON = { user: 'ti-user', system: 'ti-server', module: 'ti-puzzle' };

let page = 1;
let filters = { category: '', level: '', module: '', search: '' };
let facets = { modules: [], kinds: [] };

function query(extra = {}) {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries({ ...filters, ...extra })) {
        if (v !== '' && v !== null && v !== undefined) p.set(k, v);
    }
    return p.toString();
}

function messageOf(ev) {
    const key = `logs.events.kinds.${ev.kind}`;
    const params = { ...(ev.data || {}), object: ev.object || '', actor: ev.actor || '' };
    // t() returns the key itself when the locale has no entry
    const text = t(key, Object.fromEntries(Object.entries(params).map(([k, v]) => [k, escapeHtml(String(v))])));
    return text === key ? escapeHtml(ev.message) : text;
}

function formatTs(iso) {
    try {
        return new Date(iso).toLocaleString();
    } catch {
        return escapeHtml(iso);
    }
}

function renderRow(ev) {
    const badge = LEVEL_BADGE[ev.level] || 'bg-secondary-lt';
    const icon = CATEGORY_ICON[ev.category] || 'ti-point';
    const who = ev.actor ? escapeHtml(ev.actor) : '<span class="text-muted">-</span>';
    const origin = ev.module ? escapeHtml(ev.module) : t(`logs.events.category.${ev.category}`);
    const details = Object.keys(ev.data || {}).length
        ? `<div class="text-muted small text-truncate" style="max-width: 520px;" title="${escapeAttr(JSON.stringify(ev.data))}">${
            escapeHtml(Object.entries(ev.data).map(([k, v]) => `${k}=${v}`).join(' '))}</div>`
        : '';
    return `
        <tr>
            <td class="text-nowrap small">${formatTs(ev.timestamp)}</td>
            <td><span class="badge ${badge}">${t(`logs.events.level.${ev.level}`)}</span></td>
            <td class="text-nowrap"><i class="ti ${icon} me-1 text-muted"></i>${origin}</td>
            <td>${messageOf(ev)}${details}</td>
            <td class="text-nowrap small">${ev.object ? escapeHtml(ev.object) : '<span class="text-muted">-</span>'}</td>
            <td class="text-nowrap small">${who}${ev.client_ip ? `<div class="text-muted">${escapeHtml(ev.client_ip)}</div>` : ''}</td>
        </tr>`;
}

function pagination(cur, pages, total) {
    if (pages <= 1) return `<div class="card-footer"><small class="text-muted">${total} ${t('common.results')}</small></div>`;
    return `
        <div class="card-footer d-flex align-items-center justify-content-between">
            <small class="text-muted">${t('logs.pageOf', { current: cur, total: pages, items: total })}</small>
            <ul class="pagination m-0 ms-auto">
                <li class="page-item ${cur <= 1 ? 'disabled' : ''}">
                    <a class="page-link" href="#" data-event-page="${cur - 1}"><i class="ti ti-chevron-left"></i></a></li>
                <li class="page-item active"><span class="page-link">${cur}</span></li>
                <li class="page-item ${cur >= pages ? 'disabled' : ''}">
                    <a class="page-link" href="#" data-event-page="${cur + 1}"><i class="ti ti-chevron-right"></i></a></li>
            </ul>
        </div>`;
}

async function load() {
    const box = document.getElementById('events-table');
    if (!box) return;
    try {
        const data = await apiGet(`/logs/events?${query({ page, per_page: 50 })}`);
        if (!data.items.length) {
            box.innerHTML = `<div class="card-body text-center py-4 text-muted">
                <i class="ti ti-bell-off" style="font-size: 2rem;"></i>
                <p class="mt-2 mb-0">${t('logs.events.none')}</p></div>`;
            return;
        }
        box.innerHTML = `
            <div class="table-responsive">
                <table class="table table-vcenter card-table table-hover table-sm">
                    <thead><tr>
                        <th>${t('logs.timestamp')}</th><th>${t('logs.events.levelCol')}</th>
                        <th>${t('logs.events.origin')}</th><th>${t('logs.events.event')}</th>
                        <th>${t('logs.events.object')}</th><th>${t('logs.user')}</th>
                    </tr></thead>
                    <tbody>${data.items.map(renderRow).join('')}</tbody>
                </table>
            </div>
            ${pagination(data.page, data.pages, data.total)}`;
        box.querySelectorAll('[data-event-page]').forEach(a => a.addEventListener('click', (e) => {
            e.preventDefault();
            page = parseInt(a.dataset.eventPage, 10);
            load();
        }));
    } catch (err) {
        box.innerHTML = `<div class="card-body text-center py-4 text-danger">
            ${t('common.errorPrefix')}${escapeHtml(err.message)}</div>`;
    }
}

function apply() {
    filters.search = document.getElementById('events-search')?.value || '';
    filters.category = document.getElementById('events-category')?.value || '';
    filters.level = document.getElementById('events-level')?.value || '';
    filters.module = document.getElementById('events-module')?.value || '';
    page = 1;
    load();
}

async function exportCsv() {
    try {
        const resp = await fetch(`/api/logs/events/export?${query()}`, {
            headers: { Authorization: `Bearer ${localStorage.getItem('madmin_token')}` },
        });
        if (!resp.ok) throw new Error(t('logs.exportFailed'));
        const name = resp.headers.get('content-disposition')?.match(/filename="(.+)"/)?.[1] || 'events.csv';
        const url = URL.createObjectURL(await resp.blob());
        const a = document.createElement('a');
        a.href = url;
        a.download = name;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
    } catch (err) {
        showToast(t('logs.exportError', { error: err.message }), 'error');
    }
}

async function openSettings() {
    let s;
    try {
        s = await apiGet('/logs/events/settings');
    } catch (err) {
        showToast(err.message, 'error');
        return;
    }
    const box = document.getElementById('events-settings');
    if (!box) return;
    box.innerHTML = `
        <div class="card-body border-bottom">
            <div class="row g-3 align-items-end">
                ${CATEGORIES.map(c => `
                    <div class="col-sm-3">
                        <label class="form-label">${t('logs.events.retentionOf', { category: t(`logs.events.category.${c}`) })}</label>
                        <div class="input-group input-group-sm">
                            <input type="number" min="1" max="3650" class="form-control" id="events-ret-${c}"
                                   value="${escapeAttr(String(s.retention_days[c] ?? ''))}">
                            <span class="input-group-text">${t('logs.events.days')}</span>
                        </div>
                    </div>`).join('')}
                <div class="col-sm-3">
                    <label class="form-label">${t('logs.events.syslog')}</label>
                    ${CATEGORIES.map(c => `
                        <label class="form-check form-check-inline mb-0">
                            <input class="form-check-input" type="checkbox" id="events-sys-${c}"
                                   ${s.syslog_categories.includes(c) ? 'checked' : ''}>
                            <span class="form-check-label">${t(`logs.events.category.${c}`)}</span>
                        </label>`).join('')}
                </div>
            </div>
            <div class="mt-3 d-flex gap-2">
                <button class="btn btn-sm btn-primary" id="events-settings-save">${t('common.save')}</button>
                <button class="btn btn-sm btn-ghost-secondary" id="events-settings-close">${t('common.cancel')}</button>
                <small class="text-muted ms-2 align-self-center">${t('logs.events.syslogHint')}</small>
            </div>
        </div>`;
    document.getElementById('events-settings-close')?.addEventListener('click', () => { box.innerHTML = ''; });
    document.getElementById('events-settings-save')?.addEventListener('click', async () => {
        const body = {
            retention_days: Object.fromEntries(CATEGORIES.map(c => [c, parseInt(document.getElementById(`events-ret-${c}`).value, 10)])),
            syslog_categories: CATEGORIES.filter(c => document.getElementById(`events-sys-${c}`).checked),
        };
        try {
            await apiPatch('/logs/events/settings', body);
            showToast(t('logs.events.saved'), 'success');
            box.innerHTML = '';
        } catch (err) {
            showToast(err.message, 'error');
        }
    });
}

export async function renderEventsTab(content) {
    try {
        facets = await apiGet('/logs/events/facets');
    } catch {
        facets = { modules: [], kinds: [] };
    }
    const sel = (v, cur) => (v === cur ? 'selected' : '');
    content.innerHTML = `
        <div class="card-body border-bottom py-3">
            <div class="d-flex flex-wrap gap-2 align-items-center">
                <div class="input-icon flex-grow-1" style="max-width: 250px;">
                    <span class="input-icon-addon"><i class="ti ti-search"></i></span>
                    <input type="text" class="form-control form-control-sm" id="events-search"
                           placeholder="${escapeAttr(t('logs.events.search'))}" value="${escapeAttr(filters.search)}">
                </div>
                <select class="form-select form-select-sm w-auto" id="events-category">
                    <option value="">${t('logs.events.allCategories')}</option>
                    ${CATEGORIES.map(c => `<option value="${c}" ${sel(c, filters.category)}>${t(`logs.events.category.${c}`)}</option>`).join('')}
                </select>
                <select class="form-select form-select-sm w-auto" id="events-level">
                    <option value="">${t('logs.events.allLevels')}</option>
                    <option value="warning" ${sel('warning', filters.level)}>${t('logs.events.warningsUp')}</option>
                    <option value="error" ${sel('error', filters.level)}>${t('logs.events.level.error')}</option>
                </select>
                <select class="form-select form-select-sm w-auto" id="events-module">
                    <option value="">${t('logs.events.allModules')}</option>
                    ${facets.modules.map(m => `<option value="${escapeAttr(m)}" ${sel(m, filters.module)}>${escapeHtml(m)}</option>`).join('')}
                </select>
                <button class="btn btn-sm btn-ghost-secondary" id="events-export" title="${escapeAttr(t('logs.exportCsv'))}">
                    <i class="ti ti-download"></i></button>
                <button class="btn btn-sm btn-ghost-secondary" id="events-refresh" title="${escapeAttr(t('common.refresh'))}">
                    <i class="ti ti-refresh"></i></button>
                ${checkPermission('settings.manage') ? `
                <button class="btn btn-sm btn-ghost-secondary ms-auto" id="events-settings-open"
                        title="${escapeAttr(t('logs.events.settings'))}"><i class="ti ti-settings"></i></button>` : ''}
            </div>
        </div>
        <div id="events-settings"></div>
        <div id="events-table">
            <div class="card-body text-center py-4 text-muted">
                <div class="spinner-border spinner-border-sm me-2"></div>${t('common.loading')}
            </div>
        </div>`;
    document.getElementById('events-search')?.addEventListener('keypress', (e) => { if (e.key === 'Enter') apply(); });
    document.getElementById('events-search')?.addEventListener('change', apply);
    for (const id of ['events-category', 'events-level', 'events-module']) {
        document.getElementById(id)?.addEventListener('change', apply);
    }
    document.getElementById('events-refresh')?.addEventListener('click', load);
    document.getElementById('events-export')?.addEventListener('click', exportCsv);
    document.getElementById('events-settings-open')?.addEventListener('click', openSettings);
    await load();
}
