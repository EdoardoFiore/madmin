/**
 * MADMIN - Logs: Traffic tab (2.30.0)
 *
 * One row per connection let in by a rule with "log traffic" on, written
 * when the connection ends (conntrack DESTROY, read by madmind): start, end,
 * duration, bytes both ways, NAT applied, the rule. Stored one table per day.
 */

import { apiGet, apiPatch } from '../api.js';
import { showToast, escapeHtml, escapeAttr } from '../utils.js';
import { t } from '../i18n.js';
import { checkPermission } from '../app.js';

const PROTO_NAMES = { 1: 'icmp', 6: 'tcp', 17: 'udp', 47: 'gre', 50: 'esp', 132: 'sctp' };
const RANGES = { '1h': 1, '24h': 24, '7d': 168 };

let page = 1;
let tabRoot = null;
let filters = { range: '24h', src: '', dst: '', port: '', proto: '', rule_id: '', rule_label: '' };

function query(extra = {}) {
    const p = new URLSearchParams();
    const hours = RANGES[filters.range] || 24;
    p.set('from_date', new Date(Date.now() - hours * 3600 * 1000).toISOString());
    for (const [k, v] of Object.entries({ ...filters, ...extra })) {
        if (k === 'range' || k === 'rule_label') continue;
        if (v !== '' && v !== null && v !== undefined) p.set(k, v);
    }
    return p.toString();
}

function formatTs(iso) {
    try {
        return new Date(iso).toLocaleString();
    } catch {
        return escapeHtml(iso);
    }
}

export function formatBytes(n) {
    if (n === null || n === undefined) return '-';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let v = Number(n);
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {
        v /= 1024;
        i++;
    }
    return `${i ? v.toFixed(1) : v} ${units[i]}`;
}

function formatDuration(ms) {
    if (ms === null || ms === undefined) return '-';
    const s = Math.round(ms / 1000);
    if (s < 60) return `${s}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
    return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

function endpoint(addr, port) {
    return port !== null && port !== undefined ? `${escapeHtml(addr)}:${port}` : escapeHtml(addr);
}

function natOf(r) {
    const parts = [];
    if (r.snat) parts.push(`<span title="${escapeAttr(t('logs.traffic.snat'))}">SNAT ${endpoint(r.snat, r.snat_port)}</span>`);
    if (r.dnat) parts.push(`<span title="${escapeAttr(t('logs.traffic.dnat'))}">DNAT ${endpoint(r.dnat, r.dnat_port)}</span>`);
    return parts.length ? parts.join('<br>') : '<span class="text-muted">-</span>';
}

function renderRow(r) {
    const proto = PROTO_NAMES[r.proto] || String(r.proto);
    const rule = r.rule_id
        ? `<a href="#" data-traffic-rule="${escapeAttr(r.rule_id)}" data-traffic-rule-label="${escapeAttr(r.rule_label || '')}">${
            r.rule_label ? escapeHtml(r.rule_label) : t('logs.blocked.deletedRule')}</a>`
        : `<span class="text-muted">${t('logs.blocked.deletedRule')}</span>`;
    const flags = [
        r.offloaded ? `<span class="badge bg-green-lt" title="${escapeAttr(t('logs.traffic.offloadedHint'))}">${t('logs.traffic.offloaded')}</span>` : '',
        r.replied ? '' : `<span class="badge bg-yellow-lt">${t('logs.traffic.noReply')}</span>`,
    ].join(' ');
    return `
        <tr>
            <td class="text-nowrap small">${formatTs(r.end)}</td>
            <td class="text-nowrap small">${formatDuration(r.duration_ms)}</td>
            <td class="text-nowrap">${escapeHtml(proto)}</td>
            <td class="text-nowrap"><a href="#" data-traffic-src="${escapeAttr(r.src)}">${endpoint(r.src, r.sport)}</a></td>
            <td class="text-nowrap">${endpoint(r.dst, r.dport)}</td>
            <td class="text-nowrap small">${natOf(r)}</td>
            <td class="text-end text-nowrap small">${formatBytes(r.bytes_out)}</td>
            <td class="text-end text-nowrap small">${formatBytes(r.bytes_in)}</td>
            <td class="small">${rule} ${flags}</td>
        </tr>`;
}

function topList(title, items, attr) {
    const rows = items.length
        ? items.map(i => `<div class="d-flex justify-content-between small">
            <a href="#" ${attr}="${escapeAttr(i.key)}" class="text-truncate">${escapeHtml(i.key)}</a>
            <span class="text-muted ms-2 text-nowrap">${formatBytes(i.bytes)} · ${i.sessions}</span></div>`).join('')
        : `<div class="small text-muted">-</div>`;
    return `<div class="col-md-4"><div class="subheader mb-1">${title}</div>${rows}</div>`;
}

function bindFilterLinks(root) {
    const set = (values) => {
        Object.assign(filters, values);
        page = 1;
        if (tabRoot) renderTrafficTab(tabRoot);
    };
    root.querySelectorAll('[data-traffic-src]').forEach(a => a.addEventListener('click', (e) => {
        e.preventDefault();
        set({ src: a.dataset.trafficSrc });
    }));
    root.querySelectorAll('[data-traffic-dst]').forEach(a => a.addEventListener('click', (e) => {
        e.preventDefault();
        set({ dst: a.dataset.trafficDst });
    }));
    root.querySelectorAll('[data-traffic-port]').forEach(a => a.addEventListener('click', (e) => {
        e.preventDefault();
        set({ port: a.dataset.trafficPort });
    }));
    root.querySelectorAll('[data-traffic-rule]').forEach(a => a.addEventListener('click', (e) => {
        e.preventDefault();
        set({ rule_id: a.dataset.trafficRule, rule_label: a.dataset.trafficRuleLabel || a.dataset.trafficRule });
    }));
}

async function loadStats() {
    const box = document.getElementById('traffic-stats');
    if (!box) return;
    try {
        const s = await apiGet(`/logs/traffic/stats?${query()}`);
        box.innerHTML = `
            <div class="card-body border-bottom py-2">
                <div class="mb-2 small">${t('logs.traffic.total', { sessions: s.sessions, bytes: formatBytes(s.bytes) })}</div>
                <div class="row g-3">
                    ${topList(t('logs.traffic.topSources'), s.sources, 'data-traffic-src')}
                    ${topList(t('logs.traffic.topDestinations'), s.destinations, 'data-traffic-dst')}
                    ${topList(t('logs.traffic.topPorts'), s.ports, 'data-traffic-port')}
                </div>
            </div>`;
        bindFilterLinks(box);
    } catch {
        box.innerHTML = '';
    }
}

async function load() {
    const box = document.getElementById('traffic-table');
    if (!box) return;
    try {
        const data = await apiGet(`/logs/traffic?${query({ page, per_page: 50 })}`);
        if (!data.items.length) {
            box.innerHTML = `<div class="card-body text-center py-4 text-muted">
                <i class="ti ti-arrows-exchange" style="font-size: 2rem;"></i>
                <p class="mt-2 mb-0">${t('logs.traffic.none')}</p>
                <p class="small mb-0">${t('logs.traffic.noneHint')}</p></div>`;
            return;
        }
        box.innerHTML = `
            <div class="table-responsive">
                <table class="table table-vcenter card-table table-hover table-sm">
                    <thead><tr>
                        <th>${t('logs.traffic.end')}</th><th>${t('logs.traffic.duration')}</th>
                        <th>${t('logs.blocked.proto')}</th><th>${t('logs.blocked.source')}</th>
                        <th>${t('logs.blocked.destination')}</th><th>NAT</th>
                        <th class="text-end">${t('logs.traffic.sent')}</th><th class="text-end">${t('logs.traffic.received')}</th>
                        <th>${t('logs.blocked.rule')}</th>
                    </tr></thead>
                    <tbody>${data.items.map(renderRow).join('')}</tbody>
                </table>
            </div>
            <div class="card-footer d-flex align-items-center">
                <ul class="pagination m-0 ms-auto">
                    <li class="page-item ${page <= 1 ? 'disabled' : ''}">
                        <a class="page-link" href="#" data-traffic-page="${page - 1}"><i class="ti ti-chevron-left"></i></a></li>
                    <li class="page-item active"><span class="page-link">${page}</span></li>
                    <li class="page-item ${data.has_more ? '' : 'disabled'}">
                        <a class="page-link" href="#" data-traffic-page="${page + 1}"><i class="ti ti-chevron-right"></i></a></li>
                </ul>
            </div>`;
        box.querySelectorAll('[data-traffic-page]').forEach(a => a.addEventListener('click', (e) => {
            e.preventDefault();
            const next = parseInt(a.dataset.trafficPage, 10);
            if (next >= 1) {
                page = next;
                load();
            }
        }));
        bindFilterLinks(box);
    } catch (err) {
        box.innerHTML = `<div class="card-body text-center py-4 text-danger">
            ${t('common.errorPrefix')}${escapeHtml(err.message)}</div>`;
    }
}

function refresh() {
    loadStats();
    load();
}

function apply() {
    for (const k of ['src', 'dst', 'port', 'proto', 'range']) {
        filters[k] = (document.getElementById(`traffic-${k}`)?.value || '').trim();
    }
    page = 1;
    refresh();
}

async function exportCsv() {
    try {
        const resp = await fetch(`/api/logs/traffic/export?${query()}`, {
            headers: { Authorization: `Bearer ${localStorage.getItem('madmin_token')}` },
        });
        if (!resp.ok) throw new Error(t('logs.exportFailed'));
        const name = resp.headers.get('content-disposition')?.match(/filename="(.+)"/)?.[1] || 'traffic.csv';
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

function statusLine(s) {
    const parts = [];
    if (s.error) parts.push(`<span class="text-danger">${t('logs.traffic.readerError', { error: escapeHtml(s.error) })}</span>`);
    if (!s.accounting) parts.push(`<span class="text-warning">${t('logs.traffic.noAccounting')}</span>`);
    if (s.lost || s.kernel_lost) parts.push(t('logs.traffic.lost', { count: (s.lost || 0) + (s.kernel_lost || 0) }));
    return parts.length ? `<div class="small mt-2">${parts.join(' · ')}</div>` : '';
}

async function openSettings() {
    let s;
    try {
        s = await apiGet('/logs/traffic/settings');
    } catch (err) {
        showToast(err.message, 'error');
        return;
    }
    const box = document.getElementById('traffic-settings');
    if (!box) return;
    box.innerHTML = `
        <div class="card-body border-bottom">
            <div class="row g-3 align-items-end">
                <div class="col-sm-3">
                    <label class="form-label">${t('logs.blocked.retention')}</label>
                    <div class="input-group input-group-sm">
                        <input type="number" min="1" max="365" class="form-control" id="traffic-retention" value="${escapeAttr(String(s.retention_days))}">
                        <span class="input-group-text">${t('logs.events.days')}</span>
                    </div>
                </div>
                <div class="col-sm-3">
                    <label class="form-label">${t('logs.traffic.maxSize')}</label>
                    <div class="input-group input-group-sm">
                        <input type="number" min="0.1" max="1000" step="0.5" class="form-control" id="traffic-max-size" value="${escapeAttr(String(s.max_size_gb))}">
                        <span class="input-group-text">GB</span>
                    </div>
                </div>
                <div class="col-sm-6"><small class="text-muted">${t('logs.traffic.settingsHint')} ${t('logs.traffic.maxSizeHint', { used: formatBytes(s.used_bytes) })}</small></div>
            </div>
            ${statusLine(s)}
            <div class="mt-3 d-flex gap-2">
                <button class="btn btn-sm btn-primary" id="traffic-settings-save">${t('common.save')}</button>
                <button class="btn btn-sm btn-ghost-secondary" id="traffic-settings-close">${t('common.cancel')}</button>
            </div>
        </div>`;
    document.getElementById('traffic-settings-close')?.addEventListener('click', () => { box.innerHTML = ''; });
    document.getElementById('traffic-settings-save')?.addEventListener('click', async () => {
        try {
            await apiPatch('/logs/traffic/settings', {
                retention_days: parseInt(document.getElementById('traffic-retention').value, 10),
                max_size_gb: parseFloat(document.getElementById('traffic-max-size').value),
            });
            showToast(t('logs.traffic.saved'), 'success');
            box.innerHTML = '';
        } catch (err) {
            showToast(err.message, 'error');
        }
    });
}

export async function renderTrafficTab(content) {
    tabRoot = content;
    const sel = (v, cur) => (v === cur ? 'selected' : '');
    const val = (k) => escapeAttr(filters[k] || '');
    content.innerHTML = `
        <div class="card-body border-bottom py-3">
            <div class="d-flex flex-wrap gap-2 align-items-center">
                <select class="form-select form-select-sm w-auto" id="traffic-range">
                    ${Object.keys(RANGES).map(r => `<option value="${r}" ${sel(r, filters.range)}>${t(`logs.blocked.range.${r}`)}</option>`).join('')}
                </select>
                <input type="text" class="form-control form-control-sm" style="max-width: 160px;" id="traffic-src"
                       placeholder="${escapeAttr(t('logs.blocked.source'))}" value="${val('src')}">
                <input type="text" class="form-control form-control-sm" style="max-width: 160px;" id="traffic-dst"
                       placeholder="${escapeAttr(t('logs.blocked.destination'))}" value="${val('dst')}">
                <input type="number" min="0" max="65535" class="form-control form-control-sm" style="max-width: 110px;" id="traffic-port"
                       placeholder="${escapeAttr(t('logs.blocked.port'))}" value="${val('port')}">
                <select class="form-select form-select-sm w-auto" id="traffic-proto">
                    <option value="">${t('logs.blocked.allProtos')}</option>
                    ${['tcp', 'udp', 'icmp'].map(p => `<option value="${p}" ${sel(p, filters.proto)}>${p}</option>`).join('')}
                </select>
                ${filters.rule_id ? `<span class="badge bg-blue-lt">${escapeHtml(filters.rule_label || filters.rule_id)}
                    <a href="#" class="ms-1 text-reset" id="traffic-rule-clear"><i class="ti ti-x"></i></a></span>` : ''}
                <button class="btn btn-sm btn-ghost-secondary" id="traffic-export" title="${escapeAttr(t('logs.exportCsv'))}">
                    <i class="ti ti-download"></i></button>
                <button class="btn btn-sm btn-ghost-secondary" id="traffic-refresh" title="${escapeAttr(t('common.refresh'))}">
                    <i class="ti ti-refresh"></i></button>
                ${checkPermission('firewall.manage') ? `
                <button class="btn btn-sm btn-ghost-secondary ms-auto" id="traffic-settings-open"
                        title="${escapeAttr(t('logs.traffic.settings'))}"><i class="ti ti-settings"></i></button>` : ''}
            </div>
        </div>
        <div id="traffic-settings"></div>
        <div id="traffic-stats"></div>
        <div id="traffic-table">
            <div class="card-body text-center py-4 text-muted">
                <div class="spinner-border spinner-border-sm me-2"></div>${t('common.loading')}
            </div>
        </div>`;
    for (const id of ['traffic-src', 'traffic-dst', 'traffic-port']) {
        document.getElementById(id)?.addEventListener('keypress', (e) => { if (e.key === 'Enter') apply(); });
        document.getElementById(id)?.addEventListener('change', apply);
    }
    for (const id of ['traffic-range', 'traffic-proto']) {
        document.getElementById(id)?.addEventListener('change', apply);
    }
    document.getElementById('traffic-rule-clear')?.addEventListener('click', (e) => {
        e.preventDefault();
        filters.rule_id = '';
        filters.rule_label = '';
        renderTrafficTab(content);
    });
    document.getElementById('traffic-refresh')?.addEventListener('click', refresh);
    document.getElementById('traffic-export')?.addEventListener('click', exportCsv);
    document.getElementById('traffic-settings-open')?.addEventListener('click', openSettings);
    refresh();
}
