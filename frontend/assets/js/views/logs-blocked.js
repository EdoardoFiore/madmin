/**
 * MADMIN - Logs: Blocked packets tab (2.29.0)
 *
 * Packets the firewall dropped or rejected: from the rules with "log blocked
 * packets" on, and from the implicit drops of input and forward when turned
 * on in the settings here. madmind reads them from NFLOG (rate-limited per
 * rule), the backend stores them one table per day.
 */

import { apiGet, apiPatch } from '../api.js';
import { showToast, escapeHtml, escapeAttr } from '../utils.js';
import { t } from '../i18n.js';
import { checkPermission } from '../app.js';

const PROTO_NAMES = { 1: 'icmp', 6: 'tcp', 17: 'udp', 47: 'gre', 50: 'esp', 58: 'icmpv6', 132: 'sctp' };
const RANGES = { '1h': 1, '24h': 24, '7d': 168 };

let page = 1;
let tabRoot = null;
let filters = { range: '24h', src: '', dst: '', port: '', proto: '', rule: '' };

function query(extra = {}) {
    const p = new URLSearchParams();
    const hours = RANGES[filters.range] || 24;
    p.set('from_date', new Date(Date.now() - hours * 3600 * 1000).toISOString());
    for (const [k, v] of Object.entries({ ...filters, ...extra })) {
        if (k === 'range') continue;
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

function endpoint(addr, port) {
    const a = addr.includes(':') ? `[${escapeHtml(addr)}]` : escapeHtml(addr);
    return port !== null && port !== undefined ? `${a}:${port}` : a;
}

function ruleOf(p) {
    if (p.rule_key === 'input' || p.rule_key === 'forward') {
        return `<span class="text-muted">${t(`logs.blocked.implicit.${p.rule_key}`)}</span>`;
    }
    const label = p.rule_label ? escapeHtml(p.rule_label) : t('logs.blocked.deletedRule');
    return `<span title="${escapeAttr(p.rule_key)}">${label}</span>
        <span class="badge bg-secondary-lt ms-1">${escapeHtml(p.chain || '')}</span>`;
}

function renderRow(p) {
    const proto = PROTO_NAMES[p.proto] || String(p.proto);
    const extra = p.tcp_flags ? ` <span class="text-muted small">${escapeHtml(p.tcp_flags)}</span>`
        : (p.icmp_type !== null && p.icmp_type !== undefined
            ? ` <span class="text-muted small">${t('logs.blocked.icmpType', { type: p.icmp_type, code: p.icmp_code ?? 0 })}</span>` : '');
    const ifs = [p.iif, p.oif].filter(Boolean).map(escapeHtml).join(' → ') || '<span class="text-muted">-</span>';
    const badge = p.action === 'REJECT' ? 'bg-orange-lt' : 'bg-red-lt';
    return `
        <tr>
            <td class="text-nowrap small">${formatTs(p.timestamp)}</td>
            <td><span class="badge ${badge}">${escapeHtml(p.action)}</span></td>
            <td class="text-nowrap">${escapeHtml(proto)}${extra}</td>
            <td class="text-nowrap"><a href="#" data-blocked-src="${escapeAttr(p.src)}">${endpoint(p.src, p.sport)}</a></td>
            <td class="text-nowrap">${endpoint(p.dst, p.dport)}</td>
            <td class="text-nowrap small">${ifs}</td>
            <td class="small">${ruleOf(p)}</td>
            <td class="text-end small text-muted">${p.length}</td>
        </tr>`;
}

function topList(title, items, attr) {
    const rows = items.length
        ? items.map(i => `<div class="d-flex justify-content-between small">
            <a href="#" ${attr}="${escapeAttr(i.key)}" class="text-truncate">${escapeHtml(i.key)}</a>
            <span class="text-muted ms-2">${i.count}</span></div>`).join('')
        : `<div class="small text-muted">-</div>`;
    return `<div class="col-md-4"><div class="subheader mb-1">${title}</div>${rows}</div>`;
}

async function loadStats() {
    const box = document.getElementById('blocked-stats');
    if (!box) return;
    try {
        const s = await apiGet(`/logs/blocked/stats?${query()}`);
        box.innerHTML = `
            <div class="card-body border-bottom py-2">
                <div class="mb-2 small">${t('logs.blocked.total', { count: s.total })}</div>
                <div class="row g-3">
                    ${topList(t('logs.blocked.topSources'), s.sources, 'data-blocked-src')}
                    ${topList(t('logs.blocked.topPorts'), s.ports, 'data-blocked-port')}
                    ${topList(t('logs.blocked.topRules'), s.rules, 'data-blocked-rule')}
                </div>
            </div>`;
        bindFilterLinks(box);
    } catch {
        box.innerHTML = '';
    }
}

function bindFilterLinks(root) {
    const set = (key, value) => {
        filters[key] = value;
        const input = document.getElementById(`blocked-${key}`);
        if (input) input.value = value;
        page = 1;
        if (key === 'rule' && tabRoot) renderBlockedTab(tabRoot);
        else refresh();
    };
    root.querySelectorAll('[data-blocked-src]').forEach(a => a.addEventListener('click', (e) => {
        e.preventDefault();
        set('src', a.dataset.blockedSrc);
    }));
    root.querySelectorAll('[data-blocked-port]').forEach(a => a.addEventListener('click', (e) => {
        e.preventDefault();
        set('port', a.dataset.blockedPort);
    }));
    root.querySelectorAll('[data-blocked-rule]').forEach(a => a.addEventListener('click', (e) => {
        e.preventDefault();
        set('rule', a.dataset.blockedRule);
    }));
}

async function load() {
    const box = document.getElementById('blocked-table');
    if (!box) return;
    try {
        const data = await apiGet(`/logs/blocked?${query({ page, per_page: 50 })}`);
        if (!data.items.length) {
            box.innerHTML = `<div class="card-body text-center py-4 text-muted">
                <i class="ti ti-shield-check" style="font-size: 2rem;"></i>
                <p class="mt-2 mb-0">${t('logs.blocked.none')}</p>
                <p class="small mb-0">${t('logs.blocked.noneHint')}</p></div>`;
            return;
        }
        box.innerHTML = `
            <div class="table-responsive">
                <table class="table table-vcenter card-table table-hover table-sm">
                    <thead><tr>
                        <th>${t('logs.timestamp')}</th><th>${t('logs.blocked.action')}</th>
                        <th>${t('logs.blocked.proto')}</th><th>${t('logs.blocked.source')}</th>
                        <th>${t('logs.blocked.destination')}</th><th>${t('logs.blocked.interfaces')}</th>
                        <th>${t('logs.blocked.rule')}</th><th class="text-end">${t('logs.blocked.bytes')}</th>
                    </tr></thead>
                    <tbody>${data.items.map(renderRow).join('')}</tbody>
                </table>
            </div>
            <div class="card-footer d-flex align-items-center">
                <ul class="pagination m-0 ms-auto">
                    <li class="page-item ${page <= 1 ? 'disabled' : ''}">
                        <a class="page-link" href="#" data-blocked-page="${page - 1}"><i class="ti ti-chevron-left"></i></a></li>
                    <li class="page-item active"><span class="page-link">${page}</span></li>
                    <li class="page-item ${data.has_more ? '' : 'disabled'}">
                        <a class="page-link" href="#" data-blocked-page="${page + 1}"><i class="ti ti-chevron-right"></i></a></li>
                </ul>
            </div>`;
        box.querySelectorAll('[data-blocked-page]').forEach(a => a.addEventListener('click', (e) => {
            e.preventDefault();
            const next = parseInt(a.dataset.blockedPage, 10);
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
    for (const k of ['src', 'dst', 'port', 'proto', 'rule', 'range']) {
        filters[k] = (document.getElementById(`blocked-${k}`)?.value || '').trim();
    }
    page = 1;
    refresh();
}

async function exportCsv() {
    try {
        const resp = await fetch(`/api/logs/blocked/export?${query()}`, {
            headers: { Authorization: `Bearer ${localStorage.getItem('madmin_token')}` },
        });
        if (!resp.ok) throw new Error(t('logs.exportFailed'));
        const name = resp.headers.get('content-disposition')?.match(/filename="(.+)"/)?.[1] || 'blocked.csv';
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
    if (s.error) parts.push(`<span class="text-danger">${t('logs.blocked.readerError', { error: escapeHtml(s.error) })}</span>`);
    if (s.lost || s.kernel_lost) parts.push(t('logs.blocked.lost', { count: (s.lost || 0) + (s.kernel_lost || 0) }));
    return parts.length ? `<div class="small mt-2">${parts.join(' · ')}</div>` : '';
}

async function openSettings() {
    let s;
    try {
        s = await apiGet('/logs/blocked/settings');
    } catch (err) {
        showToast(err.message, 'error');
        return;
    }
    const box = document.getElementById('blocked-settings');
    if (!box) return;
    box.innerHTML = `
        <div class="card-body border-bottom">
            <div class="row g-3 align-items-end">
                <div class="col-md-4">
                    <label class="form-check mb-1">
                        <input class="form-check-input" type="checkbox" id="blocked-input-deny" ${s.log_input_deny ? 'checked' : ''}>
                        <span class="form-check-label">${t('logs.blocked.logInputDeny')}</span>
                    </label>
                    <label class="form-check mb-0">
                        <input class="form-check-input" type="checkbox" id="blocked-forward-deny" ${s.log_forward_deny ? 'checked' : ''}>
                        <span class="form-check-label">${t('logs.blocked.logForwardDeny')}</span>
                    </label>
                </div>
                <div class="col-sm-2">
                    <label class="form-label">${t('logs.blocked.rate')}</label>
                    <div class="input-group input-group-sm">
                        <input type="number" min="1" max="10000" class="form-control" id="blocked-rate" value="${escapeAttr(String(s.rate))}">
                        <span class="input-group-text">/s</span>
                    </div>
                </div>
                <div class="col-sm-2">
                    <label class="form-label">${t('logs.blocked.burst')}</label>
                    <input type="number" min="1" max="100000" class="form-control form-control-sm" id="blocked-burst" value="${escapeAttr(String(s.burst))}">
                </div>
                <div class="col-sm-2">
                    <label class="form-label">${t('logs.blocked.retention')}</label>
                    <div class="input-group input-group-sm">
                        <input type="number" min="1" max="365" class="form-control" id="blocked-retention" value="${escapeAttr(String(s.retention_days))}">
                        <span class="input-group-text">${t('logs.events.days')}</span>
                    </div>
                </div>
            </div>
            ${statusLine(s)}
            <div class="mt-3 d-flex gap-2">
                <button class="btn btn-sm btn-primary" id="blocked-settings-save">${t('common.save')}</button>
                <button class="btn btn-sm btn-ghost-secondary" id="blocked-settings-close">${t('common.cancel')}</button>
                <small class="text-muted ms-2 align-self-center">${t('logs.blocked.settingsHint')}</small>
            </div>
        </div>`;
    document.getElementById('blocked-settings-close')?.addEventListener('click', () => { box.innerHTML = ''; });
    document.getElementById('blocked-settings-save')?.addEventListener('click', async () => {
        const body = {
            log_input_deny: document.getElementById('blocked-input-deny').checked,
            log_forward_deny: document.getElementById('blocked-forward-deny').checked,
            rate: parseInt(document.getElementById('blocked-rate').value, 10),
            burst: parseInt(document.getElementById('blocked-burst').value, 10),
            retention_days: parseInt(document.getElementById('blocked-retention').value, 10),
        };
        try {
            await apiPatch('/logs/blocked/settings', body);
            showToast(t('logs.blocked.saved'), 'success');
            box.innerHTML = '';
        } catch (err) {
            showToast(err.message, 'error');
        }
    });
}

export async function renderBlockedTab(content) {
    tabRoot = content;
    const sel = (v, cur) => (v === cur ? 'selected' : '');
    const val = (k) => escapeAttr(filters[k] || '');
    content.innerHTML = `
        <div class="card-body border-bottom py-3">
            <div class="d-flex flex-wrap gap-2 align-items-center">
                <select class="form-select form-select-sm w-auto" id="blocked-range">
                    ${Object.keys(RANGES).map(r => `<option value="${r}" ${sel(r, filters.range)}>${t(`logs.blocked.range.${r}`)}</option>`).join('')}
                </select>
                <input type="text" class="form-control form-control-sm" style="max-width: 160px;" id="blocked-src"
                       placeholder="${escapeAttr(t('logs.blocked.source'))}" value="${val('src')}">
                <input type="text" class="form-control form-control-sm" style="max-width: 160px;" id="blocked-dst"
                       placeholder="${escapeAttr(t('logs.blocked.destination'))}" value="${val('dst')}">
                <input type="number" min="0" max="65535" class="form-control form-control-sm" style="max-width: 110px;" id="blocked-port"
                       placeholder="${escapeAttr(t('logs.blocked.port'))}" value="${val('port')}">
                <select class="form-select form-select-sm w-auto" id="blocked-proto">
                    <option value="">${t('logs.blocked.allProtos')}</option>
                    ${['tcp', 'udp', 'icmp', 'icmpv6'].map(p => `<option value="${p}" ${sel(p, filters.proto)}>${p}</option>`).join('')}
                </select>
                <input type="hidden" id="blocked-rule" value="${val('rule')}">
                ${filters.rule ? `<span class="badge bg-blue-lt">${escapeHtml(filters.rule)}
                    <a href="#" class="ms-1 text-reset" id="blocked-rule-clear"><i class="ti ti-x"></i></a></span>` : ''}
                <button class="btn btn-sm btn-ghost-secondary" id="blocked-export" title="${escapeAttr(t('logs.exportCsv'))}">
                    <i class="ti ti-download"></i></button>
                <button class="btn btn-sm btn-ghost-secondary" id="blocked-refresh" title="${escapeAttr(t('common.refresh'))}">
                    <i class="ti ti-refresh"></i></button>
                ${checkPermission('firewall.manage') ? `
                <button class="btn btn-sm btn-ghost-secondary ms-auto" id="blocked-settings-open"
                        title="${escapeAttr(t('logs.blocked.settings'))}"><i class="ti ti-settings"></i></button>` : ''}
            </div>
        </div>
        <div id="blocked-settings"></div>
        <div id="blocked-stats"></div>
        <div id="blocked-table">
            <div class="card-body text-center py-4 text-muted">
                <div class="spinner-border spinner-border-sm me-2"></div>${t('common.loading')}
            </div>
        </div>`;
    for (const id of ['blocked-src', 'blocked-dst', 'blocked-port']) {
        document.getElementById(id)?.addEventListener('keypress', (e) => { if (e.key === 'Enter') apply(); });
        document.getElementById(id)?.addEventListener('change', apply);
    }
    for (const id of ['blocked-range', 'blocked-proto']) {
        document.getElementById(id)?.addEventListener('change', apply);
    }
    document.getElementById('blocked-rule-clear')?.addEventListener('click', (e) => {
        e.preventDefault();
        filters.rule = '';
        renderBlockedTab(content);
    });
    document.getElementById('blocked-refresh')?.addEventListener('click', refresh);
    document.getElementById('blocked-export')?.addEventListener('click', exportCsv);
    document.getElementById('blocked-settings-open')?.addEventListener('click', openSettings);
    refresh();
}
