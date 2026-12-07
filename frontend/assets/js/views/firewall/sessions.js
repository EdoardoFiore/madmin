/**
 * MADMIN - Active sessions (side panel).
 *
 * The open connections (IPv4 conntrack), read by madmind, each with the
 * loaded ruleset's verdict as if it started now: allowed, not allowed (it
 * keeps flowing only because it is established) or uncertain. firewall.manage
 * may close one, or every one not allowed (preview first); the client's own
 * connections are never closed.
 */
import { apiGet, apiPost } from '../../api.js';
import { checkPermission } from '../../app.js';
import { t } from '../../i18n.js';
import { escapeHtml, showToast, confirmDialog, formatBytes } from '../../utils.js';
import { openSidePanel, gotoRule } from './tools.js';
import { closeDeniedSessions } from './shared.js';

const PROTO = { 1: 'icmp', 6: 'tcp', 17: 'udp' };
const BADGE = { allowed: 'bg-success-lt', denied: 'bg-danger-lt', uncertain: 'bg-warning-lt' };

function endpoint(tuple, port) {
    return `${tuple.src}${port != null ? ':' + port : ''}`;
}

/** "src:sport → dst:dport" of the original direction, with the DNAT target. */
function connText(s) {
    const o = s.orig;
    const to = s.reply && s.reply.src !== o.dst ? ` (→ ${s.reply.src}${s.reply.sport != null ? ':' + s.reply.sport : ''})` : '';
    return `${endpoint(o, o.sport)} → ${o.dst}${o.dport != null ? ':' + o.dport : ''}${to}`;
}

function verdictOf(s) {
    const v = s.verdict;
    if (!v) return { key: 'uncertain', label: '?' };
    if (v.decision === 'allowed' && !v.hook) return { key: 'allowed', label: t('firewall.sessions.outbound') };
    return { key: v.decision, label: t(`firewall.sessions.${v.decision}`) };
}

/**
 * The firewall page rows of the rule behind a verdict, best first (rule
 * comments: core/firewall/ir.py; auto rows: GET /firewall/rules). None for
 * engine built-ins and module chains.
 */
function ruleRows(comment) {
    if (!comment) return [];
    let m = /^ID_(.+)$/.exec(comment);
    if (m) return [m[1]];
    m = /^MADMIN_AUTO_(DNAT|RDR|HAIRPIN|NAT)_(.+)$/.exec(comment);
    if (m) {
        const auto = { DNAT: 'auto-dnat-', RDR: 'auto-rdr-', HAIRPIN: 'auto-hairpin-fwd-', NAT: 'auto-nat-' }[m[1]];
        return [auto + m[2], m[2]];
    }
    if (comment === 'MADMIN_INPUT_IMPLICIT_DENY') return ['auto-input-implicit-deny'];
    if (comment === 'MADMIN_IMPLICIT_DENY') return ['auto-implicit-deny'];
    return [];
}

function ruleText(v) {
    if (!v || !v.hook) return '';
    return [v.hook, v.chain && v.chain !== v.hook ? v.chain : null, v.rule].filter(Boolean).join(' · ');
}

export function openSessions() {
    const canManage = checkPermission('firewall.manage');
    const body = `
        <p class="text-muted small">${escapeHtml(t('firewall.sessions.intro'))}</p>
        <div class="d-flex flex-wrap gap-2 mb-2">
            <input type="search" class="form-control form-control-sm w-auto flex-fill" id="ses-filter"
                   placeholder="${escapeHtml(t('firewall.sessions.filter'))}">
            <select class="form-select form-select-sm w-auto" id="ses-decision">
                <option value="">${escapeHtml(t('firewall.sessions.all'))}</option>
                <option value="allowed">${escapeHtml(t('firewall.sessions.allowed'))}</option>
                <option value="denied">${escapeHtml(t('firewall.sessions.denied'))}</option>
                <option value="uncertain">${escapeHtml(t('firewall.sessions.uncertain'))}</option>
            </select>
            <label class="form-check form-switch m-0 align-self-center">
                <input class="form-check-input" type="checkbox" id="ses-local">
                <span class="form-check-label small">${escapeHtml(t('firewall.sessions.showLocal'))}</span>
            </label>
            <button type="button" class="btn btn-sm btn-outline-secondary" id="ses-refresh">
                <i class="ti ti-refresh me-1"></i>${escapeHtml(t('firewall.sessions.refresh'))}
            </button>
            ${canManage ? `
            <button type="button" class="btn btn-sm btn-outline-danger" id="ses-close-denied">
                <i class="ti ti-plug-x me-1"></i>${escapeHtml(t('firewall.sessions.closeDenied'))}
            </button>` : ''}
        </div>
        <div class="text-muted small mb-1" id="ses-count"></div>
        <div class="table-responsive">
            <table class="table table-sm table-vcenter card-table">
                <thead><tr>
                    <th>${escapeHtml(t('firewall.protocol'))}</th>
                    <th>${escapeHtml(t('firewall.sessions.traffic'))}</th>
                    <th>${escapeHtml(t('firewall.sessions.state'))}</th>
                    <th>${escapeHtml(t('firewall.sessions.verdict'))}</th>
                    <th></th>
                </tr></thead>
                <tbody id="ses-rows">
                    <tr><td colspan="5" class="text-center py-3"><span class="spinner-border spinner-border-sm"></span></td></tr>
                </tbody>
            </table>
        </div>`;

    const { el, oc } = openSidePanel({
        title: t('firewall.sessions.panelTitle'), icon: 'ti-plug-connected', body, width: 'min(1000px, 96vw)',
        onShown: () => load(),
    });
    const rowsEl = el.querySelector('#ses-rows');
    const countEl = el.querySelector('#ses-count');
    const filterEl = el.querySelector('#ses-filter');
    const decisionEl = el.querySelector('#ses-decision');
    const localEl = el.querySelector('#ses-local');
    let data = { sessions: [], total: 0, truncated: false, client_ip: '' };

    async function load() {
        try {
            data = await apiGet('/firewall/sessions?limit=2000');
        } catch (e) {
            rowsEl.innerHTML = `<tr><td colspan="5"><div class="alert alert-danger m-0">${escapeHtml(e?.message || '')}</div></td></tr>`;
            countEl.textContent = '';
            return;
        }
        render();
    }

    // nginx → backend on 127.0.0.1:8000, PostgreSQL, the resolver: one per
    // API call, lingering in TIME_WAIT; hidden unless asked for
    function isLocal(s) {
        return s.orig.src.startsWith('127.') && s.orig.dst.startsWith('127.');
    }

    function mine(s) {
        return data.client_ip && (s.orig.src === data.client_ip || s.orig.dst === data.client_ip);
    }

    function render() {
        const q = filterEl.value.trim().toLowerCase();
        const want = decisionEl.value;
        const list = data.sessions.filter(s => {
            if (!localEl.checked && isLocal(s)) return false;
            if (want && verdictOf(s).key !== want) return false;
            return !q || connText(s).toLowerCase().includes(q);
        });
        const hidden = localEl.checked ? 0 : data.sessions.filter(isLocal).length;
        countEl.textContent = t('firewall.sessions.count', { shown: list.length, total: data.total })
            + (hidden ? ' · ' + t('firewall.sessions.localHidden', { n: hidden }) : '')
            + (data.truncated ? ' · ' + t('firewall.sessions.truncated', { n: data.sessions.length }) : '');
        if (!list.length) {
            rowsEl.innerHTML = `<tr><td colspan="5" class="text-muted text-center py-3">${escapeHtml(t('firewall.sessions.empty'))}</td></tr>`;
            return;
        }
        rowsEl.innerHTML = list.slice(0, 1000).map(s => {
            const v = verdictOf(s);
            const idx = data.sessions.indexOf(s);
            const traffic = s.bytes != null ? `<div class="text-muted small">${escapeHtml(formatBytes(s.bytes))} · ${Number(s.packets) || 0} pkt</div>` : '';
            return `
            <tr data-idx="${idx}">
                <td>${escapeHtml(PROTO[s.proto] || String(s.proto))}</td>
                <td><code>${escapeHtml(connText(s))}</code>${mine(s) ? ` <span class="badge bg-blue-lt">${escapeHtml(t('firewall.sessions.yours'))}</span>` : ''}${traffic}</td>
                <td class="small">${escapeHtml(s.tcp_state || (s.assured ? 'assured' : ''))}${s.offloaded
                    ? ` <span class="badge bg-purple-lt" title="${escapeHtml(t('firewall.sessions.fastPathHint'))}"><i class="ti ti-bolt"></i> ${escapeHtml(t('firewall.sessions.fastPath'))}</span>` : ''}</td>
                <td><span class="badge ${BADGE[v.key] || 'bg-secondary-lt'}">${escapeHtml(v.label)}</span>
                    <div class="text-muted small text-truncate" style="max-width: 22rem">${ruleRows(s.verdict?.rule).length
                        ? `<a href="#" class="ses-goto" title="${escapeHtml(t('firewall.sessions.gotoRule'))}"><i class="ti ti-arrow-right me-1"></i>${escapeHtml(ruleText(s.verdict))}</a>`
                        : escapeHtml(ruleText(s.verdict))}</div></td>
                <td class="text-end">${canManage && !mine(s) ? `
                    <button type="button" class="btn btn-sm btn-ghost-danger ses-close" title="${escapeHtml(t('firewall.sessions.close'))}">
                        <i class="ti ti-plug-x"></i></button>` : ''}</td>
            </tr>`;
        }).join('');
    }

    filterEl.addEventListener('input', render);
    decisionEl.addEventListener('change', render);
    localEl.addEventListener('change', render);
    el.querySelector('#ses-refresh').addEventListener('click', load);
    el.querySelector('#ses-close-denied')?.addEventListener('click', async () => {
        await closeDeniedSessions();
        await load();
    });
    rowsEl.addEventListener('click', async (e) => {
        const link = e.target.closest('.ses-goto');
        if (link) {
            e.preventDefault();
            const s = data.sessions[Number(link.closest('tr').dataset.idx)];
            oc.hide();
            if (!s || !(await gotoRule(ruleRows(s.verdict?.rule)))) {
                showToast(t('firewall.sessions.ruleNotShown'), 'info');
            }
            return;
        }
        if (!e.target.closest('.ses-close')) return;
        const s = data.sessions[Number(e.target.closest('tr').dataset.idx)];
        if (!s) return;
        const ok = await confirmDialog(t('firewall.sessions.close'),
            t('firewall.sessions.closeConfirm', { conn: connText(s) }), t('firewall.sessions.close'), 'btn-danger');
        if (!ok) return;
        try {
            const res = await apiPost('/firewall/sessions/close',
                { sessions: [{ id: s.id, proto: s.proto, orig: s.orig, zone: s.zone }] });
            showToast(t(res.closed ? 'firewall.sessions.closed' : 'firewall.sessions.gone'), res.closed ? 'success' : 'info');
        } catch (err) {
            showToast(err?.message || '', 'error');
        }
        await load();
    });
}
