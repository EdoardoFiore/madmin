/**
 * MADMIN - Firewall configuration versions (side panel).
 *
 * Every apply that changed the configuration is a numbered version
 * (core/versions). The panel lists them with their status (confirmed, to
 * confirm, rolled back), shows the changes against the parent version and,
 * for firewall.manage, restores one: the restore is applied as a new
 * "rollback" version, on trial like any change to management access.
 */
import { apiGet, apiPost } from '../../api.js';
import { checkPermission } from '../../app.js';
import { t } from '../../i18n.js';
import { escapeHtml, showToast, confirmDialog, formatDate } from '../../utils.js';
import { openSidePanel } from './tools.js';

const PAGE = 30;

const STATUS_BADGE = {
    confirmed: 'bg-success-lt',
    pending: 'bg-warning-lt',
    rolled_back: 'bg-secondary-lt',
};

function statusBadge(status) {
    const key = `firewall.commit.status_${status}`;
    const label = t(key);
    return `<span class="badge ${STATUS_BADGE[status] || 'bg-secondary-lt'}">${escapeHtml(label === key ? status : label)}</span>`;
}

function kindLabel(kind) {
    const key = `firewall.commit.kind_${kind}`;
    const label = t(key);
    return escapeHtml(label === key ? kind : label);
}

function summaryLine(summary) {
    const parts = Object.entries(summary || {}).map(([path, c]) =>
        `<span class="me-2"><code>${escapeHtml(path)}</code> <span class="text-success">+${Number(c.added)}</span> <span class="text-danger">−${Number(c.removed)}</span></span>`);
    return parts.join('') || `<span class="text-muted">${escapeHtml(t('firewall.commit.noChanges'))}</span>`;
}

function itemText(item) {
    if (item && typeof item === 'object') {
        const name = item.name ?? item.comment ?? item.id;
        const json = JSON.stringify(item);
        return name ? `${name} — ${json}` : json;
    }
    return String(item);
}

function diffHtml(changes) {
    const entries = Object.entries(changes || {});
    if (!entries.length) return `<div class="text-muted small">${escapeHtml(t('firewall.commit.noChanges'))}</div>`;
    return entries.map(([path, c]) => `
        <div class="mb-2">
            <div class="fw-bold small mb-1"><code>${escapeHtml(path)}</code></div>
            ${(c.added || []).map(i => `<div class="small font-monospace text-success text-break">+ ${escapeHtml(itemText(i))}</div>`).join('')}
            ${(c.removed || []).map(i => `<div class="small font-monospace text-danger text-break">− ${escapeHtml(itemText(i))}</div>`).join('')}
        </div>`).join('');
}

function rowHtml(v, latest, canManage) {
    const restorable = canManage && v.status === 'confirmed' && v.number !== latest;
    return `
        <div class="list-group-item" data-number="${Number(v.number)}">
            <div class="d-flex align-items-start gap-2">
                <div class="fw-bold text-nowrap">#${Number(v.number)}</div>
                <div class="flex-fill">
                    <div class="d-flex flex-wrap gap-2 align-items-center">
                        ${statusBadge(v.status)}
                        <span class="badge bg-blue-lt">${kindLabel(v.kind)}</span>
                        <span class="text-muted small">${escapeHtml(formatDate(v.created_at))} · ${escapeHtml(v.author || '')}</span>
                    </div>
                    ${v.message ? `<div class="small mt-1">${escapeHtml(v.message)}</div>` : ''}
                    <div class="small mt-1">${summaryLine(v.summary)}</div>
                    <div class="ver-diff mt-2 d-none"></div>
                </div>
                <div class="btn-list flex-nowrap">
                    <button type="button" class="btn btn-sm btn-outline-secondary ver-diff-btn">
                        <i class="ti ti-arrows-diff me-1"></i>${escapeHtml(t('firewall.commit.diff'))}
                    </button>
                    ${restorable ? `
                    <button type="button" class="btn btn-sm btn-outline-primary ver-restore-btn">
                        <i class="ti ti-history me-1"></i>${escapeHtml(t('firewall.commit.restore'))}
                    </button>` : ''}
                </div>
            </div>
        </div>`;
}

export function openVersions() {
    const canManage = checkPermission('firewall.manage');
    const body = `
        <div id="ver-list" class="list-group list-group-flush">
            <div class="text-center py-3"><span class="spinner-border spinner-border-sm"></span></div>
        </div>
        <div class="text-center mt-2"><button type="button" class="btn btn-sm btn-outline-secondary d-none" id="ver-more">
            ${escapeHtml(t('firewall.commit.loadMore'))}</button></div>`;

    const { el, oc } = openSidePanel({
        title: t('firewall.commit.historyTitle'), icon: 'ti-history', body, width: 'min(900px, 96vw)',
        onShown: () => load(true),
    });
    const list = el.querySelector('#ver-list');
    const more = el.querySelector('#ver-more');
    let latest = null;
    let oldest = null;

    async function load(reset) {
        let page;
        try {
            page = await apiGet(`/config/versions?limit=${PAGE}${!reset && oldest ? `&before=${oldest}` : ''}`);
        } catch (e) {
            list.innerHTML = `<div class="alert alert-danger">${escapeHtml(e?.message || '')}</div>`;
            return;
        }
        const items = page.items || [];
        if (reset) {
            latest = items.length ? items[0].number : null;
            list.innerHTML = items.length ? '' : `<div class="text-muted text-center py-3">${escapeHtml(t('firewall.commit.empty'))}</div>`;
        }
        list.insertAdjacentHTML('beforeend', items.map(v => rowHtml(v, latest, canManage)).join(''));
        if (items.length) oldest = items[items.length - 1].number;
        more.classList.toggle('d-none', items.length < PAGE || oldest <= 1);
    }

    more.addEventListener('click', () => load(false));

    list.addEventListener('click', async (e) => {
        const row = e.target.closest('[data-number]');
        if (!row) return;
        const number = Number(row.dataset.number);
        if (e.target.closest('.ver-diff-btn')) {
            const box = row.querySelector('.ver-diff');
            if (!box.classList.contains('d-none')) { box.classList.add('d-none'); return; }
            box.classList.remove('d-none');
            box.innerHTML = '<span class="spinner-border spinner-border-sm"></span>';
            try {
                const d = await apiGet(`/config/versions/${number}/diff`);
                box.innerHTML = diffHtml(d.changes);
            } catch (err) {
                box.innerHTML = `<div class="text-danger small">${escapeHtml(err?.message || '')}</div>`;
            }
        } else if (e.target.closest('.ver-restore-btn')) {
            const ok = await confirmDialog(t('firewall.commit.restore'),
                t('firewall.commit.restoreConfirm', { number }), t('firewall.commit.restore'), 'btn-primary');
            if (!ok) return;
            try {
                const res = await apiPost(`/config/versions/${number}/restore`, {});
                showToast(t('firewall.commit.restored', { number }), 'success');
                for (const w of res.warnings || []) showToast(w, 'warning', 8000);
                oc.hide();
                // The rules shown are now the restored ones
                window.dispatchEvent(new HashChangeEvent('hashchange'));
            } catch (err) {
                showToast(err?.message || '', 'error');
            }
        }
    });
}
