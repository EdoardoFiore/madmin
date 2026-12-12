/**
 * MADMIN - Manager page (#manager), superusers of the customer only.
 *
 * Collegamento: which manager, reports arriving or not.
 * Assistenza: the consent (1-24 hours), the standing "sempre consentita",
 *   an operator's request, the support access open now.
 * Backup sul manager: the archives the manager keeps for this instance; the
 *   restore happens here (the manager never restores).
 */
import { apiGet, apiPost, apiPut } from '../api.js';
import { t } from '../i18n.js';
import {
    actionAttrs, emptyState, escapeHtml, formatBytes, formatDate, loadingSpinner,
    reauthDialog, registerActions, showToast,
} from '../utils.js';
import {
    giveConsent, kindsLabel, onManagerStatus, refreshManagerStatus, rejectRequest, userHasOtp, withdrawConsent,
} from '../manager-support.js';

let unsubscribe = null;
let status = null;

function timeOf(unix) {
    return new Date(unix * 1000).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' });
}

function badge(ok, yes, no) {
    return `<span class="badge ${ok ? 'bg-green-lt' : 'bg-secondary-lt'}">${escapeHtml(ok ? yes : no)}</span>`;
}

function drawLink(s) {
    const el = document.getElementById('mgr-link');
    if (!el) return;
    if (!s.enrolled) {
        el.innerHTML = `
            <p class="mb-1">${escapeHtml(t(s.revoked ? 'manager.link.revoked' : s.pending ? 'manager.link.pending' : 'manager.link.none'))}</p>
            <p class="text-secondary mb-0">${escapeHtml(t('manager.link.howto'))}</p>`;
        return;
    }
    el.innerHTML = `
        <dl class="row mb-0">
            <dt class="col-sm-4">${escapeHtml(t('manager.link.url'))}</dt>
            <dd class="col-sm-8"><code>${escapeHtml(s.manager_url)}</code></dd>
            <dt class="col-sm-4">${escapeHtml(t('manager.link.instance'))}</dt>
            <dd class="col-sm-8"><code>${escapeHtml(s.instance_id)}</code></dd>
            <dt class="col-sm-4">${escapeHtml(t('manager.link.state'))}</dt>
            <dd class="col-sm-8">${badge(s.connected, t('manager.link.connected'), t('manager.link.disconnected'))}
                ${s.error ? `<div class="small text-danger mt-1">${escapeHtml(s.error)}</div>` : ''}
                ${s.status_at ? `<div class="small text-secondary">${escapeHtml(formatDate(s.status_at))}</div>` : ''}</dd>
            ${s.enrolled_at ? `
            <dt class="col-sm-4">${escapeHtml(t('manager.link.since'))}</dt>
            <dd class="col-sm-8">${escapeHtml(formatDate(s.enrolled_at))}</dd>` : ''}
        </dl>`;
}

function drawSupport(s) {
    const el = document.getElementById('mgr-support');
    if (!el) return;
    if (!s.enrolled) {
        el.innerHTML = `<p class="text-secondary mb-0">${escapeHtml(t('manager.link.none'))}</p>`;
        return;
    }
    const sup = s.support;
    const parts = [];
    if (sup.request) {
        const r = sup.request;
        parts.push(`
        <div class="alert alert-warning">
            <div class="d-flex flex-wrap align-items-center gap-2">
                <div class="flex-fill">
                    <strong>${escapeHtml(t('manager.request.title', { operator: r.operator }))}</strong>
                    ${escapeHtml(kindsLabel(r.kinds))}${r.reason ? `<div>${escapeHtml(r.reason)}</div>` : ''}
                    <div class="small text-secondary">${escapeHtml(t('manager.request.until', { at: timeOf(r.expires_at) }))}</div>
                </div>
                <button class="btn btn-outline-secondary" ${actionAttrs('mgrReject', r.id)}>${escapeHtml(t('manager.request.reject'))}</button>
                <button class="btn btn-warning" ${actionAttrs('mgrAllowRequest', r.id)}>
                    <i class="ti ti-check me-1"></i>${escapeHtml(t('manager.request.allow'))}</button>
            </div>
        </div>`);
    }
    if (sup.consent) {
        const kinds = ['ui', 'ssh'].filter(k => sup.consent[k]);
        parts.push(`
        <div class="d-flex flex-wrap align-items-center gap-2 mb-3">
            <div class="flex-fill">
                <span class="badge bg-red-lt me-1">${escapeHtml(t('manager.consent.active'))}</span>
                ${escapeHtml(t('manager.consent.activeText', { kinds: kindsLabel(kinds), at: timeOf(sup.consent.until) }))}
                ${sup.consent.by ? `<div class="small text-secondary">${escapeHtml(t('manager.consent.by', { user: sup.consent.by }))}</div>` : ''}
            </div>
            <button class="btn btn-outline-warning" ${actionAttrs('mgrConsent')}>${escapeHtml(t('manager.consent.change'))}</button>
            <button class="btn btn-danger" ${actionAttrs('mgrWithdraw')}>
                <i class="ti ti-hand-stop me-1"></i>${escapeHtml(t('manager.consent.withdraw'))}</button>
        </div>`);
    } else {
        parts.push(`
        <div class="d-flex flex-wrap align-items-center gap-2 mb-3">
            <div class="flex-fill text-secondary">${escapeHtml(t('manager.consent.noneActive'))}</div>
            <button class="btn btn-warning" ${actionAttrs('mgrConsent')}>
                <i class="ti ti-lifebuoy me-1"></i>${escapeHtml(t('manager.consent.give'))}</button>
        </div>`);
    }
    const open = [];
    for (const u of sup.open.ui) open.push(`<li>${escapeHtml(t('manager.open.ui', { user: u }))}</li>`);
    if (sup.open.ssh.open) open.push(`<li>${escapeHtml(t('manager.open.ssh', { at: timeOf(sup.open.ssh.expires_at) }))}</li>`);
    parts.push(`
        <h4 class="mt-2">${escapeHtml(t('manager.open.title'))}</h4>
        ${open.length ? `<ul>${open.join('')}</ul>` : `<p class="text-secondary">${escapeHtml(t('manager.open.none'))}</p>`}
        <h4 class="mt-3">${escapeHtml(t('manager.standing.title'))}</h4>
        <p class="text-secondary">${escapeHtml(t('manager.standing.hint'))}</p>
        <label class="form-check form-switch">
            <input class="form-check-input" type="checkbox" id="mgr-standing-ui" ${sup.standing.ui ? 'checked' : ''}>
            <span class="form-check-label">${escapeHtml(t('manager.kind.ui'))}</span>
        </label>
        <label class="form-check form-switch">
            <input class="form-check-input" type="checkbox" id="mgr-standing-ssh" ${sup.standing.ssh ? 'checked' : ''}>
            <span class="form-check-label">${escapeHtml(t('manager.kind.ssh'))}</span>
        </label>
        <button class="btn btn-outline-primary mt-2" ${actionAttrs('mgrStanding')}>${escapeHtml(t('common.save'))}</button>`);
    el.innerHTML = parts.join('');
}

function draw(s) {
    if (!s) return;
    status = s;
    drawLink(s);
    drawSupport(s);
}

async function loadBackups() {
    const el = document.getElementById('mgr-backups');
    if (!el) return;
    if (!status?.enrolled) {
        el.innerHTML = `<p class="text-secondary mb-0">${escapeHtml(t('manager.link.none'))}</p>`;
        return;
    }
    el.innerHTML = loadingSpinner();
    let rows;
    try {
        rows = await apiGet('/manager/backups');
    } catch (e) {
        el.innerHTML = `<div class="text-danger">${escapeHtml(e.message)}</div>`;
        return;
    }
    if (!rows.length) {
        el.innerHTML = emptyState('archive', t('manager.backups.none'));
        return;
    }
    el.innerHTML = `
        <div class="table-responsive">
            <table class="table table-vcenter card-table">
                <thead><tr>
                    <th>${escapeHtml(t('manager.backups.date'))}</th>
                    <th>${escapeHtml(t('manager.backups.size'))}</th>
                    <th>${escapeHtml(t('manager.backups.origin'))}</th>
                    <th class="w-1"></th>
                </tr></thead>
                <tbody>${rows.map(b => `
                    <tr>
                        <td>${escapeHtml(formatDate(b.created_at))}</td>
                        <td>${b.size != null ? escapeHtml(formatBytes(b.size)) : ''}</td>
                        <td>${escapeHtml(b.label || b.origin || '')}</td>
                        <td><button class="btn btn-sm btn-outline-danger" ${actionAttrs('mgrRestore', b.id, b.created_at)}>
                            ${escapeHtml(t('manager.backups.restore'))}</button></td>
                    </tr>`).join('')}
                </tbody>
            </table>
        </div>`;
}

async function saveStanding() {
    const ui = document.getElementById('mgr-standing-ui')?.checked || false;
    const ssh = document.getElementById('mgr-standing-ssh')?.checked || false;
    const before = status?.support?.standing || { ui: false, ssh: false };
    let body = { ui, ssh };
    if ((ui && !before.ui) || (ssh && !before.ssh)) {
        const creds = await reauthDialog({
            title: t('manager.standing.title'),
            message: t('manager.standing.warning'),
            confirmText: t('common.save'),
            confirmClass: 'btn-danger',
            otp: userHasOtp(),
        });
        if (!creds) {
            draw(status);
            return;
        }
        body = { ...body, ...creds };
    }
    try {
        draw(await apiPut('/manager/support/standing', body));
        await refreshManagerStatus();
        showToast(t('manager.standing.saved'), 'success');
    } catch (e) {
        showToast(e.message, 'error', 8000);
    }
}

async function restore(id, createdAt) {
    const creds = await reauthDialog({
        title: t('manager.backups.restoreTitle'),
        html: true,
        message: `<p>${escapeHtml(t('manager.backups.restoreMessage', { date: formatDate(createdAt) }))}</p>
                  <p class="text-danger mb-0"><i class="ti ti-alert-triangle me-1"></i>${escapeHtml(t('manager.backups.restoreWarning'))}</p>`,
        confirmText: t('manager.backups.restore'),
        confirmClass: 'btn-danger',
        otp: userHasOtp(),
    });
    if (!creds) return;
    showToast(t('manager.backups.restoring'), 'info', 20000);
    try {
        await apiPost(`/manager/backups/${encodeURIComponent(id)}/restore`, creds);
    } catch (e) {
        showToast(e.message, 'error', 10000);
        return;
    }
    showToast(t('manager.backups.restored'), 'warning', 30000);
}

registerActions({
    mgrConsent: () => giveConsent({ kinds: ['ui'] }),
    mgrAllowRequest: (id) => giveConsent({ kinds: status?.support?.request?.kinds || ['ui'], requestId: id }),
    mgrReject: (id) => rejectRequest(id),
    mgrWithdraw: () => withdrawConsent(),
    mgrStanding: () => saveStanding(),
    mgrRestore: (id, createdAt) => restore(id, createdAt),
});

export async function render(container) {
    container.innerHTML = `
        <div class="row row-cards">
            <div class="col-lg-5">
                <div class="card">
                    <div class="card-header"><h3 class="card-title">
                        <i class="ti ti-building-broadcast-tower me-2"></i>${escapeHtml(t('manager.link.title'))}</h3></div>
                    <div class="card-body" id="mgr-link">${loadingSpinner()}</div>
                </div>
            </div>
            <div class="col-lg-7">
                <div class="card">
                    <div class="card-header"><h3 class="card-title">
                        <i class="ti ti-lifebuoy me-2"></i>${escapeHtml(t('manager.support.title'))}</h3></div>
                    <div class="card-body" id="mgr-support">${loadingSpinner()}</div>
                </div>
            </div>
            <div class="col-12">
                <div class="card">
                    <div class="card-header"><h3 class="card-title">
                        <i class="ti ti-archive me-2"></i>${escapeHtml(t('manager.backups.title'))}</h3>
                        <div class="card-actions"><button class="btn btn-sm btn-outline-secondary" ${actionAttrs('mgrBackupsReload')}>
                            <i class="ti ti-refresh"></i></button></div></div>
                    <div class="card-body" id="mgr-backups">${loadingSpinner()}</div>
                </div>
            </div>
        </div>`;
    registerActions({ mgrBackupsReload: () => loadBackups() });
    if (unsubscribe) unsubscribe();
    unsubscribe = onManagerStatus(draw);
    draw(await refreshManagerStatus());
    await loadBackups();
}
