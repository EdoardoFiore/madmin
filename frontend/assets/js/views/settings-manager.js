/**
 * MADMIN - the manager in Settings (customer's superusers only, never a
 * manager support account).
 *
 * Card "Manager" (above Gestione sistema): the link (which manager, reports
 * arriving or not, what it sees: managed or presence only, leaving it) and
 * the support access the customer allows: the consent (1-24 hours), the
 * standing "sempre consentita", an operator's request, the access open now.
 * After leaving with the repository kept: which manager, and dropping it.
 * A standalone instance (no manager): the release repository it chose (an
 * https:// URL, its CA optional, what to do: nothing, notify, install the
 * security releases), changed with the password again.
 * Updates: the signed release index as it concerns this installation
 * (supported until, newer releases, what they fix), the automatic update
 * planned (security, end of support: postponed once), installing a newer
 * release now, uploading a signed .release (also without a repository).
 * Backup section: the archives the manager keeps for this instance, listed
 * like the other repositories; the restore happens here (the manager never
 * restores).
 */
import { _extractDetail, apiDelete, apiFetch, apiGet, apiPost, apiPut } from '../api.js';
import { getUser } from '../app.js';
import { t } from '../i18n.js';
import {
    actionAttrs, changeActionAttrs, confirmDialog, escapeHtml, formatBytes, formatDate, reauthDialog, registerActions,
    showToast,
} from '../utils.js';
import {
    giveConsent, kindsLabel, onManagerStatus, refreshManagerStatus, rejectRequest, userHasOtp, withdrawConsent,
} from '../manager-support.js';

let unsubscribe = null;
let status = null;

/** The customer's own superusers decide about the manager. */
export function canSeeManager() {
    const u = getUser();
    return !!(u?.is_superuser && !u?.is_manager_support);
}

function timeOf(unix) {
    return new Date(unix * 1000).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' });
}

// --- Card ---

export function managerCardHtml() {
    if (!canSeeManager()) return '';
    return `
            <div class="col-12">
                <div class="card" id="settings-manager-card">
                    <div class="card-header">
                        <h3 class="card-title"><i class="ti ti-building-broadcast-tower me-2"></i>${escapeHtml(t('manager.title'))}</h3>
                        <div class="card-actions" id="mgr-link-badge"></div>
                    </div>
                    <div class="card-body py-3" id="mgr-card">
                        <div class="text-muted small">${escapeHtml(t('common.loading'))}</div>
                    </div>
                    <div class="card-body border-top py-3 d-none" id="mgr-updates"></div>
                </div>
            </div>`;
}

const isPresence = s => s.mode === 'presence';

const isStandalone = s => !s.enrolled && !s.repo && !s.pending && !s.revoked;

function linkBadge(s) {
    if (!s.enrolled && s.repo) {
        return `<span class="badge bg-azure-lt">${escapeHtml(t('manager.link.repoShort'))}</span>`;
    }
    if (isStandalone(s)) {
        return `<span class="badge bg-secondary-lt">${escapeHtml(t('manager.link.standaloneShort'))}</span>`;
    }
    if (!s.enrolled) {
        return `<span class="badge bg-secondary-lt">${escapeHtml(t(s.revoked ? 'manager.link.revokedShort'
            : s.pending ? 'manager.link.pendingShort' : 'manager.link.noneShort'))}</span>`;
    }
    return s.connected
        ? `<span class="badge bg-green-lt"><span class="status-dot bg-green me-1"></span>${escapeHtml(t('manager.link.connected'))}</span>`
        : `<span class="badge bg-red-lt"><span class="status-dot bg-red me-1"></span>${escapeHtml(t('manager.link.disconnected'))}</span>`;
}

function linkHtml(s) {
    const rows = [
        [t('manager.link.url'), `<code>${escapeHtml(s.manager_url)}</code>`],
        [t('manager.link.instance'), `<code class="small">${escapeHtml(s.instance_id)}</code>`],
    ];
    if (s.status_at) rows.push([t('manager.link.lastReport'), escapeHtml(formatDate(s.status_at))]);
    const modes = ['managed', 'presence'].map(m => `
        <input type="radio" class="btn-check" name="mgr-mode" id="mgr-mode-${m}" value="${m}" ${s.mode === m ? 'checked' : ''}
               ${changeActionAttrs('mgrMode')}>
        <label class="btn btn-sm py-0" for="mgr-mode-${m}" title="${escapeHtml(t(`manager.mode.${m}Hint`))}">${escapeHtml(t(`manager.mode.${m}`))}</label>`).join('');
    rows.push([t('manager.mode.title'), `<div class="btn-group" role="group" aria-label="${escapeHtml(t('manager.mode.title'))}">${modes}</div>`]);
    return `
        <div class="small">
            ${rows.map(([k, v]) => `<div class="d-flex align-items-center gap-2 mb-1"><span class="text-secondary text-nowrap" style="min-width: 6.5rem">${escapeHtml(k)}</span><span class="text-break">${v}</span></div>`).join('')}
            ${s.error ? `<div class="text-danger mt-1">${escapeHtml(s.error)}</div>` : ''}
            <button class="btn btn-sm btn-ghost-danger px-0 mt-1" ${actionAttrs('mgrDisconnect')}>
                <i class="ti ti-plug-connected-x me-1"></i>${escapeHtml(t('manager.leave.button'))}</button>
        </div>`;
}

function repoHtml(s) {
    return `
        <div class="d-flex flex-wrap align-items-center gap-2 small">
            <div class="flex-fill text-secondary">
                ${escapeHtml(t('manager.repo.text', { url: s.repo.url, at: formatDate(s.repo.at) }))}
                <div>${escapeHtml(t('manager.link.howto'))}</div>
            </div>
            <button class="btn btn-sm btn-outline-danger" ${actionAttrs('mgrRepoForget')}>${escapeHtml(t('manager.repo.forget'))}</button>
        </div>`;
}

function customRepoHtml(s) {
    const r = s.custom_repo;
    const title = `<div class="small fw-bold text-uppercase text-secondary mt-3 mb-1">${escapeHtml(t('manager.custom.title'))}</div>`;
    if (!r) {
        return `${title}
        <div class="d-flex flex-wrap align-items-center gap-2 small">
            <div class="flex-fill text-secondary">${escapeHtml(t('manager.custom.none'))}</div>
            <button class="btn btn-sm btn-outline-primary" ${actionAttrs('mgrRepoSet')}>
                <i class="ti ti-database-cog me-1"></i>${escapeHtml(t('manager.custom.set'))}</button>
        </div>`;
    }
    return `${title}
        <div class="d-flex flex-wrap align-items-center gap-2 small">
            <div class="flex-fill">
                <code>${escapeHtml(r.url)}</code>
                ${r.ca ? `<span class="badge bg-azure-lt ms-1">${escapeHtml(t('manager.custom.ca'))}</span>` : ''}
                <div class="text-secondary">${escapeHtml(t(`manager.custom.check.${r.check}`))}</div>
                <div class="text-secondary">${escapeHtml(t('manager.custom.setBy', { user: r.by, at: formatDate(r.at) }))}</div>
            </div>
            <button class="btn btn-sm btn-outline-secondary" ${actionAttrs('mgrRepoSet')}>${escapeHtml(t('manager.custom.edit'))}</button>
            <button class="btn btn-sm btn-outline-danger" ${actionAttrs('mgrRepoRemove')}>${escapeHtml(t('manager.custom.remove'))}</button>
        </div>`;
}

function supportHtml(s) {
    const sup = s.support;
    const parts = [];
    if (sup.request) {
        const r = sup.request;
        parts.push(`
            <div class="alert alert-warning py-2 mb-2">
                <div class="d-flex flex-wrap align-items-center gap-2">
                    <div class="flex-fill small">
                        <strong>${escapeHtml(t('manager.request.title', { operator: r.operator }))}</strong>
                        ${escapeHtml(kindsLabel(r.kinds))}${r.reason ? ` · ${escapeHtml(r.reason)}` : ''}
                        <span class="text-secondary"> · ${escapeHtml(t('manager.request.until', { at: timeOf(r.expires_at) }))}</span>
                    </div>
                    <button class="btn btn-sm btn-outline-secondary" ${actionAttrs('mgrReject', r.id)}>${escapeHtml(t('manager.request.reject'))}</button>
                    <button class="btn btn-sm btn-warning" ${actionAttrs('mgrAllowRequest', r.id)}>
                        <i class="ti ti-check me-1"></i>${escapeHtml(t('manager.request.allow'))}</button>
                </div>
            </div>`);
    }
    const c = sup.consent;
    const line = c
        ? `<span class="badge bg-red-lt me-1">${escapeHtml(t('manager.consent.active'))}</span>
           ${escapeHtml(t('manager.consent.activeText', { kinds: kindsLabel(['ui', 'ssh'].filter(k => c[k])), at: timeOf(c.until) }))}
           <div class="small text-secondary">${[c.reason ? escapeHtml(c.reason) : '', c.by ? escapeHtml(t('manager.consent.by', { user: c.by })) : '']
               .filter(Boolean).join(' · ')}</div>`
        : `<span class="text-secondary">${escapeHtml(t('manager.consent.noneActive'))}</span>`;
    const buttons = c
        ? `<button class="btn btn-sm btn-outline-warning" ${actionAttrs('mgrConsent')}>${escapeHtml(t('manager.consent.change'))}</button>
           <button class="btn btn-sm btn-danger" ${actionAttrs('mgrWithdraw')}><i class="ti ti-hand-stop me-1"></i>${escapeHtml(t('manager.consent.withdraw'))}</button>`
        : `<button class="btn btn-sm btn-warning" ${actionAttrs('mgrConsent')}><i class="ti ti-lifebuoy me-1"></i>${escapeHtml(t('manager.consent.give'))}</button>`;
    parts.push(`
            <div class="d-flex flex-wrap align-items-center gap-2">
                <div class="flex-fill">${line}</div>
                <div class="btn-list">${buttons}</div>
            </div>`);

    const open = [];
    for (const u of sup.open.ui) open.push(escapeHtml(t('manager.open.ui', { user: u })));
    if (sup.open.ssh.open) open.push(escapeHtml(t('manager.open.ssh', { at: timeOf(sup.open.ssh.expires_at) })));
    if (open.length) {
        parts.push(`<div class="small mt-2"><i class="ti ti-plug-connected me-1 text-danger"></i>
            <span class="text-secondary">${escapeHtml(t('manager.open.title'))}:</span> ${open.join(' · ')}</div>`);
    }
    parts.push(`
            <div class="d-flex flex-wrap align-items-center gap-3 mt-2 pt-2 border-top small">
                <span class="text-secondary" title="${escapeHtml(t('manager.standing.hint'))}">
                    ${escapeHtml(t('manager.standing.title'))} <i class="ti ti-info-circle"></i></span>
                <label class="form-check form-switch form-check-inline m-0">
                    <input class="form-check-input" type="checkbox" id="mgr-standing-ui" ${changeActionAttrs('mgrStanding')} ${sup.standing.ui ? 'checked' : ''}>
                    <span class="form-check-label">${escapeHtml(t('manager.kind.ui'))}</span></label>
                <label class="form-check form-switch form-check-inline m-0">
                    <input class="form-check-input" type="checkbox" id="mgr-standing-ssh" ${changeActionAttrs('mgrStanding')} ${sup.standing.ssh ? 'checked' : ''}>
                    <span class="form-check-label">${escapeHtml(t('manager.kind.ssh'))}</span></label>
            </div>`);
    return parts.join('');
}

function draw(s) {
    if (!s) return;
    status = s;
    const badge = document.getElementById('mgr-link-badge');
    const el = document.getElementById('mgr-card');
    if (!el) return;
    if (badge) badge.innerHTML = linkBadge(s);
    if (!s.enrolled && s.repo) {
        el.innerHTML = repoHtml(s);
    } else if (!s.enrolled) {
        el.innerHTML = `<div class="small text-secondary">${escapeHtml(t(s.revoked ? 'manager.link.revoked'
            : s.pending ? 'manager.link.pending' : 'manager.link.none'))} ${escapeHtml(t('manager.link.howto'))}</div>
            ${isStandalone(s) ? customRepoHtml(s) : ''}`;
    } else {
        el.innerHTML = `
            <div class="row g-3">
                <div class="col-lg-4">${linkHtml(s)}</div>
                <div class="col-lg-8">
                    <div class="small fw-bold text-uppercase text-secondary mb-2">${escapeHtml(t('manager.support.title'))}</div>
                    ${isPresence(s) ? `<div class="small text-secondary">${escapeHtml(t('manager.mode.presenceSupport'))}</div>` : supportHtml(s)}
                </div>
            </div>`;
    }
    drawBackupsVisibility(s);
    drawUpdatesVisibility(s);
}

// --- Updates: the repository's signed release index ---

let updatesShown = false;

function drawUpdatesVisibility(s) {
    const el = document.getElementById('mgr-updates');
    if (!el) return;
    // shown to every instance: without a repository, the upload of a .release
    el.classList.remove('d-none');
    if (!updatesShown) {
        updatesShown = true;
        loadUpdates();
    }
}

// A date (YYYY-MM-DD) as a day, without the time formatDate adds
const day = v => (v ? new Date(/^\d{4}-\d\d-\d\d$/.test(v) ? `${v}T00:00:00Z` : v)
    .toLocaleDateString([], { dateStyle: 'medium' }) : '-');

const SECURITY_BADGE = { high: 'bg-orange-lt', critical: 'bg-red-lt' };

function securityBadge(level) {
    if (!SECURITY_BADGE[level]) return '';
    return `<span class="badge ${SECURITY_BADGE[level]} ms-1">${escapeHtml(t(`manager.updates.security.${level}`))}</span>`;
}

const REASON_ICON = { security: 'ti-shield-check', eol: 'ti-calendar-exclamation' };

function autoHtml(u) {
    const a = u.auto;
    if (!a?.enabled) {
        // a standalone instance that checks only, or not even that
        const lines = [];
        if (a?.check && a.check !== 'security_auto') lines.push(escapeHtml(t(`manager.updates.auto.custom.${a.check}`)));
        if (a?.eol && !a.eol.forced_at) lines.push(escapeHtml(t('manager.updates.auto.eolStandalone', { at: day(a.eol.supported_until) })));
        return lines.length ? `<div class="small text-secondary mt-2">${lines.map(l => `<div>${l}</div>`).join('')}</div>` : '';
    }
    const lines = [];
    if (a.planned) {
        lines.push(`<i class="ti ${REASON_ICON[a.planned.reason] || 'ti-download'} me-1"></i>${escapeHtml(t(`manager.updates.auto.planned.${a.planned.reason}`, {
            version: a.planned.version, at: formatDate(a.planned.at) }))}`);
    } else {
        lines.push(`<span class="text-secondary">${escapeHtml(t('manager.updates.auto.none'))}</span>`);
    }
    if (a.last) {
        const cls = a.last.result === 'ok' ? 'text-success' : a.last.result === 'started' ? 'text-secondary' : 'text-danger';
        lines.push(`<span class="${cls}">${escapeHtml(t('manager.updates.auto.last', {
            release: a.last.release_id, at: formatDate(new Date(a.last.at * 1000).toISOString()),
            result: t(`manager.updates.auto.result.${a.last.result}`) }))}</span>`);
    }
    const e = a.eol;
    if (e && !e.forced_at) {
        lines.push(`<span class="text-secondary">${escapeHtml(t('manager.updates.auto.eolStandalone', { at: day(e.supported_until) }))}</span>`);
    } else if (e) {
        let line = escapeHtml(t('manager.updates.auto.eol', { at: day(e.forced_at) }));
        if (e.postponed) line += ` <span class="text-secondary">${escapeHtml(t('manager.updates.auto.postponedBy', { user: e.postponed.by }))}</span>`;
        if (e.can_postpone) {
            line += ` <button class="btn btn-sm btn-ghost-warning py-0 px-1" ${actionAttrs('mgrEolPostpone')}>
                ${escapeHtml(t('manager.updates.auto.postpone', { days: 14 }))}</button>`;
        }
        lines.push(line);
    }
    return `
        <div class="small fw-bold text-uppercase text-secondary mt-3 mb-1">${escapeHtml(t('manager.updates.auto.title'))}
            <span class="text-secondary fw-normal text-lowercase ms-1" title="${escapeHtml(t('manager.updates.auto.hint'))}">
                ${escapeHtml(t('manager.updates.auto.ring', { ring: a.ring }))} <i class="ti ti-info-circle"></i></span></div>
        <div class="small">${lines.map(l => `<div class="mb-1">${l}</div>`).join('')}</div>`;
}

const JOB_ACTIVE = new Set(['queued', 'download', 'verify']);

function jobHtml(u) {
    const j = u.local;
    if (!j) return '';
    if (j.step === 'error') {
        return `<div class="small text-danger mt-2"><i class="ti ti-alert-triangle me-1"></i>${escapeHtml(t('manager.updates.job.error', { release: j.release_id, error: j.error || '' }))}</div>`;
    }
    if (j.step === 'started') {
        return `<div class="small text-success mt-2"><i class="ti ti-player-play me-1"></i>${escapeHtml(t('manager.updates.job.started', { release: j.release_id }))}</div>`;
    }
    const pct = j.step === 'download' && j.pct != null ? ` ${j.pct}%` : '';
    return `<div class="small text-secondary mt-2"><span class="spinner-border spinner-border-sm me-1"></span>${escapeHtml(t(`manager.updates.job.${j.step}`, { release: j.release_id }))}${pct}</div>`;
}

function updatesHtml(u) {
    const rows = [[t('manager.updates.installed'), `<code>${escapeHtml(u.version)}</code>`]];
    const cur = u.current;
    if (cur) {
        let eol = '';
        if (u.eol_days < 0) eol = `<span class="badge bg-red-lt ms-1">${escapeHtml(t('manager.updates.eolPast'))}</span>`;
        else if (u.eol_warn) eol = `<span class="badge bg-orange-lt ms-1">${escapeHtml(t('manager.updates.eolSoon', { days: u.eol_days }))}</span>`;
        rows.push([t('manager.updates.supportedUntil'), `${escapeHtml(day(cur.supported_until))}${eol}`]);
        if (cur.withdrawn) rows.push(['', `<span class="text-danger">${escapeHtml(t('manager.updates.withdrawn'))}</span>`]);
    } else if (u.index) {
        rows.push(['', `<span class="text-secondary">${escapeHtml(t('manager.updates.unlisted'))}</span>`]);
    }
    const notes = [];
    if (u.source) notes.push(escapeHtml(t(`manager.updates.source.${u.source.kind}`, { url: u.source.url })));
    if (u.index) {
        notes.push(escapeHtml(t('manager.updates.index', {
            serial: u.index.serial, key: u.index.signed_by || '', expires: formatDate(u.index.expires),
        })));
    }
    if (u.checked_at) notes.push(escapeHtml(t('manager.updates.checkedAt', { at: formatDate(u.checked_at) })));
    const alerts = [];
    if (!u.source) alerts.push(`<div class="text-secondary">${escapeHtml(t('manager.updates.noSource'))}</div>`);
    else if (u.index?.expired) alerts.push(`<div class="text-danger">${escapeHtml(t('manager.updates.indexExpired', { expires: formatDate(u.index.expires) }))}</div>`);
    else if (!u.index) alerts.push(`<div class="text-secondary">${escapeHtml(t('manager.updates.noIndex'))}</div>`);
    if (u.error) alerts.push(`<div class="text-danger">${escapeHtml(u.error)}</div>`);
    const busy = u.local && JOB_ACTIVE.has(u.local.step);
    const canInstall = !!u.source && !!u.index && !u.index.expired && !busy;
    const newer = u.index ? (u.newer.length ? `
        <div class="small fw-bold text-uppercase text-secondary mt-3 mb-1">${escapeHtml(t('manager.updates.newer'))}${securityBadge(u.security)}</div>
        <ul class="list-unstyled small mb-0">
            ${u.newer.map(r => `<li class="d-flex flex-wrap align-items-center gap-1 mb-1"><code>${escapeHtml(r.version)}</code>
                ${r.channel === 'candidate' ? `<span class="badge bg-purple-lt">${escapeHtml(t('manager.updates.candidate'))}</span>` : ''}
                ${securityBadge(r.security)}
                <span class="text-secondary">${escapeHtml(day(r.published_at))}</span>
                ${r.fixes.length ? `<span class="text-secondary" title="${escapeHtml(r.fixes.map(f => `${f.id} (${f.component})`).join(', '))}">· ${escapeHtml(t('manager.updates.fixes', { count: r.fixes.length }))}</span>` : ''}
                ${canInstall ? `<button class="btn btn-sm btn-ghost-primary py-0 px-1 ms-auto" ${actionAttrs('mgrUpdateInstall', r.release_id, r.version)}>
                    <i class="ti ti-download me-1"></i>${escapeHtml(t('manager.updates.install'))}</button>` : ''}
            </li>`).join('')}
        </ul>` : `<div class="small text-secondary mt-2">${escapeHtml(t('manager.updates.upToDate'))}</div>`) : '';
    return `
        <div class="d-flex flex-wrap align-items-center gap-2 mb-2">
            <div class="small fw-bold text-uppercase text-secondary flex-fill">${escapeHtml(t('manager.updates.title'))}</div>
            <button class="btn btn-sm btn-outline-secondary" ${actionAttrs('mgrUpdateUpload')} ${busy ? 'disabled' : ''}
                    title="${escapeHtml(t('manager.updates.upload.hint'))}">
                <i class="ti ti-upload me-1"></i>${escapeHtml(t('manager.updates.upload.button'))}</button>
            ${u.source ? `<button class="btn btn-sm btn-outline-secondary" ${actionAttrs('mgrUpdatesCheck')}>
                <i class="ti ti-refresh me-1"></i>${escapeHtml(t('manager.updates.check'))}</button>` : ''}
        </div>
        <div class="small">
            ${rows.map(([k, v]) => `<div class="d-flex align-items-center gap-2 mb-1"><span class="text-secondary text-nowrap" style="min-width: 6.5rem">${escapeHtml(k)}</span><span class="text-break">${v}</span></div>`).join('')}
            ${alerts.join('')}
            <div class="text-secondary mt-1">${notes.join(' · ')}</div>
        </div>
        ${jobHtml(u)}
        ${autoHtml(u)}
        ${newer}`;
}

let jobTimer = null;

function drawUpdates(u) {
    const el = document.getElementById('mgr-updates');
    if (!el) return;
    el.innerHTML = updatesHtml(u);
    clearTimeout(jobTimer);
    // follow an update started here until the updater runs (MADMIN restarts)
    if (u.local && JOB_ACTIVE.has(u.local.step)) jobTimer = setTimeout(() => loadUpdates(), 2000);
}

async function loadUpdates(check = false) {
    const el = document.getElementById('mgr-updates');
    if (!el) return;
    try {
        const u = check ? await apiPost('/manager/updates/check', {}) : await apiGet('/manager/updates');
        drawUpdates(u);
        if (check) showToast(t('manager.updates.checked'), 'success');
    } catch (e) {
        if (check) showToast(e.message, 'error', 8000);
        else el.innerHTML = `<div class="small text-danger">${escapeHtml(e.message)}</div>`;
    }
}

async function installRelease(releaseId, version) {
    const creds = await reauthDialog({
        title: t('manager.updates.installTitle'),
        message: t('manager.updates.installMessage', { version }),
        confirmText: t('manager.updates.install'),
        confirmClass: 'btn-primary',
        otp: userHasOtp(),
    });
    if (!creds) return;
    try {
        drawUpdates(await apiPost('/manager/updates/install', { release_id: releaseId, ...creds }));
    } catch (e) {
        showToast(e.message, 'error', 10000);
    }
}

async function postponeEol() {
    const creds = await reauthDialog({
        title: t('manager.updates.auto.postponeTitle'),
        message: t('manager.updates.auto.postponeMessage', { days: 14 }),
        confirmText: t('manager.updates.auto.postpone', { days: 14 }),
        confirmClass: 'btn-warning',
        otp: userHasOtp(),
    });
    if (!creds) return;
    try {
        drawUpdates(await apiPost('/manager/updates/postpone', creds));
        await refreshManagerStatus();
    } catch (e) {
        showToast(e.message, 'error', 10000);
    }
}

function pickFile() {
    return new Promise((resolve) => {
        const input = document.createElement('input');
        input.type = 'file';
        input.accept = '.release';
        input.addEventListener('change', () => resolve(input.files[0] || null), { once: true });
        input.click();
    });
}

async function uploadRelease() {
    const file = await pickFile();
    if (!file) return;
    const creds = await reauthDialog({
        title: t('manager.updates.upload.title'),
        message: t('manager.updates.upload.message', { name: file.name, size: formatBytes(file.size) }),
        confirmText: t('manager.updates.upload.confirm'),
        confirmClass: 'btn-primary',
        otp: userHasOtp(),
    });
    if (!creds) return;
    const el = document.getElementById('mgr-updates');
    let up;
    try {
        up = await apiPost('/manager/updates/upload', { size: file.size, ...creds });
    } catch (e) {
        showToast(e.message, 'error', 10000);
        return;
    }
    const base = `/manager/updates/upload/${encodeURIComponent(up.upload_id)}`;
    const progress = document.createElement('div');
    progress.className = 'small text-secondary mt-2';
    el?.appendChild(progress);
    try {
        for (let offset = 0; offset < file.size; offset += up.chunk) {
            progress.textContent = t('manager.updates.upload.progress', { pct: Math.floor(offset * 100 / file.size) });
            const form = new FormData();
            form.append('offset', String(offset));
            form.append('chunk', file.slice(offset, offset + up.chunk), 'chunk');
            const r = await apiFetch(base, { method: 'PUT', body: form });
            if (!r.ok) throw new Error(_extractDetail(await r.json().catch(() => ({ detail: `HTTP ${r.status}` }))));
        }
        progress.textContent = t('manager.updates.upload.checking');
        drawUpdates(await apiPost(`${base}/install`, {}));
    } catch (e) {
        progress.remove();
        apiDelete(base).catch(() => {});
        showToast(e.message, 'error', 10000);
    }
}

async function saveStanding() {
    const ui = !!document.getElementById('mgr-standing-ui')?.checked;
    const ssh = !!document.getElementById('mgr-standing-ssh')?.checked;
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
        draw(status);
        showToast(e.message, 'error', 8000);
    }
}

// --- Link mode, leaving ---

async function saveMode() {
    const mode = document.querySelector('input[name="mgr-mode"]:checked')?.value;
    if (!mode || mode === status?.mode) return;
    let body = { mode };
    if (mode === 'presence') {
        const ok = await confirmDialog(t('manager.mode.title'), t('manager.mode.toPresence'), t('common.confirm'),
            'btn-warning', false, null);
        if (!ok) { draw(status); return; }
    } else {
        const creds = await reauthDialog({
            title: t('manager.mode.title'),
            message: t('manager.mode.toManaged'),
            confirmText: t('common.save'),
            confirmClass: 'btn-primary',
            otp: userHasOtp(),
        });
        if (!creds) { draw(status); return; }
        body = { ...body, ...creds };
    }
    try {
        draw(await apiPut('/manager/mode', body));
        await refreshManagerStatus();
        showToast(t('manager.mode.saved'), 'success');
    } catch (e) {
        draw(status);
        showToast(e.message, 'error', 8000);
    }
}

async function leave() {
    const licensed = Object.keys(status?.licenses || {});
    if (licensed.length) {
        showToast(t('manager.leave.licenses', { features: licensed.join(', ') }), 'error', 10000);
        return;
    }
    const option = (value, checked) => `
        <label class="form-selectgroup-item flex-fill">
            <input type="radio" name="mgr-leave" value="${value}" class="form-selectgroup-input" ${checked ? 'checked' : ''}>
            <div class="form-selectgroup-label d-flex align-items-start p-3 text-start">
                <span class="form-selectgroup-check me-3 mt-1"></span>
                <span><strong>${escapeHtml(t(`manager.leave.${value}`))}</strong>
                    <span class="d-block small text-secondary">${escapeHtml(t(`manager.leave.${value}Hint`))}</span></span>
            </div>
        </label>`;
    const creds = await reauthDialog({
        title: t('manager.leave.title'),
        html: true,
        message: `<p>${escapeHtml(t('manager.leave.message', { url: status?.manager_url || '' }))}</p>
            <div class="form-selectgroup form-selectgroup-boxes d-flex flex-column">${option('keepRepo', true)}${option('isolate', false)}</div>`,
        confirmText: t('manager.leave.confirm'),
        confirmClass: 'btn-danger',
        otp: userHasOtp(),
        collect: el => ({ keep_repo: el.querySelector('input[name="mgr-leave"]:checked')?.value !== 'isolate' }),
    });
    if (!creds) return;
    try {
        draw(await apiPost('/manager/disconnect', creds));
        await refreshManagerStatus();
        showToast(t('manager.leave.done'), 'success');
    } catch (e) {
        showToast(e.message, 'error', 10000);
    }
}

function repoForm(v) {
    const checks = ['off', 'notify', 'security_auto'].map(c =>
        `<option value="${c}" ${v.check === c ? 'selected' : ''}>${escapeHtml(t(`manager.custom.checkShort.${c}`))}</option>`).join('');
    return `
        <div class="mb-3">
            <label class="form-label required" for="mgr-repo-url">${escapeHtml(t('manager.custom.url'))}</label>
            <input type="url" class="form-control font-monospace" id="mgr-repo-url" maxlength="300" required
                   placeholder="https://manager.example.com:8443/repo" value="${escapeHtml(v.url || '')}">
            <div class="form-hint">${escapeHtml(t('manager.custom.urlHint'))}</div>
        </div>
        <div class="mb-3">
            <label class="form-label" for="mgr-repo-check">${escapeHtml(t('manager.custom.checkLabel'))}</label>
            <select class="form-select" id="mgr-repo-check">${checks}</select>
            <div class="form-hint">${['off', 'notify', 'security_auto'].map(c => escapeHtml(t(`manager.custom.check.${c}`))).join('<br>')}</div>
        </div>
        <div class="mb-3">
            <label class="form-label" for="mgr-repo-ca">${escapeHtml(t('manager.custom.caLabel'))}</label>
            <textarea class="form-control font-monospace small" id="mgr-repo-ca" rows="4"
                      placeholder="-----BEGIN CERTIFICATE-----">${escapeHtml(v.ca_pem || '')}</textarea>
            <div class="form-hint">${escapeHtml(t('manager.custom.caHint'))}</div>
        </div>
        <div class="small text-secondary">${escapeHtml(t('manager.custom.privacy'))}</div>`;
}

async function setCustomRepo() {
    const cur = status?.custom_repo;
    // the CA is not sent back: kept only when pasted again
    let values = { url: cur?.url || '', check: cur?.check || 'notify', ca_pem: '' };
    for (;;) {
        const creds = await reauthDialog({
            title: t('manager.custom.dialogTitle'),
            html: true,
            message: repoForm(values),
            confirmText: t('manager.custom.save'),
            confirmClass: 'btn-primary',
            otp: userHasOtp(),
            collect: el => ({
                url: el.querySelector('#mgr-repo-url').value.trim(),
                check: el.querySelector('#mgr-repo-check').value,
                ca_pem: el.querySelector('#mgr-repo-ca').value.trim(),
            }),
        });
        if (!creds) return;
        values = { url: creds.url, check: creds.check, ca_pem: creds.ca_pem };
        try {
            draw(await apiPut('/manager/repository', creds));
            await refreshManagerStatus();
            loadUpdates();
            showToast(t('manager.custom.saved'), 'success');
            return;
        } catch (e) {
            // shown, then the form again with what was typed
            showToast(e.message, 'error', 10000);
        }
    }
}

async function removeCustomRepo() {
    const creds = await reauthDialog({
        title: t('manager.custom.remove'),
        message: t('manager.custom.removeMessage'),
        confirmText: t('manager.custom.remove'),
        confirmClass: 'btn-danger',
        otp: userHasOtp(),
    });
    if (!creds) return;
    try {
        draw(await apiPost('/manager/repository/remove', creds));
        await refreshManagerStatus();
        loadUpdates();
        showToast(t('manager.custom.removed'), 'success');
    } catch (e) {
        showToast(e.message, 'error', 8000);
    }
}

async function forgetRepo() {
    const creds = await reauthDialog({
        title: t('manager.repo.forget'),
        message: t('manager.repo.forgetMessage'),
        confirmText: t('manager.repo.forget'),
        confirmClass: 'btn-danger',
        otp: userHasOtp(),
    });
    if (!creds) return;
    try {
        draw(await apiPost('/manager/repo/forget', creds));
        await refreshManagerStatus();
    } catch (e) {
        showToast(e.message, 'error', 8000);
    }
}

// --- Backup section: the manager as a repository ---

export function managerBackupsHtml() {
    if (!canSeeManager()) return '';
    return `
                    <div class="d-none" id="mgr-backups-section">
                        <div class="card-header d-flex justify-content-between align-items-center">
                            <h4 class="card-title m-0"><i class="ti ti-building-broadcast-tower me-2"></i>${escapeHtml(t('manager.backups.title'))}</h4>
                            <button class="btn btn-sm btn-outline-secondary" ${actionAttrs('mgrBackupsReload')} title="${escapeHtml(t('common.refresh'))}">
                                <i class="ti ti-refresh"></i></button>
                        </div>
                        <div class="card-body pt-2">
                            <div class="table-responsive">
                                <table class="table table-vcenter card-table">
                                    <thead><tr>
                                        <th>${escapeHtml(t('manager.backups.origin'))}</th>
                                        <th>${escapeHtml(t('manager.backups.size'))}</th>
                                        <th>${escapeHtml(t('manager.backups.date'))}</th>
                                        <th class="text-end">${escapeHtml(t('common.actions'))}</th>
                                    </tr></thead>
                                    <tbody id="mgr-backups-body"></tbody>
                                </table>
                            </div>
                        </div>
                    </div>`;
}

let backupsShown = false;

function drawBackupsVisibility(s) {
    const section = document.getElementById('mgr-backups-section');
    if (!section) return;
    section.classList.toggle('d-none', !s.enrolled || isPresence(s));
    if (s.enrolled && !isPresence(s) && !backupsShown) {
        backupsShown = true;
        loadBackups();
    }
}

async function loadBackups() {
    const body = document.getElementById('mgr-backups-body');
    if (!body) return;
    body.innerHTML = `<tr><td colspan="4" class="text-center text-muted">${escapeHtml(t('common.loading'))}</td></tr>`;
    let rows;
    try {
        rows = await apiGet('/manager/backups');
    } catch (e) {
        body.innerHTML = `<tr><td colspan="4" class="text-danger">${escapeHtml(e.message)}</td></tr>`;
        return;
    }
    body.innerHTML = rows.length ? rows.map(b => `
        <tr>
            <td>${escapeHtml(b.label || b.origin || '')}</td>
            <td>${b.size != null ? escapeHtml(formatBytes(b.size)) : ''}</td>
            <td>${escapeHtml(formatDate(b.created_at))}</td>
            <td class="text-end"><button class="btn btn-sm btn-outline-danger" ${actionAttrs('mgrRestore', b.id, b.created_at)}>
                <i class="ti ti-restore me-1"></i>${escapeHtml(t('manager.backups.restore'))}</button></td>
        </tr>`).join('')
        : `<tr><td colspan="4" class="text-center text-muted">${escapeHtml(t('manager.backups.none'))}</td></tr>`;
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
    mgrConsent: () => giveConsent({ kinds: ['ui'], reason: status?.support?.consent?.reason || '' }),
    mgrAllowRequest: (id) => {
        const r = status?.support?.request;
        return giveConsent({ kinds: r?.kinds || ['ui'], requestId: id, reason: r?.reason || '' });
    },
    mgrReject: (id) => rejectRequest(id),
    mgrWithdraw: () => withdrawConsent(),
    mgrStanding: () => saveStanding(),
    mgrMode: () => saveMode(),
    mgrDisconnect: () => leave(),
    mgrRepoForget: () => forgetRepo(),
    mgrRepoSet: () => setCustomRepo(),
    mgrRepoRemove: () => removeCustomRepo(),
    mgrRestore: (id, createdAt) => restore(id, createdAt),
    mgrBackupsReload: () => loadBackups(),
    mgrUpdatesCheck: () => loadUpdates(true),
    mgrUpdateInstall: (id, version) => installRelease(id, version),
    mgrUpdateUpload: () => uploadRelease(),
    mgrEolPostpone: () => postponeEol(),
});

/** After the settings page is in the DOM: draw both parts and follow the status. */
export async function initManagerSettings() {
    if (!canSeeManager()) return;
    backupsShown = false;
    updatesShown = false;
    if (unsubscribe) unsubscribe();
    unsubscribe = onManagerStatus(draw);
    draw(await refreshManagerStatus());
}
