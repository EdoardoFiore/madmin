/**
 * MADMIN - support access for the manager, decided here.
 *
 * The manager's operators reach this panel (UI) or a root shell (SSH) only
 * when the customer allows it: a consent for 1-24 hours, or the standing
 * "sempre consentita". An operator's request arrives with the reports and is
 * shown in a banner on every page (Consenti / Rifiuta); while a consent is in
 * force the banner says until when, with "Revoca".
 *
 * Shared by the banner and the Manager card in Settings (views/settings-manager.js). Giving access
 * asks the password again (and the 2FA code); taking it back does not.
 */
import { apiGet, apiPost } from './api.js';
import { t } from './i18n.js';
import { actionAttrs, escapeHtml, formatDate, reauthDialog, registerActions, showToast } from './utils.js';

const POLL = 60 * 1000;
const LICENSE_WARN_DAYS = 7;
const HOURS = [1, 2, 4, 8, 12, 24];

let el = null;
let otp = false;
let state = null;
let timer = null;
const listeners = new Set();

export function kindsLabel(kinds) {
    return kinds.map(k => t(`manager.kind.${k}`)).join(' + ');
}

function timeOf(unix) {
    return new Date(unix * 1000).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' });
}

/** Subscribe to the manager status (the page redraws with the banner). */
export function onManagerStatus(fn) {
    listeners.add(fn);
    return () => listeners.delete(fn);
}

function publish(s) {
    state = s;
    render();
    for (const fn of listeners) fn(s);
}

export async function refreshManagerStatus() {
    try {
        publish(await apiGet('/manager'));
    } catch {
        // Keep the last state: the panel may be restarting
    }
    return state;
}

/**
 * Consent dialog: what (UI, SSH), how long, why, then the password. The
 * reason goes to the manager: its operators do not have to give one again.
 * @param {{kinds?: string[], requestId?: string, reason?: string}} opts - a
 *   request preselects its kinds and its reason
 */
export async function giveConsent({ kinds = ['ui'], requestId = null, reason = '' } = {}) {
    const max = state?.support?.consent_hours_max || 24;
    const options = HOURS.filter(h => h <= max)
        .map(h => `<option value="${h}" ${h === 2 ? 'selected' : ''}>${escapeHtml(t('manager.hours', { n: h }))}</option>`)
        .join('');
    const creds = await reauthDialog({
        title: t('manager.consent.title'),
        html: true,
        message: `
            <p>${escapeHtml(t('manager.consent.message'))}</p>
            <label class="form-check">
                <input class="form-check-input" type="checkbox" name="consent-ui" ${kinds.includes('ui') ? 'checked' : ''}>
                <span class="form-check-label">${escapeHtml(t('manager.kind.ui'))}
                    <span class="form-check-description">${escapeHtml(t('manager.consent.uiHint'))}</span></span>
            </label>
            <label class="form-check">
                <input class="form-check-input" type="checkbox" name="consent-ssh" ${kinds.includes('ssh') ? 'checked' : ''}>
                <span class="form-check-label">${escapeHtml(t('manager.kind.ssh'))}
                    <span class="form-check-description">${escapeHtml(t('manager.consent.sshHint'))}</span></span>
            </label>
            <div class="mt-3">
                <label class="form-label">${escapeHtml(t('manager.consent.duration'))}</label>
                <select class="form-select" name="consent-hours">${options}</select>
            </div>
            <div class="mt-3">
                <label class="form-label">${escapeHtml(t('manager.consent.reason'))}</label>
                <textarea class="form-control" name="consent-reason" rows="2" maxlength="500"
                    placeholder="${escapeHtml(t('manager.consent.reasonPlaceholder'))}">${escapeHtml(reason)}</textarea>
                <small class="form-hint">${escapeHtml(t('manager.consent.reasonHint'))}</small>
            </div>`,
        confirmText: t('manager.consent.confirm'),
        confirmClass: 'btn-warning',
        otp,
        collect: (modal) => {
            const ui = modal.querySelector('[name=consent-ui]').checked;
            const ssh = modal.querySelector('[name=consent-ssh]').checked;
            if (!ui && !ssh) {
                showToast(t('manager.consent.none'), 'warning');
                return null;
            }
            return { ui, ssh, hours: parseInt(modal.querySelector('[name=consent-hours]').value, 10),
                     reason: modal.querySelector('[name=consent-reason]').value.trim() };
        },
    });
    if (!creds) return false;
    try {
        publish(await apiPost('/manager/support/consent', { ...creds, request_id: requestId }));
    } catch (e) {
        showToast(e.message, 'error', 8000);
        return false;
    }
    showToast(t('manager.consent.given'), 'success');
    return true;
}

export async function withdrawConsent() {
    try {
        publish(await apiPost('/manager/support/consent/withdraw', {}));
    } catch (e) {
        showToast(e.message, 'error', 8000);
        return false;
    }
    showToast(t('manager.consent.withdrawn'), 'success');
    return true;
}

export async function rejectRequest(id) {
    try {
        publish(await apiPost(`/manager/support/requests/${encodeURIComponent(id)}/reject`, {}));
    } catch (e) {
        showToast(e.message, 'error', 8000);
        return false;
    }
    showToast(t('manager.request.rejected'), 'info');
    return true;
}

export function userHasOtp() {
    return otp;
}

// A date (YYYY-MM-DD or ISO) as a day
const dayOf = v => new Date(/^\d{4}-\d\d-\d\d$/.test(v) ? `${v}T00:00:00Z` : v).toLocaleDateString([], { dateStyle: 'medium' });

function render() {
    if (!el) return;
    const sup = state?.support;
    const request = sup?.request;
    const consent = sup?.consent;
    const blocks = [];
    if (request) {
        blocks.push(`
        <div class="alert alert-warning alert-important m-0 rounded-0 border-0 py-2" role="alert">
            <div class="container-xl d-flex flex-wrap align-items-center gap-2">
                <i class="ti ti-headset fs-2"></i>
                <div class="flex-fill">
                    <strong>${escapeHtml(t('manager.request.title', { operator: request.operator }))}</strong>
                    ${escapeHtml(kindsLabel(request.kinds))}${request.reason ? ` · ${escapeHtml(request.reason)}` : ''}
                    <div class="small opacity-75">${escapeHtml(t('manager.request.until', { at: timeOf(request.expires_at) }))}</div>
                </div>
                <button class="btn btn-sm btn-light" ${actionAttrs('managerReject', request.id)}>
                    ${escapeHtml(t('manager.request.reject'))}
                </button>
                <button class="btn btn-sm btn-dark" ${actionAttrs('managerAllow', request.id)}>
                    <i class="ti ti-check me-1"></i>${escapeHtml(t('manager.request.allow'))}
                </button>
            </div>
        </div>`);
    }
    if (consent) {
        const kinds = ['ui', 'ssh'].filter(k => consent[k]);
        blocks.push(`
        <div class="alert alert-danger alert-important m-0 rounded-0 border-0 py-2" role="status">
            <div class="container-xl d-flex flex-wrap align-items-center gap-2">
                <i class="ti ti-lifebuoy fs-2"></i>
                <div class="flex-fill">
                    <strong>${escapeHtml(t('manager.banner.active', { kinds: kindsLabel(kinds), at: timeOf(consent.until) }))}</strong>
                </div>
                <button class="btn btn-sm btn-light" ${actionAttrs('managerWithdraw')}>
                    <i class="ti ti-hand-stop me-1"></i>${escapeHtml(t('manager.consent.withdraw'))}
                </button>
            </div>
        </div>`);
    }
    // A license token the manager stopped renewing (it renews them a third into
    // their life): the module is not loaded at the next start after it ends
    const soon = Object.entries(state?.licenses || {})
        .filter(([, exp]) => exp * 1000 - Date.now() < LICENSE_WARN_DAYS * 86400000)
        .sort((a, b) => a[1] - b[1]);
    if (soon.length) {
        blocks.push(`
        <div class="alert alert-warning alert-important m-0 rounded-0 border-0 py-2" role="status">
            <div class="container-xl d-flex flex-wrap align-items-center gap-2">
                <i class="ti ti-license fs-2"></i>
                <div class="flex-fill">
                    <strong>${escapeHtml(t('manager.banner.license', { features: soon.map(([f]) => f).join(', '), at: timeOf(soon[0][1]) }))}</strong>
                    <div class="small opacity-75">${escapeHtml(t('manager.banner.licenseHint'))}</div>
                </div>
            </div>
        </div>`);
    }
    // Automatic updates: the one planned within a day and a half (MADMIN
    // restarts), the end of support of this release
    const au = state?.autoupdate;
    if (au?.planned) {
        blocks.push(`
        <div class="alert alert-info alert-important m-0 rounded-0 border-0 py-2" role="status">
            <div class="container-xl d-flex flex-wrap align-items-center gap-2">
                <i class="ti ti-download fs-2"></i>
                <div class="flex-fill">
                    <strong>${escapeHtml(t(`manager.banner.planned.${au.planned.reason}`, { version: au.planned.version, at: formatDate(au.planned.at) }))}</strong>
                    <div class="small opacity-75">${escapeHtml(t('manager.banner.plannedHint'))}</div>
                </div>
                <a class="btn btn-sm btn-light" href="#settings/system">${escapeHtml(t('manager.banner.details'))}</a>
            </div>
        </div>`);
    }
    if (au?.eol) {
        const past = new Date(au.eol.supported_until) < new Date();
        blocks.push(`
        <div class="alert alert-warning alert-important m-0 rounded-0 border-0 py-2" role="status">
            <div class="container-xl d-flex flex-wrap align-items-center gap-2">
                <i class="ti ti-calendar-exclamation fs-2"></i>
                <div class="flex-fill">
                    <strong>${escapeHtml(t(past ? 'manager.banner.eolPast' : 'manager.banner.eol', { version: au.eol.version, date: dayOf(au.eol.supported_until) }))}</strong>
                    <div class="small opacity-75">${escapeHtml(au.eol.forced_at ? t('manager.banner.eolHint', { at: dayOf(au.eol.forced_at) })
                        : t('manager.banner.eolHintStandalone'))}</div>
                </div>
                <a class="btn btn-sm btn-light" href="#settings/system">${escapeHtml(t('manager.banner.details'))}</a>
            </div>
        </div>`);
    }
    // A standalone instance: a security release to install (check "notify"),
    // and always where its releases come from (chosen locally: a change
    // nobody expected shows on every page)
    if (au?.available) {
        blocks.push(`
        <div class="alert alert-warning alert-important m-0 rounded-0 border-0 py-2" role="status">
            <div class="container-xl d-flex flex-wrap align-items-center gap-2">
                <i class="ti ti-shield-exclamation fs-2"></i>
                <div class="flex-fill">
                    <strong>${escapeHtml(t('manager.banner.available', { version: au.available.version }))}</strong>
                    <div class="small opacity-75">${escapeHtml(t('manager.banner.availableHint'))}</div>
                </div>
                <a class="btn btn-sm btn-light" href="#settings/system">${escapeHtml(t('manager.banner.details'))}</a>
            </div>
        </div>`);
    }
    if (au?.repository) {
        blocks.push(`
        <div class="alert alert-secondary m-0 rounded-0 border-0 py-1" role="status">
            <div class="container-xl d-flex flex-wrap align-items-center gap-2 small">
                <i class="ti ti-database-cog"></i>
                <span class="flex-fill" title="${escapeHtml(t('manager.banner.repositoryHint'))}">${escapeHtml(t('manager.banner.repository', { url: au.repository.url }))}</span>
            </div>
        </div>`);
    }
    el.classList.toggle('d-none', blocks.length === 0);
    el.innerHTML = blocks.join('');
}

async function poll() {
    await refreshManagerStatus();
    clearTimeout(timer);
    timer = setTimeout(poll, POLL);
}

registerActions({
    managerAllow: (id) => {
        const request = state?.support?.request;
        return giveConsent({ kinds: request?.kinds || ['ui'], requestId: id, reason: request?.reason || '' });
    },
    managerReject: (id) => rejectRequest(id),
    managerWithdraw: () => withdrawConsent(),
});

/**
 * @param {{otp: boolean}} opts - otp: the user has 2FA (asked when giving access)
 */
export function startManagerBanner(opts) {
    el = document.getElementById('manager-banner');
    otp = !!opts.otp;
    if (!el) return;
    poll();
}
