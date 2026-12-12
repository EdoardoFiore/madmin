/**
 * MADMIN - "reboot needed" banner, on every page.
 *
 * Security updates (kernel included) are installed every night and the reboot
 * is never automatic: this banner says when installed packages or a newer
 * kernel wait for a reboot, and offers "Riavvia firewall" to who may do it.
 * "Più tardi" hides it until the next login (or until the reason changes).
 */
import { apiGet } from './api.js';
import { t } from './i18n.js';
import { actionAttrs, escapeHtml, registerActions } from './utils.js';
import { rebootHost } from './reboot.js';

const POLL = 5 * 60 * 1000;
const HIDDEN_KEY = 'madmin.rebootBannerHidden';

let el = null;
let canManage = false;
let otp = false;
let state = null;
let timer = null;

function reasonKey(s) {
    return JSON.stringify([s.reboot_packages || [], s.newest_kernel || '']);
}

function needed(s) {
    return !!s && (s.reboot_required || s.kernel_newer);
}

function render() {
    if (!el) return;
    const s = state;
    if (!needed(s) || sessionStorage.getItem(HIDDEN_KEY) === reasonKey(s)) {
        el.classList.add('d-none');
        el.innerHTML = '';
        return;
    }
    const parts = [];
    if (s.kernel_newer) parts.push(t('reboot.banner.kernel', { kernel: s.newest_kernel }));
    const pkgs = (s.reboot_packages || []).filter(p => !p.startsWith('linux-'));
    if (pkgs.length) parts.push(t('reboot.banner.packages', { packages: pkgs.slice(0, 5).join(', ') + (pkgs.length > 5 ? '…' : '') }));
    const scheduled = s.reboot_scheduled_at
        ? t('reboot.banner.scheduled', { at: new Date(s.reboot_scheduled_at * 1000).toLocaleString() })
        : '';
    el.classList.remove('d-none');
    el.innerHTML = `
        <div class="alert alert-info alert-important m-0 rounded-0 border-0 py-2" role="status">
            <div class="container-xl d-flex flex-wrap align-items-center gap-2">
                <i class="ti ti-refresh-alert fs-2"></i>
                <div class="flex-fill">
                    <strong>${escapeHtml(t('reboot.banner.title'))}</strong>
                    ${escapeHtml(parts.join(' · '))}
                    ${scheduled ? `<div class="small opacity-75">${escapeHtml(scheduled)}</div>` : ''}
                </div>
                <button class="btn btn-sm btn-light" ${actionAttrs('rebootBannerLater')}>
                    ${escapeHtml(t('reboot.banner.later'))}
                </button>
                ${canManage && !s.reboot_scheduled_at ? `
                <button class="btn btn-sm btn-danger" ${actionAttrs('rebootBannerReboot')}>
                    <i class="ti ti-power me-1"></i>${escapeHtml(t('settings.rebootHost'))}
                </button>` : ''}
            </div>
        </div>`;
}

async function poll() {
    try {
        state = await apiGet('/system/host');
    } catch {
        // Keep the last state: the panel may be restarting
    }
    render();
    clearTimeout(timer);
    timer = setTimeout(poll, POLL);
}

registerActions({
    rebootBannerLater: () => {
        if (state) sessionStorage.setItem(HIDDEN_KEY, reasonKey(state));
        render();
    },
    rebootBannerReboot: () => rebootHost({ otp }),
});

/**
 * @param {{canManage: boolean, otp: boolean}} opts
 */
export function startRebootBanner(opts) {
    el = document.getElementById('reboot-banner');
    if (!el) return;
    canManage = !!opts.canManage;
    otp = !!opts.otp;
    poll();
}
