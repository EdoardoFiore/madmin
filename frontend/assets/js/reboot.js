/**
 * MADMIN - reboot of the machine ("Riavvia firewall").
 *
 * Shared by the System card of the settings and the reboot banner. The
 * request carries the password (and the 2FA code): a stolen session alone
 * cannot reboot the firewall.
 */
import { apiPost } from './api.js';
import { t } from './i18n.js';
import { escapeHtml, reauthDialog, showToast } from './utils.js';

/**
 * @param {{otp?: boolean}} opts - otp: the user has 2FA (the code is asked too)
 * @returns {Promise<boolean>} true when the reboot was started
 */
export async function rebootHost({ otp = false } = {}) {
    const creds = await reauthDialog({
        title: t('reboot.title'),
        message: `<p>${escapeHtml(t('reboot.message'))}</p>
                  <p class="text-danger mb-0"><i class="ti ti-alert-triangle me-1"></i>${escapeHtml(t('reboot.warning'))}</p>`,
        html: true,
        confirmText: t('reboot.confirm'),
        confirmClass: 'btn-danger',
        otp,
    });
    if (!creds) return false;
    try {
        await apiPost('/system/reboot', creds);
    } catch (e) {
        showToast(e.message, 'error', 8000);
        return false;
    }
    showToast(t('reboot.started'), 'warning', 20000);
    return true;
}
