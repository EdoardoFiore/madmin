/**
 * MADMIN - A form in a modal
 */

import { showToast, escapeHtml } from './utils.js';
import { t } from './i18n.js';

/** A modal of its own, removed when closed. `submit(form)` closes it unless it throws. */
export function formModal({ id, title, body, submitLabel, size = '', submit }) {
    document.getElementById(id)?.remove();
    const el = document.createElement('div');
    el.className = 'modal modal-blur fade';
    el.id = id;
    el.tabIndex = -1;
    el.innerHTML = `
        <div class="modal-dialog ${size}">
            <form class="modal-content" autocomplete="off">
                <div class="modal-header">
                    <h5 class="modal-title">${escapeHtml(title)}</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="${escapeHtml(t('common.close'))}"></button>
                </div>
                <div class="modal-body">${body}</div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-link" data-bs-dismiss="modal">${escapeHtml(t('common.cancel'))}</button>
                    <button type="submit" class="btn btn-primary">${escapeHtml(submitLabel)}</button>
                </div>
            </form>
        </div>`;
    document.body.appendChild(el);
    const modal = new bootstrap.Modal(el);
    el.querySelector('form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const button = el.querySelector('button[type="submit"]');
        button.disabled = true;
        try {
            await submit(el);
            modal.hide();
        } catch (error) {
            showToast(t('common.errorPrefix') + error.message, 'error');
        } finally {
            button.disabled = false;
        }
    });
    el.addEventListener('hidden.bs.modal', () => el.remove());
    modal.show();
    return el;
}
