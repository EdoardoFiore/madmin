/**
 * MADMIN - firewall commit-confirm banner.
 *
 * A firewall change that touches how the machine is reached (INPUT, the
 * gateway chains, PREROUTING, address sets) is loaded on trial: madmind rolls
 * it back by itself unless it is confirmed before the deadline. This banner,
 * shown on every page, counts down and offers Confirm / Cancel. The backend
 * refuses (409) a confirmation from a client that could not open the panel
 * again: the request itself travels on a connection that was already open.
 */
import { apiGet, apiPost } from './api.js';
import { t } from './i18n.js';
import { escapeHtml, showToast, actionAttrs, registerActions, confirmDialog } from './utils.js';

const IDLE_POLL = 10000;
const PENDING_POLL = 4000;

let el = null;
let canManage = false;
let state = null;
let deadline = 0;          // ms, local clock
let pollTimer = null;
let tickTimer = null;
let busy = false;
let wasPending = false;

function fmt(seconds) {
    const s = Math.max(0, Math.round(seconds));
    return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}

function summaryText(versions) {
    const parts = [];
    for (const v of versions || []) {
        for (const [path, c] of Object.entries(v.summary || {})) {
            const names = (c.names || []).join(', ');
            parts.push(`${path}: +${c.added} −${c.removed}${names ? ` (${names})` : ''}`);
        }
    }
    return parts.join(' · ');
}

function render() {
    if (!el) return;
    if (!state || !state.pending) {
        el.classList.add('d-none');
        el.innerHTML = '';
        return;
    }
    const remaining = deadline ? (deadline - Date.now()) / 1000 : null;
    const authors = [...new Set((state.versions || []).map(v => v.author))].join(', ');
    const summary = summaryText(state.versions);
    el.classList.remove('d-none');
    el.innerHTML = `
        <div class="alert alert-warning alert-important m-0 rounded-0 border-0 py-2" role="alert">
            <div class="container-xl d-flex flex-wrap align-items-center gap-2">
                <i class="ti ti-shield-exclamation fs-2"></i>
                <div class="flex-fill">
                    <strong>${escapeHtml(t('firewall.commit.title'))}</strong>
                    ${remaining !== null
                        ? escapeHtml(t('firewall.commit.countdown', { time: fmt(remaining) }))
                        : escapeHtml(t('firewall.commit.settling'))}
                    ${authors ? `<span class="ms-1 opacity-75">(${escapeHtml(authors)})</span>` : ''}
                    ${summary ? `<div class="small text-truncate opacity-75">${escapeHtml(summary)}</div>` : ''}
                </div>
                ${canManage ? `
                <button class="btn btn-sm btn-light" ${actionAttrs('commitRollback')} ${busy ? 'disabled' : ''}>
                    <i class="ti ti-arrow-back-up me-1"></i>${escapeHtml(t('firewall.commit.rollback'))}
                </button>
                <button class="btn btn-sm btn-success" id="commit-confirm-btn" ${actionAttrs('commitConfirm')} ${busy ? 'disabled' : ''}>
                    <i class="ti ti-check me-1"></i>${escapeHtml(t('firewall.commit.confirm'))}
                </button>` : ''}
            </div>
        </div>`;
}

function schedule(ms) {
    clearTimeout(pollTimer);
    pollTimer = setTimeout(poll, ms);
}

async function poll() {
    try {
        const s = await apiGet('/firewall/commit');
        const lc = s.last_commit;
        if (wasPending && !s.pending && lc && lc.outcome === 'rolled_back') {
            showToast(t(lc.reason === 'timeout' ? 'firewall.commit.expired' : 'firewall.commit.rolledBack'), 'warning', 10000);
        }
        wasPending = !!s.pending;
        state = s;
        deadline = s.remaining !== null && s.remaining !== undefined ? Date.now() + s.remaining * 1000 : 0;
    } catch {
        // Unreachable panel during a trial is what the rollback is for: keep
        // counting down on the last known deadline.
    }
    render();
    schedule(state && state.pending ? PENDING_POLL : IDLE_POLL);
}

function tick() {
    if (state && state.pending) {
        if (deadline && Date.now() >= deadline) schedule(500);
        render();
    }
}

async function act(path, okKey, body = {}) {
    if (busy) return;
    busy = true;
    render();
    let refused = null;
    try {
        const done = await apiPost(path, body);
        if (path.endsWith('/confirm') && done?.outcome !== 'confirmed') {
            // Too late: it went back by itself in the meantime. poll() says so.
            return;
        }
        showToast(t(okKey), 'success');
        wasPending = false;
        // A rollback rewrote the rules: show them again
        if (path.endsWith('/rollback') && location.hash.startsWith('#firewall')) {
            window.dispatchEvent(new HashChangeEvent('hashchange'));
        }
        // Confirmed: offer to close what the new rules no longer allow
        if (path.endsWith('/confirm') && canManage) {
            const { closeDeniedSessions } = await import('./views/firewall/shared.js');
            await closeDeniedSessions({ title: t('firewall.sessions.afterConfirmTitle') });
        }
    } catch (e) {
        if (path.endsWith('/confirm') && e.status === 409 && !body.force) refused = e.message;
        else showToast(e.message, 'error');
    } finally {
        busy = false;
        await poll();
    }
    if (refused && await confirmDialog(t('firewall.commit.refusedTitle'), refused, t('firewall.commit.force'),
                                       'btn-danger', false, '')) {
        await act(path, okKey, { force: true });
    }
}

registerActions({
    commitConfirm: () => act('/firewall/commit/confirm', 'firewall.commit.confirmed'),
    commitRollback: () => act('/firewall/commit/rollback', 'firewall.commit.rolledBack'),
});

/**
 * @param {{canManage: boolean}} opts
 */
export function startCommitBanner(opts) {
    el = document.getElementById('commit-banner');
    if (!el) return;
    canManage = !!opts.canManage;
    // Any change made through the API may have started a trial
    window.addEventListener('madmin:api-mutation', () => schedule(300));
    clearInterval(tickTimer);
    tickTimer = setInterval(tick, 1000);
    poll();
}
