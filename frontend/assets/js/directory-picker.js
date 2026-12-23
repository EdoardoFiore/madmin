/**
 * MADMIN - Pick people from a directory (Active Directory)
 *
 * Shared by the core (Users) and by modules: each passes its own endpoints,
 * which carry its own permission. Nothing is imported here: `submit` gets
 * the people chosen and decides.
 */

import { apiGet } from './api.js';
import { showToast, escapeHtml, debounce } from './utils.js';
import { t } from './i18n.js';

const STATE_BADGE = {
    ok: 'bg-green-lt', blocked: 'bg-red-lt', disabled: 'bg-red-lt', expired: 'bg-red-lt',
    missing: 'bg-red-lt', provider_off: 'bg-orange-lt', unreachable: 'bg-orange-lt',
};

/** Badge for an account state; "ok" shows only when asked. */
export function accountStateBadge(state, { showOk = false } = {}) {
    if (state === 'ok' && !showOk) return '';
    return `<span class="badge ${STATE_BADGE[state] || 'bg-secondary-lt'}">${escapeHtml(t(`identity.states.${state}`))}</span>`;
}

/**
 * Open the picker.
 * @param {Object} o
 * @param {{sources: string, users: string, groups: string}} o.paths - endpoints of the caller
 * @param {string} o.title
 * @param {string} o.submitLabel
 * @param {boolean} [o.single] - one person only
 * @param {string} [o.extra] - markup shown under the list (trusted, already escaped)
 * @param {(choice: {provider_id: string, subjects: string[]}, modal: HTMLElement) => Promise<void>} o.submit
 *        closes the picker when it resolves; an error is shown and the picker stays open
 */
export async function pickFromDirectory({ paths, title, submitLabel, single = false, extra = '', submit }) {
    let sources;
    try {
        sources = (await apiGet(paths.sources)).filter(s => s.enabled);
    } catch (error) {
        showToast(error.message, 'error');
        return;
    }
    if (!sources.length) {
        showToast(t('identity.picker.noSources'), 'warning');
        return;
    }

    const el = document.createElement('div');
    el.className = 'modal modal-blur fade';
    el.id = 'directory-picker';
    el.tabIndex = -1;
    el.innerHTML = `
        <div class="modal-dialog modal-lg modal-dialog-scrollable">
            <div class="modal-content">
                <div class="modal-header">
                    <h5 class="modal-title">${escapeHtml(title)}</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="${escapeHtml(t('common.close'))}"></button>
                </div>
                <div class="modal-body">
                    <div class="row g-2 mb-2">
                        <div class="col-md-4 ${sources.length > 1 ? '' : 'd-none'}">
                            <select class="form-select" id="dp-source" aria-label="${escapeHtml(t('identity.picker.source'))}">
                                ${sources.map(s => `<option value="${escapeHtml(s.id)}">${escapeHtml(s.name)}</option>`).join('')}
                            </select>
                        </div>
                        <div class="col">
                            <input type="search" class="form-control" id="dp-search" maxlength="100" autocomplete="off">
                        </div>
                        <div class="col-auto">
                            <div class="btn-group" role="group">
                                <button type="button" class="btn active" data-dp-mode="users">
                                    <i class="ti ti-user me-1"></i>${escapeHtml(t('identity.picker.people'))}
                                </button>
                                <button type="button" class="btn" data-dp-mode="groups">
                                    <i class="ti ti-users-group me-1"></i>${escapeHtml(t('identity.picker.groups'))}
                                </button>
                            </div>
                        </div>
                    </div>
                    <div id="dp-group" class="mb-2 d-none"></div>
                    <div id="dp-list" style="min-height: 16rem;"></div>
                    ${extra}
                </div>
                <div class="modal-footer">
                    <span class="me-auto text-muted" id="dp-count"></span>
                    <button type="button" class="btn btn-link" data-bs-dismiss="modal">${escapeHtml(t('common.cancel'))}</button>
                    <button type="button" class="btn btn-primary" id="dp-submit" disabled>${escapeHtml(submitLabel)}</button>
                </div>
            </div>
        </div>`;
    document.body.appendChild(el);

    const $ = (selector) => el.querySelector(selector);
    const chosen = new Map(); // subject → name, kept across searches
    let mode = 'users';
    let group = null;
    let asked = 0; // only the last search is shown

    const updateChosen = () => {
        $('#dp-submit').disabled = chosen.size === 0;
        const names = [...chosen.values()];
        $('#dp-count').textContent = names.length
            ? t('identity.picker.chosen', { n: names.length }) + ': ' + names.slice(0, 4).join(', ')
                + (names.length > 4 ? '…' : '')
            : '';
    };

    const showGroup = () => {
        $('#dp-group').classList.toggle('d-none', !group);
        $('#dp-group').innerHTML = group ? `
            <span class="badge bg-blue-lt">${escapeHtml(t('identity.picker.membersOf', { name: group.name }))}
                <button type="button" class="btn-close ms-1" id="dp-group-clear" style="font-size: .5rem;"
                        aria-label="${escapeHtml(t('identity.picker.clearGroup'))}"></button></span>` : '';
        $('#dp-group-clear')?.addEventListener('click', () => { group = null; showGroup(); load(); });
    };

    const setMode = (next) => {
        mode = next;
        el.querySelectorAll('[data-dp-mode]').forEach(b => b.classList.toggle('active', b.dataset.dpMode === mode));
        $('#dp-search').value = '';
        $('#dp-search').placeholder = t(mode === 'users' ? 'identity.picker.searchPeople' : 'identity.picker.searchGroups');
    };

    const renderUsers = ({ users, truncated }) => {
        if (!users.length) return `<p class="text-muted text-center py-5">${escapeHtml(t('common.noResults'))}</p>`;
        return `
            <div class="table-responsive">
                <table class="table table-vcenter table-sm">
                    <thead><tr>
                        <th class="w-1">${single ? '' : `<input type="checkbox" class="form-check-input" id="dp-all"
                            aria-label="${escapeHtml(t('identity.picker.selectAll'))}">`}</th>
                        <th>${escapeHtml(t('identity.name'))}</th><th>${escapeHtml(t('identity.login'))}</th>
                        <th>${escapeHtml(t('users.email'))}</th><th></th>
                    </tr></thead>
                    <tbody>${users.map((u, i) => `
                        <tr>
                            <td><input type="${single ? 'radio' : 'checkbox'}" name="dp-person" id="dp-p-${i}"
                                       class="form-check-input dp-person" value="${escapeHtml(u.subject)}"
                                       data-name="${escapeHtml(u.display_name || u.login)}"
                                       ${chosen.has(u.subject) ? 'checked' : ''}></td>
                            <td><label for="dp-p-${i}">${escapeHtml(u.display_name || u.login)}</label></td>
                            <td><code>${escapeHtml(u.login)}</code></td>
                            <td class="text-muted">${escapeHtml(u.email || '')}</td>
                            <td class="text-end">${accountStateBadge(u.state)}
                                ${u.account_id ? `<span class="badge bg-secondary-lt">${escapeHtml(t('identity.picker.known'))}</span>` : ''}</td>
                        </tr>`).join('')}
                    </tbody>
                </table>
            </div>
            ${truncated ? `<div class="text-muted small">${escapeHtml(t('identity.picker.truncated'))}</div>` : ''}`;
    };

    const renderGroups = ({ groups, truncated }) => {
        if (!groups.length) return `<p class="text-muted text-center py-5">${escapeHtml(t('common.noResults'))}</p>`;
        return `
            <div class="list-group">${groups.map((g, i) => `
                <button type="button" class="list-group-item list-group-item-action dp-group-row" data-index="${i}">
                    <strong>${escapeHtml(g.name)}</strong>
                    ${g.description ? `<div class="text-muted small">${escapeHtml(g.description)}</div>` : ''}
                </button>`).join('')}
            </div>
            ${truncated ? `<div class="text-muted small mt-2">${escapeHtml(t('identity.picker.truncated'))}</div>` : ''}`;
    };

    async function load() {
        const mine = ++asked;
        const list = $('#dp-list');
        list.innerHTML = '<div class="text-center py-5"><div class="spinner-border spinner-border-sm"></div></div>';
        const query = new URLSearchParams({ provider_id: $('#dp-source').value, q: $('#dp-search').value.trim() });
        if (mode === 'users' && group) query.set('group', group.subject);
        let found;
        try {
            found = await apiGet(`${mode === 'users' ? paths.users : paths.groups}?${query}`);
        } catch (error) {
            if (mine === asked) list.innerHTML = `<div class="alert alert-danger">${escapeHtml(error.message)}</div>`;
            return;
        }
        if (mine !== asked) return;
        list.innerHTML = mode === 'users' ? renderUsers(found) : renderGroups(found);

        const boxes = [...list.querySelectorAll('.dp-person')];
        const note = (box) => {
            if (single) chosen.clear();
            if (box.checked) chosen.set(box.value, box.dataset.name);
            else chosen.delete(box.value);
        };
        boxes.forEach(box => box.addEventListener('change', () => { note(box); updateChosen(); }));
        list.querySelector('#dp-all')?.addEventListener('change', (e) => {
            boxes.forEach(box => { box.checked = e.target.checked; note(box); });
            updateChosen();
        });
        list.querySelectorAll('.dp-group-row').forEach(row => row.addEventListener('click', () => {
            group = found.groups[Number(row.dataset.index)];
            setMode('users');
            showGroup();
            load();
        }));
    }

    $('#dp-search').addEventListener('input', debounce(load, 300));
    $('#dp-source').addEventListener('change', () => {
        // people of one directory at a time: the request names one
        chosen.clear();
        group = null;
        updateChosen();
        showGroup();
        load();
    });
    el.querySelectorAll('[data-dp-mode]').forEach(b => b.addEventListener('click', () => {
        group = null;
        setMode(b.dataset.dpMode);
        showGroup();
        load();
    }));

    const modal = new bootstrap.Modal(el);
    $('#dp-submit').addEventListener('click', async (e) => {
        const button = e.currentTarget;
        button.disabled = true;
        try {
            await submit({ provider_id: $('#dp-source').value, subjects: [...chosen.keys()] }, el);
            modal.hide();
        } catch (error) {
            showToast(error.message, 'error');
            button.disabled = false;
        }
    });
    el.addEventListener('shown.bs.modal', () => $('#dp-search').focus());
    el.addEventListener('hidden.bs.modal', () => { asked++; el.remove(); });

    setMode('users');
    modal.show();
    load();
}
