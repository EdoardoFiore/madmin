/**
 * MADMIN - Users: access profiles
 *
 * What the members of some directory groups get in the modules. What can be
 * given comes from the modules (`/identity/profiles/resources`), with texts
 * from their own translations: nothing here knows a module.
 */

import { apiGet, apiPost, apiPut, apiDelete } from '../api.js';
import {
    showToast, confirmDialog, formatDate, emptyState, escapeHtml, actionAttrs, registerActions, debounce,
} from '../utils.js';
import { t, loadModuleTranslations } from '../i18n.js';
import { formModal } from '../form-modal.js';

const POLL_MS = 3000;

let profiles = [];
let offers = [];
let poll = null;

export async function renderAccessProfiles(container) {
    container.innerHTML = `
        <div class="card">
            <div class="card-header">
                <div class="me-auto">
                    <h3 class="card-title"><i class="ti ti-users-group me-2"></i>${escapeHtml(t('identity.access.title'))}</h3>
                    <div class="text-muted small">${escapeHtml(t('identity.access.hint'))}</div>
                </div>
            </div>
            <div class="table-responsive">
                <table class="table table-vcenter card-table">
                    <thead><tr>
                        <th>${escapeHtml(t('identity.name'))}</th><th>${escapeHtml(t('identity.access.groups'))}</th>
                        <th>${escapeHtml(t('identity.access.gives'))}</th><th>${escapeHtml(t('identity.people'))}</th>
                        <th>${escapeHtml(t('users.status'))}</th><th class="w-1"></th>
                    </tr></thead>
                    <tbody id="access-body"></tbody>
                </table>
            </div>
        </div>`;
    await load();
}

/** What the modules can give, with their texts. */
async function loadOffers() {
    const found = await apiGet('/identity/profiles/resources');
    await Promise.all(found.map(o => loadModuleTranslations(o.module)));
    offers = found;
}

async function load() {
    clearTimeout(poll);
    const body = document.getElementById('access-body');
    if (!body) return;
    try {
        [profiles] = await Promise.all([apiGet('/identity/profiles'), loadOffers()]);
    } catch (error) {
        body.innerHTML = `<tr><td colspan="6" class="text-danger">${escapeHtml(error.message)}</td></tr>`;
        return;
    }
    body.innerHTML = profiles.length ? profiles.map(row).join('')
        : `<tr><td colspan="6">${emptyState('ti-users-group', t('identity.access.none'), t('identity.access.noneHint'))}</td></tr>`;
    if (profiles.some(p => p.syncing)) poll = setTimeout(load, POLL_MS);
}

/** What a grant gives, in words; also when it is no longer there. */
function grantText(g) {
    const offer = offers.find(o => o.module === g.module);
    const item = offer?.items.find(i => i.id === g.resource);
    if (!item) return { text: `${g.module}: ${g.resource}`, gone: true };
    const role = item.roles.find(r => r.id === g.role);
    return { text: `${t(offer.title)}: ${item.name}${role ? ` (${role.name})` : ''}`, gone: false };
}

function row(p) {
    const state = p.syncing ? ['bg-blue-lt', t('identity.access.syncing')]
        : p.last_error ? ['bg-red-lt', t('identity.access.problem')]
            : p.last_sync ? ['bg-green-lt', t('identity.access.synced')] : ['bg-secondary-lt', t('identity.access.waiting')];
    const button = (icon, label, action, color = 'primary') => `
        <button type="button" class="btn btn-sm btn-icon btn-ghost-${color}" title="${escapeHtml(t(label))}"
                aria-label="${escapeHtml(t(label))}" ${actionAttrs(action, p.id)}><i class="ti ${icon}"></i></button>`;
    return `
        <tr>
            <td><div>${escapeHtml(p.name)}</div><div class="text-muted small">${escapeHtml(p.provider)}</div></td>
            <td>${p.groups.map(g => `<span class="badge bg-blue-lt me-1">${escapeHtml(g.name || g.subject)}</span>`).join('')}</td>
            <td>${p.grants.length ? p.grants.map(g => {
                const { text, gone } = grantText(g);
                return `<div class="${gone ? 'text-muted' : ''}">${escapeHtml(text)}${gone
                    ? ` <span class="badge bg-orange-lt">${escapeHtml(t('identity.access.gone'))}</span>` : ''}</div>`;
            }).join('') : `<span class="badge bg-orange-lt">${escapeHtml(t('identity.access.nothing'))}</span>`}</td>
            <td>${p.members}</td>
            <td><span class="badge ${state[0]}">${escapeHtml(state[1])}</span>
                ${p.last_error && !p.syncing ? `<div class="text-danger small">${escapeHtml(p.last_error)}</div>` : ''}
                ${p.last_sync ? `<div class="text-muted small">${escapeHtml(formatDate(p.last_sync))}</div>` : ''}</td>
            <td class="text-nowrap">${button('ti-edit', 'common.edit', 'accessEdit')}
                ${button('ti-trash', 'common.delete', 'accessDelete', 'danger')}</td>
        </tr>`;
}

// ---------------------------------------------------------------- editor

export async function newAccessProfile() {
    try {
        await loadOffers();
    } catch (error) {
        showToast(error.message, 'error');
        return;
    }
    await profileForm(null);
}

async function profileForm(profile) {
    let sources;
    try {
        sources = (await apiGet('/identity/sources')).filter(s => s.enabled);
    } catch (error) {
        showToast(error.message, 'error');
        return;
    }
    if (!sources.length) {
        showToast(t('identity.picker.noSources'), 'warning');
        return;
    }
    const groups = new Map((profile?.groups || []).map(g => [g.subject, g.name]));
    const el = formModal({
        id: 'access-modal',
        title: profile ? profile.name : t('identity.access.new'),
        submitLabel: t('common.save'),
        size: 'modal-lg modal-dialog-scrollable',
        body: `
            <div class="row g-3">
                <div class="col-md-6">
                    <label class="form-label required" for="ap-name">${escapeHtml(t('identity.name'))}</label>
                    <input type="text" class="form-control" id="ap-name" required maxlength="100"
                           value="${escapeHtml(profile?.name || '')}">
                </div>
                <div class="col-md-6">
                    <label class="form-label" for="ap-source">${escapeHtml(t('identity.picker.source'))}</label>
                    <select class="form-select" id="ap-source" ${profile ? 'disabled' : ''}>
                        ${sources.map(s => `<option value="${escapeHtml(s.id)}" ${s.id === profile?.provider_id ? 'selected' : ''}>${escapeHtml(s.name)}</option>`).join('')}
                    </select>
                </div>
                <div class="col-12">
                    <label class="form-label required" for="ap-search">${escapeHtml(t('identity.access.groups'))}</label>
                    <div id="ap-groups" class="mb-2"></div>
                    <input type="search" class="form-control" id="ap-search" maxlength="100" autocomplete="off"
                           placeholder="${escapeHtml(t('identity.picker.searchGroups'))}">
                    <div id="ap-found" class="list-group mt-1"></div>
                    <div id="ap-preview" class="mt-2"></div>
                </div>
                <div class="col-12">
                    <div class="form-label required">${escapeHtml(t('identity.access.gives'))}</div>
                    ${offers.some(o => o.items.length) ? offers.map(offerMarkup).join('')
                        : `<div class="text-muted">${escapeHtml(t('identity.access.nothingToGive'))}</div>`}
                </div>
            </div>
            <div class="alert alert-info mt-3 mb-0">${escapeHtml(t('identity.access.explain'))}</div>`,
        submit: async () => {
            const data = { ...members(), name: $('#ap-name').value.trim(), grants: grants() };
            if (!data.groups.length) throw new Error(t('identity.access.needGroup'));
            if (!data.grants.length) throw new Error(t('identity.access.needGrant'));
            if (profile) await apiPut(`/identity/profiles/${profile.id}`, data);
            else await apiPost('/identity/profiles', data);
            showToast(t('identity.saved'), 'success');
            await load();
        },
    });
    const $ = (selector) => el.querySelector(selector);
    let asked = 0;
    let previewed = 0;

    const members = () => ({
        provider_id: $('#ap-source').value,
        groups: [...groups].map(([subject, name]) => ({ subject, name })),
    });

    const grants = () => [...el.querySelectorAll('.ap-item')].filter(box => box.checked && !box.disabled).map(box => {
        const item = box.closest('[data-ap-item]');
        return {
            module: box.dataset.module, resource: box.value,
            role: item.querySelector('.ap-role')?.value || null,
            options: Object.fromEntries([...item.querySelectorAll('.ap-option')].map(o => [o.value, o.checked])),
        };
    });

    function offerMarkup(offer) {
        return `
            <div class="mb-2">
                <div class="text-muted small mb-1">${escapeHtml(t(offer.title))}</div>
                ${offer.items.map((item, i) => {
                    const given = profile?.grants.find(g => g.module === offer.module && g.resource === item.id);
                    const id = `ap-${offer.module}-${i}`;
                    return `
                    <div class="card card-body p-2 mb-2" data-ap-item>
                        <label class="form-check mb-0">
                            <input class="form-check-input ap-item" type="checkbox" id="${escapeHtml(id)}" value="${escapeHtml(item.id)}"
                                   data-module="${escapeHtml(offer.module)}" ${given ? 'checked' : ''} ${item.unavailable ? 'disabled' : ''}>
                            <span class="form-check-label">${escapeHtml(item.name)}</span>
                            ${item.unavailable ? `<span class="form-check-description">${escapeHtml(t(item.unavailable))}</span>` : ''}
                        </label>
                        <div class="ap-details mt-2 ms-4 ${given ? '' : 'd-none'}">
                            ${item.roles.length ? `
                            <label class="form-label" for="${escapeHtml(id)}-role">${escapeHtml(t(offer.role))}</label>
                            <select class="form-select ap-role mb-2" id="${escapeHtml(id)}-role">
                                <option value="">${escapeHtml(t('identity.access.noRole'))}</option>
                                ${item.roles.map(r => `<option value="${escapeHtml(r.id)}" ${r.id === given?.role ? 'selected' : ''}>${escapeHtml(r.name)}</option>`).join('')}
                            </select>` : ''}
                            ${offer.options.map(o => `
                            <label class="form-check mb-0">
                                <input class="form-check-input ap-option" type="checkbox" value="${escapeHtml(o.id)}"
                                       ${given?.options?.[o.id] ? 'checked' : ''}>
                                <span class="form-check-label">${escapeHtml(t(o.label))}</span>
                                ${o.hint ? `<span class="form-check-description">${escapeHtml(t(o.hint))}</span>` : ''}
                            </label>`).join('')}
                        </div>
                    </div>`;
                }).join('')}
            </div>`;
    }

    const showGroups = () => {
        $('#ap-groups').innerHTML = [...groups].map(([subject, name]) => `
            <span class="badge bg-blue-lt me-1">${escapeHtml(name || subject)}
                <button type="button" class="btn-close ms-1 ap-remove" style="font-size: .5rem;" data-subject="${escapeHtml(subject)}"
                        aria-label="${escapeHtml(t('common.delete'))}"></button></span>`).join('');
        el.querySelectorAll('.ap-remove').forEach(b => b.addEventListener('click', () => {
            groups.delete(b.dataset.subject);
            showGroups();
        }));
        preview();
    };

    async function preview() {
        const mine = ++previewed;
        const box = $('#ap-preview');
        box.innerHTML = '';
        if (!groups.size) return;
        let found;
        try {
            found = await apiPost('/identity/profiles/preview', members());
        } catch (error) {
            if (mine === previewed) box.innerHTML = `<div class="text-danger small">${escapeHtml(error.message)}</div>`;
            return;
        }
        if (mine !== previewed) return;
        const lines = [t('identity.access.previewCount', { n: found.count })
            + (found.count ? ` (${found.names.join(' · ')}${found.count > found.names.length ? ' · …' : ''})` : '')];
        if (found.inactive) lines.push(t('identity.access.previewInactive', { n: found.inactive }));
        if (found.no_email) lines.push(t('identity.access.previewNoEmail', { n: found.no_email }));
        box.innerHTML = `<div class="${found.too_many ? 'text-danger' : 'text-muted'} small">
            ${found.too_many ? `${escapeHtml(t('identity.access.tooMany'))}<br>` : ''}${lines.map(escapeHtml).join('<br>')}</div>`;
    }

    async function search() {
        const mine = ++asked;
        const list = $('#ap-found');
        const q = $('#ap-search').value.trim();
        if (!q) {
            list.innerHTML = '';
            return;
        }
        let found;
        try {
            found = await apiGet(`/identity/directory/groups?${new URLSearchParams({ provider_id: $('#ap-source').value, q })}`);
        } catch (error) {
            if (mine === asked) list.innerHTML = `<div class="text-danger small">${escapeHtml(error.message)}</div>`;
            return;
        }
        if (mine !== asked) return;
        list.innerHTML = found.groups.slice(0, 8).map((g, i) => `
            <button type="button" class="list-group-item list-group-item-action py-2 ap-group" data-index="${i}">
                <strong>${escapeHtml(g.name)}</strong>
                ${g.description ? `<span class="text-muted small ms-2">${escapeHtml(g.description)}</span>` : ''}
            </button>`).join('') || `<div class="text-muted small">${escapeHtml(t('common.noResults'))}</div>`;
        list.querySelectorAll('.ap-group').forEach(b => b.addEventListener('click', () => {
            const g = found.groups[Number(b.dataset.index)];
            groups.set(g.subject, g.name);
            $('#ap-search').value = '';
            list.innerHTML = '';
            showGroups();
        }));
    }

    $('#ap-search').addEventListener('input', debounce(search, 300));
    // Enter searches, it does not save a half-written profile
    $('#ap-search').addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); search(); } });
    $('#ap-source').addEventListener('change', () => { groups.clear(); showGroups(); search(); });
    el.querySelectorAll('.ap-item').forEach(box => box.addEventListener('change', () => {
        box.closest('[data-ap-item]').querySelector('.ap-details').classList.toggle('d-none', !box.checked);
    }));
    showGroups();
}

registerActions({
    accessEdit: (id) => profileForm(profiles.find(p => p.id === id)),
    accessDelete: async (id) => {
        const p = profiles.find(x => x.id === id);
        if (!await confirmDialog(t('common.delete'), t('identity.access.deleteConfirm', { name: p.name, n: p.members }),
            t('common.delete'))) return;
        try {
            await apiDelete(`/identity/profiles/${id}`);
            showToast(t('identity.deleted'), 'success');
        } catch (error) {
            showToast(error.message, 'error');
        }
        await load();
    },
});
