/**
 * MADMIN - Users: people and directories
 *
 * People are the accounts services sign in with (an OpenVPN server, for
 * one): picked from a directory, or local. Being one gives no access to the
 * panel, which is given here to people of a directory as a panel user.
 */

import { apiGet, apiPost, apiPatch, apiPut, apiDelete } from '../api.js';
import {
    showToast, confirmDialog, formatDate, emptyState, escapeHtml, actionAttrs, registerActions, debounce,
    strengthMeter, copyButton,
} from '../utils.js';
import { checkPermission, getUser } from '../app.js';
import { t } from '../i18n.js';
import { formModal } from '../form-modal.js';
import { pickFromDirectory, accountStateBadge } from '../directory-picker.js';

const PATHS = {
    sources: '/identity/sources', users: '/identity/directory/users', groups: '/identity/directory/groups',
};

let accounts = [];
let providers = [];
let onPanelUser = async () => {};
let onDirectories = async () => {};

/** Show an error of an API call; true when it went well. */
async function attempt(fn, done = null) {
    try {
        await fn();
        if (done) showToast(done, 'success');
        return true;
    } catch (error) {
        showToast(t('common.errorPrefix') + error.message, 'error');
        return false;
    }
}

const value = (el, selector) => el.querySelector(selector).value.trim();

// ---------------------------------------------------------------- people

/** @param {(username: string) => Promise<void>} panelUserCreated - opens the new user in the editor */
export async function renderPeople(container, panelUserCreated) {
    onPanelUser = panelUserCreated;
    container.innerHTML = `
        <div class="card">
            <div class="card-header d-flex flex-wrap gap-2">
                <div class="me-auto">
                    <h3 class="card-title"><i class="ti ti-id-badge-2 me-2"></i>${escapeHtml(t('identity.people'))}</h3>
                    <div class="text-muted small">${escapeHtml(t('identity.peopleHint'))}</div>
                </div>
                <input type="search" class="form-control w-auto" id="people-search" maxlength="100"
                       placeholder="${escapeHtml(t('common.search'))}" aria-label="${escapeHtml(t('common.search'))}">
            </div>
            <div class="table-responsive">
                <table class="table table-vcenter card-table">
                    <thead><tr>
                        <th>${escapeHtml(t('identity.name'))}</th><th>${escapeHtml(t('identity.login'))}</th>
                        <th>${escapeHtml(t('identity.origin'))}</th><th>${escapeHtml(t('users.status'))}</th>
                        <th>${escapeHtml(t('identity.panel'))}</th><th>${escapeHtml(t('users.lastLogin'))}</th>
                        <th class="w-1"></th>
                    </tr></thead>
                    <tbody id="people-body"></tbody>
                </table>
            </div>
        </div>`;
    document.getElementById('people-search').addEventListener('input', debounce(loadPeople, 300));
    await loadPeople();
}

async function loadPeople() {
    const body = document.getElementById('people-body');
    if (!body) return;
    const q = document.getElementById('people-search').value.trim();
    try {
        accounts = await apiGet(`/identity/accounts?${new URLSearchParams({ q })}`);
    } catch (error) {
        body.innerHTML = `<tr><td colspan="7" class="text-danger">${escapeHtml(error.message)}</td></tr>`;
        return;
    }
    body.innerHTML = accounts.length ? accounts.map(personRow).join('')
        : `<tr><td colspan="7">${emptyState('ti-id-badge-2', t(q ? 'common.noResults' : 'identity.noPeople'),
            q ? '' : t('identity.noPeopleHint'))}</td></tr>`;
}

function iconButton(icon, label, action, id, color = 'primary') {
    return `<button type="button" class="btn btn-sm btn-icon btn-ghost-${color}" title="${escapeHtml(t(label))}"
                    aria-label="${escapeHtml(t(label))}" ${actionAttrs(action, id)}><i class="ti ${icon}"></i></button>`;
}

function personRow(a) {
    const canManage = checkPermission('users.manage') && a.panel_user !== getUser()?.username;
    const directory = !!a.provider_id;
    return `
        <tr>
            <td><div>${escapeHtml(a.display_name || a.login)}</div>
                ${a.email ? `<div class="text-muted small">${escapeHtml(a.email)}</div>` : ''}
                ${(a.profiles || []).map(p => `<span class="badge bg-azure-lt me-1" title="${escapeHtml(t('identity.access.title'))}">
                    <i class="ti ti-users-group me-1"></i>${escapeHtml(p)}</span>`).join('')}</td>
            <td><code>${escapeHtml(a.login)}</code></td>
            <td>${directory ? `<span class="badge bg-blue-lt">${escapeHtml(a.provider || '')}</span>`
                : `<span class="badge bg-secondary-lt">${escapeHtml(t('identity.local'))}</span>`}</td>
            <td>${accountStateBadge(a.state, { showOk: true })}
                ${a.totp === 'none' ? '' : `<span class="badge ${a.totp === 'on' ? 'bg-green-lt' : 'bg-orange-lt'}">${escapeHtml(t(`identity.totp.${a.totp}`))}</span>`}</td>
            <td>${a.panel_user ? `<span class="badge bg-purple-lt">${escapeHtml(a.panel_user)}</span>`
                : '<span class="text-muted">-</span>'}</td>
            <td>${a.last_login ? escapeHtml(formatDate(a.last_login)) : `<span class="text-muted">${escapeHtml(t('users.never'))}</span>`}</td>
            <td class="text-nowrap">${canManage ? `
                ${directory && !a.panel_user ? iconButton('ti-layout-dashboard', 'identity.givePanel', 'identityPanel', a.id) : ''}
                ${directory ? iconButton('ti-refresh', 'identity.checkNow', 'identityCheck', a.id)
                    : iconButton('ti-edit', 'common.edit', 'identityEditLocal', a.id)}
                ${iconButton('ti-device-mobile', 'identity.totp.title', 'identityTotp', a.id)}
                ${a.enabled ? iconButton('ti-ban', 'identity.block', 'identityBlock', a.id, 'warning')
                    : iconButton('ti-lock-open', 'identity.unblock', 'identityUnblock', a.id, 'success')}
                ${iconButton('ti-trash', 'common.delete', 'identityDelete', a.id, 'danger')}` : ''}</td>
        </tr>`;
}

export const newLocalPerson = () => localForm(null);

export const pickPeople = () => pickFromDirectory({
    paths: PATHS, title: t('identity.fromDirectory'), submitLabel: t('identity.addPeople'),
    submit: async (choice) => {
        const added = await apiPost('/identity/accounts/import', choice);
        showToast(t('identity.peopleAdded', { n: added.length }), 'success');
        await loadPeople();
    },
});

const person = (id) => accounts.find(a => a.id === id);

function localForm(account) {
    formModal({
        id: 'person-modal',
        title: account ? account.login : t('identity.newLocal'),
        submitLabel: t('common.save'),
        body: `
            ${account ? '' : `
            <p class="text-muted">${escapeHtml(t('identity.newLocalHint'))}</p>
            <div class="mb-3">
                <label class="form-label required" for="person-login">${escapeHtml(t('identity.login'))}</label>
                <input type="text" class="form-control" id="person-login" required minlength="3" maxlength="50"
                       pattern="[a-zA-Z0-9._\\-]+">
            </div>`}
            <div class="mb-3">
                <label class="form-label" for="person-name">${escapeHtml(t('identity.name'))}</label>
                <input type="text" class="form-control" id="person-name" maxlength="255" value="${escapeHtml(account?.display_name || '')}">
            </div>
            <div class="mb-3">
                <label class="form-label" for="person-email">${escapeHtml(t('users.email'))}</label>
                <input type="email" class="form-control" id="person-email" maxlength="255" value="${escapeHtml(account?.email || '')}">
            </div>
            <div class="mb-3">
                <label class="form-label ${account ? '' : 'required'}" for="person-password">${escapeHtml(t('auth.password'))}</label>
                <input type="password" class="form-control" id="person-password" minlength="12" autocomplete="new-password"
                       ${account ? '' : 'required'}>
                ${strengthMeter('#person-password')}
                <small class="form-hint">${escapeHtml(t(account ? 'identity.passwordEditHint' : 'users.passwordHintNew'))}</small>
            </div>`,
        submit: async (el) => {
            const data = { display_name: value(el, '#person-name'), email: value(el, '#person-email') || null };
            const password = el.querySelector('#person-password').value;
            if (password) data.password = password;
            if (account) await apiPatch(`/identity/accounts/${account.id}`, data);
            else await apiPost('/identity/accounts', { ...data, login: value(el, '#person-login') });
            showToast(t('identity.saved'), 'success');
            await loadPeople();
        },
    });
}

function panelForm(account) {
    formModal({
        id: 'panel-access-modal',
        title: t('identity.givePanel'),
        submitLabel: t('identity.givePanel'),
        body: `
            <p>${escapeHtml(t('identity.givePanelHint', { name: account.display_name || account.login }))}</p>
            <div class="mb-3">
                <label class="form-label" for="panel-username">${escapeHtml(t('identity.panelName'))}</label>
                <input type="text" class="form-control" id="panel-username" maxlength="50" minlength="3"
                       pattern="[a-zA-Z0-9._\\-]+" placeholder="${escapeHtml(account.login)}">
                <small class="form-hint">${escapeHtml(t('identity.panelNameHint'))}</small>
            </div>
            <label class="form-check form-switch">
                <input class="form-check-input" type="checkbox" id="panel-totp" checked>
                <span class="form-check-label">${escapeHtml(t('users.force2fa'))}</span>
            </label>`,
        submit: async (el) => {
            const done = await apiPost(`/identity/accounts/${account.id}/panel`, {
                username: value(el, '#panel-username') || null,
                totp_enforced: el.querySelector('#panel-totp').checked,
            });
            showToast(t('identity.panelGiven', { name: done.panel_user }), 'success');
            await loadPeople();
            await onPanelUser(done.panel_user);
        },
    });
}

function totpForm(account) {
    const el = formModal({
        id: 'totp-modal',
        title: `${t('identity.totp.title')}: ${account.login}`,
        submitLabel: t(account.totp === 'none' ? 'identity.totp.create' : 'identity.totp.renew'),
        body: `
            <p>${escapeHtml(t(`identity.totp.${account.totp}Hint`))}</p>
            ${account.totp === 'none' ? '' : `
            <button type="button" class="btn btn-outline-danger" id="totp-remove">
                <i class="ti ti-trash me-1"></i>${escapeHtml(t('identity.totp.remove'))}</button>
            <small class="form-hint">${escapeHtml(t('identity.totp.removeHint'))}</small>`}`,
        submit: async () => {
            const shown = await apiPost(`/identity/accounts/${account.id}/totp`);
            await loadPeople();
            showTotp(account, shown);
        },
    });
    el.querySelector('#totp-remove')?.addEventListener('click', async () => {
        if (!await attempt(() => apiDelete(`/identity/accounts/${account.id}/totp`), t('identity.saved'))) return;
        bootstrap.Modal.getInstance(el).hide();
        await loadPeople();
    });
}

/** The secret, shown only now. */
function showTotp(account, shown) {
    formModal({
        id: 'totp-shown-modal',
        title: `${t('identity.totp.title')}: ${account.login}`,
        submitLabel: t('common.close'),
        body: `
            <p>${escapeHtml(t('identity.totp.scan'))}</p>
            <div class="text-center">
                <img src="data:image/png;base64,${escapeHtml(shown.qr)}" alt="QR" width="220" height="220">
                <div class="mt-2"><code id="totp-secret">${escapeHtml(shown.secret)}</code> ${copyButton('#totp-secret')}</div>
            </div>`,
        submit: async () => {},
    });
}

// ----------------------------------------------------------- directories

/** @param {() => Promise<void>} changed - called when one is added, changed or removed */
export async function renderDirectories(container, changed) {
    onDirectories = changed;
    container.innerHTML = `
        <div class="card">
            <div class="card-header">
                <div class="me-auto">
                    <h3 class="card-title"><i class="ti ti-server-2 me-2"></i>${escapeHtml(t('identity.directories'))}</h3>
                    <div class="text-muted small">${escapeHtml(t('identity.directoriesHint'))}</div>
                </div>
            </div>
            <div class="table-responsive">
                <table class="table table-vcenter card-table">
                    <thead><tr>
                        <th>${escapeHtml(t('identity.name'))}</th><th>${escapeHtml(t('identity.servers'))}</th>
                        <th>${escapeHtml(t('users.status'))}</th><th>${escapeHtml(t('identity.people'))}</th>
                        <th class="w-1"></th>
                    </tr></thead>
                    <tbody id="providers-body"></tbody>
                </table>
            </div>
        </div>`;
    await loadProviders();
}

async function loadProviders() {
    const body = document.getElementById('providers-body');
    if (!body) return;
    try {
        providers = await apiGet('/identity/providers');
    } catch (error) {
        body.innerHTML = `<tr><td colspan="5" class="text-danger">${escapeHtml(error.message)}</td></tr>`;
        return;
    }
    body.innerHTML = providers.length ? providers.map(p => {
        const state = !p.enabled ? ['bg-secondary-lt', t('common.disabled')]
            : p.last_error ? ['bg-red-lt', t('identity.states.unreachable')] : ['bg-green-lt', t('identity.connected')];
        return `
        <tr>
            <td><div>${escapeHtml(p.name)}</div><div class="text-muted small">${escapeHtml(p.domain)}</div>
                ${p.user_base ? `<div class="text-muted small"><i class="ti ti-folder me-1"></i>${escapeHtml(p.user_base)}</div>` : ''}</td>
            <td>${p.servers.map(s => `<div><code>${escapeHtml(s)}</code></div>`).join('')}</td>
            <td><span class="badge ${state[0]}">${escapeHtml(state[1])}</span>
                ${p.enabled && p.last_error ? `<div class="text-danger small">${escapeHtml(p.last_error)}</div>` : ''}
                ${p.last_ok ? `<div class="text-muted small">${escapeHtml(t('identity.lastOk', { date: formatDate(p.last_ok) }))}</div>` : ''}</td>
            <td>${p.accounts}</td>
            <td class="text-nowrap">
                ${p.enabled ? iconButton('ti-refresh', 'identity.checkNow', 'identityCheckProvider', p.id) : ''}
                ${iconButton('ti-edit', 'common.edit', 'identityEditProvider', p.id)}
                ${iconButton('ti-trash', 'common.delete', 'identityDeleteProvider', p.id, 'danger')}</td>
        </tr>`;
    }).join('') : `<tr><td colspan="5">${emptyState('ti-server-2', t('identity.noDirectories'), t('identity.noDirectoriesHint'))}</td></tr>`;
}

function baseField(kind, p) {
    return `
        <div class="col-md-6">
            <label class="form-label" for="pv-${kind}-base">${escapeHtml(t(`identity.${kind}Base`))}</label>
            <div class="input-group">
                <input type="text" class="form-control" id="pv-${kind}-base" maxlength="1000"
                       placeholder="${escapeHtml(t('identity.baseEmpty'))}" value="${escapeHtml(p?.[`${kind}_base`] || '')}">
                <button type="button" class="btn" id="pv-browse-${kind}">${escapeHtml(t('identity.browse'))}</button>
            </div>
            <small class="form-hint">${escapeHtml(t(`identity.${kind}BaseHint`))}</small>
        </div>`;
}

export const newDirectory = () => providerForm(null);

function providerForm(p) {
    const el = formModal({
        id: 'provider-modal',
        title: p ? p.name : t('identity.newDirectory'),
        submitLabel: t('common.save'),
        size: 'modal-lg',
        body: `
            <div class="row g-3">
                <div class="col-md-6">
                    <label class="form-label required" for="pv-domain">${escapeHtml(t('identity.domain'))}</label>
                    <input type="text" class="form-control" id="pv-domain" required maxlength="253" placeholder="acme.local"
                           value="${escapeHtml(p?.domain || '')}" ${p?.accounts ? 'readonly' : ''}>
                </div>
                <div class="col-md-6">
                    <label class="form-label" for="pv-dns">${escapeHtml(t('identity.dnsServer'))}</label>
                    <input type="text" class="form-control" id="pv-dns" maxlength="45" placeholder="192.168.1.10"
                           value="${escapeHtml(p?.dns_server || '')}">
                    <small class="form-hint">${escapeHtml(t('identity.dnsServerHint'))}</small>
                </div>
                <div class="col-md-6">
                    <label class="form-label required" for="pv-name">${escapeHtml(t('identity.name'))}</label>
                    <input type="text" class="form-control" id="pv-name" required maxlength="100" value="${escapeHtml(p?.name || '')}">
                </div>
                <div class="col-md-6">
                    <label class="form-label" for="pv-tls">${escapeHtml(t('identity.encryption'))}</label>
                    <select class="form-select" id="pv-tls">
                        <option value="ldaps">LDAPS (636)</option>
                        <option value="starttls" ${p?.tls === 'starttls' ? 'selected' : ''}>StartTLS (389)</option>
                    </select>
                </div>
                <div class="col-12">
                    <div class="d-flex align-items-center mb-2">
                        <label class="form-label required mb-0 me-auto" for="pv-servers">${escapeHtml(t('identity.servers'))}</label>
                        <button type="button" class="btn btn-sm" id="pv-discover">
                            <i class="ti ti-search me-1"></i>${escapeHtml(t('identity.discover'))}</button>
                    </div>
                    <textarea class="form-control font-monospace" id="pv-servers" rows="2" required
                              placeholder="dc1.acme.local">${escapeHtml((p?.servers || []).join('\n'))}</textarea>
                    <small class="form-hint">${escapeHtml(t('identity.serversHint'))}</small>
                </div>
                <div class="col-12">
                    <div class="d-flex align-items-center mb-2">
                        <label class="form-label mb-0 me-auto" for="pv-ca">${escapeHtml(t('identity.ca'))}</label>
                        <button type="button" class="btn btn-sm" id="pv-read-cert">
                            <i class="ti ti-certificate me-1"></i>${escapeHtml(t('identity.readCertificate'))}</button>
                    </div>
                    <textarea class="form-control font-monospace small" id="pv-ca" rows="3"
                              placeholder="-----BEGIN CERTIFICATE-----">${escapeHtml(p?.ca_pem || '')}</textarea>
                    <small class="form-hint">${escapeHtml(t('identity.caHint'))}</small>
                    <div id="pv-certs" class="mt-2"></div>
                </div>
                <div class="col-md-6">
                    <label class="form-label required" for="pv-user">${escapeHtml(t('identity.bindUser'))}</label>
                    <input type="text" class="form-control" id="pv-user" required maxlength="255"
                           placeholder="madmin@acme.local" value="${escapeHtml(p?.bind_user || '')}">
                    <small class="form-hint">${escapeHtml(t('identity.bindUserHint'))}</small>
                </div>
                <div class="col-md-6">
                    <label class="form-label ${p ? '' : 'required'}" for="pv-password">${escapeHtml(t('auth.password'))}</label>
                    <input type="password" class="form-control" id="pv-password" autocomplete="new-password" ${p ? '' : 'required'}>
                    ${p ? `<small class="form-hint">${escapeHtml(t('identity.bindPasswordHint'))}</small>` : ''}
                </div>
                ${baseField('user', p)}
                ${baseField('group', p)}
                <div class="col-12 d-none" id="pv-browse"></div>
                <div class="col-12">
                    <label class="form-check form-switch">
                        <input class="form-check-input" type="checkbox" id="pv-enabled" ${p?.enabled ?? true ? 'checked' : ''}>
                        <span class="form-check-label">${escapeHtml(t('common.enabled'))}</span>
                    </label>
                </div>
                <div class="col-12">
                    <button type="button" class="btn" id="pv-test">
                        <i class="ti ti-plug-connected me-1"></i>${escapeHtml(t('identity.test'))}</button>
                    <div id="pv-result" class="mt-2"></div>
                </div>
            </div>`,
        submit: async (form) => {
            const data = read(form);
            if (p?.enabled && !data.enabled
                && !await confirmDialog(t('identity.disableDirectory'), t('identity.disableDirectoryConfirm'), t('common.confirm'))) {
                throw new Error(t('identity.notSaved'));
            }
            if (p?.accounts && data.enabled && data.user_base !== p.user_base) {
                const { outside } = await apiPost(`/identity/providers/test?provider_id=${p.id}`, data);
                if (outside.length && !await confirmDialog(t('identity.userBase'), t('identity.outsideConfirm', {
                    n: outside.length, names: outside.slice(0, 10).join(', ') + (outside.length > 10 ? '…' : ''),
                }), t('common.confirm'))) throw new Error(t('identity.notSaved'));
            }
            if (p) await apiPut(`/identity/providers/${p.id}`, data);
            else await apiPost('/identity/providers', data);
            showToast(t('identity.saved'), 'success');
            await Promise.all([loadProviders(), onDirectories()]);
        },
    });

    function read(form) {
        return {
            name: value(form, '#pv-name') || value(form, '#pv-domain'),
            enabled: form.querySelector('#pv-enabled').checked,
            domain: value(form, '#pv-domain'),
            servers: value(form, '#pv-servers').split(/[\s,;]+/).filter(Boolean),
            tls: form.querySelector('#pv-tls').value,
            ca_pem: value(form, '#pv-ca') || null,
            dns_server: value(form, '#pv-dns') || null,
            bind_user: value(form, '#pv-user'),
            bind_password: form.querySelector('#pv-password').value || null,
            user_base: value(form, '#pv-user-base') || null,
            group_base: value(form, '#pv-group-base') || null,
        };
    }

    const result = el.querySelector('#pv-result');
    const certs = el.querySelector('#pv-certs');
    const onClick = (selector, box, fn) => el.querySelector(selector).addEventListener('click', async (e) => {
        const button = e.currentTarget;
        button.disabled = true;
        box.innerHTML = '';
        try {
            await fn();
        } catch (error) {
            box.innerHTML = `<div class="alert alert-danger mb-0">${escapeHtml(error.message)}</div>`;
        } finally {
            button.disabled = false;
        }
    });

    onClick('#pv-discover', result, async () => {
        const data = read(el);
        const { servers } = await apiPost('/identity/providers/discover', { domain: data.domain, dns_server: data.dns_server });
        if (!servers.length) throw new Error(t('identity.discoverNone'));
        el.querySelector('#pv-servers').value = servers.slice(0, 10).join('\n');
        if (!value(el, '#pv-name')) el.querySelector('#pv-name').value = data.domain;
    });

    onClick('#pv-read-cert', certs, async () => {
        const data = read(el);
        if (!data.servers.length) throw new Error(t('identity.serversHint'));
        const { server, certificates } = await apiPost('/identity/providers/certificate',
            { server: data.servers[0], tls: data.tls, dns_server: data.dns_server });
        // the CA when the controller sends it: it covers the other controllers and renewals
        certs.innerHTML = `
            <div class="alert alert-warning mb-0">
                <p>${escapeHtml(t('identity.compareFingerprint', { server }))}</p>
                ${certificates.map((c, i) => `
                <div class="mb-3">
                    <div><strong>${escapeHtml(c.subject || server)}</strong>
                        <span class="badge bg-secondary-lt">${escapeHtml(t(c.ca ? 'identity.certCa' : 'identity.certServer'))}</span></div>
                    <div class="small text-muted">${escapeHtml(t('identity.certIssuer', { issuer: c.issuer, date: formatDate(c.not_after) }))}</div>
                    <div class="small font-monospace text-break">SHA-256 ${escapeHtml(c.sha256)}</div>
                    <button type="button" class="btn btn-sm mt-1 pv-trust" data-index="${i}">${escapeHtml(t('identity.trust'))}</button>
                </div>`).join('')}
            </div>`;
        certs.querySelectorAll('.pv-trust').forEach(b => b.addEventListener('click', () => {
            el.querySelector('#pv-ca').value = certificates[Number(b.dataset.index)].pem;
            certs.innerHTML = '';
        }));
    });

    /** The connection is filled in; the browser points at what is missing. */
    const complete = () => {
        if (!value(el, '#pv-name')) el.querySelector('#pv-name').value = value(el, '#pv-domain');
        return el.querySelector('form').reportValidity();
    };

    const browse = el.querySelector('#pv-browse');
    for (const kind of ['user', 'group']) {
        onClick(`#pv-browse-${kind}`, browse, async () => {
            if (!complete()) return;
            browse.classList.remove('d-none');
            browse.innerHTML = '<div class="text-center py-3"><div class="spinner-border spinner-border-sm"></div></div>';
            // what is typed in the fields may be the mistake being corrected
            const { base, containers, truncated } = await apiPost(
                `/identity/providers/containers${p ? `?provider_id=${p.id}` : ''}`, { ...read(el), user_base: null, group_base: null });
            const field = el.querySelector(`#pv-${kind}-base`);
            const rows = [{ dn: '', name: t('identity.wholeDomain', { base }), depth: -1 }, ...containers];
            browse.innerHTML = `
                <div class="card">
                    <div class="card-header py-2"><strong>${escapeHtml(t(`identity.${kind}Base`))}</strong></div>
                    <div class="list-group list-group-flush" style="max-height: 16rem; overflow-y: auto;">
                        ${rows.map(c => `
                        <button type="button" class="list-group-item list-group-item-action py-2 ${c.dn === field.value.trim() ? 'active' : ''}"
                                data-dn="${escapeHtml(c.dn)}" title="${escapeHtml(c.dn)}" style="padding-left: ${1 + (c.depth + 1) * 1.25}rem;">
                            <i class="ti ${c.dn ? 'ti-folder' : 'ti-world'} me-1"></i>${escapeHtml(c.name)}</button>`).join('')}
                    </div>
                    ${truncated ? `<div class="card-footer text-muted small">${escapeHtml(t('identity.containersTruncated'))}</div>` : ''}
                </div>`;
            browse.querySelectorAll('[data-dn]').forEach(b => b.addEventListener('click', () => {
                field.value = b.dataset.dn;
                browse.innerHTML = '';
                browse.classList.add('d-none');
            }));
        });
    }

    onClick('#pv-test', result, async () => {
        if (!complete()) return;
        const found = await apiPost(`/identity/providers/test${p ? `?provider_id=${p.id}` : ''}`, read(el));
        result.innerHTML = `
            <div class="alert alert-success mb-0">
                <div><strong>${escapeHtml(t('identity.testOk', { server: found.server }))}</strong></div>
                <div>${escapeHtml(t('identity.testPeople'))}: ${escapeHtml(found.users.map(u => u.display_name || u.login).join(', '))}${found.more_users ? '…' : ''}</div>
                ${found.groups.length ? `<div>${escapeHtml(t('identity.testGroups'))}: ${escapeHtml(found.groups.join(', '))}…</div>` : ''}
                <div>${escapeHtml(t('identity.testBase'))}: <code>${escapeHtml(found.base)}</code></div>
                ${found.outside.length ? `<div class="text-warning mt-1">${escapeHtml(t('identity.testOutside',
                    { n: found.outside.length, names: found.outside.slice(0, 10).join(', ') + (found.outside.length > 10 ? '…' : '') }))}</div>` : ''}
            </div>`;
    });
}

// --------------------------------------------------------------- actions

registerActions({
    identityTotp: (id) => totpForm(person(id)),
    identityEditLocal: (id) => localForm(person(id)),
    identityPanel: (id) => panelForm(person(id)),
    identityCheck: async (id) => {
        await attempt(() => apiPost(`/identity/accounts/${id}/check`), t('identity.checked'));
        await loadPeople();
    },
    identityBlock: async (id) => {
        const name = person(id).display_name || person(id).login;
        if (!await confirmDialog(t('identity.block'), t('identity.blockConfirm', { name }), t('identity.block'))) return;
        await attempt(() => apiPatch(`/identity/accounts/${id}`, { enabled: false }), t('identity.saved'));
        await loadPeople();
    },
    identityUnblock: async (id) => {
        await attempt(() => apiPatch(`/identity/accounts/${id}`, { enabled: true }), t('identity.saved'));
        await loadPeople();
    },
    identityDelete: async (id) => {
        const name = person(id).display_name || person(id).login;
        if (!await confirmDialog(t('common.delete'), t('identity.deleteConfirm', { name }), t('common.delete'))) return;
        await attempt(() => apiDelete(`/identity/accounts/${id}`), t('identity.deleted'));
        await loadPeople();
    },
    identityEditProvider: (id) => providerForm(providers.find(p => p.id === id)),
    identityCheckProvider: async (id) => {
        await attempt(() => apiPost(`/identity/providers/${id}/check`), t('identity.checked'));
        await loadProviders();
    },
    identityDeleteProvider: async (id) => {
        const p = providers.find(x => x.id === id);
        if (!await confirmDialog(t('common.delete'), t('identity.deleteDirectoryConfirm', { name: p.name, n: p.accounts }),
            t('common.delete'))) return;
        await attempt(() => apiDelete(`/identity/providers/${id}`), t('identity.deleted'));
        await Promise.all([loadProviders(), onDirectories()]);
    },
});
