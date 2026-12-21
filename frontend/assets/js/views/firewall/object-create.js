/**
 * MADMIN - New address object, from inside a rule editor.
 *
 * A modal stacked on top of whatever is open (the policy side panel, the
 * advanced rule modal): the rule being edited stays as it is, and the new
 * object comes back to the caller, which lists and selects it at once.
 */
import { apiGet, apiPost } from '../../api.js';
import { escapeHtml, escapeAttr } from '../../utils.js';
import { t } from '../../i18n.js';
import { combobox } from '../../combobox.js';

const PLACEHOLDERS = { cidr: '192.168.1.0/24', range: '10.0.0.1-10.0.0.20', fqdn: 'example.com' };

let geoCountries = null;

async function loadGeoCountries() {
    if (geoCountries) return geoCountries;
    try { geoCountries = await apiGet('/firewall/geo/countries') || []; }
    catch { geoCountries = []; }
    return geoCountries;
}

/** Type of a typed value: range, fqdn or cidr (the backend validates it). */
function guessType(value) {
    if (!value) return 'cidr';
    if (value.includes('-') && /\d/.test(value.split('-')[0])) return 'range';
    if (/[a-z]/i.test(value) && !value.includes('/')) return 'fqdn';
    return 'cidr';
}

/**
 * Open the "new address object" modal.
 * @param {object} [o] - { value, name, type } to prefill
 * @returns {Promise<object|null>} the created AddressObjectResponse, or null if cancelled
 */
export function openObjectCreate({ value = '', name = '', type = null } = {}) {
    const initialType = type || guessType(value);
    const el = document.createElement('div');
    el.className = 'modal modal-blur fade';
    el.tabIndex = -1;
    el.dataset.bsStacked = 'true';
    el.setAttribute('aria-labelledby', 'oc-new-title');
    el.innerHTML = `
        <div class="modal-dialog modal-dialog-centered">
            <form class="modal-content" id="oc-new-form" novalidate>
                <div class="modal-header">
                    <h5 class="modal-title" id="oc-new-title"><i class="ti ti-box me-2"></i>${t('firewall.addr.newObject')}</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal" aria-label="${escapeAttr(t('common.cancel'))}"></button>
                </div>
                <div class="modal-body">
                    <div class="alert alert-danger d-none" id="oc-new-error"></div>
                    <div class="mb-3">
                        <label class="form-label required" for="oc-new-name">${t('firewall.addr.labelName')}</label>
                        <input type="text" class="form-control" id="oc-new-name" maxlength="64" value="${escapeAttr(name || value)}" required>
                    </div>
                    <div class="mb-3">
                        <label class="form-label" for="oc-new-type">${t('firewall.addr.labelType')}</label>
                        <select class="form-select" id="oc-new-type">
                            ${['cidr', 'range', 'fqdn', 'geo'].map(ty => `<option value="${ty}" ${ty === initialType ? 'selected' : ''}>${t(`firewall.addr.type${ty[0].toUpperCase()}${ty.slice(1)}`)}</option>`).join('')}
                        </select>
                    </div>
                    <div class="mb-1">
                        <label class="form-label required" for="oc-new-value">${t('firewall.addr.labelValue')}</label>
                        <div id="oc-new-value-wrap"></div>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-link link-secondary me-auto" data-bs-dismiss="modal">${t('common.cancel')}</button>
                    <button type="submit" class="btn btn-primary" id="oc-new-save"><i class="ti ti-check me-1"></i>${t('firewall.addr.createAndUse')}</button>
                </div>
            </form>
        </div>`;
    document.body.appendChild(el);

    const typeSel = el.querySelector('#oc-new-type');
    const wrap = el.querySelector('#oc-new-value-wrap');
    const errorEl = el.querySelector('#oc-new-error');

    async function renderValue(keep = '') {
        const ty = typeSel.value;
        if (ty === 'geo') {
            const countries = await loadGeoCountries();
            wrap.innerHTML = `<select class="form-select" id="oc-new-value" data-placeholder="${escapeAttr(t('common.search'))}">
                <option value=""></option>
                ${countries.map(c => `<option value="${escapeAttr(c.code)}" data-hint="${escapeAttr((c.code || '').toUpperCase())}">${escapeHtml(c.name)}</option>`).join('')}
            </select>`;
            combobox(wrap.querySelector('select'), { container: el.querySelector('.modal-content') });
        } else {
            wrap.innerHTML = `<input type="text" class="form-control" id="oc-new-value" value="${escapeAttr(keep)}" placeholder="${PLACEHOLDERS[ty]}" required>`;
        }
    }
    renderValue(value);
    typeSel.addEventListener('change', () => {
        const prev = wrap.querySelector('input')?.value || '';
        renderValue(prev);
    });

    const Modal = window.tabler?.Modal || window.bootstrap.Modal;
    const modal = new Modal(el);
    let created = null;

    return new Promise((resolve) => {
        el.querySelector('#oc-new-form').addEventListener('submit', async (e) => {
            e.preventDefault();
            const payload = {
                name: el.querySelector('#oc-new-name').value.trim(),
                type: typeSel.value,
                value: (el.querySelector('#oc-new-value')?.value || '').trim(),
            };
            if (!payload.name || !payload.value) {
                errorEl.textContent = t('firewall.entries.nameValueRequired');
                errorEl.classList.remove('d-none');
                return;
            }
            const btn = el.querySelector('#oc-new-save');
            btn.disabled = true;
            try {
                created = await apiPost('/firewall/addresses', payload);
                modal.hide();
            } catch (err) {
                errorEl.textContent = err.message;
                errorEl.classList.remove('d-none');
            } finally {
                btn.disabled = false;
            }
        });
        el.addEventListener('shown.bs.modal', () => el.querySelector('#oc-new-name')?.select());
        el.addEventListener('hidden.bs.modal', () => {
            modal.dispose();
            el.remove();
            resolve(created);
        });
        modal.show();
    });
}
