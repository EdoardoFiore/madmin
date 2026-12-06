/**
 * Tabler 1.8 Combobox on a native <select> (searchable, tags with `multiple`).
 *
 * The <select> stays the source of truth: read `.value` / `selectedOptions`
 * and listen to its `change` event as before. After changing its options or
 * its value from code, call combobox(select) again: it rereads them.
 *
 * An <option value=""> is not listed: it becomes the placeholder, so use it
 * only where "nothing chosen" needs no menu entry.
 */
export function combobox(select, options = {}) {
    const Combobox = window.tabler?.Combobox;
    if (!select || !Combobox) return null;
    const existing = Combobox.getInstance(select);
    if (existing) {
        existing.refresh();
        return existing;
    }
    return new Combobox(select, { searchNormalize: true, ...options });
}
