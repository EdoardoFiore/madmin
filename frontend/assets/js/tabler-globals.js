// tabler.min.js bundles Bootstrap; views use the `bootstrap` global.
// A file rather than an inline script: the CSP forbids inline scripts.
window.bootstrap = window.tabler.bootstrap;

// Bootstrap ignores hide() while a modal is still fading in: a quick click on
// Close, or a save answered at once, left it open. It closes as soon as shown.
{
    const { Modal } = window.bootstrap;
    const hide = Modal.prototype.hide;
    Modal.prototype.hide = function () {
        if (this._isShown && this._isTransitioning) {
            this._element.addEventListener('shown.bs.modal', () => this.hide(), { once: true });
        }
        return hide.call(this);
    };
}
