/**
 * Module hỗ trợ Accessibility (v1.4):
 * - Quản lý focus cho Modal (focus trap, Escape, trả focus về phần tử kích hoạt).
 * - Điều hướng bàn phím chuẩn WAI-ARIA cho Tablist (ArrowLeft/Right/Home/End).
 * - Tính tỷ lệ tương phản màu WCAG 2.1 để kiểm định tự động Light/Dark mode.
 */

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])'
].join(', ');

export function getFocusableElements(container) {
  if (!container || typeof container.querySelectorAll !== 'function') return [];
  return Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR)).filter(el => {
    if (el.hasAttribute('hidden')) return false;
    if (el.getAttribute('aria-hidden') === 'true') return false;
    if (el.closest && el.closest('.hidden')) return false;
    return true;
  });
}

export class ModalFocusManager {
  constructor(backdropEl, dialogEl, options = {}) {
    this.backdropEl = backdropEl;
    this.dialogEl = dialogEl || backdropEl;
    this.fallbackFocusEl = options.fallbackFocusEl || null;
    this.previousActiveEl = null;
    this.isOpen = false;
    this._onKeyDown = this._handleKeyDown.bind(this);
  }

  open(initialFocusEl = null) {
    if (!this.isOpen && typeof document !== 'undefined') {
      this.previousActiveEl = document.activeElement || null;
    }
    this.isOpen = true;
    if (this.backdropEl && this.backdropEl.classList) {
      this.backdropEl.classList.remove('hidden');
    }
    if (typeof document !== 'undefined') {
      document.addEventListener('keydown', this._onKeyDown, true);
    }

    const focusables = getFocusableElements(this.dialogEl);
    const target = initialFocusEl && focusables.includes(initialFocusEl)
      ? initialFocusEl
      : (focusables[0] || this.dialogEl);
    if (target && typeof target.focus === 'function') {
      target.focus();
    }
  }

  close() {
    if (!this.isOpen) return;
    this.isOpen = false;
    if (this.backdropEl && this.backdropEl.classList) {
      this.backdropEl.classList.add('hidden');
    }
    if (typeof document !== 'undefined') {
      document.removeEventListener('keydown', this._onKeyDown, true);
    }

    const prev = this.previousActiveEl;
    this.previousActiveEl = null;

    if (prev && typeof prev.focus === 'function' && (!('isConnected' in prev) || prev.isConnected)) {
      prev.focus();
    } else if (this.fallbackFocusEl && typeof this.fallbackFocusEl.focus === 'function') {
      this.fallbackFocusEl.focus();
    }
  }

  _handleKeyDown(ev) {
    if (!this.isOpen) return;
    if (ev.key === 'Tab') {
      const focusables = getFocusableElements(this.dialogEl);
      if (focusables.length === 0) {
        ev.preventDefault();
        return;
      }
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const active = typeof document !== 'undefined' ? document.activeElement : null;

      if (ev.shiftKey) {
        if (active === first || !this.dialogEl.contains(active)) {
          ev.preventDefault();
          last.focus();
        }
      } else {
        if (active === last || !this.dialogEl.contains(active)) {
          ev.preventDefault();
          first.focus();
        }
      }
    }
  }
}

export function setupTablistKeyboard(tablistEl, onSelectTab) {
  if (!tablistEl) return;
  tablistEl.addEventListener('keydown', ev => {
    const tabs = Array.from(tablistEl.querySelectorAll('[role="tab"]'));
    if (tabs.length === 0) return;
    const currentIdx = tabs.indexOf(document.activeElement);
    if (currentIdx === -1) return;

    let nextIdx = -1;
    if (ev.key === 'ArrowRight') nextIdx = (currentIdx + 1) % tabs.length;
    else if (ev.key === 'ArrowLeft') nextIdx = (currentIdx - 1 + tabs.length) % tabs.length;
    else if (ev.key === 'Home') nextIdx = 0;
    else if (ev.key === 'End') nextIdx = tabs.length - 1;

    if (nextIdx !== -1) {
      ev.preventDefault();
      const targetTab = tabs[nextIdx];
      if (targetTab.dataset && targetTab.dataset.tab) {
        onSelectTab(targetTab.dataset.tab);
      }
      targetTab.focus();
    }
  });
}

function parseHexColor(hex) {
  const clean = String(hex).trim().replace(/^#/, '');
  if (clean.length === 3) {
    return [
      parseInt(clean[0] + clean[0], 16),
      parseInt(clean[1] + clean[1], 16),
      parseInt(clean[2] + clean[2], 16)
    ];
  }
  if (clean.length === 6) {
    return [
      parseInt(clean.slice(0, 2), 16),
      parseInt(clean.slice(2, 4), 16),
      parseInt(clean.slice(4, 6), 16)
    ];
  }
  throw new Error(`Invalid hex color: ${hex}`);
}

export function relativeLuminance(hex) {
  const [r, g, b] = parseHexColor(hex).map(v => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

export function computeContrastRatio(hexA, hexB) {
  const l1 = relativeLuminance(hexA);
  const l2 = relativeLuminance(hexB);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return Number(((lighter + 0.05) / (darker + 0.05)).toFixed(2));
}
