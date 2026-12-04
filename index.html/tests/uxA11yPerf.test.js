import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { ModalFocusManager, computeContrastRatio } from '../src/ui/a11y.js';
import { flattenVisibleTree, computeVirtualWindow, resolveTreeKeyAction } from '../src/ui/virtualTree.js';
import { planCodeChunks } from '../src/ui/codeRenderer.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

function extractCssBlock(css, selector) {
  const idx = css.indexOf(selector);
  assert.notEqual(idx, -1, `Không tìm thấy block CSS ${selector}`);
  const start = css.indexOf('{', idx);
  const end = css.indexOf('}', start);
  return css.slice(start + 1, end);
}

function getCssVar(block, name) {
  const re = new RegExp(`${name}\\s*:\\s*(#[0-9a-fA-F]{3,6})`);
  const m = block.match(re);
  assert.ok(m, `Không tìm thấy biến ${name}`);
  return m[1];
}

test('v1.4 A11y: Tỷ lệ tương phản màu Light Mode & Dark Mode đạt chuẩn WCAG AA (>= 4.5:1)', () => {
  const css = fs.readFileSync(path.join(rootDir, 'styles/main.css'), 'utf8');
  const lightBlock = extractCssBlock(css, ':root {');
  const darkBlock = extractCssBlock(css, '[data-theme="dark"] {');

  // Light mode checks
  const lBg = getCssVar(lightBlock, '--bg');
  const lSurface = getCssVar(lightBlock, '--surface');
  const lSubtle = getCssVar(lightBlock, '--surface-subtle');
  const lText = getCssVar(lightBlock, '--text');
  const lSecondary = getCssVar(lightBlock, '--text-secondary');
  const lMuted = getCssVar(lightBlock, '--text-muted');

  assert.ok(computeContrastRatio(lText, lBg) >= 4.5);
  assert.ok(computeContrastRatio(lSecondary, lSurface) >= 4.5);
  assert.ok(computeContrastRatio(lMuted, lSurface) >= 4.5);
  assert.ok(computeContrastRatio(lMuted, lSubtle) >= 4.5, 'Light --text-muted trên --surface-subtle phải >= 4.5:1');

  // Dark mode checks
  const dBg = getCssVar(darkBlock, '--bg');
  const dSurface = getCssVar(darkBlock, '--surface');
  const dCodeBg = getCssVar(darkBlock, '--code-bg');
  const dText = getCssVar(darkBlock, '--text');
  const dSecondary = getCssVar(darkBlock, '--text-secondary');
  const dMuted = getCssVar(darkBlock, '--text-muted');
  const dComment = getCssVar(darkBlock, '--tok-comment');

  assert.ok(computeContrastRatio(dText, dBg) >= 4.5);
  assert.ok(computeContrastRatio(dSecondary, dSurface) >= 4.5);
  assert.ok(computeContrastRatio(dMuted, dSurface) >= 4.5, 'Dark --text-muted trên --surface phải >= 4.5:1');
  assert.ok(computeContrastRatio(dComment, dCodeBg) >= 4.5, 'Dark --tok-comment trên --code-bg phải >= 4.5:1');
});

test('v1.4 A11y: ModalFocusManager lưu và trả focus về phần tử kích hoạt (hoặc fallback khi bị gỡ khỏi DOM)', () => {
  const focusedLog = [];
  const makeEl = (name, connected = true) => ({
    name,
    isConnected: connected,
    hasAttribute: () => false,
    getAttribute: () => null,
    closest: () => null,
    focus() {
      focusedLog.push(name);
      globalThis.document.activeElement = this;
    }
  });

  const triggerBtn = makeEl('triggerBtn', true);
  const fallbackEl = makeEl('mainWorkspace', true);
  const firstModalBtn = makeEl('modalBtn1', true);
  const lastModalBtn = makeEl('modalBtn2', true);

  const listeners = {};
  globalThis.document = {
    activeElement: triggerBtn,
    addEventListener(type, fn) { listeners[type] = fn; },
    removeEventListener(type) { delete listeners[type]; }
  };

  const backdrop = { classList: { hidden: true, remove() { this.hidden = false; }, add() { this.hidden = true; } } };
  const dialog = {
    querySelectorAll: () => [firstModalBtn, lastModalBtn],
    contains: (el) => el === firstModalBtn || el === lastModalBtn
  };

  const mgr = new ModalFocusManager(backdrop, dialog, { fallbackFocusEl: fallbackEl });
  mgr.open(firstModalBtn);
  assert.equal(backdrop.classList.hidden, false);
  assert.equal(globalThis.document.activeElement, firstModalBtn);

  // Shift+Tab tại phần tử đầu phải vòng về phần tử cuối (focus trap)
  let prevented = false;
  listeners.keydown({ key: 'Tab', shiftKey: true, preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.equal(globalThis.document.activeElement, lastModalBtn);

  // Tab tại phần tử cuối phải vòng về phần tử đầu
  prevented = false;
  listeners.keydown({ key: 'Tab', shiftKey: false, preventDefault() { prevented = true; } });
  assert.equal(prevented, true);
  assert.equal(globalThis.document.activeElement, firstModalBtn);

  // Đóng modal -> trả focus về triggerBtn
  mgr.close();
  assert.equal(backdrop.classList.hidden, true);
  assert.equal(globalThis.document.activeElement, triggerBtn);

  // Nếu triggerBtn bị gỡ khỏi DOM -> trả focus về fallbackEl
  triggerBtn.isConnected = false;
  mgr.open(firstModalBtn);
  mgr.close();
  assert.equal(globalThis.document.activeElement, fallbackEl);

  delete globalThis.document;
});

test('v1.4 Performance: Virtualized File Tree xử lý 5.000 tệp nhanh và chỉ render cửa sổ hiển thị nhỏ', () => {
  const root = { name: '', path: '', dirs: new Map(), files: [] };
  const expanded = new Set();

  for (let d = 0; d < 50; d++) {
    const dirPath = `pkg-${String(d).padStart(2, '0')}`;
    expanded.add(dirPath);
    const dirNode = { name: dirPath, path: dirPath, dirs: new Map(), files: [] };
    for (let f = 0; f < 100; f++) {
      dirNode.files.push({
        id: `id_${d}_${f}`,
        name: `module_${f}.js`,
        path: `${dirPath}/module_${f}.js`,
        uncompressedSize: 1024
      });
    }
    root.dirs.set(dirPath, dirNode);
  }

  const t0 = performance.now();
  const flat = flattenVisibleTree(root, expanded, (dir) => dir.files);
  const win = computeVirtualWindow(flat.length, 3400, 600, 34, 12);
  const elapsed = performance.now() - t0;

  assert.equal(flat.length, 5050); // 50 dirs + 5000 files
  assert.ok(elapsed < 150, `Flatten 5.050 mục phải nhanh (<150ms), thực tế: ${elapsed.toFixed(1)}ms`);
  assert.ok(win.endIndex - win.startIndex <= 45, `Chỉ render tối đa ~45 hàng thay vì 5.050 hàng (thực tế: ${win.endIndex - win.startIndex})`);
  assert.equal(win.totalHeight, 5050 * 34);
});

test('v1.4 A11y: Điều hướng bàn phím TreeView (ArrowUp/Down/Left/Right/Home/End/Enter/Space)', () => {
  const items = [
    { type: 'dir', path: 'src', parentPath: '', depth: 0, isOpen: false },
    { type: 'dir', path: 'docs', parentPath: '', depth: 0, isOpen: true },
    { type: 'file', path: 'docs/readme.md', parentPath: 'docs', depth: 1, file: { id: 'f1' } }
  ];

  assert.deepEqual(resolveTreeKeyAction(items, 0, 'ArrowRight').type, 'expand');
  assert.deepEqual(resolveTreeKeyAction(items, 1, 'ArrowRight'), { type: 'focus', index: 2 });
  assert.deepEqual(resolveTreeKeyAction(items, 2, 'ArrowLeft'), { type: 'focus', index: 1 });
  assert.deepEqual(resolveTreeKeyAction(items, 1, 'ArrowLeft').type, 'collapse');
  assert.deepEqual(resolveTreeKeyAction(items, 0, 'End'), { type: 'focus', index: 2 });
  assert.deepEqual(resolveTreeKeyAction(items, 2, 'Home'), { type: 'focus', index: 0 });
  assert.deepEqual(resolveTreeKeyAction(items, 2, 'Enter').type, 'open-file');
  assert.deepEqual(resolveTreeKeyAction(items, 2, ' ').type, 'toggle-select');
});

test('v1.4 Performance: planCodeChunks chia tệp 10.000 dòng thành các chunk gọn và định vị đúng targetLine', () => {
  const plan = planCodeChunks(10000, 350, 4500);
  assert.equal(plan.chunks.length, Math.ceil(10000 / 350));
  assert.equal(plan.chunks[0].start, 0);
  assert.equal(plan.chunks[0].end, 350);
  assert.equal(plan.chunks[plan.chunks.length - 1].end, 10000);
  assert.ok(plan.priorityChunk.start < 4500 && plan.priorityChunk.end >= 4500);
});

test('v1.4 A11y & Anti-Slop: Kiểm tra cấu trúc semantic HTML, ARIA và quy tắc CSS', () => {
  const html = fs.readFileSync(path.join(rootDir, 'index.html'), 'utf8');
  const css = fs.readFileSync(path.join(rootDir, 'styles/main.css'), 'utf8');

  assert.ok(html.includes('class="skip-link"'), 'Phải có skip-link');
  assert.ok(html.includes('role="tablist"'), 'Phải có role="tablist"');
  assert.ok(html.includes('aria-controls="panel-reader"'), 'Tab phải liên kết aria-controls');
  assert.ok(html.includes('aria-labelledby="tab-reader"'), 'Tabpanel phải có aria-labelledby');
  assert.ok(html.includes('aria-expanded="false" aria-controls="sidebar"'), 'Nút drawer mobile phải có aria-expanded & aria-controls');
  assert.ok(html.includes('role="dialog" aria-modal="true"'), 'Modal phải có role="dialog" và aria-modal="true"');
  assert.ok(css.includes('@media (prefers-reduced-motion: reduce)'), 'CSS phải hỗ trợ prefers-reduced-motion');
  assert.ok(css.includes('@media (pointer: coarse)'), 'CSS phải tối ưu vùng chạm trên thiết bị cảm ứng');
  assert.ok(!css.includes('backdrop-filter'), 'Không lạm dụng glassmorphism/backdrop-filter');
});
