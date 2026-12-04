/**
 * Virtualized File Tree helpers (v1.4):
 * - Làm phẳng cây thư mục hiển thị thành danh sách phẳng O(N) để chỉ render phần nhìn thấy.
 * - Tính toán cửa sổ hiển thị (startIndex, endIndex, offsetTop, totalHeight).
 * - Hỗ trợ điều hướng bàn phím WAI-ARIA TreeView (ArrowUp/Down/Left/Right/Home/End/Enter/Space).
 */

export function flattenVisibleTree(root, expandedDirs, collectDescendantsFn) {
  const items = [];

  function walk(node, depth, parentPath) {
    const dirs = Array.from(node.dirs.values()).sort((a, b) => a.name.localeCompare(b.name));
    for (const dir of dirs) {
      const isOpen = expandedDirs.has(dir.path);
      const descendants = collectDescendantsFn ? collectDescendantsFn(dir) : [];
      items.push({
        type: 'dir',
        key: `dir:${dir.path}`,
        dir,
        path: dir.path,
        parentPath,
        depth,
        isOpen,
        descendants
      });
      if (isOpen) {
        walk(dir, depth + 1, dir.path);
      }
    }

    const files = node.files.slice().sort((a, b) => a.name.localeCompare(b.name));
    for (const file of files) {
      items.push({
        type: 'file',
        key: `file:${file.id}`,
        file,
        path: file.path,
        parentPath,
        depth
      });
    }
  }

  walk(root, 0, '');
  return items;
}

export function computeVirtualWindow(totalItems, scrollTop, viewportHeight, rowHeight = 36, overscan = 12) {
  if (totalItems <= 0) {
    return { startIndex: 0, endIndex: 0, offsetTop: 0, totalHeight: 0 };
  }
  const safeRow = Math.max(20, rowHeight);
  const safeViewport = Math.max(safeRow, viewportHeight || 500);
  const safeScroll = Math.max(0, scrollTop || 0);
  const totalHeight = totalItems * safeRow;

  const rawStart = Math.floor(safeScroll / safeRow) - overscan;
  const startIndex = Math.max(0, Math.min(rawStart, totalItems - 1));
  const visibleCount = Math.ceil(safeViewport / safeRow) + overscan * 2;
  const endIndex = Math.min(totalItems, startIndex + visibleCount);
  const offsetTop = startIndex * safeRow;

  return { startIndex, endIndex, offsetTop, totalHeight };
}

export function resolveTreeKeyAction(items, activeIndex, key) {
  if (!items || items.length === 0) return { type: 'none' };
  const idx = Math.max(0, Math.min(activeIndex, items.length - 1));
  const current = items[idx];

  switch (key) {
    case 'ArrowDown':
      return idx + 1 < items.length ? { type: 'focus', index: idx + 1 } : { type: 'none' };
    case 'ArrowUp':
      return idx - 1 >= 0 ? { type: 'focus', index: idx - 1 } : { type: 'none' };
    case 'Home':
      return { type: 'focus', index: 0 };
    case 'End':
      return { type: 'focus', index: items.length - 1 };
    case 'ArrowRight':
      if (current.type === 'dir') {
        if (!current.isOpen) return { type: 'expand', item: current, index: idx };
        if (idx + 1 < items.length && items[idx + 1].depth > current.depth) {
          return { type: 'focus', index: idx + 1 };
        }
      }
      return { type: 'none' };
    case 'ArrowLeft':
      if (current.type === 'dir' && current.isOpen) {
        return { type: 'collapse', item: current, index: idx };
      }
      if (current.parentPath) {
        const parentIdx = items.findIndex(it => it.type === 'dir' && it.path === current.parentPath);
        if (parentIdx !== -1) return { type: 'focus', index: parentIdx };
      }
      return { type: 'none' };
    case 'Enter':
      return current.type === 'dir'
        ? { type: 'toggle-dir', item: current, index: idx }
        : { type: 'open-file', item: current, index: idx };
    case ' ':
      return { type: 'toggle-select', item: current, index: idx };
    default:
      return { type: 'none' };
  }
}
