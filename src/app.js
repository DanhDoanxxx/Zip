import {
  APP_VERSION,
  CORE_AUDIT_MAX_BYTES,
  HEAVY_FILE_BYTES,
  HEAVY_FILE_LINES,
  LARGE_VIEWER_BYTES,
  BINARY_IMAGE_EXTS,
  SVG_ICONS
} from './constants.js';
import {
  escapeHtml,
  formatBytes,
  formatNumber,
  matchesExtFilter,
  getMimeType,
  formatHexPreview,
  copyToClipboard,
  downloadBlob,
  yieldToMain
} from './utils.js';
import { parseZipArchive, extractEntryBytes as rawExtractEntryBytes, looksLikeBinary } from './zip/parser.js';
import { formatCrc32 } from './zip/crc32.js';
import { ZipErrorCategory, formatZipErrorLabel, isZipError } from './zip/errors.js';
import {
  DEFAULT_RESOURCE_LIMITS,
  HARD_RESOURCE_LIMITS,
  normalizeResourceLimits,
  ExtractionBudgetTracker
} from './zip/limits.js';
import { BoundedEntryCache } from './zip/cache.js';
import { renderHighlightedLine } from './ui/highlighter.js';
import { ModalFocusManager, setupTablistKeyboard } from './ui/a11y.js';
import { flattenVisibleTree, computeVirtualWindow, resolveTreeKeyAction } from './ui/virtualTree.js';
import { planCodeChunks } from './ui/codeRenderer.js';
import {
  AUDIT_RULES,
  FindingClassification,
  ClassificationMeta,
  SeverityMeta,
  executeStaticAudit,
  formatAuditReportMarkdown
} from './audit/staticAudit.js';
import { generateAuditMarkdown } from './export/markdownExport.js';
import { executeProjectIntelligence, formatProjectIntelligenceMarkdown } from './intelligence/projectIntelligence.js';

const MB = 1024 * 1024;
const initialLimits = normalizeResourceLimits(DEFAULT_RESOURCE_LIMITS);

const state = {
  limits: initialLimits,
  archive: null,
  rawBuffer: null,
  entries: [],
  blockedEntries: [],
  junkCount: 0,
  encryptedCount: 0,
  repairedEncodingCount: 0,
  selectedIds: new Set(),
  expandedDirs: new Set(),
  allExpanded: true,
  showJunk: false,
  extFilter: 'all',
  treeQuery: '',

  activeTab: 'reader',
  activeEntryId: null,
  activeEntryText: null,
  activeEntryBytes: null,
  activeBlobUrl: null,
  svgShowSource: false,
  wrapLines: false,
  inFileQuery: '',
  inFileMatchCount: 0,
  inFileActiveMatch: -1,
  pendingScrollLine: null,

  // Chỉ giữ duy nhất 1 LRU cache cho Uint8Array (tránh giữ 2 bản sao Uint8Array + String trong RAM)
  entryCache: new BoundedEntryCache(initialLimits.maxCacheBytes),
  sessionTracker: new ExtractionBudgetTracker(initialLimits.maxTotalUncompressedBytes),
  activeController: null,
  auditData: null,
  auditCategoryFilter: 'all',
  auditClassificationFilter: 'all',
  treeFlatItems: [],
  treeFocusedIndex: 0,
  treeScrollRaf: null,
  treeSearchTimer: null,
  codeRenderToken: 0,
  exportData: null,
  intelData: null,
  copiedParts: new Set(),
  busy: false
};

/* =========================================================================
   SESSION MEMORY LIFECYCLE & ABORT MANAGEMENT
   ========================================================================= */
function abortActiveOperation() {
  if (state.activeController) {
    state.activeController.abort();
    state.activeController = null;
  }
}

function disposeSession(resetToEmptyUi = false) {
  abortActiveOperation();

  if (state.activeBlobUrl) {
    URL.revokeObjectURL(state.activeBlobUrl);
    state.activeBlobUrl = null;
  }

  state.entryCache.clear();
  state.sessionTracker.reset(state.limits.maxTotalUncompressedBytes);
  state.rawBuffer = null;
  state.archive = null;
  state.entries = [];
  state.blockedEntries = [];
  state.selectedIds.clear();
  state.expandedDirs.clear();
  state.activeEntryId = null;
  state.activeEntryText = null;
  state.activeEntryBytes = null;
  state.auditData = null;
  state.exportData = null;
  state.intelData = null;
  state.copiedParts.clear();
  state.busy = false;

  if (resetToEmptyUi) {
    document.getElementById('emptyStage').classList.remove('hidden');
    document.getElementById('btnOpenZip').classList.add('hidden');
    document.getElementById('btnCloseSession').classList.add('hidden');
    document.getElementById('preflightBanner').classList.add('hidden');
    document.getElementById('workbench').classList.add('hidden');
    resetReaderView();
    resetAuditView();
    resetExportView();
    resetIntelView();
    showToast('Đã đóng phiên và giải phóng toàn bộ bộ nhớ đệm.', 'info');
  }
}

function updateCacheBadge() {
  const el = document.getElementById('preflightCacheStat');
  if (!el) return;
  const stats = state.entryCache.getStats();
  el.innerHTML = `Cache RAM: <strong>${formatBytes(stats.currentBytes)}</strong> / ${formatBytes(stats.maxBytes)}`;
}

/* =========================================================================
   STREAMING EXTRACTION WRAPPERS WITH BOUNDED CACHE & BUDGET TRACKING
   ========================================================================= */
async function extractEntryBytes(entry, { signal, tracker } = {}) {
  const cached = state.entryCache.get(entry.id);
  if (cached) {
    return cached;
  }
  const cdBoundary = state.archive ? state.archive.cdOffset : state.rawBuffer.byteLength;
  const outputBytes = await rawExtractEntryBytes(state.rawBuffer, entry, cdBoundary, {
    limits: state.limits,
    signal,
    tracker: tracker || state.sessionTracker
  });
  state.entryCache.set(entry.id, outputBytes);
  updateCacheBadge();
  return outputBytes;
}

async function getEntryTextInfo(entry, { signal, tracker } = {}) {
  const bytes = await extractEntryBytes(entry, { signal, tracker });
  const isBin = entry.isBinaryByExt || looksLikeBinary(bytes, entry.ext);
  if (isBin) {
    return { isBinary: true, text: null, bytes };
  }
  const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  return { isBinary: false, text, bytes };
}

/* =========================================================================
   TOAST & MODAL SYSTEM
   ========================================================================= */
function showToast(message, type = 'info') {
  const region = document.getElementById('toastRegion');
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = message;
  region.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transition = 'opacity 0.2s ease';
    setTimeout(() => el.remove(), 220);
  }, 3200);
}

let modalFocusMgr = null;
function getModalFocusManager() {
  if (!modalFocusMgr) {
    modalFocusMgr = new ModalFocusManager(
      document.getElementById('modalBackdrop'),
      document.getElementById('modalCard'),
      { fallbackFocusEl: document.getElementById('mainWorkspace') }
    );
  }
  return modalFocusMgr;
}

function setArchiveLoading(isLoading, text = 'Đang nạp và kiểm tra tính toàn vẹn tệp ZIP...') {
  const banner = document.getElementById('archiveLoadingBanner');
  const label = document.getElementById('archiveLoadingText');
  if (!banner) return;
  if (label) label.textContent = text;
  banner.classList.toggle('hidden', !isLoading);
}

function openModal({ title, bodyHtml, buttons = [] }) {
  document.getElementById('modalTitle').innerHTML = title;
  document.getElementById('modalBody').innerHTML = bodyHtml;
  const footer = document.getElementById('modalFooter');
  footer.innerHTML = '';

  buttons.forEach(cfg => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `btn ${cfg.variant || ''}`;
    btn.textContent = cfg.label;
    btn.addEventListener('click', () => {
      if (cfg.keepOpenOnClick) {
        if (cfg.onClick) cfg.onClick();
      } else {
        closeModal();
        if (cfg.onClick) cfg.onClick();
      }
    });
    footer.appendChild(btn);
  });

  const firstBtn = footer.querySelector('button') || document.getElementById('btnModalClose');
  getModalFocusManager().open(firstBtn);
}

function closeModal() {
  getModalFocusManager().close();
}

function showSafetyViolationsModal() {
  const a = state.archive;
  if (!a || !a.safetyViolations || a.safetyViolations.length === 0) return;

  const itemsHtml = a.safetyViolations
    .map(v => `<li style="margin-bottom:6px;"><strong class="mono">[${escapeHtml(v.code)}]</strong> ${escapeHtml(v.message)}</li>`)
    .join('');

  openModal({
    title: `${SVG_ICONS.alert} <span>Cảnh báo giới hạn tài nguyên (ZIP Bomb / RAM)</span>`,
    bodyHtml: `
      <p style="margin-top:0;">Archive này vượt quá các giới hạn bảo vệ bộ nhớ đang cấu hình:</p>
      <ul style="margin:8px 0 12px 18px;padding:0;color:var(--danger-text);">${itemsHtml}</ul>
      <p style="margin-bottom:0;">
        Bạn vẫn có thể duyệt cây thư mục an toàn mà chưa giải nén. Các tệp vượt giới hạn sẽ <strong>bị chặn giải nén cứng</strong> để ngăn treo trình duyệt và không thể bỏ qua trực tiếp.
      </p>
    `,
    buttons: [{ label: 'Đã hiểu', variant: 'btn-primary' }]
  });
}

function showLimitsSettingsModal() {
  const cur = state.limits;
  openModal({
    title: `${SVG_ICONS.sliders} <span>Cấu hình giới hạn an toàn tài nguyên</span>`,
    bodyHtml: `
      <p style="margin-top:0;">Các giới hạn giúp ngăn ZIP Bomb và cạn kiệt RAM. Mọi giá trị đều bị kẹp trong <strong>trần cứng an toàn</strong> và không thể tắt.</p>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
        <label style="display:flex;flex-direction:column;gap:4px;font-size:12px;">
          <span>Kích thước ZIP tối đa (MB, trần ${HARD_RESOURCE_LIMITS.maxZipFileBytes / MB})</span>
          <input id="limZipMb" type="number" class="num-input" style="width:100%;" min="1" max="${HARD_RESOURCE_LIMITS.maxZipFileBytes / MB}" value="${Math.round(cur.maxZipFileBytes / MB)}" />
        </label>
        <label style="display:flex;flex-direction:column;gap:4px;font-size:12px;">
          <span>Số entry tối đa (trần ${formatNumber(HARD_RESOURCE_LIMITS.maxEntries)})</span>
          <input id="limEntries" type="number" class="num-input" style="width:100%;" min="1" max="${HARD_RESOURCE_LIMITS.maxEntries}" value="${cur.maxEntries}" />
        </label>
        <label style="display:flex;flex-direction:column;gap:4px;font-size:12px;">
          <span>Giải nén tối đa / tệp (MB, trần ${HARD_RESOURCE_LIMITS.maxEntryUncompressedBytes / MB})</span>
          <input id="limEntryMb" type="number" class="num-input" style="width:100%;" min="1" max="${HARD_RESOURCE_LIMITS.maxEntryUncompressedBytes / MB}" value="${Math.round(cur.maxEntryUncompressedBytes / MB)}" />
        </label>
        <label style="display:flex;flex-direction:column;gap:4px;font-size:12px;">
          <span>Tổng giải nén tối đa (MB, trần ${HARD_RESOURCE_LIMITS.maxTotalUncompressedBytes / MB})</span>
          <input id="limTotalMb" type="number" class="num-input" style="width:100%;" min="1" max="${HARD_RESOURCE_LIMITS.maxTotalUncompressedBytes / MB}" value="${Math.round(cur.maxTotalUncompressedBytes / MB)}" />
        </label>
        <label style="display:flex;flex-direction:column;gap:4px;font-size:12px;">
          <span>Tỷ lệ nén tối đa (trần ${HARD_RESOURCE_LIMITS.maxCompressionRatio}:1)</span>
          <input id="limRatio" type="number" class="num-input" style="width:100%;" min="2" max="${HARD_RESOURCE_LIMITS.maxCompressionRatio}" value="${cur.maxCompressionRatio}" />
        </label>
        <label style="display:flex;flex-direction:column;gap:4px;font-size:12px;">
          <span>Dung lượng Cache RAM (MB, trần ${HARD_RESOURCE_LIMITS.maxCacheBytes / MB})</span>
          <input id="limCacheMb" type="number" class="num-input" style="width:100%;" min="1" max="${HARD_RESOURCE_LIMITS.maxCacheBytes / MB}" value="${Math.round(cur.maxCacheBytes / MB)}" />
        </label>
      </div>
    `,
    buttons: [
      {
        label: 'Khôi phục mặc định',
        onClick: () => {
          state.limits = normalizeResourceLimits(DEFAULT_RESOURCE_LIMITS);
          state.entryCache.setMaxBytes(state.limits.maxCacheBytes);
          state.sessionTracker.reset(state.limits.maxTotalUncompressedBytes);
          updateCacheBadge();
          showToast('Đã khôi phục giới hạn an toàn mặc định.', 'info');
        }
      },
      { label: 'Hủy' },
      {
        label: 'Lưu giới hạn',
        variant: 'btn-primary',
        onClick: () => {
          const next = normalizeResourceLimits({
            maxZipFileBytes: Number(document.getElementById('limZipMb').value) * MB,
            maxEntries: Number(document.getElementById('limEntries').value),
            maxEntryUncompressedBytes: Number(document.getElementById('limEntryMb').value) * MB,
            maxTotalUncompressedBytes: Number(document.getElementById('limTotalMb').value) * MB,
            maxCompressionRatio: Number(document.getElementById('limRatio').value),
            maxCacheBytes: Number(document.getElementById('limCacheMb').value) * MB
          });
          state.limits = next;
          state.entryCache.setMaxBytes(next.maxCacheBytes);
          state.sessionTracker.reset(next.maxTotalUncompressedBytes);
          updateCacheBadge();
          showToast('Đã áp dụng cấu hình giới hạn tài nguyên (trong trần cứng).', 'success');
        }
      }
    ]
  });
}

function showBlockedModal() {
  const list = state.blockedEntries;
  const rows = list.map(item => `
    <tr>
      <td class="mono" style="word-break:break-all;">${escapeHtml(item.rawName)}</td>
      <td>${escapeHtml(item.reason)}</td>
    </tr>
  `).join('');

  openModal({
    title: `${SVG_ICONS.blocked} <span>Danh sách ${list.length} mục bị chặn (Zip Slip)</span>`,
    bodyHtml: `
      <p style="margin-top:0;">Pre-flight Guard đã tự động vô hiệu hóa các đường dẫn nguy hiểm sau. Chúng không thể được giải nén hoặc đưa vào gói Audit:</p>
      <div class="data-table-wrap">
        <table class="data-table">
          <thead><tr><th>Đường dẫn gốc trong ZIP</th><th>Lý do chặn</th></tr></thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    `,
    buttons: [{ label: 'Đóng', variant: 'btn-primary' }]
  });
}

/* =========================================================================
   LOAD ZIP & PRESET SELECTION
   ========================================================================= */
async function loadZipFile(file) {
  if (!file) return;
  const emptyErrorBox = document.getElementById('emptyErrorBox');
  emptyErrorBox.classList.add('hidden');
  emptyErrorBox.innerHTML = '';

  try {
    // Chặn sớm tệp vượt maxZipFileBytes trước khi đọc toàn bộ vào ArrayBuffer
    if (file.size > state.limits.maxZipFileBytes) {
      throw Object.assign(new Error(`Tệp "${file.name}" có dung lượng ${formatBytes(file.size)}, vượt quá giới hạn tối đa ${formatBytes(state.limits.maxZipFileBytes)}.`), {
        name: 'ZipError',
        category: ZipErrorCategory.LIMIT_ERROR,
        code: 'MAX_ZIP_SIZE_EXCEEDED'
      });
    }

    setArchiveLoading(true, `Đang nạp và xác thực cấu trúc ${file.name}...`);
    await yieldToMain();
    const buffer = await file.arrayBuffer();
    const parsed = parseZipArchive(buffer, file.name, { limits: state.limits });

    // Giải phóng toàn bộ cache & buffer phiên trước khi nạp phiên mới
    disposeSession(false);

    state.rawBuffer = buffer;
    state.archive = parsed;
    state.entries = parsed.entries;
    state.blockedEntries = parsed.blockedEntries;
    state.junkCount = parsed.junkCount;
    state.encryptedCount = parsed.encryptedCount;
    state.repairedEncodingCount = parsed.repairedEncodingCount;
    state.allExpanded = true;
    state.showJunk = false;
    state.extFilter = 'all';
    state.treeQuery = '';

    for (const e of state.entries) {
      const parts = e.path.split('/');
      let acc = '';
      for (let i = 0; i < parts.length - 1; i++) {
        acc = acc ? `${acc}/${parts[i]}` : parts[i];
        state.expandedDirs.add(acc);
      }
    }

    applySelectionPreset('core', false);

    document.getElementById('emptyStage').classList.add('hidden');
    document.getElementById('btnOpenZip').classList.remove('hidden');
    document.getElementById('btnCloseSession').classList.remove('hidden');
    document.getElementById('preflightBanner').classList.remove('hidden');
    document.getElementById('workbench').classList.remove('hidden');

    document.getElementById('treeSearch').value = '';
    document.getElementById('btnClearTreeSearch').classList.add('hidden');
    document.getElementById('chkShowJunk').checked = false;
    document.querySelectorAll('#extFilterBar .chip').forEach(c => c.classList.toggle('active', c.dataset.ext === 'all'));

    const junkRow = document.getElementById('junkToggleRow');
    if (state.junkCount > 0) {
      junkRow.classList.remove('hidden');
      document.getElementById('junkToggleLabel').textContent = `Hiện tệp rác hệ thống (${state.junkCount})`;
    } else {
      junkRow.classList.add('hidden');
    }

    resetAuditView();
    resetExportView();
    resetReaderView();
    switchTab('reader');

    renderPreflightBanner();
    setArchiveLoading(false);
    renderFileTree();
    updateSelectionFooter();

    if (parsed.zipBombRisk) {
      showSafetyViolationsModal();
    } else {
      const preferred = state.entries.find(e => !e.isJunk && !e.isEncrypted && !e.exceedsEntrySize && !e.exceedsEntryRatio && /(^|\/)readme\.md$/i.test(e.path))
        || state.entries.find(e => !e.isJunk && !e.isEncrypted && !e.exceedsEntrySize && !e.exceedsEntryRatio && !e.isBinaryByExt && e.uncompressedSize <= 200 * 1024);
      if (preferred) {
        openEntryInReader(preferred.id);
      }
    }

    showToast(`Đã nạp ${parsed.fileName} (${parsed.fileCount} tệp)`, parsed.zipBombRisk ? 'warn' : 'success');
  } catch (err) {
    const label = formatZipErrorLabel(err);
    const codeTag = isZipError(err) ? ` <span class="mono">[${escapeHtml(err.category)}:${escapeHtml(err.code)}]</span>` : '';
    const msg = err && err.message ? err.message : 'Không thể đọc tệp ZIP.';

    if (!state.archive) {
      emptyErrorBox.classList.remove('hidden');
      emptyErrorBox.innerHTML = `
        <div style="padding:12px 14px;border-radius:var(--radius-md);background:var(--danger-bg);border:1px solid var(--danger-border);color:var(--danger-text);font-size:13px;">
          <strong>${escapeHtml(label)}</strong>${codeTag}<br/>
          <span>${escapeHtml(msg)}</span>
        </div>
      `;
    } else {
      openModal({
        title: `${SVG_ICONS.alert} <span>${escapeHtml(label)}</span>`,
        bodyHtml: `
          <p style="margin:0 0 8px;font-size:12px;">${codeTag}</p>
          <p style="margin:0;color:var(--danger-text);">${escapeHtml(msg)}</p>
        `,
        buttons: [{ label: 'Đã hiểu', variant: 'btn-primary' }]
      });
    }
    showToast(`${label}: không thể mở tệp`, 'error');
  } finally {
    setArchiveLoading(false);
  }
}

function isEntrySelectable(entry) {
  if (entry.isBlocked || entry.isEncrypted) return false;
  if (entry.exceedsEntrySize || entry.exceedsEntryRatio) return false;
  if (entry.isJunk && !state.showJunk) return false;
  return true;
}

function applySelectionPreset(mode, announce = true) {
  state.selectedIds.clear();
  if (mode === 'core') {
    for (const e of state.entries) {
      if (!isEntrySelectable(e)) continue;
      if (e.isJunk) continue;
      if (e.isBinaryByExt || BINARY_IMAGE_EXTS.has(e.ext)) continue;
      if (e.uncompressedSize > CORE_AUDIT_MAX_BYTES) continue;
      state.selectedIds.add(e.id);
    }
    if (announce) showToast(`Đã chọn ${state.selectedIds.size} tệp mã nguồn cốt lõi (≤ 80 KB)`, 'info');
  } else if (mode === 'allText') {
    for (const e of state.entries) {
      if (!isEntrySelectable(e)) continue;
      if (e.isBinaryByExt || BINARY_IMAGE_EXTS.has(e.ext)) continue;
      state.selectedIds.add(e.id);
    }
    if (announce) showToast(`Đã chọn toàn bộ ${state.selectedIds.size} tệp văn bản hợp lệ`, 'info');
  } else if (mode === 'none') {
    if (announce) showToast('Đã bỏ chọn toàn bộ tệp', 'info');
  }
  renderFileTree();
  updateSelectionFooter();
}

/* =========================================================================
   PRE-FLIGHT BANNER
   ========================================================================= */
function renderPreflightBanner() {
  const a = state.archive;
  const banner = document.getElementById('preflightBanner');
  const cacheStats = state.entryCache.getStats();

  const integrityPill = `<span class="pill pill-success" title="Đã xác thực EOCD, Central Directory, Local File Header và không có vùng dữ liệu chồng lấn">${SVG_ICONS.shieldOk} Cấu trúc ZIP: Hợp lệ</span>`;

  const zip64Pill = a.isZip64 ? `<span class="pill pill-accent">ZIP64</span>` : '';

  const slipPill = a.blockedEntries.length > 0
    ? `<button type="button" id="btnShowBlocked" class="pill pill-danger pill-btn">${SVG_ICONS.blocked} Zip Slip: Đã chặn ${a.blockedEntries.length} mục</button>`
    : `<span class="pill pill-success">${SVG_ICONS.shieldOk} Zip Slip: An toàn</span>`;

  const bombPill = a.zipBombRisk
    ? `<button type="button" id="btnShowSafetyViolations" class="pill pill-danger pill-btn">${SVG_ICONS.alert} Giới hạn RAM/Bomb: Vượt ngưỡng (${a.safetyViolations.length})</button>`
    : `<span class="pill pill-success">${SVG_ICONS.shieldOk} Giới hạn RAM/Bomb: An toàn</span>`;

  const encPill = a.encryptedCount > 0
    ? `<span class="pill pill-warn">${SVG_ICONS.lock} Mã hóa: ${a.encryptedCount} tệp khóa</span>`
    : `<span class="pill">Mã hóa: Không</span>`;

  const junkPill = a.junkCount > 0
    ? `<span class="pill pill-warn">Tệp rác đã lọc: ${a.junkCount}</span>`
    : `<span class="pill">Tệp rác: 0</span>`;

  const encFixPill = a.repairedEncodingCount > 0
    ? `<span class="pill pill-accent">Đã sửa font tên tệp: ${a.repairedEncodingCount}</span>`
    : '';

  banner.innerHTML = `
    <div class="preflight-meta">
      <span class="preflight-filename" title="${escapeHtml(a.fileName)}">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M21 8v13H3V8"/><path d="M1 3h22v5H1z"/></svg>
        ${escapeHtml(a.fileName)}
      </span>
      <span class="preflight-stat">Tệp: <strong>${formatNumber(a.fileCount)}</strong></span>
      <span class="preflight-stat">Nén: <strong>${formatBytes(a.compressedFileSize)}</strong> → Giải nén: <strong>${formatBytes(a.totalUncompressed)}</strong></span>
      <span class="preflight-stat">Tỷ lệ: <strong>${a.ratio.toFixed(2)}:1</strong></span>
      <span id="preflightCacheStat" class="preflight-stat">Cache RAM: <strong>${formatBytes(cacheStats.currentBytes)}</strong> / ${formatBytes(cacheStats.maxBytes)}</span>
    </div>
    <div class="preflight-badges">
      ${integrityPill}
      ${zip64Pill}
      ${slipPill}
      ${bombPill}
      ${encPill}
      ${junkPill}
      ${encFixPill}
    </div>
  `;

  const btnBlocked = document.getElementById('btnShowBlocked');
  if (btnBlocked) btnBlocked.addEventListener('click', showBlockedModal);
  const btnViolations = document.getElementById('btnShowSafetyViolations');
  if (btnViolations) btnViolations.addEventListener('click', showSafetyViolationsModal);
}

/* =========================================================================
   FILE TREE
   ========================================================================= */
function buildTreeModel(filteredEntries) {
  const root = { name: '', path: '', dirs: new Map(), files: [] };
  for (const entry of filteredEntries) {
    const parts = entry.path.split('/');
    let node = root;
    let acc = '';
    for (let i = 0; i < parts.length - 1; i++) {
      const seg = parts[i];
      acc = acc ? `${acc}/${seg}` : seg;
      if (!node.dirs.has(seg)) {
        node.dirs.set(seg, { name: seg, path: acc, dirs: new Map(), files: [] });
      }
      node = node.dirs.get(seg);
    }
    node.files.push(entry);
  }
  return root;
}

function collectDescendantEntries(dirNode, out = []) {
  for (const sub of dirNode.dirs.values()) {
    collectDescendantEntries(sub, out);
  }
  for (const f of dirNode.files) {
    if (isEntrySelectable(f)) out.push(f);
  }
  return out;
}

function getFileIconSvg(entry) {
  if (entry.isBlocked) return SVG_ICONS.blocked;
  if (entry.isEncrypted) return SVG_ICONS.lock;
  if (entry.exceedsEntrySize || entry.exceedsEntryRatio) return SVG_ICONS.alert;
  if (entry.kind === 'image' || entry.kind === 'svg') return SVG_ICONS.image;
  if (entry.kind === 'binary') return SVG_ICONS.binary;
  if (entry.kind === 'code' || entry.kind === 'web') return SVG_ICONS.code;
  return SVG_ICONS.fileText;
}

function getTreeRowHeight() {
  if (typeof window !== 'undefined' && window.matchMedia &&
      (window.matchMedia('(pointer: coarse)').matches || window.matchMedia('(max-width: 900px)').matches)) {
    return 44;
  }
  return 34;
}

function renderFileTree() {
  const container = document.getElementById('treeContainer');
  const q = state.treeQuery.trim().toLowerCase();

  const visibleEntries = state.entries.filter(e => {
    if (!state.showJunk && e.isJunk) return false;
    if (!matchesExtFilter(e, state.extFilter)) return false;
    if (q && !e.path.toLowerCase().includes(q)) return false;
    return true;
  });

  if (visibleEntries.length === 0 && !(state.blockedEntries.length > 0 && !q && state.extFilter === 'all')) {
    state.treeFlatItems = [];
    container.innerHTML = `<div style="padding:20px 12px;text-align:center;color:var(--text-muted);font-size:12.5px;">Không tìm thấy tệp nào khớp bộ lọc hiện tại.</div>`;
    return;
  }

  const root = buildTreeModel(visibleEntries);
  const forceOpen = Boolean(q);
  const expandedSet = forceOpen
    ? new Set(state.entries.flatMap(e => {
        const parts = e.path.split('/');
        const accs = [];
        let cur = '';
        for (let i = 0; i < parts.length - 1; i++) {
          cur = cur ? `${cur}/${parts[i]}` : parts[i];
          accs.push(cur);
        }
        return accs;
      }))
    : state.expandedDirs;

  const flat = flattenVisibleTree(root, expandedSet, collectDescendantEntries);
  if (state.blockedEntries.length > 0 && !q && state.extFilter === 'all') {
    flat.unshift({ type: 'blocked', key: 'blocked-header', depth: 0, path: '' });
  }
  state.treeFlatItems = flat;
  if (state.treeFocusedIndex >= flat.length) {
    state.treeFocusedIndex = Math.max(0, flat.length - 1);
  }

  renderVirtualTreeWindow();
}

function createTreeRowElement(item, index) {
  const row = document.createElement('div');
  row.dataset.treeIdx = String(index);
  row.tabIndex = index === state.treeFocusedIndex ? 0 : -1;

  if (item.type === 'blocked') {
    row.className = 'tree-row is-blocked';
    row.setAttribute('role', 'treeitem');
    row.innerHTML = `
      <span class="tree-icon" style="color:var(--danger-text);">${SVG_ICONS.blocked}</span>
      <span class="tree-name" style="font-weight:600;">Đã chặn ${state.blockedEntries.length} mục Zip Slip</span>
      <span class="tree-tag" style="background:var(--surface);color:var(--danger-text);">Xem</span>
    `;
    row.addEventListener('click', showBlockedModal);
    return row;
  }

  if (item.type === 'dir') {
    const { dir, depth, isOpen, descendants } = item;
    const selectedCount = descendants.filter(d => state.selectedIds.has(d.id)).length;

    row.className = 'tree-row';
    row.style.paddingLeft = `${6 + depth * 14}px`;
    row.setAttribute('role', 'treeitem');
    row.setAttribute('aria-expanded', String(isOpen));
    row.setAttribute('aria-level', String(depth + 1));

    const chev = document.createElement('span');
    chev.className = `tree-chevron${isOpen ? ' open' : ''}`;
    chev.setAttribute('aria-hidden', 'true');
    chev.innerHTML = SVG_ICONS.chevron;

    const chk = document.createElement('input');
    chk.type = 'checkbox';
    chk.className = 'tree-check';
    chk.tabIndex = -1;
    chk.disabled = descendants.length === 0;
    chk.checked = descendants.length > 0 && selectedCount === descendants.length;
    chk.indeterminate = selectedCount > 0 && selectedCount < descendants.length;
    chk.setAttribute('aria-label', `Chọn thư mục ${dir.name}`);
    chk.addEventListener('click', ev => ev.stopPropagation());
    chk.addEventListener('change', () => {
      const targetChecked = chk.checked;
      for (const d of descendants) {
        if (targetChecked) state.selectedIds.add(d.id);
        else state.selectedIds.delete(d.id);
      }
      renderVirtualTreeWindow();
      updateSelectionFooter();
    });

    const icon = document.createElement('span');
    icon.className = 'tree-icon';
    icon.setAttribute('aria-hidden', 'true');
    icon.innerHTML = isOpen ? SVG_ICONS.folderOpen : SVG_ICONS.folder;

    const nameEl = document.createElement('span');
    nameEl.className = 'tree-name';
    nameEl.style.fontWeight = '600';
    nameEl.textContent = dir.name;
    nameEl.title = dir.path;

    const countEl = document.createElement('span');
    countEl.className = 'tree-size';
    countEl.textContent = `${descendants.length}`;

    row.append(chev, chk, icon, nameEl, countEl);
    row.addEventListener('click', () => {
      state.treeFocusedIndex = index;
      if (state.expandedDirs.has(dir.path)) state.expandedDirs.delete(dir.path);
      else state.expandedDirs.add(dir.path);
      renderFileTree();
    });
    return row;
  }

  const { file, depth } = item;
  const isLimited = file.exceedsEntrySize || file.exceedsEntryRatio;
  const isActive = state.activeEntryId === file.id;
  row.className = `tree-row${isActive ? ' active' : ''}${file.isJunk ? ' is-junk' : ''}${isLimited ? ' is-blocked' : ''}`;
  row.style.paddingLeft = `${6 + depth * 14}px`;
  row.setAttribute('role', 'treeitem');
  row.setAttribute('aria-selected', String(isActive));
  row.setAttribute('aria-level', String(depth + 1));
  row.dataset.entryId = file.id;

  const spacer = document.createElement('span');
  spacer.className = 'tree-spacer';

  const chk = document.createElement('input');
  chk.type = 'checkbox';
  chk.className = 'tree-check';
  chk.tabIndex = -1;
  chk.disabled = !isEntrySelectable(file);
  chk.checked = state.selectedIds.has(file.id);
  chk.setAttribute('aria-label', `Chọn tệp ${file.path}`);
  chk.addEventListener('click', ev => ev.stopPropagation());
  chk.addEventListener('change', () => {
    if (chk.checked) state.selectedIds.add(file.id);
    else state.selectedIds.delete(file.id);
    renderVirtualTreeWindow();
    updateSelectionFooter();
  });

  const icon = document.createElement('span');
  icon.className = 'tree-icon';
  icon.setAttribute('aria-hidden', 'true');
  icon.innerHTML = getFileIconSvg(file);

  const nameEl = document.createElement('span');
  nameEl.className = 'tree-name';
  nameEl.textContent = file.name;
  nameEl.title = file.path;

  row.append(spacer, chk, icon, nameEl);

  if (isLimited) {
    const tag = document.createElement('span');
    tag.className = 'tree-tag';
    tag.style.background = 'var(--surface)';
    tag.style.color = 'var(--danger-text)';
    tag.textContent = 'Vượt giới hạn';
    row.appendChild(tag);
  } else if (file.isEncrypted) {
    const tag = document.createElement('span');
    tag.className = 'tree-tag';
    tag.style.background = 'var(--warn-bg)';
    tag.style.color = 'var(--warn-text)';
    tag.textContent = 'Khóa';
    row.appendChild(tag);
  } else if (file.isJunk) {
    const tag = document.createElement('span');
    tag.className = 'tree-tag';
    tag.style.background = 'var(--surface-subtle)';
    tag.style.color = 'var(--text-muted)';
    tag.textContent = 'Rác';
    row.appendChild(tag);
  }

  const sizeEl = document.createElement('span');
  sizeEl.className = 'tree-size';
  sizeEl.textContent = formatBytes(file.uncompressedSize);
  row.appendChild(sizeEl);

  row.addEventListener('click', () => {
    state.treeFocusedIndex = index;
    closeMobileDrawer(false);
    switchTab('reader');
    openEntryInReader(file.id);
  });

  return row;
}

function renderVirtualTreeWindow(focusActiveRow = false) {
  const container = document.getElementById('treeContainer');
  const flat = state.treeFlatItems;
  if (!flat || flat.length === 0) return;

  const rowHeight = getTreeRowHeight();
  const win = computeVirtualWindow(
    flat.length,
    container.scrollTop,
    container.clientHeight || 520,
    rowHeight,
    12
  );

  let spacer = container.querySelector('.tree-virtual-spacer');
  let winEl = container.querySelector('.tree-virtual-window');
  if (!spacer || !winEl) {
    container.innerHTML = '';
    spacer = document.createElement('div');
    spacer.className = 'tree-virtual-spacer';
    winEl = document.createElement('div');
    winEl.className = 'tree-virtual-window';
    spacer.appendChild(winEl);
    container.appendChild(spacer);
  }

  spacer.style.height = `${win.totalHeight}px`;
  winEl.style.transform = `translateY(${win.offsetTop}px)`;

  const frag = document.createDocumentFragment();
  for (let i = win.startIndex; i < win.endIndex; i++) {
    frag.appendChild(createTreeRowElement(flat[i], i));
  }
  winEl.innerHTML = '';
  winEl.appendChild(frag);

  if (focusActiveRow) {
    const target = winEl.querySelector(`[data-tree-idx="${state.treeFocusedIndex}"]`);
    if (target) target.focus();
  }
}

function handleTreeKeyDown(ev) {
  const flat = state.treeFlatItems;
  if (!flat || flat.length === 0) return;
  const activeRow = ev.target.closest && ev.target.closest('[data-tree-idx]');
  if (!activeRow) return;

  const curIdx = parseInt(activeRow.dataset.treeIdx, 10);
  const action = resolveTreeKeyAction(flat, isNaN(curIdx) ? state.treeFocusedIndex : curIdx, ev.key);
  if (action.type === 'none') return;

  ev.preventDefault();
  const container = document.getElementById('treeContainer');
  const rowHeight = getTreeRowHeight();

  if (action.type === 'focus') {
    state.treeFocusedIndex = action.index;
    const itemTop = action.index * rowHeight;
    const itemBottom = itemTop + rowHeight;
    if (itemTop < container.scrollTop) container.scrollTop = itemTop;
    else if (itemBottom > container.scrollTop + container.clientHeight) {
      container.scrollTop = Math.max(0, itemBottom - container.clientHeight);
    }
    renderVirtualTreeWindow(true);
  } else if (action.type === 'expand') {
    state.expandedDirs.add(action.item.path);
    state.treeFocusedIndex = action.index;
    renderFileTree();
    renderVirtualTreeWindow(true);
  } else if (action.type === 'collapse') {
    state.expandedDirs.delete(action.item.path);
    state.treeFocusedIndex = action.index;
    renderFileTree();
    renderVirtualTreeWindow(true);
  } else if (action.type === 'toggle-dir') {
    if (state.expandedDirs.has(action.item.path)) state.expandedDirs.delete(action.item.path);
    else state.expandedDirs.add(action.item.path);
    state.treeFocusedIndex = action.index;
    renderFileTree();
    renderVirtualTreeWindow(true);
  } else if (action.type === 'open-file') {
    closeMobileDrawer(false);
    switchTab('reader');
    openEntryInReader(action.item.file.id);
  } else if (action.type === 'toggle-select') {
    if (action.item.type === 'file' && isEntrySelectable(action.item.file)) {
      if (state.selectedIds.has(action.item.file.id)) state.selectedIds.delete(action.item.file.id);
      else state.selectedIds.add(action.item.file.id);
      renderVirtualTreeWindow(true);
      updateSelectionFooter();
    } else if (action.item.type === 'dir' && action.item.descendants.length > 0) {
      const allSel = action.item.descendants.every(d => state.selectedIds.has(d.id));
      for (const d of action.item.descendants) {
        if (allSel) state.selectedIds.delete(d.id);
        else state.selectedIds.add(d.id);
      }
      renderVirtualTreeWindow(true);
      updateSelectionFooter();
    }
  }
}

function updateSelectionFooter() {
  let count = 0;
  let totalSize = 0;
  for (const e of state.entries) {
    if (state.selectedIds.has(e.id)) {
      count++;
      totalSize += e.uncompressedSize;
    }
  }
  document.getElementById('selectionSummary').textContent = `Đã chọn ${count} / ${state.entries.length} tệp`;
  document.getElementById('selectionSize').textContent = formatBytes(totalSize);
  document.getElementById('exportTabCount').textContent = String(count);
  document.getElementById('btnRunAuditText').textContent = `Chạy quét tĩnh (${count} tệp)`;
  document.getElementById('btnBuildExportText').textContent = `Tạo gói Audit (${count} tệp)`;
  const intelBtnText = document.getElementById('btnRunIntelText');
  if (intelBtnText) intelBtnText.textContent = `Chạy phân tích kiến trúc (${count} tệp)`;
}

/* =========================================================================
   TAB 1: READER
   ========================================================================= */
function resetReaderView() {
  document.getElementById('readerToolbar').classList.add('hidden');
  document.getElementById('findBar').classList.add('hidden');
  document.getElementById('readerBody').innerHTML = `
    <div class="state-card">
      <div class="state-card-icon" aria-hidden="true">${SVG_ICONS.fileText}</div>
      <h3>Chọn một tệp từ cây thư mục</h3>
      <p>Tệp chỉ được giải nén theo luồng (streaming) kèm giới hạn RAM và xác thực CRC32 khi bạn bấm mở.</p>
    </div>
  `;
}

async function openEntryInReader(entryId, targetLine = null, forceLarge = false) {
  const entry = state.entries.find(e => e.id === entryId);
  if (!entry) return;

  abortActiveOperation();

  state.activeEntryId = entry.id;
  state.svgShowSource = false;
  state.pendingScrollLine = targetLine;
  state.inFileQuery = '';
  state.inFileMatchCount = 0;
  state.inFileActiveMatch = -1;
  state.activeEntryText = null;
  state.activeEntryBytes = null;

  document.getElementById('inFileSearch').value = '';
  document.getElementById('btnClearInFileSearch').classList.add('hidden');
  document.getElementById('findCount').textContent = '0 kết quả';
  document.getElementById('btnFindPrev').disabled = true;
  document.getElementById('btnFindNext').disabled = true;

  document.querySelectorAll('#treeContainer .tree-row.active').forEach(r => r.classList.remove('active'));
  const activeRow = document.querySelector(`#treeContainer .tree-row[data-entry-id="${CSS.escape(entry.id)}"]`);
  if (activeRow) activeRow.classList.add('active');

  const toolbar = document.getElementById('readerToolbar');
  const findBar = document.getElementById('findBar');
  const body = document.getElementById('readerBody');
  const btnSvg = document.getElementById('btnToggleSvgMode');
  const btnWrap = document.getElementById('btnWrapLines');
  const btnCopy = document.getElementById('btnCopyFile');
  const btnDownload = document.getElementById('btnDownloadFile');
  const encPill = document.getElementById('readerEncodingPill');
  const crcPill = document.getElementById('readerCrcPill');

  toolbar.classList.remove('hidden');
  findBar.classList.add('hidden');
  btnSvg.classList.add('hidden');
  btnWrap.classList.add('hidden');
  btnCopy.classList.add('hidden');
  crcPill.classList.add('hidden');
  btnDownload.disabled = entry.isEncrypted || entry.exceedsEntrySize || entry.exceedsEntryRatio;

  document.getElementById('readerPath').textContent = entry.path;
  const methodName = entry.compressionMethod === 0 ? 'Stored' : entry.compressionMethod === 8 ? 'Deflate' : `Method #${entry.compressionMethod}`;
  document.getElementById('readerMeta').textContent = `${formatBytes(entry.uncompressedSize)} • ${methodName}`;

  if (entry.encodingRepaired) {
    encPill.textContent = entry.encoding;
    encPill.classList.remove('hidden');
  } else {
    encPill.classList.add('hidden');
  }

  if (entry.isEncrypted) {
    body.innerHTML = `
      <div class="state-card">
        <div class="state-card-icon" style="color:var(--warn-text);background:var(--warn-bg);border-color:var(--warn-border);">${SVG_ICONS.lock}</div>
        <h3>Tệp được bảo vệ bằng mật khẩu</h3>
        <p>Cờ mã hóa (<span class="mono">flag &amp; 0x1</span>) đang bật trên tệp này. Định dạng mã hóa chưa được hỗ trợ.</p>
      </div>
    `;
    return;
  }

  if (!forceLarge && !entry.isImage && entry.uncompressedSize > LARGE_VIEWER_BYTES && entry.uncompressedSize <= state.limits.maxEntryUncompressedBytes) {
    body.innerHTML = `
      <div class="state-card">
        <div class="state-card-icon" style="color:var(--warn-text);background:var(--warn-bg);border-color:var(--warn-border);">${SVG_ICONS.alert}</div>
        <h3>Tệp văn bản có dung lượng lớn (${formatBytes(entry.uncompressedSize)})</h3>
        <p>Tệp vẫn nằm trong giới hạn bảo vệ (${formatBytes(state.limits.maxEntryUncompressedBytes)}), nhưng hiển thị trực tiếp nhiều dòng có thể làm chậm trình duyệt.</p>
        <button type="button" id="btnForceOpenLarge" class="btn btn-primary btn-sm">Giải nén theo luồng và mở xem</button>
      </div>
    `;
    document.getElementById('btnForceOpenLarge').addEventListener('click', () => {
      openEntryInReader(entry.id, targetLine, true);
    });
    return;
  }

  const controller = new AbortController();
  state.activeController = controller;

  body.innerHTML = `
    <div class="state-card">
      <p style="margin-bottom:12px;">Đang giải nén theo luồng và xác thực CRC32...</p>
      <button type="button" id="btnCancelSingleRead" class="btn btn-danger btn-sm">Hủy giải nén</button>
    </div>
  `;
  const btnCancelSingle = document.getElementById('btnCancelSingleRead');
  if (btnCancelSingle) {
    btnCancelSingle.addEventListener('click', () => controller.abort());
  }

  try {
    const bytes = await extractEntryBytes(entry, { signal: controller.signal });
    if (state.activeController === controller) state.activeController = null;
    state.activeEntryBytes = bytes;

    crcPill.textContent = `CRC32 OK (${formatCrc32(entry.crc32)})`;
    crcPill.classList.remove('hidden');

    if (entry.isImage) {
      if (entry.isSvg) {
        btnSvg.classList.remove('hidden');
        btnSvg.textContent = 'Xem mã nguồn SVG';
        state.activeEntryText = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
      }
      renderImagePreview(entry, bytes);
      return;
    }

    const isBin = entry.isBinaryByExt || looksLikeBinary(bytes, entry.ext);
    if (isBin) {
      const hexLines = formatHexPreview(bytes.subarray(0, 128));
      body.innerHTML = `
        <div class="state-card" style="max-width:560px;">
          <div class="state-card-icon">${SVG_ICONS.binary}</div>
          <h3>Tệp nhị phân (${formatBytes(bytes.length)})</h3>
          <p>Đây là tệp nhị phân nên không hiển thị dưới dạng văn bản. Bạn có thể tải tệp về bằng nút <strong>Tải tệp</strong>.</p>
          <div class="hex-preview">${escapeHtml(hexLines)}</div>
        </div>
      `;
      return;
    }

    const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    state.activeEntryText = text;
    renderCodeInReader(entry, text, targetLine);
  } catch (err) {
    if (state.activeController === controller) state.activeController = null;
    const label = formatZipErrorLabel(err);
    const codeBadge = isZipError(err)
      ? `<div style="margin-bottom:8px;"><span class="pill pill-danger mono">${escapeHtml(err.category)} • ${escapeHtml(err.code)}</span></div>`
      : '';
    body.innerHTML = `
      <div class="state-card">
        <div class="state-card-icon" style="color:var(--danger-text);background:var(--danger-bg);border-color:var(--danger-border);">${SVG_ICONS.alert}</div>
        <h3>${escapeHtml(label)}</h3>
        ${codeBadge}
        <p>${escapeHtml(err.message || 'Lỗi không xác định khi giải nén.')}</p>
      </div>
    `;
  }
}

function renderImagePreview(entry, bytes) {
  if (state.activeBlobUrl) URL.revokeObjectURL(state.activeBlobUrl);
  const blob = new Blob([bytes], { type: getMimeType(entry.ext) });
  state.activeBlobUrl = URL.createObjectURL(blob);

  document.getElementById('findBar').classList.add('hidden');
  document.getElementById('btnWrapLines').classList.add('hidden');
  document.getElementById('btnCopyFile').classList.toggle('hidden', !entry.isSvg);

  const body = document.getElementById('readerBody');
  body.innerHTML = `
    <div class="preview-stage">
      <div class="preview-checker">
        <img id="previewImgEl" alt="${escapeHtml(entry.name)}" />
      </div>
      <div id="previewImgDim" class="mono" style="font-size:12px;color:var(--text-secondary);">Đang đo kích thước ảnh...</div>
    </div>
  `;
  const img = document.getElementById('previewImgEl');
  img.onload = () => {
    const dimText = `${img.naturalWidth} × ${img.naturalHeight} px • ${formatBytes(bytes.length)}`;
    const dimEl = document.getElementById('previewImgDim');
    if (dimEl) dimEl.textContent = dimText;
    document.getElementById('readerMeta').textContent = dimText;
  };
  img.onerror = () => {
    const dimEl = document.getElementById('previewImgDim');
    if (dimEl) dimEl.textContent = 'Không thể hiển thị xem trước ảnh (dữ liệu ảnh có thể hỏng).';
  };
  img.src = state.activeBlobUrl;
}

function renderCodeInReader(entry, text, targetLine = null) {
  const token = ++state.codeRenderToken;
  const lines = text.split(/\r\n|\r|\n/);
  const methodName = entry.compressionMethod === 0 ? 'Stored' : entry.compressionMethod === 8 ? 'Deflate' : `Method #${entry.compressionMethod}`;
  document.getElementById('readerMeta').textContent = `${formatBytes(entry.uncompressedSize)} • ${formatNumber(lines.length)} dòng • ${methodName}`;

  document.getElementById('findBar').classList.remove('hidden');
  document.getElementById('btnWrapLines').classList.remove('hidden');
  document.getElementById('btnCopyFile').classList.remove('hidden');

  const searchLower = state.inFileQuery.trim().toLowerCase();
  const matchCounter = { count: 0 };
  const body = document.getElementById('readerBody');

  const CHUNK_SIZE = 350;
  const plan = planCodeChunks(lines.length, CHUNK_SIZE, targetLine);

  function buildChunkHtml(start, end) {
    const out = new Array(end - start);
    for (let i = start; i < end; i++) {
      const lineNo = i + 1;
      const isTarget = targetLine && lineNo === targetLine;
      const highlighted = renderHighlightedLine(lines[i], entry.ext, searchLower, matchCounter);
      out[i - start] = `<tr id="code-line-${lineNo}"${isTarget ? ' class="line-target"' : ''}><td class="code-ln">${lineNo}</td><td class="code-src">${highlighted}</td></tr>`;
    }
    return out.join('');
  }

  function finalizeFindState() {
    state.inFileMatchCount = matchCounter.count;
    const countEl = document.getElementById('findCount');
    const btnPrev = document.getElementById('btnFindPrev');
    const btnNext = document.getElementById('btnFindNext');
    if (searchLower) {
      if (matchCounter.count > 0) {
        state.inFileActiveMatch = 0;
        btnPrev.disabled = false;
        btnNext.disabled = false;
        focusInFileMatch(0);
      } else {
        state.inFileActiveMatch = -1;
        countEl.textContent = '0 kết quả';
        btnPrev.disabled = true;
        btnNext.disabled = true;
      }
    } else {
      state.inFileActiveMatch = -1;
      countEl.textContent = '0 kết quả';
      btnPrev.disabled = true;
      btnNext.disabled = true;
    }
  }

  if (!plan.chunks || plan.chunks.length <= 1) {
    body.innerHTML = `<table class="code-table${state.wrapLines ? ' code-wrap' : ''}"><tbody>${buildChunkHtml(0, lines.length)}</tbody></table>`;
    finalizeFindState();
    if (targetLine) {
      const tr = document.getElementById(`code-line-${targetLine}`);
      if (tr) tr.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
    return;
  }

  body.innerHTML = `
    <div id="readerChunkBanner" class="reader-chunk-banner" role="status" aria-live="polite">
      <span id="readerChunkStatus">Đang hiển thị 0 / ${formatNumber(lines.length)} dòng...</span>
    </div>
    <table class="code-table${state.wrapLines ? ' code-wrap' : ''}"><tbody id="codeTableBody"></tbody></table>
  `;
  const tbody = document.getElementById('codeTableBody');
  const statusEl = document.getElementById('readerChunkStatus');
  const bannerEl = document.getElementById('readerChunkBanner');

  let chunkIdx = 0;
  let scrolledToTarget = false;

  function renderNextChunk() {
    if (token !== state.codeRenderToken) return;
    if (chunkIdx >= plan.chunks.length) {
      if (bannerEl) bannerEl.remove();
      finalizeFindState();
      if (targetLine && !scrolledToTarget) {
        const tr = document.getElementById(`code-line-${targetLine}`);
        if (tr) tr.scrollIntoView({ behavior: 'smooth', block: 'center' });
      }
      return;
    }

    const ch = plan.chunks[chunkIdx++];
    tbody.insertAdjacentHTML('beforeend', buildChunkHtml(ch.start, ch.end));
    if (statusEl) {
      statusEl.textContent = `Đang hiển thị ${formatNumber(ch.end)} / ${formatNumber(lines.length)} dòng...`;
    }
    if (targetLine && !scrolledToTarget && targetLine >= ch.start + 1 && targetLine <= ch.end) {
      const tr = document.getElementById(`code-line-${targetLine}`);
      if (tr) {
        tr.scrollIntoView({ behavior: 'auto', block: 'center' });
        scrolledToTarget = true;
      }
    }

    if (typeof requestAnimationFrame === 'function') {
      requestAnimationFrame(renderNextChunk);
    } else {
      setTimeout(renderNextChunk, 0);
    }
  }

  renderNextChunk();
}

function focusInFileMatch(idx) {
  if (state.inFileMatchCount <= 0) return;
  const wrapped = ((idx % state.inFileMatchCount) + state.inFileMatchCount) % state.inFileMatchCount;
  state.inFileActiveMatch = wrapped;

  const prev = document.querySelector('#readerBody mark.find-hit.active');
  if (prev) prev.classList.remove('active');

  const cur = document.querySelector(`#readerBody mark.find-hit[data-match-idx="${wrapped}"]`);
  if (cur) {
    cur.classList.add('active');
    cur.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }
  document.getElementById('findCount').textContent = `${wrapped + 1} / ${state.inFileMatchCount}`;
}

/* =========================================================================
   TAB 2: STATIC AUDIT (WITH ABORT & BUDGET TRACKING)
   ========================================================================= */
function resetAuditView() {
  document.getElementById('auditProgress').classList.add('hidden');
  document.getElementById('auditResults').classList.add('hidden');
  document.getElementById('auditResults').innerHTML = '';
  document.getElementById('auditEmpty').classList.remove('hidden');
  document.getElementById('auditTabCount').classList.add('hidden');
}

async function runStaticAudit() {
  if (state.busy) return;
  const selected = state.entries.filter(e => state.selectedIds.has(e.id) && isEntrySelectable(e));
  if (selected.length === 0) {
    showToast('Vui lòng tích chọn ít nhất 1 tệp văn bản hợp lệ ở cây thư mục.', 'warn');
    return;
  }

  state.busy = true;
  const controller = new AbortController();
  state.activeController = controller;
  const batchTracker = new ExtractionBudgetTracker(state.limits.maxTotalUncompressedBytes);

  const progressEl = document.getElementById('auditProgress');
  const labelEl = document.getElementById('auditProgressLabel');
  const pctEl = document.getElementById('auditProgressPct');
  const fillEl = document.getElementById('auditProgressFill');
  const btnRun = document.getElementById('btnRunAudit');

  btnRun.disabled = true;
  document.getElementById('auditEmpty').classList.add('hidden');
  document.getElementById('auditResults').classList.add('hidden');
  progressEl.classList.remove('hidden');

  try {
    const result = await executeStaticAudit(
      selected,
      (entry, opts) => getEntryTextInfo(entry, { signal: opts.signal, tracker: batchTracker }),
      ({ index, total, pct, path }) => {
        labelEl.textContent = `Đang quét (${index}/${total}): ${path}`;
        pctEl.textContent = `${pct}%`;
        fillEl.style.width = `${pct}%`;
      },
      { signal: controller.signal }
    );

    state.auditData = result;
    state.auditCategoryFilter = 'all';
    state.auditClassificationFilter = 'all';

    renderAuditResults();
    const badge = document.getElementById('auditTabCount');
    badge.textContent = String(result.findings.length);
    badge.classList.remove('hidden');

    if (result.errors.length > 0) {
      showToast(`Hoàn tất quét ${result.scannedTextFiles} tệp (${result.errors.length} tệp bị chặn/lỗi)`, 'warn');
    } else {
      showToast(`Hoàn tất quét ${result.scannedTextFiles} tệp — tìm thấy ${result.findings.length} mục`, 'success');
    }
  } catch (err) {
    if (err && err.category === ZipErrorCategory.ABORTED) {
      document.getElementById('auditEmpty').classList.remove('hidden');
      showToast('Đã hủy quá trình quét tĩnh.', 'warn');
    } else {
      showToast(`Lỗi khi quét tĩnh: ${err.message}`, 'error');
    }
  } finally {
    if (state.activeController === controller) state.activeController = null;
    progressEl.classList.add('hidden');
    btnRun.disabled = false;
    state.busy = false;
  }
}

function renderAuditResults() {
  const data = state.auditData;
  if (!data) return;
  const container = document.getElementById('auditResults');
  container.classList.remove('hidden');

  const errorBannerHtml = data.errors.length > 0 ? `
    <div class="section-card" style="border-color:var(--danger-border);background:var(--danger-bg);">
      <h3 class="section-title" style="color:var(--danger-text);margin-bottom:8px;">
        ${SVG_ICONS.alert} ${data.errors.length} tệp bị chặn hoặc lỗi toàn vẹn
      </h3>
      <ul style="margin:0;padding-left:18px;font-size:12.5px;color:var(--danger-text);">
        ${data.errors.map(e => `<li><strong class="mono">${escapeHtml(e.path)}</strong> [${escapeHtml(e.category)}]: ${escapeHtml(e.message)}</li>`).join('')}
      </ul>
    </div>
  ` : '';

  const analyzerBadgesHtml = data.analyzersUsed.map(a =>
    `<span class="pill ${a.kind === 'ast' ? 'pill-success' : 'pill-accent'}">${escapeHtml(a.name)} (${escapeHtml(a.kind)})</span>`
  ).join(' ');

  const coverageWarnings = [];
  if (data.minifiedFiles.length > 0) {
    coverageWarnings.push(`Phát hiện <strong>${data.minifiedFiles.length}</strong> tệp có dấu hiệu minify/dòng dài (vẫn được quét với đoạn trích thu gọn).`);
  }
  if (data.truncatedFiles.length > 0) {
    coverageWarnings.push(`<strong>${data.truncatedFiles.length}</strong> tệp chạm giới hạn tối đa phát hiện/tệp.`);
  }

  const noticeHtml = `
    <div class="audit-notice-box">
      <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px;">
        <div><strong>Bộ phân tích:</strong> ${analyzerBadgesHtml || '<span class="pill">Chưa chạy</span>'}</div>
        <button type="button" class="btn btn-sm" id="btnExportAuditReport">Xuất báo cáo Audit (.md)</button>
      </div>
      <div>${escapeHtml(data.securityNotice)}</div>
      ${coverageWarnings.length ? `<div style="margin-top:6px;color:var(--warn-text);">${coverageWarnings.join(' ')}</div>` : ''}
    </div>
  `;

  const topHeavy = data.fileStats.slice(0, 12);
  const heavyRowsHtml = topHeavy.map(f => {
    const flags = [];
    if (f.bytes > HEAVY_FILE_BYTES) flags.push('<span class="pill pill-warn">&gt; 50 KB</span>');
    if (f.lines > HEAVY_FILE_LINES) flags.push('<span class="pill pill-danger">&gt; 1.000 dòng</span>');
    if (f.isMinified) flags.push('<span class="pill pill-accent">Minified</span>');
    const status = flags.length ? flags.join(' ') : '<span class="pill pill-success">Gọn</span>';
    return `
      <tr class="clickable-row" data-jump-entry="${escapeHtml(f.entryId)}" data-jump-line="1">
        <td class="mono" style="word-break:break-all;">${escapeHtml(f.path)}</td>
        <td class="num-col">${formatBytes(f.bytes)}</td>
        <td class="num-col">${formatNumber(f.lines)}</td>
        <td>${status}</td>
      </tr>
    `;
  }).join('');

  const classKeys = Object.values(FindingClassification);
  const classChipsHtml = [
    `<button type="button" class="chip${state.auditClassificationFilter === 'all' ? ' active' : ''}" data-audit-class="all">Tất cả phân loại (${data.findings.length})</button>`,
    ...classKeys.map(k =>
      `<button type="button" class="chip${state.auditClassificationFilter === k ? ' active' : ''}" data-audit-class="${k}">${escapeHtml(ClassificationMeta[k].shortLabel)} (${data.classificationCounts[k]})</button>`
    )
  ].join('');

  const filterChipsHtml = [
    `<button type="button" class="chip${state.auditCategoryFilter === 'all' ? ' active' : ''}" data-audit-cat="all">Tất cả nhóm (${data.findings.length})</button>`,
    ...AUDIT_RULES.map(r =>
      `<button type="button" class="chip${state.auditCategoryFilter === r.id ? ' active' : ''}" data-audit-cat="${r.id}">${escapeHtml(r.label)} (${data.categoryCounts[r.id]})</button>`
    )
  ].join('');

  const filteredFindings = data.findings.filter(f => {
    if (state.auditClassificationFilter !== 'all' && f.classification !== state.auditClassificationFilter) return false;
    if (state.auditCategoryFilter !== 'all' && f.ruleId !== state.auditCategoryFilter) return false;
    return true;
  });

  const maxShown = 250;
  const shownFindings = filteredFindings.slice(0, maxShown);
  const toneClassMap = { danger: 'pill-danger', warn: 'pill-warn', accent: 'pill-accent', success: 'pill-success', neutral: '' };

  const findingsHtml = shownFindings.length === 0
    ? `<p style="margin:8px 0 0;color:var(--text-muted);font-size:12.5px;">${
        data.findings.length === 0
          ? 'Không phát hiện mẫu cảnh báo nào trong phạm vi quét. Lưu ý: kết quả này không bảo đảm dự án an toàn tuyệt đối — vẫn cần rà soát thủ công.'
          : 'Không có mục nào khớp đồng thời với bộ lọc phân loại và nhóm hiện tại.'
      }</p>`
    : shownFindings.map(f => {
      const clsMeta = ClassificationMeta[f.classification] || { shortLabel: f.classification, tone: 'neutral' };
      const sevMeta = SeverityMeta[f.severity] || { label: f.severity, tone: 'neutral' };
      return `
        <button type="button" class="finding-item" data-jump-entry="${escapeHtml(f.entryId)}" data-jump-line="${f.line}">
          <div class="finding-head">
            <span class="pill ${toneClassMap[clsMeta.tone] || ''}">${escapeHtml(clsMeta.shortLabel)}</span>
            <span class="pill ${toneClassMap[sevMeta.tone] || ''}">Mức độ: ${escapeHtml(sevMeta.label)}</span>
            <span class="pill">${escapeHtml(f.ruleLabel)}</span>
            ${f.inMinifiedLine ? '<span class="pill pill-warn">Dòng dài / minified</span>' : ''}
            <span class="finding-loc">${escapeHtml(f.path)}:${f.line}:${f.column}</span>
          </div>
          <div class="finding-snippet">${escapeHtml(f.snippet)}</div>
          <div class="finding-detail"><strong>Lý do:</strong> ${escapeHtml(f.reason)}</div>
          <div class="finding-detail"><strong>Xác minh thủ công:</strong> ${escapeHtml(f.verification)}</div>
        </button>
      `;
    }).join('');

  const truncationNote = filteredFindings.length > maxShown
    ? `<p style="margin:8px 0 0;font-size:12px;color:var(--text-muted);">Đang hiển thị ${maxShown} / ${filteredFindings.length} kết quả đầu tiên.</p>`
    : '';

  const confirmedCount = data.classificationCounts[FindingClassification.CONFIRMED_ISSUE];
  const potentialCount = data.classificationCounts[FindingClassification.POTENTIAL_ISSUE];
  const fpCount = data.classificationCounts[FindingClassification.FALSE_POSITIVE_CANDIDATE];

  container.innerHTML = `
    ${errorBannerHtml}
    ${noticeHtml}
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Tệp văn bản đã quét</div>
        <div class="kpi-value">${formatNumber(data.scannedTextFiles)}</div>
        <div class="kpi-sub">Bỏ qua ${data.skippedBinaryFiles} tệp nhị phân • ${formatNumber(data.totalLines)} dòng</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Vấn đề xác nhận / Tiềm ẩn</div>
        <div class="kpi-value" style="color:${confirmedCount > 0 ? 'var(--danger-text)' : (potentialCount > 0 ? 'var(--warn-text)' : 'var(--text)')};">${formatNumber(confirmedCount)} / ${formatNumber(potentialCount)}</div>
        <div class="kpi-sub">Confirmed issue / Potential issue</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Ứng viên dương tính giả</div>
        <div class="kpi-value">${formatNumber(fpCount)}</div>
        <div class="kpi-sub">Trong comment, chuỗi hoặc gán tĩnh</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Import tĩnh vs Import động</div>
        <div class="kpi-value">${data.categoryCounts.import_static} / ${data.categoryCounts.import_dynamic}</div>
        <div class="kpi-sub">Tệp nặng: ${formatNumber(data.heavyCount)} • Minified: ${formatNumber(data.minifiedFiles.length)}</div>
      </div>
    </div>

    <div class="section-card">
      <div class="section-head">
        <h3 class="section-title">Top tệp nặng nhất &amp; số dòng code</h3>
        <span style="font-size:12px;color:var(--text-muted);">Bấm vào một dòng để mở tệp</span>
      </div>
      <div class="data-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Đường dẫn tệp</th>
              <th class="num-col">Dung lượng</th>
              <th class="num-col">Số dòng</th>
              <th>Đánh giá</th>
            </tr>
          </thead>
          <tbody>${heavyRowsHtml || '<tr><td colspan="4" style="text-align:center;color:var(--text-muted);">Không có tệp văn bản nào.</td></tr>'}</tbody>
        </table>
      </div>
    </div>

    <div class="section-card">
      <div class="section-head">
        <h3 class="section-title">Điểm nóng bảo mật &amp; chất lượng (${formatNumber(filteredFindings.length)} / ${formatNumber(data.findings.length)})</h3>
        <span style="font-size:12px;color:var(--text-muted);">Bấm vào kết quả để nhảy tới đúng dòng</span>
      </div>
      <div class="filter-group-label">Lọc theo phân loại đánh giá:</div>
      <div class="filter-chips" style="margin-bottom:10px;">${classChipsHtml}</div>
      <div class="filter-group-label">Lọc theo nhóm quy tắc:</div>
      <div class="filter-chips" style="margin-bottom:12px;">${filterChipsHtml}</div>
      <div class="finding-list">${findingsHtml}</div>
      ${truncationNote}
    </div>
  `;

  const btnExportAudit = document.getElementById('btnExportAuditReport');
  if (btnExportAudit) {
    btnExportAudit.addEventListener('click', () => {
      const md = formatAuditReportMarkdown(data, state.archiveName || 'archive.zip');
      const base = (state.archiveName || 'archive').replace(/\.zip$/i, '');
      const filename = `${base}_static_audit_report.md`;
      downloadBlob(new Blob([md], { type: 'text/markdown;charset=utf-8' }), filename);
      showToast(`Đã xuất ${filename}`, 'success');
    });
  }

  container.querySelectorAll('[data-audit-class]').forEach(btn => {
    btn.addEventListener('click', () => {
      state.auditClassificationFilter = btn.dataset.auditClass;
      renderAuditResults();
    });
  });

  container.querySelectorAll('[data-audit-cat]').forEach(btn => {
    btn.addEventListener('click', () => {
      state.auditCategoryFilter = btn.dataset.auditCat;
      renderAuditResults();
    });
  });

  container.querySelectorAll('[data-jump-entry]').forEach(el => {
    el.addEventListener('click', () => {
      const entryId = el.dataset.jumpEntry;
      const line = parseInt(el.dataset.jumpLine, 10) || 1;
      switchTab('reader');
      openEntryInReader(entryId, line);
    });
  });
}

/* =========================================================================
   TAB 3: EXPORT AUDIT (.MD) (WITH ABORT & BUDGET TRACKING)
   ========================================================================= */
function resetExportView() {
  document.getElementById('exportProgress').classList.add('hidden');
  document.getElementById('exportOutput').classList.add('hidden');
  document.getElementById('exportOutput').innerHTML = '';
  document.getElementById('exportEmpty').classList.remove('hidden');
}

function getSplitLimitBytes() {
  const mode = document.getElementById('exportSplitMode').value;
  if (mode === '0') return 0;
  if (mode === 'custom') {
    const val = parseInt(document.getElementById('exportSplitCustomKb').value, 10);
    return Math.max(10, isNaN(val) ? 120 : val) * 1024;
  }
  return parseInt(mode, 10) * 1024;
}

async function buildAuditExport() {
  if (state.busy) return;
  const selected = state.entries.filter(e => state.selectedIds.has(e.id) && isEntrySelectable(e));
  if (selected.length === 0) {
    showToast('Vui lòng tích chọn ít nhất 1 tệp văn bản hợp lệ để xuất.', 'warn');
    return;
  }

  state.busy = true;
  state.copiedParts.clear();
  const controller = new AbortController();
  state.activeController = controller;
  const batchTracker = new ExtractionBudgetTracker(state.limits.maxTotalUncompressedBytes);

  const progressEl = document.getElementById('exportProgress');
  const labelEl = document.getElementById('exportProgressLabel');
  const pctEl = document.getElementById('exportProgressPct');
  const fillEl = document.getElementById('exportProgressFill');
  const btnBuild = document.getElementById('btnBuildExport');

  btnBuild.disabled = true;
  document.getElementById('exportEmpty').classList.add('hidden');
  document.getElementById('exportOutput').classList.add('hidden');
  progressEl.classList.remove('hidden');

  try {
    const result = await generateAuditMarkdown({
      archiveFileName: state.archive.fileName,
      selectedEntries: selected,
      includeTree: document.getElementById('exportIncludeTree').checked,
      splitLimitBytes: getSplitLimitBytes(),
      readTextInfo: (entry, opts) => getEntryTextInfo(entry, { signal: opts.signal, tracker: batchTracker }),
      signal: controller.signal,
      onProgress: ({ index, total, pct, path }) => {
        labelEl.textContent = `Đang giải nén (${index}/${total}): ${path}`;
        pctEl.textContent = `${pct}%`;
        fillEl.style.width = `${pct}%`;
      }
    });

    if (result.fileCount === 0) {
      showToast('Không có tệp văn bản hợp lệ nào để xuất.', 'warn');
      document.getElementById('exportEmpty').classList.remove('hidden');
      return;
    }

    state.exportData = result;
    renderExportOutput();
    showToast(`Đã tạo gói Audit gồm ${result.fileCount} tệp (${formatBytes(result.fullBytes)})`, 'success');
  } catch (err) {
    if (err && err.category === ZipErrorCategory.ABORTED) {
      document.getElementById('exportEmpty').classList.remove('hidden');
      showToast('Đã hủy quá trình xuất gói Audit.', 'warn');
    } else {
      showToast(`Lỗi khi tạo gói Audit: ${err.message}`, 'error');
    }
  } finally {
    if (state.activeController === controller) state.activeController = null;
    progressEl.classList.add('hidden');
    btnBuild.disabled = false;
    state.busy = false;
  }
}

function renderExportOutput() {
  const d = state.exportData;
  if (!d) return;
  const out = document.getElementById('exportOutput');
  out.classList.remove('hidden');

  const baseSlug = (state.archive.fileName || 'code_audit').replace(/\.zip$/i, '').replace(/[^\w.-]+/g, '_');
  const downloadName = 'code_audit.md';

  const errorBannerHtml = d.errors.length > 0 ? `
    <div class="section-card" style="border-color:var(--danger-border);background:var(--danger-bg);">
      <h3 class="section-title" style="color:var(--danger-text);margin-bottom:8px;">
        ${SVG_ICONS.alert} Đã bỏ qua ${d.errors.length} tệp bị chặn hoặc lỗi toàn vẹn
      </h3>
      <ul style="margin:0;padding-left:18px;font-size:12.5px;color:var(--danger-text);">
        ${d.errors.map(e => `<li><strong class="mono">${escapeHtml(e.path)}</strong> [${escapeHtml(e.category)}]: ${escapeHtml(e.message)}</li>`).join('')}
      </ul>
    </div>
  ` : '';

  const partsHtml = d.parts.length > 1 ? `
    <div class="section-card">
      <div class="section-head">
        <h3 class="section-title">Chia nhỏ thành ${d.parts.length} phần để dán vào khung chat</h3>
        <span style="font-size:12px;color:var(--text-muted);">Bấm sao chép lần lượt từng phần</span>
      </div>
      <div class="export-parts">
        ${d.parts.map(p => {
          const isCopied = state.copiedParts.has(p.index);
          return `
            <div class="export-part-row">
              <div>
                <strong class="mono">Phần ${p.index} / ${p.total}</strong>
                <span style="margin-left:10px;font-size:12px;color:var(--text-secondary);">
                  ${formatBytes(p.bytes)} • ${formatNumber(p.text.length)} ký tự
                </span>
              </div>
              <div style="display:flex;gap:6px;">
                <button type="button" class="btn btn-sm ${isCopied ? 'btn-primary' : ''}" data-copy-part="${p.index}">
                  ${isCopied ? SVG_ICONS.check + ' Đã sao chép' : 'Sao chép phần ' + p.index}
                </button>
                <button type="button" class="btn btn-sm" data-dl-part="${p.index}">Tải phần ${p.index}</button>
              </div>
            </div>
          `;
        }).join('')}
      </div>
    </div>
  ` : '';

  const previewLimit = 35000;
  const previewText = d.fullText.length > previewLimit
    ? d.fullText.slice(0, previewLimit) + `\n\n... [Đã rút gọn xem trước — tổng cộng ${formatNumber(d.charCount)} ký tự.]`
    : d.fullText;

  out.innerHTML = `
    ${errorBannerHtml}
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Số tệp văn bản đã gộp</div>
        <div class="kpi-value">${formatNumber(d.fileCount)}</div>
        <div class="kpi-sub">Bỏ qua ${d.skippedBinary} tệp nhị phân</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Tổng dung lượng (.md)</div>
        <div class="kpi-value">${formatBytes(d.fullBytes)}</div>
        <div class="kpi-sub">UTF-8 thuần văn bản</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Ước lượng số ký tự</div>
        <div class="kpi-value">${formatNumber(d.charCount)}</div>
        <div class="kpi-sub">~${formatNumber(Math.ceil(d.charCount / 4))} token ước tính</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Số phần xuất</div>
        <div class="kpi-value">${d.parts.length}</div>
        <div class="kpi-sub">${d.parts.length > 1 ? 'Đã chia nhỏ tự động' : 'Gộp trong 1 khối'}</div>
      </div>
    </div>

    <div class="section-card">
      <div class="section-head" style="margin-bottom:0;">
        <h3 class="section-title">Xuất toàn bộ gói</h3>
        <div style="display:flex;flex-wrap:wrap;gap:8px;">
          <button type="button" id="btnCopyAllExport" class="btn">Sao chép toàn bộ</button>
          <button type="button" id="btnDownloadAllExport" class="btn btn-primary">Tải xuống ${downloadName}</button>
        </div>
      </div>
    </div>

    ${partsHtml}

    <div class="section-card">
      <div class="section-head">
        <h3 class="section-title">Xem trước nội dung gói Audit (.md)</h3>
        <span class="mono" style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(baseSlug)}</span>
      </div>
      <pre class="export-preview">${escapeHtml(previewText)}</pre>
    </div>
  `;

  document.getElementById('btnCopyAllExport').addEventListener('click', () => {
    copyToClipboard(d.fullText)
      .then(() => showToast(`Đã sao chép toàn bộ ${formatNumber(d.charCount)} ký tự`, 'success'))
      .catch(() => showToast('Không thể sao chép vào clipboard', 'error'));
  });

  document.getElementById('btnDownloadAllExport').addEventListener('click', () => {
    const blob = new Blob([d.fullText], { type: 'text/markdown;charset=utf-8' });
    downloadBlob(blob, downloadName);
    showToast(`Đang tải xuống ${downloadName}`, 'success');
  });

  out.querySelectorAll('[data-copy-part]').forEach(btn => {
    btn.addEventListener('click', () => {
      const idx = parseInt(btn.dataset.copyPart, 10);
      const part = d.parts.find(p => p.index === idx);
      if (!part) return;
      copyToClipboard(part.text)
        .then(() => {
          state.copiedParts.add(idx);
          renderExportOutput();
          showToast(`Đã sao chép Phần ${idx}/${d.parts.length}`, 'success');
        })
        .catch(() => showToast('Không thể sao chép vào clipboard', 'error'));
    });
  });

  out.querySelectorAll('[data-dl-part]').forEach(btn => {
    btn.addEventListener('click', () => {
      const idx = parseInt(btn.dataset.dlPart, 10);
      const part = d.parts.find(p => p.index === idx);
      if (!part) return;
      const blob = new Blob([part.text], { type: 'text/markdown;charset=utf-8' });
      downloadBlob(blob, `code_audit_part${idx}.md`);
      showToast(`Đang tải code_audit_part${idx}.md`, 'success');
    });
  });
}

/* =========================================================================
   TAB 4: PROJECT INTELLIGENCE (v2.0 — READ-ONLY ARCHITECTURE ANALYSIS)
   ========================================================================= */
function resetIntelView() {
  const prog = document.getElementById('intelProgress');
  const res = document.getElementById('intelResults');
  const empty = document.getElementById('intelEmpty');
  if (prog) prog.classList.add('hidden');
  if (res) { res.classList.add('hidden'); res.innerHTML = ''; }
  if (empty) empty.classList.remove('hidden');
}

async function runProjectIntelligence() {
  if (state.busy) return;
  const selected = state.entries.filter(e => state.selectedIds.has(e.id) && isEntrySelectable(e));
  if (selected.length === 0) {
    showToast('Vui lòng tích chọn ít nhất 1 tệp hợp lệ ở cây thư mục.', 'warn');
    return;
  }

  state.busy = true;
  const controller = new AbortController();
  state.activeController = controller;
  const batchTracker = new ExtractionBudgetTracker(state.limits.maxTotalUncompressedBytes);

  const progressEl = document.getElementById('intelProgress');
  const labelEl = document.getElementById('intelProgressLabel');
  const pctEl = document.getElementById('intelProgressPct');
  const fillEl = document.getElementById('intelProgressFill');
  const btnRun = document.getElementById('btnRunIntel');

  btnRun.disabled = true;
  document.getElementById('intelEmpty').classList.add('hidden');
  document.getElementById('intelResults').classList.add('hidden');
  progressEl.classList.remove('hidden');

  try {
    const report = await executeProjectIntelligence(
      selected,
      (entry, opts) => getEntryTextInfo(entry, { signal: opts.signal, tracker: batchTracker }),
      ({ pct, text }) => {
        labelEl.textContent = text;
        pctEl.textContent = `${pct}%`;
        fillEl.style.width = `${pct}%`;
      },
      { signal: controller.signal }
    );
    state.intelData = report;
    renderIntelResults();
    showToast(`Hoàn tất phân tích kiến trúc ${report.analyzedEntryCount} tệp.`, 'success');
  } catch (err) {
    if (err && err.category === ZipErrorCategory.ABORTED) {
      document.getElementById('intelEmpty').classList.remove('hidden');
      showToast('Đã hủy phân tích kiến trúc.', 'warn');
    } else {
      showToast(`Lỗi khi phân tích kiến trúc: ${err.message}`, 'error');
    }
  } finally {
    if (state.activeController === controller) state.activeController = null;
    progressEl.classList.add('hidden');
    btnRun.disabled = false;
    state.busy = false;
  }
}

function renderIntelResults() {
  const r = state.intelData;
  if (!r) return;
  const container = document.getElementById('intelResults');
  container.classList.remove('hidden');

  const st = r.structure;
  const dep = r.dependencies;
  const arch = r.architecture;
  const q = r.quality;
  const sec = r.security;

  const cycleHtml = dep.circularDependencies.length === 0
    ? '<p style="margin:6px 0 0;color:var(--success-text);font-size:12.5px;">Không phát hiện phụ thuộc vòng tĩnh nào.</p>'
    : `<ul style="margin:6px 0 0;padding-left:18px;font-size:12.5px;">${dep.circularDependencies.map(c => `<li class="mono">${escapeHtml(c.join(' -> '))}</li>`).join('')}</ul>`;

  const dupHtml = st.duplicateGroups.length === 0
    ? '<p style="margin:6px 0 0;color:var(--text-muted);font-size:12.5px;">Không có tệp trùng lặp nội dung chính xác.</p>'
    : `<ul style="margin:6px 0 0;padding-left:18px;font-size:12.5px;">${st.duplicateGroups.map(g => `<li><span class="mono">${escapeHtml(g.paths.join(', '))}</span> (${escapeHtml(g.evidence)})</li>`).join('')}</ul>`;

  const unusedHtml = st.potentiallyUnusedFiles.length === 0
    ? '<p style="margin:6px 0 0;color:var(--text-muted);font-size:12.5px;">Không ghi nhận tệp mã nguồn/CSS nào đứng độc lập.</p>'
    : `<ul style="margin:6px 0 0;padding-left:18px;font-size:12.5px;">${st.potentiallyUnusedFiles.slice(0, 20).map(u => `<li><span class="mono">${escapeHtml(u.path)}</span> <span class="pill pill-warn">Suy đoán</span> — ${escapeHtml(u.reason)}</li>`).join('')}</ul>`;

  const coreHtml = arch.coreModules.length === 0
    ? '<p style="margin:6px 0 0;color:var(--text-muted);font-size:12.5px;">Chưa có đủ liên kết tĩnh nội bộ.</p>'
    : `<ul style="margin:6px 0 0;padding-left:18px;font-size:12.5px;">${arch.coreModules.slice(0, 10).map(c => `<li><strong class="mono">${escapeHtml(c.path)}</strong> — ${escapeHtml(c.archRole)} (${escapeHtml(c.evidence)})</li>`).join('')}</ul>`;

  const qualityHtml = `
    <ul style="margin:6px 0 0;padding-left:18px;font-size:12.5px;">
      <li>Hàm dài (&ge; ${q.thresholds.longFunctionLineThreshold} dòng): <strong>${q.longFunctions.length}</strong>${q.longFunctions.length ? ` — nổi bật: <span class="mono">${escapeHtml(q.longFunctions[0].name)} (${q.longFunctions[0].evidence})</span>` : ''}</li>
      <li>Khối logic trùng lặp (&ge; ${q.thresholds.duplicateWindowLines} dòng chuẩn hóa): <strong>${q.duplicateBlocks.length}</strong></li>
      <li>Hàm cục bộ có dấu hiệu chưa dùng <span class="pill pill-warn">Suy đoán</span>: <strong>${q.unusedSymbolCandidates.length}</strong></li>
      <li>Tệp lồng khối sâu (&ge; ${q.thresholds.deepNestingThreshold} tầng): <strong>${q.deepNestingHotspots.length}</strong></li>
    </ul>
  `;

  container.innerHTML = `
    <div class="audit-notice-box">
      <div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px;">
        <strong>Chế độ phân tích kiến trúc v2.0 (Chỉ đọc)</strong>
        <button type="button" class="btn btn-sm btn-primary" id="btnExportIntelMd">Xuất Project Intelligence Report (.md)</button>
      </div>
      <div>${escapeHtml(r.methodologyNotice)}</div>
    </div>

    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Cấu trúc &amp; Tệp trùng</div>
        <div class="kpi-value">${formatNumber(st.totalFiles)} / ${st.duplicateGroups.length}</div>
        <div class="kpi-sub">Tệp phân tích / Nhóm trùng nội dung</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Phụ thuộc tĩnh / động</div>
        <div class="kpi-value">${dep.verifiedEdges.length} / ${dep.inferredEdges.length}</div>
        <div class="kpi-sub">Phụ thuộc vòng: ${dep.circularDependencies.length}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Chất lượng mã nguồn</div>
        <div class="kpi-value">${q.longFunctions.length} / ${q.duplicateBlocks.length}</div>
        <div class="kpi-sub">Hàm dài / Khối logic trùng lặp</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Tổng quan bảo mật</div>
        <div class="kpi-value">${sec.severityCounts.high} / ${sec.severityCounts.medium}</div>
        <div class="kpi-sub">Mức Cao / Mức Trung bình (${sec.findings.length} mục)</div>
      </div>
    </div>

    <div class="section-card">
      <h3 class="section-title">1. Cấu trúc dự án &amp; Tệp cần lưu ý</h3>
      <p style="font-size:12.5px;color:var(--text-secondary);margin:4px 0 8px;">Tệp trùng lặp nội dung [Xác minh]:</p>
      ${dupHtml}
      <p style="font-size:12.5px;color:var(--text-secondary);margin:12px 0 4px;">Tệp có vẻ chưa được tham chiếu tĩnh [Suy đoán] — <em>${escapeHtml(st.unusedCaveat)}</em></p>
      ${unusedHtml}
    </div>

    <div class="section-card">
      <h3 class="section-title">2. Phụ thuộc &amp; Sơ đồ kiến trúc (Mermaid)</h3>
      <p style="font-size:12.5px;color:var(--text-secondary);margin:4px 0 8px;">${escapeHtml(dep.analysisCaveat)}</p>
      ${cycleHtml}
      <pre class="mono" style="margin:10px 0 0;padding:10px;background:var(--code-bg);border:1px solid var(--border);border-radius:var(--radius-sm);overflow:auto;font-size:12px;">${escapeHtml(arch.mermaidDiagram)}</pre>
    </div>

    <div class="section-card">
      <h3 class="section-title">3. Thành phần cốt lõi &amp; Chất lượng mã nguồn</h3>
      ${coreHtml}
      <div style="margin-top:10px;">${qualityHtml}</div>
    </div>
  `;

  document.getElementById('btnExportIntelMd').addEventListener('click', () => {
    const md = formatProjectIntelligenceMarkdown(r, state.archiveName || 'project.zip');
    const base = (state.archiveName || 'project').replace(/\.zip$/i, '');
    const filename = `${base}_project_intelligence_report.md`;
    downloadBlob(new Blob([md], { type: 'text/markdown;charset=utf-8' }), filename);
    showToast(`Đã xuất ${filename}`, 'success');
  });
}

/* =========================================================================
   NAVIGATION, THEME & EVENTS
   ========================================================================= */
function switchTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll('.tab-btn').forEach(btn => {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', String(active));
    btn.tabIndex = active ? 0 : -1;
  });
  document.getElementById('panel-reader').classList.toggle('hidden', tabName !== 'reader');
  document.getElementById('panel-audit').classList.toggle('hidden', tabName !== 'audit');
  document.getElementById('panel-export').classList.toggle('hidden', tabName !== 'export');
  const intelPanel = document.getElementById('panel-intel');
  if (intelPanel) intelPanel.classList.toggle('hidden', tabName !== 'intel');
}

function openMobileDrawer() {
  const sidebar = document.getElementById('sidebar');
  sidebar.classList.add('drawer-open');
  document.getElementById('sidebarBackdrop').classList.add('drawer-open');
  const btn = document.getElementById('btnMobileDrawer');
  if (btn) btn.setAttribute('aria-expanded', 'true');
  const closeBtn = document.getElementById('btnCloseDrawer');
  if (closeBtn) closeBtn.focus();
}

function closeMobileDrawer(restoreFocus = true) {
  const sidebar = document.getElementById('sidebar');
  const wasOpen = sidebar.classList.contains('drawer-open');
  sidebar.classList.remove('drawer-open');
  document.getElementById('sidebarBackdrop').classList.remove('drawer-open');
  const btn = document.getElementById('btnMobileDrawer');
  if (btn) {
    btn.setAttribute('aria-expanded', 'false');
    if (wasOpen && restoreFocus) btn.focus();
  }
}

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  document.getElementById('iconSun').classList.toggle('hidden', theme !== 'dark');
  document.getElementById('iconMoon').classList.toggle('hidden', theme === 'dark');
  try { localStorage.setItem('zip_inspector_theme', theme); } catch (_) {}
}

function initTheme() {
  let saved = 'light';
  try {
    const stored = localStorage.getItem('zip_inspector_theme');
    if (stored === 'dark' || stored === 'light') saved = stored;
  } catch (_) {}
  applyTheme(saved);
}

function initEvents() {
  const versionBadge = document.getElementById('appVersionBadge');
  if (versionBadge) versionBadge.textContent = `v${APP_VERSION}`;

  const fileInput = document.getElementById('zipFileInput');
  const dropzone = document.getElementById('dropzone');
  const dragOverlay = document.getElementById('dragOverlay');

  document.getElementById('btnLimitsConfig').addEventListener('click', showLimitsSettingsModal);
  document.getElementById('btnCloseSession').addEventListener('click', () => disposeSession(true));
  document.getElementById('btnCancelAudit').addEventListener('click', abortActiveOperation);
  document.getElementById('btnCancelExport').addEventListener('click', abortActiveOperation);

  window.addEventListener('pagehide', () => disposeSession(false));

  document.getElementById('btnThemeToggle').addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme');
    applyTheme(cur === 'dark' ? 'light' : 'dark');
  });

  document.getElementById('btnPickZip').addEventListener('click', ev => {
    ev.stopPropagation();
    fileInput.click();
  });
  document.getElementById('btnOpenZip').addEventListener('click', () => fileInput.click());
  dropzone.addEventListener('click', () => fileInput.click());
  dropzone.addEventListener('keydown', ev => {
    if (ev.key === 'Enter' || ev.key === ' ') {
      ev.preventDefault();
      fileInput.click();
    }
  });

  fileInput.addEventListener('change', () => {
    if (fileInput.files && fileInput.files[0]) {
      loadZipFile(fileInput.files[0]);
      fileInput.value = '';
    }
  });

  let dragCounter = 0;
  window.addEventListener('dragenter', ev => {
    ev.preventDefault();
    dragCounter++;
    if (state.archive) dragOverlay.classList.remove('hidden');
    else dropzone.classList.add('drag-active');
  });
  window.addEventListener('dragover', ev => ev.preventDefault());
  window.addEventListener('dragleave', ev => {
    ev.preventDefault();
    dragCounter = Math.max(0, dragCounter - 1);
    if (dragCounter === 0) {
      dragOverlay.classList.add('hidden');
      dropzone.classList.remove('drag-active');
    }
  });
  window.addEventListener('drop', ev => {
    ev.preventDefault();
    dragCounter = 0;
    dragOverlay.classList.add('hidden');
    dropzone.classList.remove('drag-active');
    const file = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
    if (file) loadZipFile(file);
  });

  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  document.getElementById('btnMobileDrawer').addEventListener('click', openMobileDrawer);
  document.getElementById('btnCloseDrawer').addEventListener('click', closeMobileDrawer);
  document.getElementById('sidebarBackdrop').addEventListener('click', closeMobileDrawer);

  const treeSearch = document.getElementById('treeSearch');
  const btnClearTreeSearch = document.getElementById('btnClearTreeSearch');
  treeSearch.addEventListener('input', () => {
    state.treeQuery = treeSearch.value;
    btnClearTreeSearch.classList.toggle('hidden', !treeSearch.value);
    renderFileTree();
  });
  btnClearTreeSearch.addEventListener('click', () => {
    treeSearch.value = '';
    state.treeQuery = '';
    btnClearTreeSearch.classList.add('hidden');
    renderFileTree();
    treeSearch.focus();
  });

  document.querySelectorAll('#extFilterBar .chip').forEach(chip => {
    chip.addEventListener('click', () => {
      state.extFilter = chip.dataset.ext;
      document.querySelectorAll('#extFilterBar .chip').forEach(c => c.classList.toggle('active', c === chip));
      renderFileTree();
    });
  });

  document.getElementById('btnToggleExpandAll').addEventListener('click', () => {
    if (state.allExpanded) {
      state.expandedDirs.clear();
      state.allExpanded = false;
      document.getElementById('btnToggleExpandAll').textContent = 'Mở rộng hết';
    } else {
      for (const e of state.entries) {
        const parts = e.path.split('/');
        let acc = '';
        for (let i = 0; i < parts.length - 1; i++) {
          acc = acc ? `${acc}/${parts[i]}` : parts[i];
          state.expandedDirs.add(acc);
        }
      }
      state.allExpanded = true;
      document.getElementById('btnToggleExpandAll').textContent = 'Thu gọn hết';
    }
    renderFileTree();
  });

  document.getElementById('btnPresetCore').addEventListener('click', () => applySelectionPreset('core'));
  document.getElementById('btnPresetAllText').addEventListener('click', () => applySelectionPreset('allText'));
  document.getElementById('btnPresetNone').addEventListener('click', () => applySelectionPreset('none'));

  document.getElementById('chkShowJunk').addEventListener('change', ev => {
    state.showJunk = ev.target.checked;
    if (!state.showJunk) {
      for (const e of state.entries) {
        if (e.isJunk) state.selectedIds.delete(e.id);
      }
    }
    renderFileTree();
    updateSelectionFooter();
  });

  document.getElementById('btnToggleSvgMode').addEventListener('click', () => {
    const entry = state.entries.find(e => e.id === state.activeEntryId);
    if (!entry || !entry.isSvg || state.activeEntryText === null) return;
    state.svgShowSource = !state.svgShowSource;
    if (state.svgShowSource) {
      document.getElementById('btnToggleSvgMode').textContent = 'Xem trước ảnh SVG';
      renderCodeInReader(entry, state.activeEntryText);
    } else {
      document.getElementById('btnToggleSvgMode').textContent = 'Xem mã nguồn SVG';
      renderImagePreview(entry, state.activeEntryBytes);
    }
  });

  document.getElementById('btnWrapLines').addEventListener('click', () => {
    state.wrapLines = !state.wrapLines;
    const tbl = document.querySelector('#readerBody .code-table');
    if (tbl) tbl.classList.toggle('code-wrap', state.wrapLines);
    document.getElementById('btnWrapLines').classList.toggle('btn-primary', state.wrapLines);
  });

  document.getElementById('btnCopyFile').addEventListener('click', () => {
    if (state.activeEntryText === null) return;
    copyToClipboard(state.activeEntryText)
      .then(() => showToast('Đã sao chép nội dung tệp', 'success'))
      .catch(() => showToast('Không thể sao chép vào clipboard', 'error'));
  });

  document.getElementById('btnDownloadFile').addEventListener('click', async () => {
    const entry = state.entries.find(e => e.id === state.activeEntryId);
    if (!entry || entry.isEncrypted) return;
    try {
      const bytes = await extractEntryBytes(entry);
      downloadBlob(new Blob([bytes], { type: getMimeType(entry.ext) }), entry.name);
      showToast(`Đang tải xuống ${entry.name}`, 'success');
    } catch (err) {
      showToast(err.message || 'Lỗi tải tệp', 'error');
    }
  });

  const inFileInput = document.getElementById('inFileSearch');
  const btnClearInFile = document.getElementById('btnClearInFileSearch');
  let findTimer = null;
  const triggerFind = () => {
    const entry = state.entries.find(e => e.id === state.activeEntryId);
    if (!entry || state.activeEntryText === null) return;
    state.inFileQuery = inFileInput.value;
    btnClearInFile.classList.toggle('hidden', !inFileInput.value);
    renderCodeInReader(entry, state.activeEntryText);
  };
  inFileInput.addEventListener('input', () => {
    clearTimeout(findTimer);
    findTimer = setTimeout(triggerFind, 120);
  });
  inFileInput.addEventListener('keydown', ev => {
    if (ev.key === 'Enter' && state.inFileMatchCount > 0) {
      ev.preventDefault();
      focusInFileMatch(state.inFileActiveMatch + (ev.shiftKey ? -1 : 1));
    }
  });
  btnClearInFile.addEventListener('click', () => {
    inFileInput.value = '';
    triggerFind();
    inFileInput.focus();
  });
  document.getElementById('btnFindPrev').addEventListener('click', () => focusInFileMatch(state.inFileActiveMatch - 1));
  document.getElementById('btnFindNext').addEventListener('click', () => focusInFileMatch(state.inFileActiveMatch + 1));

  document.getElementById('btnRunAudit').addEventListener('click', runStaticAudit);
  document.getElementById('btnBuildExport').addEventListener('click', buildAuditExport);
  const btnRunIntel = document.getElementById('btnRunIntel');
  if (btnRunIntel) btnRunIntel.addEventListener('click', runProjectIntelligence);
  const btnCancelIntel = document.getElementById('btnCancelIntel');
  if (btnCancelIntel) btnCancelIntel.addEventListener('click', () => {
    if (state.activeController) state.activeController.abort();
  });

  document.getElementById('exportSplitMode').addEventListener('change', ev => {
    document.getElementById('customSplitWrap').classList.toggle('hidden', ev.target.value !== 'custom');
  });

  const treeEl = document.getElementById('treeContainer');
  if (treeEl) {
    treeEl.addEventListener('scroll', () => {
      if (state.treeScrollRaf) return;
      state.treeScrollRaf = requestAnimationFrame(() => {
        state.treeScrollRaf = null;
        renderVirtualTreeWindow(false);
      });
    }, { passive: true });
    treeEl.addEventListener('keydown', handleTreeKeyDown);
  }

  const tablistEl = document.querySelector('[role="tablist"]');
  if (tablistEl) {
    setupTablistKeyboard(tablistEl, switchTab);
  }

  document.getElementById('btnModalClose').addEventListener('click', closeModal);
  document.getElementById('modalBackdrop').addEventListener('click', ev => {
    if (ev.target.id === 'modalBackdrop') closeModal();
  });
  document.addEventListener('keydown', ev => {
    if (ev.key === 'Escape') {
      if (getModalFocusManager().isOpen) {
        closeModal();
      } else {
        closeMobileDrawer(true);
      }
    }
  });
}

initTheme();
initEvents();
