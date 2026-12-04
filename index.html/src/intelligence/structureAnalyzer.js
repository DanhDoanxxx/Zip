/**
 * Project Structure Analyzer (v2.0):
 * - Nhận diện cấu trúc thư mục và phân loại tệp theo vai trò.
 * - Phát hiện tệp trùng lặp nội dung chính xác (dựa trên kích thước + CRC32/hash nội dung).
 * - Đánh dấu tệp "có vẻ chưa được tham chiếu tĩnh" (LUÔN gắn nhãn suy đoán, không kết luận là tệp thừa).
 */

import { computeCrc32 } from '../zip/crc32.js';

const CODE_EXTS = new Set(['js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'py', 'go', 'rs', 'java', 'kt', 'rb', 'php', 'cs', 'cpp', 'c', 'h', 'vue', 'svelte']);
const STYLE_EXTS = new Set(['css', 'scss', 'sass', 'less']);
const MARKUP_EXTS = new Set(['html', 'htm', 'xhtml', 'xml', 'svg']);
const CONFIG_EXTS = new Set(['json', 'jsonc', 'yaml', 'yml', 'toml', 'ini', 'env', 'conf', 'cfg', 'lock']);
const DOC_EXTS = new Set(['md', 'markdown', 'txt', 'rst']);
const ASSET_EXTS = new Set(['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'ico', 'avif', 'woff', 'woff2', 'ttf', 'otf', 'mp3', 'wav', 'mp4', 'webm', 'pdf']);

export function classifyFileRole(entry) {
  const pathLower = (entry.path || '').toLowerCase();
  const nameLower = (entry.name || '').toLowerCase();
  const ext = (entry.ext || '').toLowerCase();

  if (
    /(^|\/)(test|tests|__tests__|spec|specs)\//.test(pathLower) ||
    /\.(test|spec)\.[a-z0-9]+$/.test(nameLower)
  ) {
    return 'test';
  }
  if (
    nameLower === 'package.json' ||
    nameLower === 'package-lock.json' ||
    nameLower === 'tsconfig.json' ||
    nameLower.startsWith('.eslintrc') ||
    nameLower.startsWith('.prettierrc') ||
    nameLower.startsWith('vite.config') ||
    nameLower.startsWith('webpack.config') ||
    CONFIG_EXTS.has(ext)
  ) {
    return 'config';
  }
  if (DOC_EXTS.has(ext) || nameLower === 'readme' || nameLower === 'license' || nameLower === 'changelog') {
    return 'docs';
  }
  if (STYLE_EXTS.has(ext)) return 'style';
  if (MARKUP_EXTS.has(ext)) return 'markup';
  if (CODE_EXTS.has(ext)) return 'code';
  if (ASSET_EXTS.has(ext)) return 'asset';
  return 'other';
}

export function isLikelyEntryPoint(entry) {
  const pathLower = (entry.path || '').toLowerCase();
  const nameLower = (entry.name || '').toLowerCase();
  if (nameLower === 'index.html' || nameLower === 'main.js' || nameLower === 'index.js' || nameLower === 'app.js' || nameLower === 'server.js' || nameLower === 'cli.js') {
    return true;
  }
  if (/^(src\/)?(index|main|app)\.(js|mjs|ts|tsx|jsx)$/.test(pathLower)) return true;
  return false;
}

export function analyzeProjectStructure(entries, fileRecordsByPath, dependencyResult) {
  const roleCounts = {
    code: 0,
    test: 0,
    style: 0,
    markup: 0,
    config: 0,
    docs: 0,
    asset: 0,
    other: 0
  };

  const topLevelDirs = new Map();
  let maxDepth = 0;
  let totalBytes = 0;

  const contentGroups = new Map();

  for (const entry of entries) {
    const role = classifyFileRole(entry);
    roleCounts[role]++;
    totalBytes += entry.uncompressedSize || 0;

    const parts = entry.path.split('/').filter(Boolean);
    maxDepth = Math.max(maxDepth, Math.max(0, parts.length - 1));
    const topDir = parts.length > 1 ? parts[0] : '(root)';
    if (!topLevelDirs.has(topDir)) {
      topLevelDirs.set(topDir, { name: topDir, fileCount: 0, totalBytes: 0, roles: {} });
    }
    const dirStat = topLevelDirs.get(topDir);
    dirStat.fileCount++;
    dirStat.totalBytes += entry.uncompressedSize || 0;
    dirStat.roles[role] = (dirStat.roles[role] || 0) + 1;

    // Duplicate detection (only non-empty files with known hash/bytes)
    const rec = fileRecordsByPath.get(entry.path);
    const size = entry.uncompressedSize || 0;
    if (size > 0) {
      let hashHex = null;
      if (typeof entry.crc32 === 'number' && entry.crc32 !== 0) {
        hashHex = (entry.crc32 >>> 0).toString(16).padStart(8, '0');
      } else if (rec && rec.text !== null && rec.text !== undefined) {
        const bytes = new TextEncoder().encode(rec.text);
        hashHex = computeCrc32(bytes).toString(16).padStart(8, '0');
      }
      if (hashHex) {
        const sig = `${size}:${hashHex}`;
        if (!contentGroups.has(sig)) contentGroups.set(sig, { size, hashHex, paths: [] });
        contentGroups.get(sig).paths.push(entry.path);
      }
    }
  }

  const duplicateGroups = Array.from(contentGroups.values())
    .filter(g => g.paths.length > 1)
    .sort((a, b) => (b.size * b.paths.length) - (a.size * a.paths.length))
    .map(g => ({
      confidence: 'verified',
      size: g.size,
      hashHex: g.hashHex,
      paths: g.paths.slice().sort(),
      evidence: `Cùng kích thước (${g.size} bytes) và CRC32 (0x${g.hashHex.toUpperCase()}).`
    }));

  // Potentially unused code/style files (STRICTLY heuristic / inferred!)
  const incomingCounts = dependencyResult ? dependencyResult.inDegree : new Map();
  const dynamicMentions = dependencyResult ? dependencyResult.dynamicMentionedPaths : new Set();

  const potentiallyUnusedFiles = [];
  for (const entry of entries) {
    const role = classifyFileRole(entry);
    if (role !== 'code' && role !== 'style') continue;
    if (isLikelyEntryPoint(entry)) continue;
    if (entry.isJunk) continue;

    const inDeg = incomingCounts.get(entry.path) || 0;
    const isDynamicMention = dynamicMentions.has(entry.path);
    if (inDeg === 0 && !isDynamicMention) {
      potentiallyUnusedFiles.push({
        path: entry.path,
        role,
        size: entry.uncompressedSize || 0,
        confidence: 'inferred',
        reason: 'Không tìm thấy lệnh import/require hoặc thẻ HTML tĩnh nào trỏ trực tiếp tới tệp này.',
        caveat: 'Suy đoán tĩnh: tệp vẫn có thể được nạp động qua import(), cấu hình bundler, script ngoài hoặc làm điểm vào (entry point) riêng.'
      });
    }
  }

  return {
    totalFiles: entries.length,
    totalBytes,
    maxDepth,
    roleCounts,
    topLevelDirectories: Array.from(topLevelDirs.values()).sort((a, b) => b.fileCount - a.fileCount),
    duplicateGroups,
    potentiallyUnusedFiles,
    unusedCaveat:
      'Danh sách tệp "có vẻ chưa được sử dụng" chỉ là suy đoán từ liên kết tĩnh. Không tự động xóa khi chưa kiểm tra cơ chế tải động, cấu hình build, router hoặc script bên ngoài.'
  };
}
