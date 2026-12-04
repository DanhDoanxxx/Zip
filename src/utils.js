import { BINARY_IMAGE_EXTS, KNOWN_BINARY_EXTS, TEXT_BASENAMES } from './constants.js';

export function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function formatBytes(bytes) {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(bytes) / Math.log(1024)));
  const val = bytes / Math.pow(1024, i);
  return (i === 0 ? val : val.toFixed(val >= 100 ? 0 : val >= 10 ? 1 : 2)) + ' ' + units[i];
}

export function formatNumber(n) {
  return Number(n || 0).toLocaleString('vi-VN');
}

export function getExtension(path) {
  const base = path.split('/').pop() || '';
  const idx = base.lastIndexOf('.');
  if (idx <= 0) return '';
  return base.slice(idx + 1).toLowerCase();
}

export function classifyFileKind(baseName, ext) {
  if (ext === 'svg') return 'svg';
  if (BINARY_IMAGE_EXTS.has(ext)) return 'image';
  if (KNOWN_BINARY_EXTS.has(ext)) return 'binary';
  if (['js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'py', 'rb', 'php', 'java', 'go', 'rs', 'c', 'cpp', 'cs', 'sh'].includes(ext)) return 'code';
  if (['html', 'htm', 'css', 'scss', 'less', 'xml'].includes(ext)) return 'web';
  if (['json', 'jsonc', 'webmanifest', 'md', 'markdown', 'yaml', 'yml', 'toml', 'txt'].includes(ext) || TEXT_BASENAMES.has(baseName.toLowerCase())) return 'doc';
  return 'other';
}

export function matchesExtFilter(entry, filter) {
  if (filter === 'all') return true;
  const ext = entry.ext;
  if (filter === 'js') return ['js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx'].includes(ext);
  if (filter === 'web') return ['html', 'htm', 'css', 'scss', 'sass', 'less', 'svg'].includes(ext);
  if (filter === 'doc') return ['json', 'jsonc', 'webmanifest', 'md', 'markdown', 'yaml', 'yml', 'txt'].includes(ext);
  if (filter === 'other') {
    const covered = ['js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'html', 'htm', 'css', 'scss', 'sass', 'less', 'svg', 'json', 'jsonc', 'webmanifest', 'md', 'markdown', 'yaml', 'yml', 'txt'];
    return !covered.includes(ext);
  }
  return true;
}

export function getMimeType(ext) {
  const map = {
    png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif',
    webp: 'image/webp', svg: 'image/svg+xml', bmp: 'image/bmp', ico: 'image/x-icon',
    avif: 'image/avif', json: 'application/json', js: 'text/javascript', html: 'text/html',
    css: 'text/css', md: 'text/markdown', txt: 'text/plain'
  };
  return map[ext] || 'application/octet-stream';
}

export function formatHexPreview(bytes) {
  const lines = [];
  for (let i = 0; i < bytes.length; i += 16) {
    const chunk = bytes.subarray(i, i + 16);
    const addr = i.toString(16).padStart(4, '0').toUpperCase();
    const hex = Array.from(chunk).map(b => b.toString(16).padStart(2, '0').toUpperCase()).join(' ').padEnd(47, ' ');
    const ascii = Array.from(chunk).map(b => (b >= 32 && b <= 126) ? String.fromCharCode(b) : '.').join('');
    lines.push(`${addr}:  ${hex}  |${ascii}|`);
  }
  return lines.join('\n');
}

export function copyToClipboard(text) {
  return new Promise((resolve, reject) => {
    const fallback = () => {
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.top = '-9999px';
        ta.style.left = '-9999px';
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand('copy');
        document.body.removeChild(ta);
        ok ? resolve() : reject(new Error('Không thể sao chép vào clipboard.'));
      } catch (err) {
        reject(err);
      }
    };

    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(resolve).catch(fallback);
    } else {
      fallback();
    }
  });
}

export function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

export function yieldToMain() {
  return new Promise(resolve => setTimeout(resolve, 0));
}
