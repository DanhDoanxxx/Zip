/**
 * Bộ quét ngữ cảnh từ vựng (Lexical Context Scanner) thuần JavaScript, không phụ thuộc thư viện ngoài.
 * LƯU Ý MINH BẠCH: Đây là bộ phân tích ngữ cảnh từ vựng (lexical scanner) kết hợp luật mẫu,
 * KHÔNG phải AST parser đầy đủ. Thiết kế tách biệt để dễ cắm thêm AST parser sau này qua AnalyzerRegistry.
 */

export const LexContext = Object.freeze({
  CODE: 0,
  COMMENT: 1,
  STRING: 2,
  TEMPLATE: 3
});

const JS_LIKE_EXTS = new Set(['js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'vue', 'svelte']);
const HTML_LIKE_EXTS = new Set(['html', 'htm', 'xhtml', 'xml', 'svg']);
const CSS_LIKE_EXTS = new Set(['css', 'scss', 'sass', 'less']);

/**
 * Xây dựng mảng vị trí bắt đầu từng dòng để quy đổi offset -> { line, column } (1-based) trong O(log L).
 */
export function buildLineIndex(text) {
  const lineStarts = [0];
  for (let i = 0; i < text.length; i++) {
    const ch = text.charCodeAt(i);
    if (ch === 10) { // \n
      lineStarts.push(i + 1);
    } else if (ch === 13) { // \r or \r\n
      if (i + 1 < text.length && text.charCodeAt(i + 1) === 10) i++;
      lineStarts.push(i + 1);
    }
  }
  return lineStarts;
}

export function offsetToLineColumn(lineStarts, offset) {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    if (lineStarts[mid] <= offset) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  const lineIdx = Math.max(0, hi);
  return {
    line: lineIdx + 1,
    column: offset - lineStarts[lineIdx] + 1
  };
}

/**
 * Nhận diện tệp hoặc dòng có dấu hiệu bị minify (không bỏ qua, chỉ gắn cờ để cảnh báo độ chính xác).
 */
export function analyzeMinification(text, lineStarts) {
  let maxLineLen = 0;
  let longLinesCount = 0;
  const lineCount = lineStarts.length;

  for (let i = 0; i < lineCount; i++) {
    const start = lineStarts[i];
    const end = i + 1 < lineCount ? lineStarts[i + 1] : text.length;
    const len = end - start;
    if (len > maxLineLen) maxLineLen = len;
    if (len > 500) longLinesCount++;
  }

  const avgLineLen = lineCount > 0 ? text.length / lineCount : 0;
  const isMinified = maxLineLen > 1200 || (text.length > 2000 && avgLineLen > 300);

  return {
    isMinified,
    maxLineLen,
    longLinesCount,
    lineCount
  };
}

/**
 * Đánh dấu ngữ cảnh từ vựng cho từng ký tự: CODE (0), COMMENT (1), STRING (2), TEMPLATE (3).
 * Hỗ trợ comment 1 dòng, comment khối nhiều dòng, chuỗi thoát ký tự và biểu thức ${...} trong template string.
 */
export function buildCharContextMap(text, ext) {
  const len = text.length;
  const map = new Uint8Array(len); // mặc định 0 = CODE

  if (HTML_LIKE_EXTS.has(ext)) {
    let i = 0;
    while (i < len) {
      if (text.startsWith('<!--', i)) {
        const end = text.indexOf('-->', i + 4);
        const stop = end === -1 ? len : end + 3;
        map.fill(LexContext.COMMENT, i, stop);
        i = stop;
      } else {
        i++;
      }
    }
    return map;
  }

  if (CSS_LIKE_EXTS.has(ext)) {
    let i = 0;
    while (i < len) {
      const ch = text[i];
      if (ch === '/' && text[i + 1] === '*') {
        const end = text.indexOf('*/', i + 2);
        const stop = end === -1 ? len : end + 2;
        map.fill(LexContext.COMMENT, i, stop);
        i = stop;
      } else if (ch === '"' || ch === "'") {
        const quote = ch;
        map[i++] = LexContext.STRING;
        while (i < len) {
          map[i] = LexContext.STRING;
          if (text[i] === '\\' && i + 1 < len) {
            map[i + 1] = LexContext.STRING;
            i += 2;
            continue;
          }
          if (text[i] === quote) {
            i++;
            break;
          }
          i++;
        }
      } else {
        i++;
      }
    }
    return map;
  }

  if (!JS_LIKE_EXTS.has(ext)) {
    return map;
  }

  // JS / TS lexical state machine
  let i = 0;
  const templateBraceDepthStack = [];

  while (i < len) {
    const ch = text[i];
    const next = text[i + 1];

    // Line comment //
    if (ch === '/' && next === '/') {
      const start = i;
      i += 2;
      while (i < len && text[i] !== '\n' && text[i] !== '\r') i++;
      map.fill(LexContext.COMMENT, start, i);
      continue;
    }

    // Block comment /* ... */
    if (ch === '/' && next === '*') {
      const start = i;
      const end = text.indexOf('*/', i + 2);
      const stop = end === -1 ? len : end + 2;
      map.fill(LexContext.COMMENT, start, stop);
      i = stop;
      continue;
    }

    // Single or double quoted string
    if (ch === '"' || ch === "'") {
      const quote = ch;
      map[i++] = LexContext.STRING;
      while (i < len) {
        map[i] = LexContext.STRING;
        if (text[i] === '\\' && i + 1 < len) {
          map[i + 1] = LexContext.STRING;
          i += 2;
          continue;
        }
        if (text[i] === quote || text[i] === '\n') {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    // Template literal `...${expr}...`
    if (ch === '`') {
      map[i++] = LexContext.TEMPLATE;
      while (i < len) {
        if (text[i] === '\\' && i + 1 < len) {
          map[i] = LexContext.TEMPLATE;
          map[i + 1] = LexContext.TEMPLATE;
          i += 2;
          continue;
        }
        if (text[i] === '$' && text[i + 1] === '{') {
          map[i] = LexContext.CODE;
          map[i + 1] = LexContext.CODE;
          i += 2;
          templateBraceDepthStack.push(1);
          break;
        }
        map[i] = LexContext.TEMPLATE;
        if (text[i] === '`') {
          i++;
          break;
        }
        i++;
      }
      continue;
    }

    // Track braces inside ${ ... }
    if (templateBraceDepthStack.length > 0) {
      if (ch === '{') {
        templateBraceDepthStack[templateBraceDepthStack.length - 1]++;
        i++;
        continue;
      }
      if (ch === '}') {
        const top = templateBraceDepthStack[templateBraceDepthStack.length - 1] - 1;
        if (top === 0) {
          templateBraceDepthStack.pop();
          map[i++] = LexContext.CODE;
          // Tiếp tục đọc phần còn lại của template literal
          while (i < len) {
            if (text[i] === '\\' && i + 1 < len) {
              map[i] = LexContext.TEMPLATE;
              map[i + 1] = LexContext.TEMPLATE;
              i += 2;
              continue;
            }
            if (text[i] === '$' && text[i + 1] === '{') {
              map[i] = LexContext.CODE;
              map[i + 1] = LexContext.CODE;
              i += 2;
              templateBraceDepthStack.push(1);
              break;
            }
            map[i] = LexContext.TEMPLATE;
            if (text[i] === '`') {
              i++;
              break;
            }
            i++;
          }
          continue;
        } else {
          templateBraceDepthStack[templateBraceDepthStack.length - 1] = top;
          i++;
          continue;
        }
      }
    }

    i++;
  }

  return map;
}

/**
 * Trích xuất đoạn bằng chứng ngắn gọn xung quanh vị trí match (hoạt động tốt cả với dòng minified dài).
 */
export function extractEvidenceSnippet(text, lineStarts, lineNo, startOffset, endOffset, maxWidth = 180) {
  const lineStart = lineStarts[lineNo - 1] ?? 0;
  const lineEnd = lineNo < lineStarts.length ? lineStarts[lineNo] : text.length;
  let rawLine = text.slice(lineStart, lineEnd).replace(/\r?\n$/, '');

  if (rawLine.length <= maxWidth) {
    return rawLine.trim();
  }

  const relStart = Math.max(0, startOffset - lineStart);
  const relEnd = Math.max(relStart, endOffset - lineStart);
  const half = Math.floor((maxWidth - (relEnd - relStart)) / 2);
  const winStart = Math.max(0, relStart - Math.max(24, half));
  const winEnd = Math.min(rawLine.length, winStart + maxWidth);

  const prefix = winStart > 0 ? '…' : '';
  const suffix = winEnd < rawLine.length ? '…' : '';
  return prefix + rawLine.slice(winStart, winEnd).trim() + suffix;
}
