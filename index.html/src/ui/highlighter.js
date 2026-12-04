import { escapeHtml } from '../utils.js';

const JS_KEYWORDS = new Set([
  'async', 'await', 'break', 'case', 'catch', 'class', 'const', 'continue', 'debugger',
  'default', 'delete', 'do', 'else', 'export', 'extends', 'false', 'finally', 'for',
  'from', 'function', 'if', 'import', 'in', 'instanceof', 'let', 'new', 'null', 'of',
  'return', 'static', 'super', 'switch', 'this', 'throw', 'true', 'try', 'typeof',
  'undefined', 'var', 'void', 'while', 'with', 'yield', 'interface', 'type', 'enum',
  'public', 'private', 'protected', 'readonly', 'implements', 'def', 'elif', 'lambda', 'None', 'True', 'False'
]);

/**
 * Tokenize một dòng mã nguồn an toàn — trả về mảng { type, text }.
 * Mọi ký tự HTML đều được escape khi render HTML, tuyệt đối không XSS.
 */
export function tokenizeLine(line, ext) {
  if (!line) return [];
  const tokens = [];

  if (['html', 'htm', 'xml', 'svg'].includes(ext)) {
    const regex = /(<!--[\s\S]*?-->)|(<\/?[A-Za-z][\w:-]*)|(\/?>)|([A-Za-z_:][\w:.-]*)(?=\s*=)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')/g;
    let last = 0, m;
    while ((m = regex.exec(line)) !== null) {
      if (m.index > last) tokens.push({ type: 'plain', text: line.slice(last, m.index) });
      if (m[1]) tokens.push({ type: 'comment', text: m[1] });
      else if (m[2] || m[3]) tokens.push({ type: 'tag', text: m[0] });
      else if (m[4]) tokens.push({ type: 'attr', text: m[4] });
      else if (m[5]) tokens.push({ type: 'string', text: m[5] });
      last = regex.lastIndex;
    }
    if (last < line.length) tokens.push({ type: 'plain', text: line.slice(last) });
    return tokens;
  }

  if (['json', 'jsonc', 'webmanifest'].includes(ext)) {
    const regex = /(\/\/.*$)|("(?:[^"\\]|\\.)*")(\s*:)?|(\b-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b)|(\b(?:true|false|null)\b)/g;
    let last = 0, m;
    while ((m = regex.exec(line)) !== null) {
      if (m.index > last) tokens.push({ type: 'plain', text: line.slice(last, m.index) });
      if (m[1]) tokens.push({ type: 'comment', text: m[1] });
      else if (m[2]) {
        tokens.push({ type: m[3] ? 'prop' : 'string', text: m[2] });
        if (m[3]) tokens.push({ type: 'plain', text: m[3] });
      } else if (m[4]) tokens.push({ type: 'number', text: m[4] });
      else if (m[5]) tokens.push({ type: 'keyword', text: m[5] });
      last = regex.lastIndex;
    }
    if (last < line.length) tokens.push({ type: 'plain', text: line.slice(last) });
    return tokens;
  }

  if (['css', 'scss', 'less'].includes(ext)) {
    const regex = /(\/\*[\s\S]*?\*\/)|(\/\/.*$)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|(@[\w-]+)|(--[\w-]+)|(\b[a-z-]+)(?=\s*:)|(#[0-9a-fA-F]{3,8}\b|\b\d+(?:\.\d+)?(?:px|rem|em|vh|vw|%|ms|s|deg|fr)?\b)/g;
    let last = 0, m;
    while ((m = regex.exec(line)) !== null) {
      if (m.index > last) tokens.push({ type: 'plain', text: line.slice(last, m.index) });
      if (m[1] || m[2]) tokens.push({ type: 'comment', text: m[0] });
      else if (m[3]) tokens.push({ type: 'string', text: m[3] });
      else if (m[4]) tokens.push({ type: 'keyword', text: m[4] });
      else if (m[5] || m[6]) tokens.push({ type: 'prop', text: m[0] });
      else if (m[7]) tokens.push({ type: 'number', text: m[7] });
      last = regex.lastIndex;
    }
    if (last < line.length) tokens.push({ type: 'plain', text: line.slice(last) });
    return tokens;
  }

  if (['md', 'markdown'].includes(ext)) {
    if (/^\s*#{1,6}\s/.test(line)) return [{ type: 'keyword', text: line }];
    if (/^\s*```/.test(line)) return [{ type: 'comment', text: line }];
    const regex = /(`[^`]+`)|(\*\*[^*]+\*\*)|(\[[^\]]+\]\([^)]+\))/g;
    let last = 0, m;
    while ((m = regex.exec(line)) !== null) {
      if (m.index > last) tokens.push({ type: 'plain', text: line.slice(last, m.index) });
      if (m[1]) tokens.push({ type: 'string', text: m[1] });
      else if (m[2]) tokens.push({ type: 'keyword', text: m[2] });
      else if (m[3]) tokens.push({ type: 'prop', text: m[3] });
      last = regex.lastIndex;
    }
    if (last < line.length) tokens.push({ type: 'plain', text: line.slice(last) });
    return tokens;
  }

  const regex = /(\/\/.*$|\/\*[\s\S]*?\*\/|#(?=\s).*$)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)|(\b0x[0-9a-fA-F]+\b|\b\d+(?:\.\d+)?\b)|(\b[A-Za-z_$][\w$]*\b)(\s*\()?/g;
  let last = 0, m;
  while ((m = regex.exec(line)) !== null) {
    if (m.index > last) tokens.push({ type: 'plain', text: line.slice(last, m.index) });
    if (m[1]) {
      tokens.push({ type: 'comment', text: m[1] });
    } else if (m[2]) {
      tokens.push({ type: 'string', text: m[2] });
    } else if (m[3]) {
      tokens.push({ type: 'number', text: m[3] });
    } else if (m[4]) {
      const word = m[4];
      if (JS_KEYWORDS.has(word)) {
        tokens.push({ type: 'keyword', text: word });
      } else if (m[5]) {
        tokens.push({ type: 'func', text: word });
      } else {
        tokens.push({ type: 'plain', text: word });
      }
      if (m[5]) tokens.push({ type: 'plain', text: m[5] });
    }
    last = regex.lastIndex;
  }
  if (last < line.length) tokens.push({ type: 'plain', text: line.slice(last) });
  return tokens;
}

export function renderHighlightedLine(line, ext, searchLower, matchCounter) {
  const tokens = tokenizeLine(line, ext);
  if (tokens.length === 0) return '&nbsp;';

  let out = '';
  for (const tok of tokens) {
    let innerHtml;
    if (searchLower) {
      const raw = tok.text;
      const lower = raw.toLowerCase();
      let pos = 0;
      let idx = lower.indexOf(searchLower, pos);
      if (idx === -1) {
        innerHtml = escapeHtml(raw);
      } else {
        let seg = '';
        while (idx !== -1) {
          if (idx > pos) seg += escapeHtml(raw.slice(pos, idx));
          const hitIdx = matchCounter.count++;
          seg += `<mark class="find-hit" data-match-idx="${hitIdx}">${escapeHtml(raw.slice(idx, idx + searchLower.length))}</mark>`;
          pos = idx + searchLower.length;
          idx = lower.indexOf(searchLower, pos);
        }
        if (pos < raw.length) seg += escapeHtml(raw.slice(pos));
        innerHtml = seg;
      }
    } else {
      innerHtml = escapeHtml(tok.text);
    }

    if (tok.type === 'plain') {
      out += innerHtml;
    } else {
      out += `<span class="tok-${tok.type}">${innerHtml}</span>`;
    }
  }
  return out;
}
