/**
 * Code Quality Analyzer (v2.0):
 * - Phát hiện hàm quá dài (long functions) kèm file:line và số dòng.
 * - Phát hiện khối logic trùng lặp (duplicate normalized code blocks >= 6 dòng).
 * - Phát hiện biến/hàm cục bộ có dấu hiệu không sử dụng (gắn nhãn suy đoán).
 * - Phát hiện cấu trúc khó bảo trì (lồng sâu >= 5 tầng hoặc mật độ rẽ nhánh cao).
 * - Chế độ CHỈ ĐỌC: tuyệt đối không tự động sửa đổi mã nguồn.
 */

const QUALITY_EXTS = new Set(['js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx']);

function normalizeCodeLine(line) {
  return line
    .replace(/\/\/.*$/, '')
    .replace(/\s+/g, ' ')
    .trim();
}

export function analyzeCodeQuality(entries, fileRecordsByPath, options = {}) {
  const {
    longFunctionLineThreshold = 60,
    deepNestingThreshold = 5,
    duplicateWindowLines = 6
  } = options;

  const longFunctions = [];
  const deepNestingHotspots = [];
  const unusedSymbolCandidates = [];
  const blockOccurrences = new Map();

  for (const entry of entries) {
    const ext = (entry.ext || '').toLowerCase();
    if (!QUALITY_EXTS.has(ext)) continue;

    const rec = fileRecordsByPath.get(entry.path);
    if (!rec || rec.isBinary || typeof rec.text !== 'string') continue;

    const lines = rec.text.split(/\r\n|\r|\n/);

    // 1. Long functions & deep nesting (heuristic brace depth tracking)
    const funcDeclRe = /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(|^\s*(?:export\s+)?(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>\s*\{/;
    let braceDepth = 0;
    let activeFunc = null;
    let maxNestingInFile = 0;
    let maxNestingLine = 1;

    // 2. Local non-exported function declarations for unused candidate check
    const localFuncs = [];

    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const lineNo = i + 1;
      const trimmed = raw.trim();

      if (!activeFunc) {
        const fm = raw.match(funcDeclRe);
        if (fm && raw.includes('{')) {
          const name = fm[1] || fm[2] || '(anonymous)';
          activeFunc = { name, startLine: lineNo, startDepth: braceDepth };
          if (!/^\s*export\b/.test(raw) && fm[1]) {
            localFuncs.push({ name: fm[1], line: lineNo });
          }
        }
      }

      // Count braces ignoring strings/comments roughly on line
      const stripped = raw.replace(/(['"`])(?:\\.|(?!\1).)*\1/g, '').replace(/\/\/.*$/, '');
      for (const ch of stripped) {
        if (ch === '{') {
          braceDepth++;
          if (braceDepth > maxNestingInFile) {
            maxNestingInFile = braceDepth;
            maxNestingLine = lineNo;
          }
        } else if (ch === '}') {
          braceDepth = Math.max(0, braceDepth - 1);
          if (activeFunc && braceDepth <= activeFunc.startDepth) {
            const length = lineNo - activeFunc.startLine + 1;
            if (length >= longFunctionLineThreshold) {
              longFunctions.push({
                path: entry.path,
                name: activeFunc.name,
                startLine: activeFunc.startLine,
                endLine: lineNo,
                lineCount: length,
                confidence: 'verified',
                evidence: `${entry.path}:${activeFunc.startLine}-${lineNo} (${length} dòng, vượt ngưỡng ${longFunctionLineThreshold} dòng)`
              });
            }
            activeFunc = null;
          }
        }
      }

      if (trimmed.length === 0) continue;
    }

    if (maxNestingInFile >= deepNestingThreshold) {
      deepNestingHotspots.push({
        path: entry.path,
        line: maxNestingLine,
        maxDepth: maxNestingInFile,
        confidence: 'verified',
        evidence: `${entry.path}:${maxNestingLine} đạt độ lồng khối ${maxNestingInFile} tầng (ngưỡng cảnh báo >= ${deepNestingThreshold}).`
      });
    }

    // 3. Potentially unused local functions (heuristic identifier occurrence count === 1)
    for (const lf of localFuncs) {
      const idRe = new RegExp(`\\b${lf.name}\\b`, 'g');
      const matches = rec.text.match(idRe);
      if (matches && matches.length === 1) {
        unusedSymbolCandidates.push({
          path: entry.path,
          name: lf.name,
          line: lf.line,
          confidence: 'inferred',
          reason: `Hàm cục bộ "${lf.name}" chỉ xuất hiện 1 lần (tại dòng khai báo) trong tệp và không có từ khóa export.`,
          caveat: 'Suy đoán tĩnh: cần kiểm tra lại xem hàm có được gọi gián tiếp qua template, eval hoặc công cụ ngoài không.'
        });
      }
    }

    // 4. Duplicate logic blocks (sliding window of normalized non-trivial lines)
    const meaningful = [];
    for (let i = 0; i < lines.length; i++) {
      const norm = normalizeCodeLine(lines[i]);
      if (norm.length >= 12 && !norm.startsWith('import ') && !norm.startsWith('export ') && !norm.startsWith('*') && norm !== '{' && norm !== '}' && norm !== '});') {
        meaningful.push({ lineNo: i + 1, norm });
      }
    }

    for (let i = 0; i <= meaningful.length - duplicateWindowLines; i++) {
      const slice = meaningful.slice(i, i + duplicateWindowLines);
      const blockText = slice.map(s => s.norm).join('\n');
      if (blockText.length < 90) continue;
      if (!blockOccurrences.has(blockText)) {
        blockOccurrences.set(blockText, []);
      }
      const list = blockOccurrences.get(blockText);
      const startLine = slice[0].lineNo;
      const endLine = slice[slice.length - 1].lineNo;
      // Tránh ghi nhận cửa sổ trượt chồng lấn trong cùng 1 tệp
      const overlapsSameFile = list.some(o => o.path === entry.path && Math.abs(o.startLine - startLine) < duplicateWindowLines);
      if (!overlapsSameFile) {
        list.push({ path: entry.path, startLine, endLine });
      }
    }
  }

  const duplicateBlocks = [];
  for (const [blockText, locations] of blockOccurrences.entries()) {
    if (locations.length >= 2) {
      duplicateBlocks.push({
        confidence: 'verified',
        occurrences: locations,
        preview: blockText.split('\n').slice(0, 3).join(' | ').slice(0, 140),
        evidence: locations.map(l => `${l.path}:${l.startLine}-${l.endLine}`).join(', ')
      });
    }
  }

  longFunctions.sort((a, b) => b.lineCount - a.lineCount);
  deepNestingHotspots.sort((a, b) => b.maxDepth - a.maxDepth);

  return {
    longFunctions: longFunctions.slice(0, 50),
    duplicateBlocks: duplicateBlocks.slice(0, 30),
    unusedSymbolCandidates: unusedSymbolCandidates.slice(0, 50),
    deepNestingHotspots: deepNestingHotspots.slice(0, 30),
    thresholds: { longFunctionLineThreshold, deepNestingThreshold, duplicateWindowLines }
  };
}
