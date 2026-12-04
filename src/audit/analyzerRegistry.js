import {
  buildLineIndex,
  offsetToLineColumn,
  analyzeMinification,
  buildCharContextMap,
  extractEvidenceSnippet
} from './lexicalScanner.js';
import { AUDIT_RULES, ClassificationMeta, FindingClassification } from './rules.js';

const DOC_NON_CODE_EXTS = new Set(['md', 'markdown', 'txt', 'rst']);

const DEFAULT_MAX_FINDINGS_PER_FILE = 400;

/**
 * Analyzer mặc định dùng bộ quét ngữ cảnh từ vựng (Lexical Pattern Analyzer).
 * Không giả vờ là AST parser đầy đủ (kind: 'lexical').
 */
export const defaultLexicalAnalyzer = {
  id: 'lexical-pattern-v1.3',
  name: 'Context-Aware Lexical Scanner (Zero-Dependency)',
  kind: 'lexical',
  supportsExtension() {
    return true;
  },
  analyzeFile({ entry, text, maxFindingsPerFile = DEFAULT_MAX_FINDINGS_PER_FILE }) {
    const lineStarts = buildLineIndex(text);
    const minification = analyzeMinification(text, lineStarts);
    const charContext = buildCharContextMap(text, entry.ext);
    const findings = [];
    let truncated = false;

    for (const rule of AUDIT_RULES) {
      if (findings.length >= maxFindingsPerFile) {
        truncated = true;
        break;
      }

      const re = new RegExp(rule.regex.source, rule.regex.flags.includes('g') ? rule.regex.flags : rule.regex.flags + 'g');
      let match;

      while ((match = re.exec(text)) !== null) {
        if (match[0].length === 0) {
          re.lastIndex++;
          continue;
        }

        const startOffset = match.index;
        const endOffset = startOffset + match[0].length;
        const startPos = offsetToLineColumn(lineStarts, startOffset);
        const endPos = offsetToLineColumn(lineStarts, Math.max(startOffset, endOffset - 1));
        const lexContext = charContext[startOffset] ?? 0;
        const afterText = text.slice(endOffset, Math.min(text.length, endOffset + 120));

        const isDocFile = DOC_NON_CODE_EXTS.has((entry.ext || '').toLowerCase());
        const evalRes = (isDocFile && rule.id !== 'todo')
          ? {
              classification: FindingClassification.FALSE_POSITIVE_CANDIDATE,
              severity: 'low',
              reason: `Mẫu "${match[0]}" xuất hiện trong tệp tài liệu (.${entry.ext}), không phải mã nguồn thực thi.`,
              verification: 'Chỉ cần kiểm tra nếu tệp tài liệu này được biên dịch thành HTML không lọc (ví dụ Markdown renderer cho phép raw HTML).'
            }
          : rule.evaluate({
              matchText: match[0],
              lexContext,
              afterText,
              entry
            });

        const lineStart = lineStarts[startPos.line - 1] ?? 0;
        const lineEnd = startPos.line < lineStarts.length ? lineStarts[startPos.line] : text.length;
        const inMinifiedLine = (lineEnd - lineStart) > 500;

        findings.push({
          ruleId: rule.id,
          ruleLabel: rule.label,
          severity: evalRes.severity,
          classification: evalRes.classification,
          classificationLabel: ClassificationMeta[evalRes.classification]?.label || evalRes.classification,
          entryId: entry.id,
          path: entry.path,
          line: startPos.line,
          column: startPos.column,
          endColumn: endPos.column + 1,
          matchText: match[0],
          snippet: extractEvidenceSnippet(text, lineStarts, startPos.line, startOffset, endOffset, 180),
          reason: evalRes.reason,
          verification: evalRes.verification,
          inMinifiedLine,
          analyzerId: this.id,
          analyzerKind: this.kind
        });

        if (findings.length >= maxFindingsPerFile) {
          truncated = true;
          break;
        }
      }
    }

    findings.sort((a, b) => a.line - b.line || a.column - b.column);

    return {
      findings,
      lineCount: minification.lineCount,
      isMinified: minification.isMinified,
      maxLineLen: minification.maxLineLen,
      truncated,
      analyzerId: this.id,
      analyzerKind: this.kind
    };
  }
};

/**
 * Registry cho phép tích hợp parser AST trong tương lai mà không phải viết lại engine hoặc UI.
 * Khi có nhiều analyzer cùng hỗ trợ một đuôi tệp, analyzer loại 'ast' sẽ được ưu tiên hơn 'lexical'.
 */
export class AnalyzerRegistry {
  constructor() {
    this.analyzers = [];
    this.register(defaultLexicalAnalyzer);
  }

  register(analyzer) {
    if (!analyzer || typeof analyzer.id !== 'string' || typeof analyzer.analyzeFile !== 'function') {
      throw new Error('Analyzer không hợp lệ: cần có id và hàm analyzeFile().');
    }
    const existingIdx = this.analyzers.findIndex(a => a.id === analyzer.id);
    if (existingIdx >= 0) {
      this.analyzers[existingIdx] = analyzer;
    } else {
      this.analyzers.push(analyzer);
    }
  }

  unregister(analyzerId) {
    this.analyzers = this.analyzers.filter(a => a.id !== analyzerId);
  }

  resolveForFile(ext) {
    const matching = this.analyzers.filter(a => !a.supportsExtension || a.supportsExtension(ext));
    const astPreferred = matching.find(a => a.kind === 'ast');
    return astPreferred || matching[0] || defaultLexicalAnalyzer;
  }

  list() {
    return this.analyzers.map(a => ({ id: a.id, name: a.name, kind: a.kind }));
  }
}

export const defaultAnalyzerRegistry = new AnalyzerRegistry();
