import { HEAVY_FILE_BYTES, HEAVY_FILE_LINES } from '../constants.js';
import { yieldToMain, formatBytes } from '../utils.js';
import { ZipError, ZipErrorCategory } from '../zip/errors.js';
import { AUDIT_RULES, FindingClassification, ClassificationMeta, SeverityMeta } from './rules.js';
import { defaultAnalyzerRegistry } from './analyzerRegistry.js';

export { AUDIT_RULES, FindingClassification, ClassificationMeta, SeverityMeta };

export const SECURITY_DISCLAIMER =
  'Lưu ý quan trọng: Kết quả Static Audit chỉ phản ánh các mẫu tĩnh được bộ phân tích nhận diện. Không tìm thấy cảnh báo KHÔNG đồng nghĩa với việc dự án an toàn — các lỗ hổng logic, dữ liệu động, mã bị làm rối (obfuscated) hoặc phụ thuộc bên ngoài vẫn cần được kiểm tra thủ công.';

/**
 * Chạy quét tĩnh v1.3 trên danh sách entry được chọn:
 * - Hỗ trợ nhiều phát hiện trên cùng 1 dòng, vị trí file:line:column chính xác.
 * - Hỗ trợ dòng dài & mã minify (không bỏ qua dòng > 4000 ký tự).
 * - Phân biệt 4 mức: confirmed_issue, potential_issue, informational, false_positive_candidate.
 * - Hỗ trợ kiến trúc plugin AnalyzerRegistry để tích hợp AST parser trong tương lai.
 */
export async function executeStaticAudit(selectedEntries, readTextInfo, onProgress, options = {}) {
  const {
    signal,
    registry = defaultAnalyzerRegistry,
    maxFindingsPerFile = 400
  } = options;

  const fileStats = [];
  const findings = [];
  const errors = [];
  const minifiedFiles = [];
  const truncatedFiles = [];
  const analyzersUsed = new Map();

  const categoryCounts = {};
  for (const r of AUDIT_RULES) categoryCounts[r.id] = 0;

  const classificationCounts = {
    [FindingClassification.CONFIRMED_ISSUE]: 0,
    [FindingClassification.POTENTIAL_ISSUE]: 0,
    [FindingClassification.INFORMATIONAL]: 0,
    [FindingClassification.FALSE_POSITIVE_CANDIDATE]: 0
  };

  const severityCounts = { high: 0, medium: 0, low: 0, info: 0 };

  let scannedTextFiles = 0;
  let skippedBinaryFiles = 0;
  let totalLines = 0;

  for (let i = 0; i < selectedEntries.length; i++) {
    if (signal && signal.aborted) {
      throw new ZipError(ZipErrorCategory.ABORTED, 'AUDIT_ABORTED', 'Đã hủy quá trình quét tĩnh theo yêu cầu người dùng.');
    }

    const entry = selectedEntries[i];
    const pct = Math.round(((i + 1) / selectedEntries.length) * 100);
    if (onProgress) onProgress({ index: i + 1, total: selectedEntries.length, pct, path: entry.path });
    if (i % 4 === 0) await yieldToMain();

    let info;
    try {
      info = await readTextInfo(entry, { signal });
    } catch (err) {
      if (err && err.category === ZipErrorCategory.ABORTED) throw err;
      if (err && err.code === 'MAX_TOTAL_UNCOMPRESSED_EXCEEDED') {
        errors.push({
          entryId: entry.id,
          path: entry.path,
          category: err.category,
          message: err.message
        });
        break;
      }
      errors.push({
        entryId: entry.id,
        path: entry.path,
        category: err.category || 'DATA_ERROR',
        message: err.message || String(err)
      });
      continue;
    }

    if (info.isBinary || info.text === null) {
      skippedBinaryFiles++;
      continue;
    }

    scannedTextFiles++;
    const analyzer = registry.resolveForFile(entry.ext);
    analyzersUsed.set(analyzer.id, { id: analyzer.id, name: analyzer.name, kind: analyzer.kind });

    const res = analyzer.analyzeFile({
      entry,
      text: info.text,
      maxFindingsPerFile
    });

    totalLines += res.lineCount;
    if (res.isMinified) minifiedFiles.push(entry.path);
    if (res.truncated) truncatedFiles.push(entry.path);

    const isHeavy = entry.uncompressedSize > HEAVY_FILE_BYTES || res.lineCount > HEAVY_FILE_LINES;
    fileStats.push({
      entryId: entry.id,
      path: entry.path,
      bytes: entry.uncompressedSize,
      lines: res.lineCount,
      isHeavy,
      isMinified: res.isMinified,
      findingCount: res.findings.length
    });

    for (const f of res.findings) {
      if (categoryCounts[f.ruleId] !== undefined) categoryCounts[f.ruleId]++;
      if (classificationCounts[f.classification] !== undefined) classificationCounts[f.classification]++;
      if (severityCounts[f.severity] !== undefined) severityCounts[f.severity]++;
      findings.push(f);
    }
  }

  fileStats.sort((a, b) => b.bytes - a.bytes);

  return {
    scannedTextFiles,
    skippedBinaryFiles,
    totalLines,
    fileStats,
    heavyCount: fileStats.filter(f => f.isHeavy).length,
    minifiedFiles,
    truncatedFiles,
    analyzersUsed: Array.from(analyzersUsed.values()),
    findings,
    categoryCounts,
    classificationCounts,
    severityCounts,
    errors,
    securityNotice: SECURITY_DISCLAIMER
  };
}

/**
 * Xuất báo cáo Static Audit đầy đủ sang định dạng Markdown (.md).
 */
export function formatAuditReportMarkdown(auditData, archiveName = 'archive.zip') {
  const lines = [];
  lines.push(`# Báo cáo Static Audit — ${archiveName}`);
  lines.push('');
  lines.push(`> ${auditData.securityNotice}`);
  lines.push('');
  lines.push('## Tổng quan phạm vi quét');
  lines.push(`- Tệp văn bản đã quét: **${auditData.scannedTextFiles}** (bỏ qua ${auditData.skippedBinaryFiles} tệp nhị phân)`);
  lines.push(`- Tổng số dòng code: **${auditData.totalLines}**`);
  lines.push(`- Bộ phân tích đã sử dụng: ${auditData.analyzersUsed.map(a => `${a.name} (\`${a.kind}\`)`).join(', ') || 'Không có'}`);
  if (auditData.minifiedFiles.length > 0) {
    lines.push(`- Tệp có dấu hiệu minify (${auditData.minifiedFiles.length}): ${auditData.minifiedFiles.map(p => `\`${p}\``).join(', ')}`);
  }
  if (auditData.truncatedFiles.length > 0) {
    lines.push(`- Tệp chạm ngưỡng tối đa số phát hiện/tệp (${auditData.truncatedFiles.length}): ${auditData.truncatedFiles.map(p => `\`${p}\``).join(', ')}`);
  }
  lines.push('');
  lines.push('## Thống kê theo phân loại');
  for (const key of Object.values(FindingClassification)) {
    lines.push(`- **${ClassificationMeta[key].label}**: ${auditData.classificationCounts[key]}`);
  }
  lines.push('');

  if (auditData.findings.length === 0) {
    lines.push('## Danh sách phát hiện');
    lines.push('Không phát hiện mẫu cảnh báo nào trong phạm vi quét. Lưu ý: kết quả này không bảo đảm dự án hoàn toàn an toàn.');
    return lines.join('\n');
  }

  lines.push(`## Chi tiết phát hiện (${auditData.findings.length})`);
  lines.push('');
  auditData.findings.forEach((f, idx) => {
    const sev = SeverityMeta[f.severity]?.label || f.severity;
    lines.push(`### ${idx + 1}. [${f.classificationLabel} | Mức độ: ${sev}] ${f.ruleLabel}`);
    lines.push(`- **Vị trí**: \`${f.path}:${f.line}:${f.column}\`${f.inMinifiedLine ? ' *(dòng dài / minified)*' : ''}`);
    lines.push(`- **Bằng chứng**: \`${f.snippet.replace(/`/g, "'")}\``);
    lines.push(`- **Lý do đánh dấu**: ${f.reason}`);
    lines.push(`- **Hướng xác minh thủ công**: ${f.verification}`);
    lines.push('');
  });

  if (auditData.fileStats.length > 0) {
    lines.push('## Top tệp lớn nhất');
    lines.push('| Đường dẫn | Dung lượng | Số dòng | Minified |');
    lines.push('| --- | ---: | ---: | --- |');
    for (const st of auditData.fileStats.slice(0, 12)) {
      lines.push(`| \`${st.path}\` | ${formatBytes(st.bytes)} | ${st.lines} | ${st.isMinified ? 'Có' : 'Không'} |`);
    }
  }

  return lines.join('\n');
}
