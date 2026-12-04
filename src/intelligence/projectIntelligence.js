/**
 * Project Intelligence Orchestrator & Markdown Report Exporter (v2.0):
 * - Chế độ CHỈ ĐỌC (read-only), không sửa đổi mã nguồn.
 * - Đọc tệp 1 lượt (tôn trọng AbortSignal & ExtractionBudgetTracker), chạy đồng bộ:
 *   1. Project Structure Analysis
 *   2. Dependency Analysis
 *   3. Architecture Overview
 *   4. Code Quality Analysis
 *   5. Security Overview (tái sử dụng Static Audit Engine v1.3)
 */

import { yieldToMain, formatBytes } from '../utils.js';
import { ZipError, ZipErrorCategory } from '../zip/errors.js';
import { executeStaticAudit, FindingClassification, ClassificationMeta, SeverityMeta } from '../audit/staticAudit.js';
import { analyzeDependencies } from './dependencyAnalyzer.js';
import { analyzeProjectStructure } from './structureAnalyzer.js';
import { analyzeArchitecture } from './architectureAnalyzer.js';
import { analyzeCodeQuality } from './qualityAnalyzer.js';

export async function executeProjectIntelligence(selectedEntries, readTextInfo, onProgress, options = {}) {
  const { signal } = options;
  const fileRecordsByPath = new Map();
  const readErrors = [];

  // Bước 1: Đọc dữ liệu văn bản 1 lần duy nhất cho toàn bộ pipeline v2.0
  for (let i = 0; i < selectedEntries.length; i++) {
    if (signal && signal.aborted) {
      throw new ZipError(ZipErrorCategory.ABORTED, 'INTEL_ABORTED', 'Đã hủy quá trình phân tích kiến trúc.');
    }
    const entry = selectedEntries[i];
    const pct = Math.round(((i + 1) / Math.max(1, selectedEntries.length)) * 55);
    if (onProgress) onProgress({ phase: 'reading', pct, text: `Đang đọc tệp (${i + 1}/${selectedEntries.length}): ${entry.path}` });
    if (i % 5 === 0) await yieldToMain();

    try {
      const info = await readTextInfo(entry, { signal });
      fileRecordsByPath.set(entry.path, info);
    } catch (err) {
      if (err && err.category === ZipErrorCategory.ABORTED) throw err;
      readErrors.push({
        entryId: entry.id,
        path: entry.path,
        category: err.category || 'DATA_ERROR',
        message: err.message || String(err)
      });
      if (err && err.code === 'MAX_TOTAL_UNCOMPRESSED_EXCEEDED') break;
    }
  }

  // Bước 2: Phân tích Dependency, Structure, Architecture, Quality
  if (onProgress) onProgress({ phase: 'analyzing', pct: 70, text: 'Đang xây dựng đồ thị phụ thuộc và cấu trúc dự án...' });
  await yieldToMain();

  const dependencies = analyzeDependencies(selectedEntries, fileRecordsByPath);
  const structure = analyzeProjectStructure(selectedEntries, fileRecordsByPath, dependencies);
  const architecture = analyzeArchitecture(selectedEntries, fileRecordsByPath, dependencies);
  const quality = analyzeCodeQuality(selectedEntries, fileRecordsByPath);

  // Bước 3: Chạy Security Overview bằng Static Audit Engine v1.3 trên dữ liệu đã đọc
  if (onProgress) onProgress({ phase: 'security', pct: 85, text: 'Đang tổng hợp tổng quan bảo mật (Static Audit v1.3)...' });
  await yieldToMain();

  const readableEntries = selectedEntries.filter(e => fileRecordsByPath.has(e.path));
  const security = await executeStaticAudit(
    readableEntries,
    async (entry) => fileRecordsByPath.get(entry.path),
    null,
    { signal }
  );

  if (onProgress) onProgress({ phase: 'done', pct: 100, text: 'Hoàn tất phân tích kiến trúc dự án.' });

  return {
    version: '2.0.0',
    readOnlyMode: true,
    analyzedEntryCount: selectedEntries.length,
    readErrors,
    structure,
    dependencies,
    architecture,
    quality,
    security,
    methodologyNotice:
      'Báo cáo này được tạo ở chế độ chỉ đọc (read-only) bằng phân tích tĩnh xác định. Mọi mục gắn nhãn [Suy đoán] đều là dấu hiệu gợi ý cần kiểm chứng thủ công và không thay thế đánh giá kiến trúc hoặc kiểm thử vận hành thực tế.'
  };
}

export function formatProjectIntelligenceMarkdown(report, archiveName = 'project.zip') {
  const lines = [];
  lines.push(`# Project Intelligence Report — ${archiveName}`);
  lines.push('');
  lines.push(`> ${report.methodologyNotice}`);
  lines.push('');

  // 1. Project Structure
  const st = report.structure;
  lines.push('## 1. Phân tích cấu trúc dự án (Project Structure)');
  lines.push(`- Tổng số tệp phân tích: **${st.totalFiles}** (${formatBytes(st.totalBytes)}, độ sâu thư mục tối đa: ${st.maxDepth})`);
  lines.push(`- Phân loại tệp: Mã nguồn (**${st.roleCounts.code}**), Kiểm thử (**${st.roleCounts.test}**), Kiểu dáng (**${st.roleCounts.style}**), Markup (**${st.roleCounts.markup}**), Cấu hình (**${st.roleCounts.config}**), Tài liệu (**${st.roleCounts.docs}**), Tài nguyên (**${st.roleCounts.asset}**), Khác (**${st.roleCounts.other}**)`);
  lines.push('');

  if (st.topLevelDirectories.length > 0) {
    lines.push('### Cấu trúc thư mục cấp 1');
    lines.push('| Thư mục | Số tệp | Dung lượng |');
    lines.push('| --- | ---: | ---: |');
    for (const d of st.topLevelDirectories.slice(0, 15)) {
      lines.push(`| \`${d.name}\` | ${d.fileCount} | ${formatBytes(d.totalBytes)} |`);
    }
    lines.push('');
  }

  lines.push(`### Tệp trùng lặp nội dung [Xác minh] (${st.duplicateGroups.length} nhóm)`);
  if (st.duplicateGroups.length === 0) {
    lines.push('- Không phát hiện nhóm tệp trùng lặp nội dung chính xác nào.');
  } else {
    for (const g of st.duplicateGroups) {
      lines.push(`- ${g.paths.map(p => `\`${p}\``).join(', ')} — *${g.evidence}*`);
    }
  }
  lines.push('');

  lines.push(`### Tệp có vẻ chưa được tham chiếu tĩnh [Suy đoán] (${st.potentiallyUnusedFiles.length} tệp)`);
  lines.push(`> ${st.unusedCaveat}`);
  if (st.potentiallyUnusedFiles.length === 0) {
    lines.push('- Không ghi nhận tệp mã nguồn/CSS nào đứng độc lập ngoài các điểm vào chuẩn.');
  } else {
    for (const u of st.potentiallyUnusedFiles.slice(0, 25)) {
      lines.push(`- \`${u.path}\` (${u.role}, ${formatBytes(u.size)}): ${u.reason}`);
    }
  }
  lines.push('');

  // 2. Dependency Analysis
  const dep = report.dependencies;
  lines.push('## 2. Phân tích phụ thuộc (Dependency Analysis)');
  lines.push(`> ${dep.analysisCaveat}`);
  lines.push(`- Liên kết tĩnh đã xác minh (**verified_static**): **${dep.verifiedEdges.length}**`);
  lines.push(`- Liên kết động / chưa phân giải (**inferred_dynamic — Suy đoán**): **${dep.inferredEdges.length}**`);
  lines.push(`- Phụ thuộc gói/URL bên ngoài: **${dep.externalDependencies.length}**`);
  lines.push(`- Phụ thuộc vòng (Circular dependencies): **${dep.circularDependencies.length}**`);
  lines.push('');

  if (dep.circularDependencies.length > 0) {
    lines.push('### Phụ thuộc vòng đã phát hiện [Xác minh]');
    for (const cyc of dep.circularDependencies) {
      lines.push(`- \`${cyc.join(' -> ')}\``);
    }
    lines.push('');
  }

  if (dep.inferredEdges.length > 0) {
    lines.push('### Phụ thuộc động / Suy đoán [Suy đoán]');
    for (const e of dep.inferredEdges.slice(0, 20)) {
      lines.push(`- \`${e.from}:${e.line}\` -> \`${e.to}\` (${e.kind})${e.note ? ` — ${e.note}` : ''}`);
    }
    lines.push('');
  }

  // 3. Architecture Overview
  const arch = report.architecture;
  lines.push('## 3. Tổng quan kiến trúc (Architecture Overview)');
  lines.push('### Sơ đồ quan hệ module (Mermaid)');
  lines.push('```mermaid');
  lines.push(arch.mermaidDiagram);
  lines.push('```');
  if (arch.mermaidTruncated) {
    lines.push(`*(Đang hiển thị ${arch.mermaidEdgeCount} liên kết tĩnh đầu tiên để đảm bảo dễ đọc.)*`);
  }
  lines.push('');

  lines.push(`### Thành phần cốt lõi (${arch.coreModules.length})`);
  if (arch.coreModules.length === 0) {
    lines.push('- Chưa đủ liên kết tĩnh nội bộ để phân nhóm thành phần cốt lõi.');
  } else {
    for (const c of arch.coreModules.slice(0, 10)) {
      lines.push(`- \`${c.path}\` — **${c.archRole}** (${c.evidence})`);
    }
  }
  lines.push('');

  lines.push(`### Điểm tập trung logic (Top tệp nhiều dòng mã nhất trên tổng ${arch.totalCodeLines} dòng)`);
  for (const h of arch.logicHotspots.slice(0, 8)) {
    lines.push(`- \`${h.path}\`: **${h.lines} dòng** (${h.sharePct}% tổng dòng mã)`);
  }
  lines.push('');

  lines.push(`### Module có dấu hiệu phụ thuộc quá mức [Suy đoán] (${arch.overCoupledModules.length})`);
  if (arch.overCoupledModules.length === 0) {
    lines.push('- Không phát hiện module nào vượt ngưỡng phụ thuộc cao.');
  } else {
    for (const m of arch.overCoupledModules) {
      lines.push(`- \`${m.path}\`: ${m.reason} *Gợi ý:* ${m.suggestion}`);
    }
  }
  lines.push('');

  // 4. Code Quality
  const q = report.quality;
  lines.push('## 4. Chất lượng mã nguồn (Code Quality)');
  lines.push(`- Hàm dài (>= ${q.thresholds.longFunctionLineThreshold} dòng) [Xác minh]: **${q.longFunctions.length}**`);
  lines.push(`- Khối logic trùng lặp (>= ${q.thresholds.duplicateWindowLines} dòng chuẩn hóa) [Xác minh]: **${q.duplicateBlocks.length}**`);
  lines.push(`- Hàm cục bộ có dấu hiệu không dùng [Suy đoán]: **${q.unusedSymbolCandidates.length}**`);
  lines.push(`- Tệp lồng khối sâu (>= ${q.thresholds.deepNestingThreshold} tầng) [Xác minh]: **${q.deepNestingHotspots.length}**`);
  lines.push('');

  if (q.longFunctions.length > 0) {
    lines.push('### Hàm dài nổi bật');
    for (const f of q.longFunctions.slice(0, 12)) {
      lines.push(`- \`${f.name}\` — ${f.evidence}`);
    }
    lines.push('');
  }
  if (q.duplicateBlocks.length > 0) {
    lines.push('### Khối logic trùng lặp');
    for (const d of q.duplicateBlocks.slice(0, 10)) {
      lines.push(`- Vị trí: ${d.evidence} — Đoạn mẫu: \`${d.preview.replace(/`/g, "'")}\``);
    }
    lines.push('');
  }
  if (q.unusedSymbolCandidates.length > 0) {
    lines.push('### Hàm cục bộ có dấu hiệu chưa sử dụng [Suy đoán]');
    for (const u of q.unusedSymbolCandidates.slice(0, 12)) {
      lines.push(`- \`${u.path}:${u.line}\` — \`${u.name}\`: ${u.reason}`);
    }
    lines.push('');
  }

  // 5. Security Overview
  const sec = report.security;
  lines.push('## 5. Tổng quan bảo mật (Security Overview — Static Audit v1.3)');
  lines.push(`> ${sec.securityNotice}`);
  lines.push(`- Mức độ nghiêm trọng: Cao (**${sec.severityCounts.high}**), Trung bình (**${sec.severityCounts.medium}**), Thấp (**${sec.severityCounts.low}**), Thông tin (**${sec.severityCounts.info}**)`);
  lines.push(`- Phân loại: ${Object.values(FindingClassification).map(k => `${ClassificationMeta[k].shortLabel} (**${sec.classificationCounts[k]}**)`).join(' • ')}`);
  lines.push('');

  const topSec = sec.findings.filter(f => f.classification === FindingClassification.CONFIRMED_ISSUE || f.classification === FindingClassification.POTENTIAL_ISSUE).slice(0, 15);
  if (topSec.length > 0) {
    lines.push('### Cảnh báo ưu tiên cần xác minh');
    for (const f of topSec) {
      const sev = SeverityMeta[f.severity]?.label || f.severity;
      lines.push(`- **[${f.classificationLabel} | ${sev}]** \`${f.path}:${f.line}:${f.column}\` (${f.ruleLabel}) — \`${f.snippet.replace(/`/g, "'")}\``);
    }
  }

  return lines.join('\n');
}
