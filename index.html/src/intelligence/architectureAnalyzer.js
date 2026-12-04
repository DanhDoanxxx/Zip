/**
 * Architecture Overview Analyzer (v2.0):
 * - Tạo sơ đồ quan hệ module dạng Mermaid (flowchart LR).
 * - Xác định thành phần cốt lõi (entry points, shared core hubs, orchestrators).
 * - Nhận diện điểm tập trung logic (logic concentration hotspots).
 * - Phát hiện module có dấu hiệu phụ thuộc quá mức (over-coupled modules).
 */

import { isLikelyEntryPoint, classifyFileRole } from './structureAnalyzer.js';

function sanitizeMermaidId(index) {
  return `M${index}`;
}

function escapeMermaidLabel(str) {
  return String(str)
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/["`\[\]<>]/g, '_')
    .trim();
}

export function analyzeArchitecture(entries, fileRecordsByPath, dependencyResult, options = {}) {
  const {
    maxMermaidEdges = 40,
    overCoupledOutThreshold = 5,
    overCoupledTotalThreshold = 7
  } = options;

  const inDegree = dependencyResult.inDegree;
  const outDegree = dependencyResult.outDegree;
  const verifiedEdges = dependencyResult.verifiedEdges;

  // 1. Entry points & Core components
  const entryPoints = [];
  const coreModules = [];
  const overCoupledModules = [];
  const logicHotspots = [];

  let totalCodeLines = 0;
  const lineCountsByPath = new Map();

  for (const entry of entries) {
    const rec = fileRecordsByPath.get(entry.path);
    const lines = rec && !rec.isBinary && typeof rec.text === 'string'
      ? rec.text.split(/\r\n|\r|\n/).length
      : 0;
    lineCountsByPath.set(entry.path, lines);
    if (classifyFileRole(entry) === 'code') {
      totalCodeLines += lines;
    }
  }

  for (const entry of entries) {
    const role = classifyFileRole(entry);
    if (role !== 'code' && role !== 'markup') continue;

    const inDeg = inDegree.get(entry.path) || 0;
    const outDeg = outDegree.get(entry.path) || 0;
    const totalDeg = inDeg + outDeg;
    const lines = lineCountsByPath.get(entry.path) || 0;

    if (isLikelyEntryPoint(entry) || (inDeg === 0 && outDeg >= 2)) {
      entryPoints.push({
        path: entry.path,
        inDegree: inDeg,
        outDegree: outDeg,
        confidence: isLikelyEntryPoint(entry) ? 'verified' : 'inferred',
        reason: isLikelyEntryPoint(entry)
          ? 'Khớp quy ước điểm vào chuẩn (index/main/app).'
          : 'Không có module nào import vào nhưng gọi tới nhiều module khác (suy đoán điểm vào).'
      });
    }

    if (inDeg >= 2 || (outDeg >= 3 && role === 'code')) {
      const archRole = inDeg >= outDeg ? 'Shared Foundation / Core Utility' : 'Orchestrator / Coordinator';
      coreModules.push({
        path: entry.path,
        archRole,
        inDegree: inDeg,
        outDegree: outDeg,
        lines,
        confidence: 'verified',
        evidence: `inDegree=${inDeg}, outDegree=${outDeg}, ${lines} dòng`
      });
    }

    if (outDeg >= overCoupledOutThreshold || totalDeg >= overCoupledTotalThreshold) {
      overCoupledModules.push({
        path: entry.path,
        inDegree: inDeg,
        outDegree: outDeg,
        totalDegree: totalDeg,
        confidence: 'inferred',
        reason: `Phụ thuộc trực tiếp vào ${outDeg} module và được ${inDeg} module khác gọi (tổng bậc ${totalDeg}).`,
        suggestion: 'Cân nhắc tách trách nhiệm (Single Responsibility) hoặc gom nhóm giao diện trung gian.'
      });
    }

    if (role === 'code' && lines > 0) {
      const sharePct = totalCodeLines > 0 ? Number(((lines / totalCodeLines) * 100).toFixed(1)) : 0;
      logicHotspots.push({
        path: entry.path,
        lines,
        sharePct,
        inDegree: inDeg,
        outDegree: outDeg
      });
    }
  }

  coreModules.sort((a, b) => (b.inDegree * 2 + b.outDegree) - (a.inDegree * 2 + a.outDegree));
  overCoupledModules.sort((a, b) => b.totalDegree - a.totalDegree);
  logicHotspots.sort((a, b) => b.lines - a.lines);

  // 2. Mermaid Flowchart Diagram (verified static edges)
  const uniqueEdges = [];
  const seen = new Set();
  for (const e of verifiedEdges) {
    const key = `${e.from}=>${e.to}`;
    if (!seen.has(key)) {
      seen.add(key);
      uniqueEdges.push(e);
    }
  }

  const nodeIds = new Map();
  let nextId = 1;
  const getId = (p) => {
    if (!nodeIds.has(p)) nodeIds.set(p, sanitizeMermaidId(nextId++));
    return nodeIds.get(p);
  };

  const shownEdges = uniqueEdges.slice(0, maxMermaidEdges);
  const mermaidLines = ['flowchart LR'];
  for (const e of shownEdges) {
    const a = getId(e.from);
    const b = getId(e.to);
    mermaidLines.push(`  ${a}["${escapeMermaidLabel(e.from)}"] --> ${b}["${escapeMermaidLabel(e.to)}"]`);
  }
  if (shownEdges.length === 0) {
    mermaidLines.push('  Empty["Không có liên kết import tĩnh nội bộ nào được phát hiện"]');
  }

  return {
    entryPoints: entryPoints.slice(0, 20),
    coreModules: coreModules.slice(0, 15),
    overCoupledModules: overCoupledModules.slice(0, 15),
    logicHotspots: logicHotspots.slice(0, 10),
    totalCodeLines,
    mermaidDiagram: mermaidLines.join('\n'),
    mermaidEdgeCount: shownEdges.length,
    mermaidTruncated: uniqueEdges.length > maxMermaidEdges
  };
}
