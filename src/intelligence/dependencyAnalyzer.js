/**
 * Dependency Analyzer (v2.0):
 * - Phân tích static import/export/require và thẻ <script src>/<link href>.
 * - Phân biệt rõ dependency thực tế đã phân giải tĩnh (verified_static) với dependency suy đoán/động (inferred_dynamic).
 * - Xây dựng đồ thị phụ thuộc, bậc vào/ra (inDegree/outDegree) và phát hiện phụ thuộc vòng (circular dependencies).
 * - Không bao giờ kết luận dependency không tồn tại chỉ vì không tìm thấy import tĩnh.
 */

import { buildCharContextMap, buildLineIndex, offsetToLineColumn, LexContext } from '../audit/lexicalScanner.js';

const RESOLVE_EXTS = ['', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.css', '.json', '/index.js', '/index.ts', '/index.jsx', '/index.tsx'];

function normalizePosixPath(baseDir, relPath) {
  const combined = baseDir ? `${baseDir}/${relPath}` : relPath;
  const parts = combined.split('/');
  const out = [];
  for (const p of parts) {
    if (!p || p === '.') continue;
    if (p === '..') {
      if (out.length > 0) out.pop();
    } else {
      out.push(p);
    }
  }
  return out.join('/');
}

export function resolveModulePath(fromPath, specifier, allPathsSet) {
  if (!specifier || typeof specifier !== 'string') return null;
  const cleanSpec = specifier.split('?')[0].split('#')[0].trim();
  if (!cleanSpec) return null;

  // External package or URL
  if (/^(https?:|data:|node:|mailto:)/i.test(cleanSpec)) {
    return { kind: 'external', target: cleanSpec };
  }

  if (!cleanSpec.startsWith('.') && !cleanSpec.startsWith('/')) {
    return { kind: 'external', target: cleanSpec };
  }

  const fromDir = cleanSpec.startsWith('/')
    ? ''
    : fromPath.includes('/') ? fromPath.slice(0, fromPath.lastIndexOf('/')) : '';

  const baseTarget = normalizePosixPath(fromDir, cleanSpec);
  for (const suffix of RESOLVE_EXTS) {
    const candidate = baseTarget + suffix;
    if (allPathsSet.has(candidate)) {
      return { kind: 'internal', target: candidate };
    }
  }

  // Fallback: match archive prefix (e.g., zip root folder like project-v1/src/...)
  const firstSlash = fromPath.indexOf('/');
  if (firstSlash !== -1 && cleanSpec.startsWith('/')) {
    const rootPrefix = fromPath.slice(0, firstSlash);
    const prefixed = normalizePosixPath(rootPrefix, cleanSpec);
    for (const suffix of RESOLVE_EXTS) {
      const candidate = prefixed + suffix;
      if (allPathsSet.has(candidate)) {
        return { kind: 'internal', target: candidate };
      }
    }
  }

  return { kind: 'unresolved', target: cleanSpec };
}

function findCircularDependencies(adjacency) {
  const visited = new Set();
  const stack = [];
  const inStack = new Set();
  const cycleSigs = new Set();
  const cycles = [];

  function dfs(node) {
    visited.add(node);
    stack.push(node);
    inStack.add(node);

    const neighbors = adjacency.get(node) || [];
    for (const next of neighbors) {
      if (!visited.has(next)) {
        dfs(next);
      } else if (inStack.has(next)) {
        const idx = stack.indexOf(next);
        const cyclePath = stack.slice(idx).concat(next);
        // Canonicalize cycle signature to avoid duplicates
        const core = cyclePath.slice(0, -1);
        const minNode = core.slice().sort()[0];
        const minIdx = core.indexOf(minNode);
        const rotated = core.slice(minIdx).concat(core.slice(0, minIdx));
        const sig = rotated.join(' -> ');
        if (!cycleSigs.has(sig)) {
          cycleSigs.add(sig);
          cycles.push(rotated.concat(rotated[0]));
        }
      }
    }

    stack.pop();
    inStack.delete(node);
  }

  for (const node of Array.from(adjacency.keys()).sort()) {
    if (!visited.has(node)) dfs(node);
  }

  return cycles;
}

export function analyzeDependencies(entries, fileRecordsByPath) {
  const allPathsSet = new Set(entries.map(e => e.path));
  const verifiedEdges = [];
  const inferredEdges = [];
  const externalDeps = new Map();
  const adjacency = new Map();
  const inDegree = new Map();
  const outDegree = new Map();
  const dynamicMentionedPaths = new Set();

  for (const e of entries) {
    inDegree.set(e.path, 0);
    outDegree.set(e.path, 0);
  }

  const staticImportRe = /\b(?:import|export)\s+(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]|\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
  const dynamicImportRe = /\bimport\s*\(\s*([^)]+)\)/g;
  const htmlAssetRe = /<(?:script\b[^>]*\bsrc|link\b[^>]*\bhref)\s*=\s*['"]([^'"]+)['"]/gi;

  function addInternalEdge(from, to, kind, line, rawSpecifier, confidence) {
    if (from === to) return;
    const edge = { from, to, kind, line, specifier: rawSpecifier, confidence };
    if (confidence === 'verified_static') {
      verifiedEdges.push(edge);
      if (!adjacency.has(from)) adjacency.set(from, new Set());
      if (!adjacency.get(from).has(to)) {
        adjacency.get(from).add(to);
        outDegree.set(from, (outDegree.get(from) || 0) + 1);
        inDegree.set(to, (inDegree.get(to) || 0) + 1);
      }
    } else {
      inferredEdges.push(edge);
      dynamicMentionedPaths.add(to);
    }
  }

  for (const entry of entries) {
    const rec = fileRecordsByPath.get(entry.path);
    if (!rec || rec.isBinary || typeof rec.text !== 'string') continue;

    const text = rec.text;
    const ext = (entry.ext || '').toLowerCase();
    const lineStarts = buildLineIndex(text);

    // 1. HTML script/link references
    if (ext === 'html' || ext === 'htm') {
      htmlAssetRe.lastIndex = 0;
      let m;
      while ((m = htmlAssetRe.exec(text)) !== null) {
        const spec = m[1];
        const pos = offsetToLineColumn(lineStarts, m.index);
        const resolved = resolveModulePath(entry.path, spec, allPathsSet);
        if (resolved && resolved.kind === 'internal') {
          addInternalEdge(entry.path, resolved.target, 'html-reference', pos.line, spec, 'verified_static');
        } else if (resolved && resolved.kind === 'external') {
          externalDeps.set(resolved.target, (externalDeps.get(resolved.target) || 0) + 1);
        }
      }
      continue;
    }

    // 2. JS/TS/ESM/CommonJS imports
    if (!['js', 'mjs', 'cjs', 'ts', 'tsx', 'jsx', 'vue', 'svelte'].includes(ext)) continue;

    const ctxMap = buildCharContextMap(text, ext);

    staticImportRe.lastIndex = 0;
    let m;
    while ((m = staticImportRe.exec(text)) !== null) {
      if (ctxMap[m.index] !== LexContext.CODE) continue;
      const spec = m[1] || m[2];
      const pos = offsetToLineColumn(lineStarts, m.index);
      const resolved = resolveModulePath(entry.path, spec, allPathsSet);
      if (!resolved) continue;
      if (resolved.kind === 'internal') {
        addInternalEdge(entry.path, resolved.target, m[2] ? 'require' : 'static-import', pos.line, spec, 'verified_static');
      } else if (resolved.kind === 'external') {
        externalDeps.set(resolved.target, (externalDeps.get(resolved.target) || 0) + 1);
      } else {
        inferredEdges.push({
          from: entry.path,
          to: spec,
          kind: 'unresolved-static-import',
          line: pos.line,
          specifier: spec,
          confidence: 'inferred_dynamic',
          note: 'Không phân giải được sang tệp cụ thể trong gói ZIP (có thể dùng alias, bundler hoặc tệp ngoài).'
        });
      }
    }

    // Dynamic import(...)
    dynamicImportRe.lastIndex = 0;
    while ((m = dynamicImportRe.exec(text)) !== null) {
      if (ctxMap[m.index] !== LexContext.CODE) continue;
      const arg = m[1].trim();
      const pos = offsetToLineColumn(lineStarts, m.index);
      const literalMatch = arg.match(/^['"]([^'"]+)['"]$/);
      if (literalMatch) {
        const spec = literalMatch[1];
        const resolved = resolveModulePath(entry.path, spec, allPathsSet);
        if (resolved && resolved.kind === 'internal') {
          addInternalEdge(entry.path, resolved.target, 'dynamic-import', pos.line, spec, 'inferred_dynamic');
        } else {
          inferredEdges.push({
            from: entry.path,
            to: spec,
            kind: 'dynamic-import',
            line: pos.line,
            specifier: spec,
            confidence: 'inferred_dynamic',
            note: 'Import động dạng chuỗi (chỉ tải khi chạy).'
          });
        }
      } else {
        inferredEdges.push({
          from: entry.path,
          to: arg.slice(0, 80),
          kind: 'dynamic-import-expression',
          line: pos.line,
          specifier: arg.slice(0, 80),
          confidence: 'inferred_dynamic',
          note: 'Import động dùng biểu thức/biến — không thể xác định trước toàn bộ module đích bằng phân tích tĩnh.'
        });
      }
    }
  }

  const adjArrays = new Map();
  for (const [k, set] of adjacency.entries()) {
    adjArrays.set(k, Array.from(set).sort());
  }

  const circularDependencies = findCircularDependencies(adjArrays);

  return {
    verifiedEdges,
    inferredEdges,
    externalDependencies: Array.from(externalDeps.entries())
      .map(([name, count]) => ({ name, count }))
      .sort((a, b) => b.count - a.count),
    adjacency: adjArrays,
    inDegree,
    outDegree,
    circularDependencies,
    dynamicMentionedPaths,
    analysisCaveat:
      'Đồ thị phụ thuộc phân tách rõ liên kết tĩnh đã xác minh (verified_static) và liên kết động/suy đoán (inferred_dynamic). Không tìm thấy lệnh import tĩnh không đồng nghĩa giữa hai module không có phụ thuộc lúc chạy (event bus, global, DI, plugin động).'
  };
}
