import test from 'node:test';
import assert from 'node:assert/strict';

import {
  executeProjectIntelligence,
  formatProjectIntelligenceMarkdown
} from '../src/intelligence/projectIntelligence.js';

function makeEntry(path, text) {
  const name = path.split('/').pop();
  const ext = name.includes('.') ? name.split('.').pop().toLowerCase() : '';
  return {
    id: `id:${path}`,
    path,
    name,
    ext,
    uncompressedSize: Buffer.byteLength(text, 'utf8'),
    isJunk: false
  };
}

function makeReader(map) {
  return async (entry) => ({ isBinary: false, text: map[entry.path] });
}

test('v2.0 Structure & Dependencies: phân loại tệp, phát hiện trùng lặp, phụ thuộc tĩnh vs động và phụ thuộc vòng', async () => {
  const files = {
    'index.html': `<!doctype html><html><head><link rel="stylesheet" href="./styles.css"></head><body><script type="module" src="./src/main.js"></script></body></html>`,
    'styles.css': `body { margin: 0; }`,
    'src/main.js': `import { a } from './a.js';\nimport('./lazy.js');\nconsole.log(a());`,
    'src/a.js': `import { b } from './b.js';\nexport function a() { return b(); }`,
    'src/b.js': `import { a } from './a.js';\nexport function b() { return a ? 1 : 0; }`,
    'src/lazy.js': `export const lazyVal = 42;`,
    'src/orphan.js': `export const maybeUnused = true;`,
    'src/dup1.js': `export const SAME_CONTENT = 'identical-payload-12345';`,
    'src/dup2.js': `export const SAME_CONTENT = 'identical-payload-12345';`,
    'src/sameLenDiff.js': `export const DIFF_CONTENT = 'different-payload-99999';`,
    'tests/main.test.js': `import assert from 'node:assert'; assert.ok(true);`,
    'README.md': `# Demo Project`
  };

  const entries = Object.entries(files).map(([p, t]) => makeEntry(p, t));
  const report = await executeProjectIntelligence(entries, makeReader(files));

  assert.equal(report.readOnlyMode, true);
  assert.equal(report.structure.roleCounts.markup, 1);
  assert.equal(report.structure.roleCounts.style, 1);
  assert.equal(report.structure.roleCounts.test, 1);
  assert.equal(report.structure.roleCounts.docs, 1);

  // Phát hiện đúng nhóm tệp trùng lặp nội dung
  assert.equal(report.structure.duplicateGroups.length, 1);
  assert.deepEqual(report.structure.duplicateGroups[0].paths, ['src/dup1.js', 'src/dup2.js']);

  // Phân biệt dependency tĩnh vs động
  assert.ok(report.dependencies.verifiedEdges.some(e => e.from === 'src/main.js' && e.to === 'src/a.js' && e.confidence === 'verified_static'));
  assert.ok(report.dependencies.inferredEdges.some(e => e.from === 'src/main.js' && e.to === 'src/lazy.js' && e.confidence === 'inferred_dynamic'));

  // Phát hiện phụ thuộc vòng a.js <-> b.js
  assert.equal(report.dependencies.circularDependencies.length, 1);
  assert.deepEqual(report.dependencies.circularDependencies[0], ['src/a.js', 'src/b.js', 'src/a.js']);

  // src/lazy.js được nạp động -> KHÔNG bị gắn nhầm là unused; src/orphan.js bị gắn là inferred (suy đoán)
  const unusedPaths = report.structure.potentiallyUnusedFiles.map(u => u.path);
  assert.ok(!unusedPaths.includes('src/lazy.js'), 'Tệp có dynamic import không nên bị gắn là chưa dùng');
  assert.ok(unusedPaths.includes('src/orphan.js'));
  for (const u of report.structure.potentiallyUnusedFiles) {
    assert.equal(u.confidence, 'inferred');
    assert.ok(u.caveat.includes('Suy đoán'));
  }

  // Cảnh báo bắt buộc về giới hạn phân tích dependency
  assert.ok(report.dependencies.analysisCaveat.includes('Không tìm thấy lệnh import tĩnh không đồng nghĩa'));
});

test('v2.0 Architecture & Code Quality: sơ đồ Mermaid, hàm dài, khối trùng lặp, hàm cục bộ chưa dùng và lồng sâu', async () => {
  const longBody = Array.from({ length: 65 }, (_, i) => `  const step${i} = ${i} * 2;`).join('\n');
  const dupBlock = [
    `  const normalizedInput = String(rawValue || '').trim().toLowerCase();`,
    `  if (normalizedInput.length === 0) return { ok: false, reason: 'empty' };`,
    `  const tokens = normalizedInput.split(/\\s+/).filter(Boolean);`,
    `  const score = tokens.reduce((acc, item) => acc + item.length, 0);`,
    `  const summary = tokens.join('-') + ':' + score;`,
    `  return { ok: true, score, summary };`
  ].join('\n');

  const files = {
    'src/hub.js': `export function helper() { return 1; }\n`,
    'src/serviceA.js': `import { helper } from './hub.js';\nexport function processA(rawValue) {\n${dupBlock}\n}\nfunction neverCalledLocal() { return helper(); }\n`,
    'src/serviceB.js': `import { helper } from './hub.js';\nexport function processB(rawValue) {\n${dupBlock}\n}\n`,
    'src/heavy.js': [
      `import { helper } from './hub.js';`,
      `export function giantHandler(x) {`,
      longBody,
      `  if (x) { if (x > 1) { if (x > 2) { if (x > 3) { if (x > 4) { return helper(); } } } } }`,
      `  return 0;`,
      `}`
    ].join('\n')
  };

  const entries = Object.entries(files).map(([p, t]) => makeEntry(p, t));
  const report = await executeProjectIntelligence(entries, makeReader(files));

  // Mermaid diagram & core hub
  assert.ok(report.architecture.mermaidDiagram.startsWith('flowchart LR'));
  assert.ok(report.architecture.mermaidDiagram.includes('src/hub.js'));
  assert.ok(report.architecture.coreModules.some(m => m.path === 'src/hub.js' && m.inDegree === 3));

  // Long function
  assert.ok(report.quality.longFunctions.some(f => f.name === 'giantHandler' && f.lineCount >= 60));

  // Deep nesting
  assert.ok(report.quality.deepNestingHotspots.some(h => h.path === 'src/heavy.js' && h.maxDepth >= 5));

  // Duplicate logic block across serviceA.js and serviceB.js
  assert.ok(report.quality.duplicateBlocks.length >= 1, 'Phải phát hiện khối logic trùng lặp >= 6 dòng');
  assert.ok(report.quality.duplicateBlocks[0].evidence.includes('src/serviceA.js'));
  assert.ok(report.quality.duplicateBlocks[0].evidence.includes('src/serviceB.js'));

  // Unused local function candidate (tagged inferred)
  const unusedFn = report.quality.unusedSymbolCandidates.find(u => u.name === 'neverCalledLocal');
  assert.ok(unusedFn, 'Phải phát hiện hàm cục bộ có dấu hiệu chưa dùng');
  assert.equal(unusedFn.confidence, 'inferred');

  // Markdown report export completeness
  const md = formatProjectIntelligenceMarkdown(report, 'sample-arch.zip');
  assert.ok(md.includes('# Project Intelligence Report — sample-arch.zip'));
  assert.ok(md.includes('## 1. Phân tích cấu trúc dự án'));
  assert.ok(md.includes('## 2. Phân tích phụ thuộc'));
  assert.ok(md.includes('## 3. Tổng quan kiến trúc'));
  assert.ok(md.includes('```mermaid'));
  assert.ok(md.includes('## 4. Chất lượng mã nguồn'));
  assert.ok(md.includes('## 5. Tổng quan bảo mật'));
  assert.ok(md.includes('[Suy đoán]'));
});
