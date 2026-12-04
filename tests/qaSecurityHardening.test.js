import test from 'node:test';
import assert from 'node:assert/strict';

import { analyzeArchitecture } from '../src/intelligence/architectureAnalyzer.js';
import { executeStaticAudit, FindingClassification } from '../src/audit/staticAudit.js';
import { parseZipArchive } from '../src/zip/parser.js';
import { buildZip } from './helpers/zipBuilder.js';

test('QA Red-Team #1: Tên tệp độc hại không thể chèn dòng mới hoặc directive vào sơ đồ Mermaid', () => {
  const evilFrom = 'a"] --> Evil["pwn.js';
  const evilTo = 'b\nclick M1 "javascript:alert(1)".js';
  const arch = analyzeArchitecture(
    [
      { id: '1', path: evilFrom, name: 'pwn.js', ext: 'js', uncompressedSize: 16 },
      { id: '2', path: evilTo, name: 'b.js', ext: 'js', uncompressedSize: 16 }
    ],
    new Map([
      [evilFrom, { isBinary: false, text: 'export const x = 1;' }],
      [evilTo, { isBinary: false, text: 'export const y = 2;' }]
    ]),
    {
      inDegree: new Map(),
      outDegree: new Map(),
      verifiedEdges: [{ from: evilFrom, to: evilTo }]
    }
  );

  const diagramLines = arch.mermaidDiagram.split('\n');
  assert.equal(diagramLines.length, 2, 'Không được cho phép chèn dòng mới vào sơ đồ Mermaid');
  assert.ok(!arch.mermaidDiagram.includes('\nclick '), 'Không được xuất hiện directive click độc hại trên dòng riêng');
});

test('QA Red-Team #2: Tệp tài liệu (.md/.txt) chứa từ khóa innerHTML/eval bị hạ xuống false_positive_candidate', async () => {
  const entry = { id: 'doc1', path: 'CHANGELOG.md', name: 'CHANGELOG.md', ext: 'md', uncompressedSize: 120 };
  const text = '- Không đánh đồng `innerHTML` và `eval()` với lỗ hổng xác nhận.\n';
  const res = await executeStaticAudit([entry], async () => ({ isBinary: false, text }));

  assert.ok(res.findings.length >= 2);
  for (const f of res.findings) {
    assert.equal(f.classification, FindingClassification.FALSE_POSITIVE_CANDIDATE);
    assert.equal(f.severity, 'low');
  }
});

test('QA Red-Team #3: Gói ZIP rỗng hợp lệ (0 entry, 22-byte EOCD) được xử lý an toàn không crash', () => {
  const emptyZip = new Uint8Array(22);
  new DataView(emptyZip.buffer).setUint32(0, 0x06054b50, true);
  const parsed = parseZipArchive(emptyZip.buffer, 'empty.zip');
  assert.equal(parsed.entries.length, 0);
});

test('QA Red-Team #4: Đường dẫn Zip Slip (../ và đường dẫn tuyệt đối) bị chặn khỏi danh sách entry hợp lệ', () => {
  const zipBytes = buildZip([
    { name: '../../etc/passwd', content: 'root:x:0:0', method: 0 },
    { name: '/etc/shadow', content: 'secret', method: 0 },
    { name: 'src/safe.js', content: 'export const ok = 1;', method: 0 }
  ]);
  const ab = zipBytes.buffer.slice(zipBytes.byteOffset, zipBytes.byteOffset + zipBytes.byteLength);
  const parsed = parseZipArchive(ab, 'slip.zip');

  assert.equal(parsed.entries.length, 1);
  assert.equal(parsed.entries[0].path, 'src/safe.js');
  assert.equal(parsed.blockedEntries.length, 2);
});
