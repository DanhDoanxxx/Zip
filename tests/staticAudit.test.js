import test from 'node:test';
import assert from 'node:assert/strict';

import {
  executeStaticAudit,
  formatAuditReportMarkdown,
  FindingClassification,
  SECURITY_DISCLAIMER
} from '../src/audit/staticAudit.js';
import { AnalyzerRegistry, defaultLexicalAnalyzer } from '../src/audit/analyzerRegistry.js';

function makeEntry(path, ext = 'js') {
  return {
    id: `entry:${path}`,
    path,
    name: path.split('/').pop(),
    ext,
    uncompressedSize: 2048
  };
}

function makeReader(fileMap) {
  return async (entry) => {
    const text = fileMap[entry.path];
    if (text === undefined) throw new Error(`Missing test file: ${entry.path}`);
    return { isBinary: false, text };
  };
}

test('v1.3: phát hiện nhiều kết quả trên cùng một dòng với đúng line và column', async () => {
  const code = `const a = eval(x); el.innerHTML = y; fetch('/api/data');`;
  const entry = makeEntry('src/multi.js');
  const result = await executeStaticAudit([entry], makeReader({ 'src/multi.js': code }));

  assert.equal(result.findings.length, 3);
  const byRule = Object.fromEntries(result.findings.map(f => [f.ruleId, f]));

  assert.equal(byRule.eval.line, 1);
  assert.equal(byRule.eval.column, code.indexOf('eval(') + 1);

  assert.equal(byRule.xss.line, 1);
  assert.equal(byRule.xss.column, code.indexOf('innerHTML') + 1);

  assert.equal(byRule.network.line, 1);
  assert.equal(byRule.network.column, code.indexOf('fetch(') + 1);

  for (const f of result.findings) {
    assert.ok(f.reason && f.reason.length > 10, 'phải có giải thích reason');
    assert.ok(f.verification && f.verification.length > 10, 'phải có hướng xác minh thủ công');
  }
});

test('v1.3: innerHTML KHÔNG bao giờ bị gán confirmed_issue; phân biệt gán tĩnh và gán động', async () => {
  const code = [
    `box.innerHTML = '';`,
    `title.innerHTML = '<strong>Xin chào</strong>';`,
    `panel.innerHTML = userBio;`
  ].join('\n');

  const entry = makeEntry('src/dom.js');
  const result = await executeStaticAudit([entry], makeReader({ 'src/dom.js': code }));

  const xssFindings = result.findings.filter(f => f.ruleId === 'xss');
  assert.equal(xssFindings.length, 3);

  // Không có trường hợp innerHTML nào được gán confirmed_issue
  for (const f of xssFindings) {
    assert.notEqual(f.classification, FindingClassification.CONFIRMED_ISSUE);
  }

  assert.equal(xssFindings[0].line, 1);
  assert.equal(xssFindings[0].classification, FindingClassification.FALSE_POSITIVE_CANDIDATE);

  assert.equal(xssFindings[1].line, 2);
  assert.equal(xssFindings[1].classification, FindingClassification.FALSE_POSITIVE_CANDIDATE);

  assert.equal(xssFindings[2].line, 3);
  assert.equal(xssFindings[2].classification, FindingClassification.POTENTIAL_ISSUE);
});

test('v1.3: eval/new Function phân biệt mã thực thi (confirmed_issue) vs comment/chuỗi (false_positive_candidate)', async () => {
  const code = [
    `// Không dùng eval(userInput) ở đây`,
    `/* ví dụ nguy hiểm: new Function('return 1') */`,
    `const docText = "tránh dùng eval(x)";`,
    `const val = eval(expr);`,
    `const fn = new Function('a', 'return a + 1');`
  ].join('\n');

  const entry = makeEntry('src/eval-cases.js');
  const result = await executeStaticAudit([entry], makeReader({ 'src/eval-cases.js': code }));
  const evalFindings = result.findings.filter(f => f.ruleId === 'eval');

  assert.equal(evalFindings.length, 5);
  assert.equal(evalFindings[0].classification, FindingClassification.FALSE_POSITIVE_CANDIDATE);
  assert.equal(evalFindings[1].classification, FindingClassification.FALSE_POSITIVE_CANDIDATE);
  assert.equal(evalFindings[2].classification, FindingClassification.FALSE_POSITIVE_CANDIDATE);
  assert.equal(evalFindings[3].classification, FindingClassification.CONFIRMED_ISSUE);
  assert.equal(evalFindings[4].classification, FindingClassification.CONFIRMED_ISSUE);
});

test('v1.3: phân biệt ngữ cảnh template literal tĩnh vs biểu thức ${...}', async () => {
  const code = 'const msg = `tránh dùng eval(x) nhưng ${eval(y)}`;';
  const entry = makeEntry('src/template.js');
  const result = await executeStaticAudit([entry], makeReader({ 'src/template.js': code }));
  const evalFindings = result.findings.filter(f => f.ruleId === 'eval');

  assert.equal(evalFindings.length, 2);
  assert.equal(evalFindings[0].classification, FindingClassification.FALSE_POSITIVE_CANDIDATE);
  assert.equal(evalFindings[1].classification, FindingClassification.CONFIRMED_ISSUE);
});

test('v1.3: không bỏ qua dòng dài / mã minify (> 5000 ký tự) và cắt snippet gọn quanh cột phát hiện', async () => {
  const padding = 'var a=1;'.repeat(700); // 5600 chars
  const minified = `${padding}eval(payload);${padding}`;
  assert.ok(minified.length > 10000);

  const entry = makeEntry('dist/bundle.min.js');
  const result = await executeStaticAudit([entry], makeReader({ 'dist/bundle.min.js': minified }));

  assert.equal(result.minifiedFiles.length, 1);
  assert.equal(result.minifiedFiles[0], 'dist/bundle.min.js');

  const evalFinding = result.findings.find(f => f.ruleId === 'eval');
  assert.ok(evalFinding, 'phải phát hiện eval trong dòng minify > 10.000 ký tự');
  assert.equal(evalFinding.line, 1);
  assert.equal(evalFinding.column, padding.length + 1);
  assert.equal(evalFinding.inMinifiedLine, true);
  assert.ok(evalFinding.snippet.length <= 200, 'snippet phải được cắt gọn quanh vị trí match');
  assert.ok(evalFinding.snippet.includes('eval(payload)'));
});

test('v1.3: TODO/FIXME phân biệt comment (informational) vs chuỗi/code (false_positive_candidate)', async () => {
  const code = [
    `// TODO: bổ sung kiểm tra quyền`,
    `const label = "FIXME không phải ghi chú";`
  ].join('\n');

  const entry = makeEntry('src/notes.js');
  const result = await executeStaticAudit([entry], makeReader({ 'src/notes.js': code }));
  const todos = result.findings.filter(f => f.ruleId === 'todo');

  assert.equal(todos.length, 2);
  assert.equal(todos[0].classification, FindingClassification.INFORMATIONAL);
  assert.equal(todos[1].classification, FindingClassification.FALSE_POSITIVE_CANDIDATE);
});

test('v1.3: localStorage phân biệt ghi (potential_issue) vs đọc (informational)', async () => {
  const code = [
    `localStorage.setItem('token', jwt);`,
    `const theme = localStorage.getItem('theme');`
  ].join('\n');

  const entry = makeEntry('src/storage.js');
  const result = await executeStaticAudit([entry], makeReader({ 'src/storage.js': code }));
  const storageFindings = result.findings.filter(f => f.ruleId === 'storage');

  assert.equal(storageFindings.length, 2);
  assert.equal(storageFindings[0].classification, FindingClassification.POTENTIAL_ISSUE);
  assert.equal(storageFindings[1].classification, FindingClassification.INFORMATIONAL);
});

test('v1.3: AnalyzerRegistry ưu tiên plugin AST khi được đăng ký và fallback sang lexical cho đuôi khác', async () => {
  const registry = new AnalyzerRegistry();
  registry.register(defaultLexicalAnalyzer);

  const mockAstAnalyzer = {
    id: 'mock-ast-js',
    name: 'Mock AST Analyzer',
    kind: 'ast',
    supportsExtension: (ext) => ext === 'js',
    analyzeFile: ({ entry, text }) => ({
      analyzerId: 'mock-ast-js',
      analyzerKind: 'ast',
      lineCount: text.split('\n').length,
      isMinified: false,
      truncated: false,
      findings: [{
        entryId: entry.id,
        path: entry.path,
        ruleId: 'eval',
        ruleLabel: 'eval() / new Function()',
        classification: FindingClassification.CONFIRMED_ISSUE,
        classificationLabel: 'Vấn đề xác nhận',
        severity: 'high',
        line: 1,
        column: 1,
        endColumn: 5,
        tokenContext: 'CODE',
        inMinifiedLine: false,
        snippet: 'eval(z)',
        reason: 'Phát hiện từ mock AST plugin.',
        verification: 'Kiểm tra nguồn biến z.',
        analyzerId: 'mock-ast-js',
        analyzerKind: 'ast'
      }]
    })
  };
  registry.register(mockAstAnalyzer);

  assert.equal(registry.resolveForFile('js').id, 'mock-ast-js');
  assert.equal(registry.resolveForFile('html').id, defaultLexicalAnalyzer.id);

  const entries = [makeEntry('a.js', 'js'), makeEntry('b.html', 'html')];
  const result = await executeStaticAudit(
    entries,
    makeReader({ 'a.js': 'eval(z);', 'b.html': '<script>fetch("/x")</script>' }),
    null,
    { registry }
  );

  const usedKinds = new Set(result.analyzersUsed.map(a => a.kind));
  assert.ok(usedKinds.has('ast'));
  assert.ok(usedKinds.has('lexical'));
  assert.equal(result.findings[0].analyzerKind, 'ast');
});

test('v1.3: 0 phát hiện vẫn trả về cảnh báo không kết luận dự án an toàn & xuất báo cáo Markdown đầy đủ', async () => {
  const cleanCode = `export function add(a, b) {\n  return a + b;\n}\n`;
  const entry = makeEntry('src/math.js');
  const result = await executeStaticAudit([entry], makeReader({ 'src/math.js': cleanCode }));

  assert.equal(result.findings.length, 0);
  assert.equal(result.securityNotice, SECURITY_DISCLAIMER);
  assert.ok(result.securityNotice.includes('KHÔNG đồng nghĩa với việc dự án an toàn'));
  assert.equal(result.analyzersUsed[0].kind, 'lexical');

  const md = formatAuditReportMarkdown(result, 'clean-demo.zip');
  assert.ok(md.includes('# Báo cáo Static Audit — clean-demo.zip'));
  assert.ok(md.includes('không bảo đảm dự án hoàn toàn an toàn'));
  assert.ok(md.includes('`lexical`'));
});
