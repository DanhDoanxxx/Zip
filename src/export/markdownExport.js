import { formatBytes, yieldToMain } from '../utils.js';
import { ZipError, ZipErrorCategory } from '../zip/errors.js';

export function splitBlocksIntoParts(blocks, maxBytes, archiveFileName) {
  const encoder = new TextEncoder();
  const fullText = blocks.map(b => b.content).join('');
  const totalBytes = encoder.encode(fullText).length;

  if (!maxBytes || totalBytes <= maxBytes) {
    return [{
      index: 1,
      total: 1,
      text: fullText,
      bytes: totalBytes,
      fileCount: blocks.filter(b => b.isFile).length
    }];
  }

  const rawParts = [];
  let curText = '';
  let curBytes = 0;
  let curFiles = 0;

  for (const block of blocks) {
    const bBytes = encoder.encode(block.content).length;
    if (curText && curBytes + bBytes > maxBytes) {
      rawParts.push({ text: curText, bytes: curBytes, fileCount: curFiles });
      curText = '';
      curBytes = 0;
      curFiles = 0;
    }

    if (bBytes <= maxBytes) {
      curText += block.content;
      curBytes += bBytes;
      if (block.isFile) curFiles++;
    } else {
      const lines = block.content.split('\n');
      let chunk = '';
      let chunkBytes = 0;
      let partSeq = 1;
      for (const line of lines) {
        const seg = line + '\n';
        const segBytes = encoder.encode(seg).length;
        if (chunk && chunkBytes + segBytes > maxBytes) {
          rawParts.push({ text: chunk, bytes: chunkBytes, fileCount: block.isFile ? 1 : 0 });
          partSeq++;
          const contHeader = `\n=== FILE (tiếp phần ${partSeq}): ${block.path} ===\n`;
          chunk = contHeader + seg;
          chunkBytes = encoder.encode(chunk).length;
        } else {
          chunk += seg;
          chunkBytes += segBytes;
        }
      }
      if (chunk) {
        curText = chunk;
        curBytes = chunkBytes;
        curFiles = block.isFile ? 1 : 0;
      }
    }
  }
  if (curText) {
    rawParts.push({ text: curText, bytes: curBytes, fileCount: curFiles });
  }

  const totalParts = rawParts.length;
  return rawParts.map((p, idx) => {
    const header = `[PHẦN ${idx + 1}/${totalParts} — Gói Audit ${archiveFileName}]\n\n`;
    const text = header + p.text.trimStart();
    return {
      index: idx + 1,
      total: totalParts,
      text,
      bytes: encoder.encode(text).length,
      fileCount: p.fileCount
    };
  });
}

export async function generateAuditMarkdown({
  archiveFileName,
  selectedEntries,
  includeTree,
  splitLimitBytes,
  readTextInfo,
  onProgress,
  signal
}) {
  const includedFiles = [];
  const fileBlocks = [];
  const errors = [];
  let skippedBinary = 0;

  for (let i = 0; i < selectedEntries.length; i++) {
    if (signal && signal.aborted) {
      throw new ZipError(ZipErrorCategory.ABORTED, 'EXPORT_ABORTED', 'Đã hủy quá trình xuất gói Audit theo yêu cầu người dùng.');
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
          path: entry.path,
          category: err.category,
          message: err.message
        });
        break;
      }
      errors.push({
        path: entry.path,
        category: err.category || 'DATA_ERROR',
        message: err.message || String(err)
      });
      continue;
    }

    if (info.isBinary || info.text === null) {
      skippedBinary++;
      continue;
    }

    includedFiles.push(entry);
    fileBlocks.push({
      isFile: true,
      path: entry.path,
      content: `\n=== FILE: ${entry.path} (${entry.uncompressedSize} bytes) ===\n\n${info.text}\n`
    });
  }

  if (includedFiles.length === 0) {
    return { fileCount: 0, skippedBinary, errors, fullText: '', fullBytes: 0, charCount: 0, parts: [] };
  }

  const blocks = [];
  if (includeTree) {
    const tocLines = includedFiles.map(f => `- ${f.path} (${formatBytes(f.uncompressedSize)})`).join('\n');
    blocks.push({
      isFile: false,
      path: '_TOC_',
      content: `# CODE AUDIT BUNDLE: ${archiveFileName}\nTổng số tệp văn bản: ${includedFiles.length}\n\n## Danh sách tệp đính kèm\n${tocLines}\n`
    });
  }
  blocks.push(...fileBlocks);

  const fullText = blocks.map(b => b.content).join('').trimStart();
  const encoder = new TextEncoder();
  const fullBytes = encoder.encode(fullText).length;
  const parts = splitBlocksIntoParts(blocks, splitLimitBytes, archiveFileName);

  return {
    fileCount: includedFiles.length,
    skippedBinary,
    errors,
    fullText,
    fullBytes,
    charCount: fullText.length,
    parts
  };
}
