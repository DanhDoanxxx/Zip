import test from 'node:test';
import assert from 'node:assert/strict';

import { ZipError, ZipErrorCategory } from '../src/zip/errors.js';
import {
  HARD_RESOURCE_LIMITS,
  normalizeResourceLimits,
  ExtractionBudgetTracker
} from '../src/zip/limits.js';
import { BoundedEntryCache } from '../src/zip/cache.js';
import { parseZipArchive, extractEntryBytes } from '../src/zip/parser.js';
import { executeStaticAudit } from '../src/audit/staticAudit.js';
import { buildCustomZip } from './helpers/zipBuilder.js';

/* =========================================================================
   1. HARD CAPS & NON-BYPASSABLE LIMITS
   ========================================================================= */
test('normalizeResourceLimits không cho phép tắt hoặc vượt trần cứng an toàn', () => {
  const attemptedBypass = normalizeResourceLimits({
    maxZipFileBytes: Number.POSITIVE_INFINITY,
    maxEntries: 999_999_999,
    maxEntryUncompressedBytes: 999 * 1024 * 1024 * 1024,
    maxTotalUncompressedBytes: 0,
    maxCompressionRatio: -5,
    maxCacheBytes: 1024 * 1024 * 1024
  });

  assert.ok(attemptedBypass.maxZipFileBytes <= HARD_RESOURCE_LIMITS.maxZipFileBytes);
  assert.equal(attemptedBypass.maxEntries, HARD_RESOURCE_LIMITS.maxEntries);
  assert.ok(attemptedBypass.maxEntryUncompressedBytes <= HARD_RESOURCE_LIMITS.maxEntryUncompressedBytes);
  assert.ok(attemptedBypass.maxTotalUncompressedBytes > 0);
  assert.ok(attemptedBypass.maxCompressionRatio >= 2 && attemptedBypass.maxCompressionRatio <= HARD_RESOURCE_LIMITS.maxCompressionRatio);
  assert.equal(attemptedBypass.maxCacheBytes, HARD_RESOURCE_LIMITS.maxCacheBytes);
});

/* =========================================================================
   2. MAX ZIP FILE SIZE & MANY SMALL ENTRIES
   ========================================================================= */
test('Chặn archive vượt quá maxZipFileBytes trước khi parse -> LIMIT_ERROR', () => {
  const ab = buildCustomZip([{ name: 'data.txt', content: 'A'.repeat(4096), method: 0 }]);

  assert.throws(
    () => parseZipArchive(ab, 'too_big.zip', { limits: { maxZipFileBytes: 1024 } }),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.LIMIT_ERROR && err.code === 'MAX_ZIP_SIZE_EXCEEDED'
  );
});

test('Chặn ZIP có quá nhiều entry nhỏ vượt maxEntries -> LIMIT_ERROR', () => {
  const specs = Array.from({ length: 60 }, (_, i) => ({
    name: `dir/file_${i}.txt`,
    content: `item ${i}`,
    method: 0
  }));
  const ab = buildCustomZip(specs);

  assert.throws(
    () => parseZipArchive(ab, 'many_entries.zip', { limits: { maxEntries: 50 } }),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.LIMIT_ERROR && err.code === 'MAX_ENTRIES_EXCEEDED'
  );
});

/* =========================================================================
   3. VERY LARGE ENTRY & ABNORMAL COMPRESSION RATIO
   ========================================================================= */
test('Phát hiện và chặn ZIP chứa tệp rất lớn sau giải nén vượt maxEntryUncompressedBytes', async () => {
  // 200 KB dữ liệu văn bản nén Deflate
  const payload = 'Hello ZIP Bomb Defense!\n'.repeat(8500);
  const ab = buildCustomZip([{ name: 'huge.txt', content: payload, method: 8 }]);
  const limits = { maxEntryUncompressedBytes: 64 * 1024, maxTotalUncompressedBytes: 256 * 1024 };

  const archive = parseZipArchive(ab, 'huge_entry.zip', { limits });
  assert.equal(archive.zipBombRisk, true);
  assert.equal(archive.entries[0].exceedsEntrySize, true);

  await assert.rejects(
    () => extractEntryBytes(ab, archive.entries[0], archive.cdOffset, { limits }),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.LIMIT_ERROR && err.code === 'MAX_ENTRY_UNCOMPRESSED_EXCEEDED'
  );
});

test('Phát hiện và chặn ZIP có compression ratio bất thường (zero-filled payload)', async () => {
  // 512 KB byte 0 nén bằng Deflate xuống ~520 byte -> tỷ lệ ~1000:1
  const zeros = Buffer.alloc(512 * 1024, 0);
  const ab = buildCustomZip([{ name: 'zeros.bin', content: zeros, method: 8 }]);
  const limits = {
    maxEntryUncompressedBytes: 2 * 1024 * 1024,
    maxTotalUncompressedBytes: 4 * 1024 * 1024,
    maxCompressionRatio: 50,
    minBytesForRatioCheck: 32 * 1024
  };

  const archive = parseZipArchive(ab, 'high_ratio.zip', { limits });
  assert.equal(archive.zipBombRisk, true);
  assert.equal(archive.entries[0].exceedsEntryRatio, true);
  assert.ok(archive.ratio > 50);

  await assert.rejects(
    () => extractEntryBytes(ab, archive.entries[0], archive.cdOffset, { limits }),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.LIMIT_ERROR && err.code === 'MAX_COMPRESSION_RATIO_EXCEEDED'
  );
});

/* =========================================================================
   4. FALSIFIED METADATA (STREAM EXCEEDS DECLARED SIZE / LIMIT)
   ========================================================================= */
test('Ngắt luồng ngay lập tức khi ZIP khai báo sai metadata nhỏ hơn dữ liệu giải nén thực tế', async () => {
  // Thực tế giải nén ra 256 KB, nhưng CD và LFH đều nói dối chỉ có 2048 byte
  const realPayload = Buffer.alloc(256 * 1024, 0x41);
  const ab = buildCustomZip([{
    name: 'lying_metadata.txt',
    content: realPayload,
    method: 8,
    cdUncompressedSize: 2048,
    lfhUncompressedSize: 2048
  }]);

  const limits = {
    maxEntryUncompressedBytes: 32 * 1024,
    maxTotalUncompressedBytes: 64 * 1024,
    maxCompressionRatio: 100
  };

  // Parse không thấy dấu hiệu bất thường vì metadata nói dối
  const archive = parseZipArchive(ab, 'lying.zip', { limits });
  assert.equal(archive.entries[0].exceedsEntrySize, false);

  // Khi giải nén theo luồng, hệ thống phát hiện vượt giới hạn thực tế / vượt metadata và ngắt luồng ngay
  await assert.rejects(
    () => extractEntryBytes(ab, archive.entries[0], archive.cdOffset, { limits }),
    (err) => err instanceof ZipError && (
      err.category === ZipErrorCategory.LIMIT_ERROR ||
      (err.category === ZipErrorCategory.DATA_ERROR && err.code === 'UNCOMPRESSED_SIZE_MISMATCH')
    )
  );
});

/* =========================================================================
   5. CUMULATIVE TOTAL UNCOMPRESSED BUDGET ACROSS ENTRIES
   ========================================================================= */
test('Ngắt tiến trình khi tổng dung lượng giải nén thực tế nhiều entry vượt maxTotalUncompressedBytes', async () => {
  const chunk = 'X'.repeat(20 * 1024); // 20 KB mỗi tệp
  const ab = buildCustomZip([
    { name: 'f1.txt', content: chunk, method: 0 },
    { name: 'f2.txt', content: chunk, method: 0 },
    { name: 'f3.txt', content: chunk, method: 0 }
  ]);

  const limits = {
    maxEntryUncompressedBytes: 30 * 1024,
    maxTotalUncompressedBytes: 45 * 1024 // Đủ cho 2 tệp (40 KB), tệp thứ 3 (60 KB) phải bị chặn
  };

  const archive = parseZipArchive(ab, 'multi_total.zip', { limits });
  const tracker = new ExtractionBudgetTracker(limits.maxTotalUncompressedBytes);

  const b1 = await extractEntryBytes(ab, archive.entries[0], archive.cdOffset, { limits, tracker });
  assert.equal(b1.length, 20 * 1024);
  const b2 = await extractEntryBytes(ab, archive.entries[1], archive.cdOffset, { limits, tracker });
  assert.equal(b2.length, 20 * 1024);

  await assert.rejects(
    () => extractEntryBytes(ab, archive.entries[2], archive.cdOffset, { limits, tracker }),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.LIMIT_ERROR && err.code === 'MAX_TOTAL_UNCOMPRESSED_EXCEEDED'
  );
});

/* =========================================================================
   6. USER CANCELLATION (ABORT SIGNAL)
   ========================================================================= */
test('Hủy quá trình giải nén ngay lập tức qua AbortController -> ABORTED', async () => {
  const ab = buildCustomZip([
    { name: 'cancel_me.txt', content: 'data '.repeat(10000), method: 8 }
  ]);
  const archive = parseZipArchive(ab, 'cancel.zip');

  const controller = new AbortController();
  controller.abort();

  await assert.rejects(
    () => extractEntryBytes(ab, archive.entries[0], archive.cdOffset, { signal: controller.signal }),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.ABORTED && err.code === 'EXTRACTION_ABORTED'
  );
});

test('Hủy giữa chừng khi đang chạy Static Audit nhiều tệp -> ABORTED', async () => {
  const specs = Array.from({ length: 12 }, (_, i) => ({
    name: `src/f${i}.js`,
    content: `const x = ${i};\n`,
    method: 0
  }));
  const ab = buildCustomZip(specs);
  const archive = parseZipArchive(ab, 'audit_abort.zip');

  const controller = new AbortController();
  let processed = 0;

  await assert.rejects(
    () => executeStaticAudit(
      archive.entries,
      async (entry, opts) => {
        processed++;
        if (processed === 3) controller.abort();
        const bytes = await extractEntryBytes(ab, entry, archive.cdOffset, { signal: opts.signal });
        return { isBinary: false, text: new TextDecoder().decode(bytes), bytes };
      },
      null,
      { signal: controller.signal }
    ),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.ABORTED
  );

  assert.equal(processed, 3);
});

/* =========================================================================
   7. BOUNDED LRU CACHE MEMORY SAFETY
   ========================================================================= */
test('BoundedEntryCache giới hạn RAM đúng chuẩn LRU và giải phóng sạch khi clear()', () => {
  const cache = new BoundedEntryCache(64 * 1024); // 64 KB
  const a = new Uint8Array(24 * 1024);
  const b = new Uint8Array(24 * 1024);
  const c = new Uint8Array(24 * 1024);
  const tooBig = new Uint8Array(40 * 1024); // > 50% của 64 KB -> không cache

  assert.equal(cache.set('a', a), true);
  assert.equal(cache.set('b', b), true);
  assert.equal(cache.currentBytes, 48 * 1024);

  // Truy cập 'a' để 'b' trở thành mục cũ nhất
  assert.equal(cache.get('a'), a);

  // Thêm 'c' -> phải đẩy 'b' ra để giữ <= 64 KB
  assert.equal(cache.set('c', c), true);
  assert.equal(cache.has('b'), false);
  assert.equal(cache.has('a'), true);
  assert.equal(cache.has('c'), true);
  assert.ok(cache.currentBytes <= 64 * 1024);
  assert.equal(cache.evictions, 1);

  // Mục quá lớn (> 50% cache) bị từ chối lưu cache
  assert.equal(cache.set('big', tooBig), false);

  // Giải phóng sạch
  cache.clear();
  assert.equal(cache.currentBytes, 0);
  assert.equal(cache.map.size, 0);
});
