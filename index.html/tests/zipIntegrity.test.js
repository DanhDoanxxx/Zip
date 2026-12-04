import test from 'node:test';
import assert from 'node:assert/strict';

import { computeCrc32 } from '../src/zip/crc32.js';
import { ZipError, ZipErrorCategory } from '../src/zip/errors.js';
import { parseZipArchive, extractEntryBytes } from '../src/zip/parser.js';
import { buildCustomZip } from './helpers/zipBuilder.js';

const dec = new TextDecoder('utf-8');

/* =========================================================================
   1. CRC32 UNIT TESTS
   ========================================================================= */
test('CRC32 khớp vector chuẩn IEEE 802.3 ("123456789" -> 0xCBF43926)', () => {
  const bytes = new TextEncoder().encode('123456789');
  assert.equal(computeCrc32(bytes), 0xCBF43926);
  assert.equal(computeCrc32(new Uint8Array(0)), 0x00000000);
});

/* =========================================================================
   2. VALID ZIP ARCHIVES (STORED, DEFLATE, DATA DESCRIPTOR, ZIP64)
   ========================================================================= */
test('Đọc và giải nén thành công ZIP hợp lệ (Stored + Deflate + UTF-8 + CRC32)', async () => {
  const ab = buildCustomZip([
    { name: 'README.md', content: '# Xin chào Việt Nam!\nNội dung Stored.', method: 0 },
    { name: 'src/app.js', content: 'export const sum = (a, b) => a + b;\n'.repeat(20), method: 8 },
    { name: 'empty.txt', content: '', method: 0 }
  ]);

  const archive = parseZipArchive(ab, 'valid.zip');
  assert.equal(archive.fileCount, 3);
  assert.equal(archive.integrity.headersVerified, true);
  assert.equal(archive.integrity.noOverlaps, true);

  const readme = archive.entries.find(e => e.path === 'README.md');
  const appJs = archive.entries.find(e => e.path === 'src/app.js');
  const emptyTxt = archive.entries.find(e => e.path === 'empty.txt');

  const readmeBytes = await extractEntryBytes(ab, readme, archive.cdOffset);
  assert.equal(dec.decode(readmeBytes), '# Xin chào Việt Nam!\nNội dung Stored.');
  assert.equal(readme.crcVerified, true);

  const appBytes = await extractEntryBytes(ab, appJs, archive.cdOffset);
  assert.equal(dec.decode(appBytes), 'export const sum = (a, b) => a + b;\n'.repeat(20));
  assert.equal(appJs.crcVerified, true);

  const emptyBytes = await extractEntryBytes(ab, emptyTxt, archive.cdOffset);
  assert.equal(emptyBytes.length, 0);
  assert.equal(emptyTxt.crcVerified, true);
});

test('Đọc và giải nén thành công ZIP dùng cờ Data Descriptor (bit 3)', async () => {
  const ab = buildCustomZip([
    { name: 'streamed.txt', content: 'Dữ liệu ghi theo luồng với Data Descriptor!', method: 8, dataDescriptor: true }
  ]);

  const archive = parseZipArchive(ab, 'streamed.zip');
  assert.equal(archive.fileCount, 1);
  assert.equal(archive.entries[0].hasDataDescriptor, true);

  const bytes = await extractEntryBytes(ab, archive.entries[0], archive.cdOffset);
  assert.equal(dec.decode(bytes), 'Dữ liệu ghi theo luồng với Data Descriptor!');
  assert.equal(archive.entries[0].crcVerified, true);
});

test('Đọc và giải nén thành công ZIP64 hợp lệ (ZIP64 EOCD + ZIP64 Extra Field)', async () => {
  const ab = buildCustomZip(
    [{ name: 'big64.txt', content: 'Nội dung bên trong gói ZIP64 hợp lệ', method: 8, forceZip64Extra: true }],
    { forceZip64Eocd: true }
  );

  const archive = parseZipArchive(ab, 'valid_zip64.zip');
  assert.equal(archive.isZip64, true);
  assert.equal(archive.fileCount, 1);
  assert.equal(archive.entries[0].isZip64, true);

  const bytes = await extractEntryBytes(ab, archive.entries[0], archive.cdOffset);
  assert.equal(dec.decode(bytes), 'Nội dung bên trong gói ZIP64 hợp lệ');
  assert.equal(archive.entries[0].crcVerified, true);
});

/* =========================================================================
   3. FAILURE CASES — CRC32 & DATA INTEGRITY (DATA_ERROR)
   ========================================================================= */
test('Phát hiện CRC32 sai sau giải nén (Stored) -> DATA_ERROR / CRC32_MISMATCH', async () => {
  const ab = buildCustomZip([
    { name: 'tampered.txt', content: 'Hello World', method: 0, cdCrc: 0xDEADBEEF, lfhCrc: 0xDEADBEEF }
  ]);

  const archive = parseZipArchive(ab, 'bad_crc.zip');
  await assert.rejects(
    () => extractEntryBytes(ab, archive.entries[0], archive.cdOffset),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.DATA_ERROR && err.code === 'CRC32_MISMATCH'
  );
});

test('Phát hiện CRC32 sai sau giải nén (Deflate) -> DATA_ERROR / CRC32_MISMATCH', async () => {
  const ab = buildCustomZip([
    { name: 'deflate_bad_crc.txt', content: 'Deflate payload'.repeat(10), method: 8, cdCrc: 0x12345678, lfhCrc: 0x12345678 }
  ]);

  const archive = parseZipArchive(ab, 'bad_crc_deflate.zip');
  await assert.rejects(
    () => extractEntryBytes(ab, archive.entries[0], archive.cdOffset),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.DATA_ERROR && err.code === 'CRC32_MISMATCH'
  );
});

test('Phát hiện luồng Deflate hỏng -> DATA_ERROR / DEFLATE_DECODE_FAILED', async () => {
  const ab = buildCustomZip([
    {
      name: 'corrupt_deflate.txt',
      content: 'Original text',
      method: 8,
      rawCompressed: Buffer.from([0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x01])
    }
  ]);

  const archive = parseZipArchive(ab, 'corrupt_deflate.zip');
  await assert.rejects(
    () => extractEntryBytes(ab, archive.entries[0], archive.cdOffset),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.DATA_ERROR && err.code === 'DEFLATE_DECODE_FAILED'
  );
});

test('Phát hiện kích thước giải nén thực tế khác Central Directory (Deflate) -> DATA_ERROR / UNCOMPRESSED_SIZE_MISMATCH', async () => {
  const ab = buildCustomZip([
    {
      name: 'wrong_size.txt',
      content: 'Actual length is 19',
      method: 8,
      cdUncompressedSize: 999,
      lfhUncompressedSize: 999
    }
  ]);

  const archive = parseZipArchive(ab, 'wrong_size.zip');
  await assert.rejects(
    () => extractEntryBytes(ab, archive.entries[0], archive.cdOffset),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.DATA_ERROR && err.code === 'UNCOMPRESSED_SIZE_MISMATCH'
  );
});

/* =========================================================================
   4. FAILURE CASES — CD vs LFH INCONSISTENCY (FORMAT_ERROR)
   ========================================================================= */
test('Phát hiện tên tệp không khớp giữa Central Directory và Local File Header -> FORMAT_ERROR', () => {
  const ab = buildCustomZip([
    { name: 'safe.txt', lfhName: 'evil.js', content: 'alert(1)', method: 0 }
  ]);

  assert.throws(
    () => parseZipArchive(ab, 'name_mismatch.zip'),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.FORMAT_ERROR && err.code === 'HEADER_FILENAME_MISMATCH'
  );
});

test('Phát hiện phương thức nén không khớp giữa CD và LFH -> FORMAT_ERROR', () => {
  const ab = buildCustomZip([
    { name: 'a.txt', content: 'hello', method: 0, cdMethod: 0, lfhMethod: 8 }
  ]);

  assert.throws(
    () => parseZipArchive(ab, 'method_mismatch.zip'),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.FORMAT_ERROR && err.code === 'HEADER_METHOD_MISMATCH'
  );
});

test('Phát hiện kích thước nén/giải nén không khớp giữa CD và LFH -> FORMAT_ERROR', () => {
  const abComp = buildCustomZip([
    { name: 'a.txt', content: 'hello world', method: 8, lfhCompressedSize: 1 }
  ]);
  assert.throws(
    () => parseZipArchive(abComp, 'comp_mismatch.zip'),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.FORMAT_ERROR && err.code === 'HEADER_COMPRESSED_SIZE_MISMATCH'
  );

  const abUncomp = buildCustomZip([
    { name: 'b.txt', content: 'hello world', method: 8, lfhUncompressedSize: 5 }
  ]);
  assert.throws(
    () => parseZipArchive(abUncomp, 'uncomp_mismatch.zip'),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.FORMAT_ERROR && err.code === 'HEADER_UNCOMPRESSED_SIZE_MISMATCH'
  );
});

test('Phát hiện CRC32 không khớp giữa CD và LFH -> FORMAT_ERROR', () => {
  const ab = buildCustomZip([
    { name: 'c.txt', content: 'hello', method: 0, lfhCrc: 0x00000001 }
  ]);

  assert.throws(
    () => parseZipArchive(ab, 'crc_header_mismatch.zip'),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.FORMAT_ERROR && err.code === 'HEADER_CRC_MISMATCH'
  );
});

/* =========================================================================
   5. FAILURE CASES — TRUNCATION, OVERLAP, CORRUPT STRUCTURE (FORMAT_ERROR)
   ========================================================================= */
test('Phát hiện tệp ZIP bị cắt cụt (mất EOCD) -> FORMAT_ERROR / EOCD_NOT_FOUND', () => {
  const ab = buildCustomZip([{ name: 'a.txt', content: 'hello', method: 0 }]);
  const truncated = ab.slice(0, ab.byteLength - 10);

  assert.throws(
    () => parseZipArchive(truncated, 'truncated.zip'),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.FORMAT_ERROR && err.code === 'EOCD_NOT_FOUND'
  );
});

test('Phát hiện dữ liệu entry chồng lấn (overlapping local entries) -> FORMAT_ERROR / OVERLAPPING_ENTRIES', () => {
  // Entry 2 cố tình trỏ về cùng localHeaderOffset = 0 với Entry 1
  const ab = buildCustomZip([
    { name: 'same.txt', content: 'overlap payload', method: 0 },
    { name: 'same.txt', content: 'overlap payload', method: 0, cdLocalHeaderOffset: 0 }
  ]);

  assert.throws(
    () => parseZipArchive(ab, 'overlap.zip'),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.FORMAT_ERROR && err.code === 'OVERLAPPING_ENTRIES'
  );
});

test('Phát hiện byte dư bất thường trong Central Directory -> FORMAT_ERROR / CD_TRAILING_BYTES', () => {
  const ab = buildCustomZip(
    [{ name: 'a.txt', content: 'hello', method: 0 }],
    { cdTrailingBytes: Buffer.from([0xAA, 0xBB, 0xCC, 0xDD]) }
  );

  assert.throws(
    () => parseZipArchive(ab, 'cd_trailing.zip'),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.FORMAT_ERROR && err.code === 'CD_TRAILING_BYTES'
  );
});

test('Phát hiện magic bytes sai chuẩn -> FORMAT_ERROR / INVALID_MAGIC_BYTES', () => {
  const bad = new Uint8Array([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]).buffer;
  assert.throws(
    () => parseZipArchive(bad, 'random.zip'),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.FORMAT_ERROR && err.code === 'INVALID_MAGIC_BYTES'
  );
});

/* =========================================================================
   6. FAILURE CASES — ZIP64 INTEGER OVERFLOW & MALFORMED ZIP64
   ========================================================================= */
test('Từ chối số nguyên ZIP64 vượt quá Number.MAX_SAFE_INTEGER (không âm thầm làm tròn) -> UNSUPPORTED_ERROR', () => {
  const hugeBigInt = (1n << 60n) + 12345n; // > 2^53 - 1
  const ab = buildCustomZip(
    [{ name: 'overflow.txt', content: 'abc', method: 0, forceZip64Extra: true, zip64UncompressedSize: hugeBigInt }],
    { forceZip64Eocd: true }
  );

  assert.throws(
    () => parseZipArchive(ab, 'zip64_overflow.zip'),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.UNSUPPORTED_ERROR && err.code === 'ZIP64_INTEGER_OVERFLOW'
  );
});

test('Phát hiện thiếu ZIP64 Extra Field khi CD dùng sentinel 0xFFFFFFFF -> FORMAT_ERROR / ZIP64_EXTRA_MISSING', () => {
  const ab = buildCustomZip([
    { name: 'missing_z64.txt', content: 'abc', method: 0, forceZip64Extra: true, cdExtra: Buffer.alloc(0) }
  ]);

  assert.throws(
    () => parseZipArchive(ab, 'zip64_missing_extra.zip'),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.FORMAT_ERROR && err.code === 'ZIP64_EXTRA_MISSING'
  );
});

/* =========================================================================
   7. FAILURE CASES — UNSUPPORTED FORMATS (UNSUPPORTED_ERROR)
   ========================================================================= */
test('Phân biệt rõ định dạng chưa hỗ trợ: phương thức nén #9 (Deflate64) -> UNSUPPORTED_ERROR', async () => {
  const ab = buildCustomZip([
    { name: 'deflate64.bin', content: 'abc', method: 9, rawCompressed: Buffer.from([1, 2, 3]) }
  ]);

  const archive = parseZipArchive(ab, 'deflate64.zip');
  await assert.rejects(
    () => extractEntryBytes(ab, archive.entries[0], archive.cdOffset),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.UNSUPPORTED_ERROR && err.code === 'UNSUPPORTED_COMPRESSION_METHOD'
  );
});

test('Phân biệt rõ định dạng chưa hỗ trợ: Multi-disk ZIP -> UNSUPPORTED_ERROR', () => {
  const ab = buildCustomZip(
    [{ name: 'a.txt', content: 'abc', method: 0 }],
    { diskNumber: 1 }
  );

  assert.throws(
    () => parseZipArchive(ab, 'multidisk.zip'),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.UNSUPPORTED_ERROR && err.code === 'MULTI_DISK_UNSUPPORTED'
  );
});

test('Phân biệt rõ định dạng chưa hỗ trợ: tệp mã hóa mật khẩu -> UNSUPPORTED_ERROR khi giải nén', async () => {
  const ab = buildCustomZip([
    { name: 'secret.txt', content: 'secret', method: 0, encrypted: true }
  ]);

  const archive = parseZipArchive(ab, 'encrypted.zip');
  assert.equal(archive.encryptedCount, 1);
  await assert.rejects(
    () => extractEntryBytes(ab, archive.entries[0], archive.cdOffset),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.UNSUPPORTED_ERROR && err.code === 'ENCRYPTED_ENTRY_UNSUPPORTED'
  );
});

test('Phân biệt rõ định dạng chưa hỗ trợ: RAR/7z đổi đuôi thành .zip -> UNSUPPORTED_ERROR', () => {
  const rar = new Uint8Array([0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, 0x00]).buffer;
  assert.throws(
    () => parseZipArchive(rar, 'fake.zip'),
    (err) => err instanceof ZipError && err.category === ZipErrorCategory.UNSUPPORTED_ERROR && err.code === 'NON_ZIP_ARCHIVE'
  );
});
