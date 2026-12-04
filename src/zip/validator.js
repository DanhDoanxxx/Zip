import { ZipError, ZipErrorCategory } from './errors.js';
import { formatCrc32 } from './crc32.js';

export const SIG_LFH = 0x04034B50;
export const SIG_CDH = 0x02014B50;
export const SIG_EOCD = 0x06054B50;
export const SIG_ZIP64_EOCD = 0x06064B50;
export const SIG_ZIP64_LOCATOR = 0x07064B50;
export const SIG_DATA_DESCRIPTOR = 0x08074B50;

export const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
export const UINT16_MAX = 0xFFFF;
export const UINT32_MAX = 0xFFFFFFFF;

/**
 * Đọc số nguyên không dấu 64-bit little-endian bằng BigInt (không mất độ chính xác).
 * @param {DataView} view
 * @param {number} offset
 * @returns {bigint}
 */
export function readUint64BigIntLE(view, offset) {
  if (offset < 0 || offset + 8 > view.byteLength) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'TRUNCATED_UINT64',
      `Không thể đọc trường 64-bit tại offset ${offset} (vượt quá kích thước tệp ${view.byteLength} byte).`,
      { offset, byteLength: view.byteLength }
    );
  }
  return view.getBigUint64(offset, true);
}

/**
 * Chuyển đổi BigInt sang Number an toàn.
 * Tuyệt đối không âm thầm làm tròn số lớn vượt quá Number.MAX_SAFE_INTEGER (2^53 - 1).
 * @param {bigint} value
 * @param {string} fieldName
 * @param {object} [ctx]
 * @returns {number}
 */
export function bigIntToSafeNumber(value, fieldName, ctx = {}) {
  if (value < 0n) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'NEGATIVE_VALUE',
      `Trường ZIP64 "${fieldName}" có giá trị âm không hợp lệ (${value.toString()}).`,
      { fieldName, value: value.toString(), ...ctx }
    );
  }
  if (value > MAX_SAFE_BIGINT) {
    throw new ZipError(
      ZipErrorCategory.UNSUPPORTED_ERROR,
      'ZIP64_INTEGER_OVERFLOW',
      `Trường ZIP64 "${fieldName}" có giá trị ${value.toString()} vượt quá ngưỡng số nguyên an toàn của JavaScript (${Number.MAX_SAFE_INTEGER}). Không thể chuyển đổi an toàn mà không sai lệch dữ liệu.`,
      { fieldName, value: value.toString(), maxSafeInteger: Number.MAX_SAFE_INTEGER, ...ctx }
    );
  }
  return Number(value);
}

/**
 * Kiểm tra magic bytes đầu tệp để phân biệt ZIP, định dạng nén khác, hoặc tệp hỏng.
 * @param {Uint8Array} bytes
 */
export function inspectMagicBytes(bytes) {
  if (bytes.length < 4) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'FILE_TOO_SMALL',
      'Tệp quá nhỏ hoặc bị cắt cụt (ít hơn 4 byte, không đủ cấu trúc header ZIP).',
      { byteLength: bytes.length }
    );
  }
  const b0 = bytes[0], b1 = bytes[1], b2 = bytes[2], b3 = bytes[3];

  // Spanned / split ZIP signature: PK\x07\x08
  if (b0 === 0x50 && b1 === 0x4B && b2 === 0x07 && b3 === 0x08) {
    throw new ZipError(
      ZipErrorCategory.UNSUPPORTED_ERROR,
      'SPANNED_ARCHIVE_UNSUPPORTED',
      'Tệp ZIP nhiều phần (spanned/split archive, chữ ký 50 4B 07 08) chưa được hỗ trợ.'
    );
  }

  // RAR4 / RAR5
  if (bytes.length >= 6 && b0 === 0x52 && b1 === 0x61 && b2 === 0x72 && b3 === 0x21 && bytes[4] === 0x1A && bytes[5] === 0x07) {
    throw new ZipError(
      ZipErrorCategory.UNSUPPORTED_ERROR,
      'NON_ZIP_ARCHIVE',
      'Tệp này là định dạng RAR (.rar), không phải tệp ZIP. Vui lòng chuyển sang .zip trước khi nạp.',
      { detectedFormat: 'RAR' }
    );
  }
  // 7-Zip
  if (bytes.length >= 6 && b0 === 0x37 && b1 === 0x7A && b2 === 0xBC && b3 === 0xAF && bytes[4] === 0x27 && bytes[5] === 0x1C) {
    throw new ZipError(
      ZipErrorCategory.UNSUPPORTED_ERROR,
      'NON_ZIP_ARCHIVE',
      'Tệp này là định dạng 7-Zip (.7z), không phải tệp ZIP.',
      { detectedFormat: '7Z' }
    );
  }
  // GZIP
  if (b0 === 0x1F && b1 === 0x8B) {
    throw new ZipError(
      ZipErrorCategory.UNSUPPORTED_ERROR,
      'NON_ZIP_ARCHIVE',
      'Tệp này là định dạng GZIP (.gz / .tar.gz), không phải tệp ZIP.',
      { detectedFormat: 'GZIP' }
    );
  }
  // BZIP2
  if (b0 === 0x42 && b1 === 0x5A && b2 === 0x68) {
    throw new ZipError(
      ZipErrorCategory.UNSUPPORTED_ERROR,
      'NON_ZIP_ARCHIVE',
      'Tệp này là định dạng BZIP2 (.bz2), không phải tệp ZIP.',
      { detectedFormat: 'BZIP2' }
    );
  }
  // XZ
  if (bytes.length >= 6 && b0 === 0xFD && b1 === 0x37 && b2 === 0x7A && b3 === 0x58 && bytes[4] === 0x5A && bytes[5] === 0x00) {
    throw new ZipError(
      ZipErrorCategory.UNSUPPORTED_ERROR,
      'NON_ZIP_ARCHIVE',
      'Tệp này là định dạng XZ (.xz), không phải tệp ZIP.',
      { detectedFormat: 'XZ' }
    );
  }
  // TAR
  if (bytes.length > 262 && bytes[257] === 0x75 && bytes[258] === 0x73 && bytes[259] === 0x74 && bytes[260] === 0x61 && bytes[261] === 0x72) {
    throw new ZipError(
      ZipErrorCategory.UNSUPPORTED_ERROR,
      'NON_ZIP_ARCHIVE',
      'Tệp này là định dạng TAR (.tar), không phải tệp ZIP.',
      { detectedFormat: 'TAR' }
    );
  }

  // Standard ZIP signatures: PK\x03\x04 (local header) or PK\x05\x06 (empty archive)
  const isZipSig =
    (b0 === 0x50 && b1 === 0x4B && b2 === 0x03 && b3 === 0x04) ||
    (b0 === 0x50 && b1 === 0x4B && b2 === 0x05 && b3 === 0x06);

  if (!isZipSig) {
    const hex = Array.from(bytes.slice(0, 8))
      .map(v => v.toString(16).padStart(2, '0').toUpperCase())
      .join(' ');
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'INVALID_MAGIC_BYTES',
      `Magic bytes đầu tệp (${hex}) không khớp chuẩn ZIP (50 4B 03 04 hoặc 50 4B 05 06). Tệp có thể bị đổi đuôi nhầm hoặc đã hỏng.`,
      { magicHex: hex }
    );
  }
}

/**
 * Giải mã ZIP64 Extra Field (Header ID 0x0001) một cách nghiêm ngặt.
 * Không âm thầm giữ lại giá trị sentinel 0xFFFFFFFF nếu thiếu trường tương ứng.
 */
export function parseZip64ExtraField(view, extraStart, extraLen, fields, contextLabel) {
  const needUncomp = fields.uncompressedSize === UINT32_MAX;
  const needComp = fields.compressedSize === UINT32_MAX;
  const needOffset = fields.localHeaderOffset !== undefined && fields.localHeaderOffset === UINT32_MAX;
  const needDisk = fields.diskStartNumber !== undefined && fields.diskStartNumber === UINT16_MAX;

  if (!needUncomp && !needComp && !needOffset && !needDisk) {
    return { ...fields, isZip64: false };
  }

  const exEnd = extraStart + extraLen;
  if (exEnd > view.byteLength) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'EXTRA_FIELD_OUT_OF_BOUNDS',
      `Vùng Extra Field của ${contextLabel} vượt quá kích thước tệp ZIP.`,
      { contextLabel, extraStart, extraLen }
    );
  }

  let cursor = extraStart;
  while (cursor + 4 <= exEnd) {
    const headerId = view.getUint16(cursor, true);
    const dataSize = view.getUint16(cursor + 2, true);
    cursor += 4;

    if (cursor + dataSize > exEnd) {
      throw new ZipError(
        ZipErrorCategory.FORMAT_ERROR,
        'EXTRA_FIELD_TRUNCATED',
        `Trường Extra Field (0x${headerId.toString(16)}) của ${contextLabel} bị cắt cụt.`,
        { contextLabel, headerId, dataSize }
      );
    }

    if (headerId === 0x0001) {
      let p = cursor;
      const blockEnd = cursor + dataSize;
      const result = { ...fields, isZip64: true };

      if (needUncomp) {
        if (p + 8 > blockEnd) {
          throw new ZipError(
            ZipErrorCategory.FORMAT_ERROR,
            'ZIP64_EXTRA_TRUNCATED',
            `ZIP64 Extra Field của ${contextLabel} thiếu trường uncompressedSize (64-bit).`,
            { contextLabel }
          );
        }
        result.uncompressedSize = bigIntToSafeNumber(readUint64BigIntLE(view, p), `${contextLabel}.uncompressedSize`, { contextLabel });
        p += 8;
      }

      if (needComp) {
        if (p + 8 > blockEnd) {
          throw new ZipError(
            ZipErrorCategory.FORMAT_ERROR,
            'ZIP64_EXTRA_TRUNCATED',
            `ZIP64 Extra Field của ${contextLabel} thiếu trường compressedSize (64-bit).`,
            { contextLabel }
          );
        }
        result.compressedSize = bigIntToSafeNumber(readUint64BigIntLE(view, p), `${contextLabel}.compressedSize`, { contextLabel });
        p += 8;
      }

      if (needOffset) {
        if (p + 8 > blockEnd) {
          throw new ZipError(
            ZipErrorCategory.FORMAT_ERROR,
            'ZIP64_EXTRA_TRUNCATED',
            `ZIP64 Extra Field của ${contextLabel} thiếu trường localHeaderOffset (64-bit).`,
            { contextLabel }
          );
        }
        result.localHeaderOffset = bigIntToSafeNumber(readUint64BigIntLE(view, p), `${contextLabel}.localHeaderOffset`, { contextLabel });
        p += 8;
      }

      if (needDisk) {
        if (p + 4 > blockEnd) {
          throw new ZipError(
            ZipErrorCategory.FORMAT_ERROR,
            'ZIP64_EXTRA_TRUNCATED',
            `ZIP64 Extra Field của ${contextLabel} thiếu trường diskStartNumber (32-bit).`,
            { contextLabel }
          );
        }
        result.diskStartNumber = view.getUint32(p, true);
        p += 4;
      }

      return result;
    }

    cursor += dataSize;
  }

  throw new ZipError(
    ZipErrorCategory.FORMAT_ERROR,
    'ZIP64_EXTRA_MISSING',
    `${contextLabel} dùng giá trị đánh dấu ZIP64 (0xFFFFFFFF/0xFFFF) nhưng thiếu ZIP64 Extra Field (0x0001).`,
    { contextLabel }
  );
}

/**
 * So sánh hai Uint8Array theo từng byte.
 */
export function bytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Đọc và kiểm tra sự nhất quán giữa Central Directory Header và Local File Header.
 * Trả về thông tin vị trí vùng dữ liệu nén { dataStart, dataEnd, headerEnd }.
 */
export function validateLocalHeaderConsistency(view, allBytes, cdRecord, cdBoundary) {
  const offset = cdRecord.localHeaderOffset;
  const label = cdRecord.path || cdRecord.rawName || `entry#${cdRecord.index}`;

  if (offset < 0 || offset + 30 > allBytes.length || offset + 30 > cdBoundary) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'LFH_OUT_OF_BOUNDS',
      `Local File Header của "${label}" tại offset ${offset} vượt quá ranh giới hợp lệ (Central Directory bắt đầu tại ${cdBoundary}).`,
      { entryPath: label, offset, cdBoundary }
    );
  }

  const sig = view.getUint32(offset, true);
  if (sig !== SIG_LFH) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'INVALID_LFH_SIGNATURE',
      `Local File Header của "${label}" tại offset ${offset} có chữ ký không hợp lệ (0x${sig.toString(16).padStart(8, '0').toUpperCase()}, kỳ vọng 0x04034B50).`,
      { entryPath: label, offset, signature: sig }
    );
  }

  const localFlags = view.getUint16(offset + 6, true);
  const localMethod = view.getUint16(offset + 8, true);
  const localCrc32 = view.getUint32(offset + 14, true);
  const rawLocalCompSize = view.getUint32(offset + 18, true);
  const rawLocalUncompSize = view.getUint32(offset + 22, true);
  const localNameLen = view.getUint16(offset + 26, true);
  const localExtraLen = view.getUint16(offset + 28, true);

  const localNameStart = offset + 30;
  const localExtraStart = localNameStart + localNameLen;
  const dataStart = localExtraStart + localExtraLen;

  if (dataStart > allBytes.length || dataStart > cdBoundary) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'LFH_TRUNCATED',
      `Phần tên tệp hoặc extra field trong Local File Header của "${label}" bị cắt cụt hoặc tràn vào Central Directory.`,
      { entryPath: label, offset, dataStart, cdBoundary }
    );
  }

  // 1. Kiểm tra nhất quán tên tệp (byte-by-byte)
  const localNameBytes = allBytes.subarray(localNameStart, localExtraStart);
  if (!bytesEqual(localNameBytes, cdRecord.rawNameBytes)) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'HEADER_FILENAME_MISMATCH',
      `Tên tệp trong Local File Header không khớp với Central Directory đối với "${label}" (dấu hiệu cấu trúc bị sửa đổi hoặc chênh lệch parser).`,
      { entryPath: label, cdNameLen: cdRecord.rawNameBytes.length, localNameLen }
    );
  }

  // 2. Kiểm tra nhất quán phương thức nén
  if (localMethod !== cdRecord.compressionMethod) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'HEADER_METHOD_MISMATCH',
      `Phương thức nén không khớp đối với "${label}": Central Directory khai báo #${cdRecord.compressionMethod}, Local File Header khai báo #${localMethod}.`,
      { entryPath: label, cdMethod: cdRecord.compressionMethod, localMethod }
    );
  }

  // 3. Kiểm tra cờ quan trọng (mã hóa bit 0, UTF-8 bit 11)
  const cdEncrypted = (cdRecord.flags & 0x0001) !== 0;
  const localEncrypted = (localFlags & 0x0001) !== 0;
  if (cdEncrypted !== localEncrypted) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'HEADER_FLAGS_MISMATCH',
      `Cờ mã hóa (bit 0) không khớp giữa Central Directory và Local File Header đối với "${label}".`,
      { entryPath: label, cdFlags: cdRecord.flags, localFlags }
    );
  }

  const cdUtf8 = (cdRecord.flags & 0x0800) !== 0;
  const localUtf8 = (localFlags & 0x0800) !== 0;
  if (cdUtf8 !== localUtf8) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'HEADER_FLAGS_MISMATCH',
      `Cờ UTF-8 (bit 11) không khớp giữa Central Directory và Local File Header đối với "${label}".`,
      { entryPath: label, cdFlags: cdRecord.flags, localFlags }
    );
  }

  // 4. Kiểm tra compressedSize, uncompressedSize và CRC32 (xử lý đúng cờ bit 3 Data Descriptor)
  const hasDataDescriptor = (localFlags & 0x0008) !== 0 || (cdRecord.flags & 0x0008) !== 0;

  let localCompSize = rawLocalCompSize;
  let localUncompSize = rawLocalUncompSize;

  // Khi không dùng Data Descriptor hoặc LFH dùng sentinel ZIP64, giải mã ZIP64 Extra Field của LFH
  if (!hasDataDescriptor && (rawLocalCompSize === UINT32_MAX || rawLocalUncompSize === UINT32_MAX)) {
    const resolved = parseZip64ExtraField(
      view,
      localExtraStart,
      localExtraLen,
      { uncompressedSize: rawLocalUncompSize, compressedSize: rawLocalCompSize },
      `LFH("${label}")`
    );
    localCompSize = resolved.compressedSize;
    localUncompSize = resolved.uncompressedSize;
  }

  if (hasDataDescriptor) {
    // Theo APPNOTE 4.4.4, khi bit 3 bật, các trường trong LFH phải bằng 0 (hoặc khớp với CD nếu công cụ ghi điền sẵn).
    if (localCrc32 !== 0 && localCrc32 !== cdRecord.crc32) {
      throw new ZipError(
        ZipErrorCategory.FORMAT_ERROR,
        'HEADER_CRC_MISMATCH',
        `CRC32 trong Local File Header (${formatCrc32(localCrc32)}) không khớp với Central Directory (${formatCrc32(cdRecord.crc32)}) đối với "${label}".`,
        { entryPath: label, cdCrc32: cdRecord.crc32, localCrc32 }
      );
    }
    if (localCompSize !== 0 && localCompSize !== UINT32_MAX && localCompSize !== cdRecord.compressedSize) {
      throw new ZipError(
        ZipErrorCategory.FORMAT_ERROR,
        'HEADER_COMPRESSED_SIZE_MISMATCH',
        `Kích thước nén không khớp đối với "${label}": Central Directory khai báo ${cdRecord.compressedSize} byte, Local File Header khai báo ${localCompSize} byte.`,
        { entryPath: label, cdCompressedSize: cdRecord.compressedSize, localCompressedSize: localCompSize }
      );
    }
    if (localUncompSize !== 0 && localUncompSize !== UINT32_MAX && localUncompSize !== cdRecord.uncompressedSize) {
      throw new ZipError(
        ZipErrorCategory.FORMAT_ERROR,
        'HEADER_UNCOMPRESSED_SIZE_MISMATCH',
        `Kích thước giải nén không khớp đối với "${label}": Central Directory khai báo ${cdRecord.uncompressedSize} byte, Local File Header khai báo ${localUncompSize} byte.`,
        { entryPath: label, cdUncompressedSize: cdRecord.uncompressedSize, localUncompressedSize: localUncompSize }
      );
    }
  } else {
    if (localCrc32 !== cdRecord.crc32) {
      throw new ZipError(
        ZipErrorCategory.FORMAT_ERROR,
        'HEADER_CRC_MISMATCH',
        `CRC32 trong Local File Header (${formatCrc32(localCrc32)}) không khớp với Central Directory (${formatCrc32(cdRecord.crc32)}) đối với "${label}".`,
        { entryPath: label, cdCrc32: cdRecord.crc32, localCrc32 }
      );
    }
    if (localCompSize !== cdRecord.compressedSize) {
      throw new ZipError(
        ZipErrorCategory.FORMAT_ERROR,
        'HEADER_COMPRESSED_SIZE_MISMATCH',
        `Kích thước nén không khớp đối với "${label}": Central Directory khai báo ${cdRecord.compressedSize} byte, Local File Header khai báo ${localCompSize} byte.`,
        { entryPath: label, cdCompressedSize: cdRecord.compressedSize, localCompressedSize: localCompSize }
      );
    }
    if (localUncompSize !== cdRecord.uncompressedSize) {
      throw new ZipError(
        ZipErrorCategory.FORMAT_ERROR,
        'HEADER_UNCOMPRESSED_SIZE_MISMATCH',
        `Kích thước giải nén không khớp đối với "${label}": Central Directory khai báo ${cdRecord.uncompressedSize} byte, Local File Header khai báo ${localUncompSize} byte.`,
        { entryPath: label, cdUncompressedSize: cdRecord.uncompressedSize, localUncompressedSize: localUncompSize }
      );
    }
  }

  // 5. Kiểm tra phương thức Stored phải có compressedSize === uncompressedSize (khi không mã hóa)
  if (!cdEncrypted && cdRecord.compressionMethod === 0 && cdRecord.compressedSize !== cdRecord.uncompressedSize) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'STORED_SIZE_MISMATCH',
      `Tệp "${label}" dùng phương thức Stored (không nén) nhưng kích thước nén (${cdRecord.compressedSize}) khác kích thước giải nén (${cdRecord.uncompressedSize}).`,
      { entryPath: label, compressedSize: cdRecord.compressedSize, uncompressedSize: cdRecord.uncompressedSize }
    );
  }

  // 6. Kiểm tra ranh giới dữ liệu nén không bị cắt cụt và không tràn vào Central Directory
  const dataEnd = dataStart + cdRecord.compressedSize;
  if (!Number.isSafeInteger(dataEnd) || dataEnd > allBytes.length || dataEnd > cdBoundary) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'ENTRY_DATA_TRUNCATED',
      `Dữ liệu nén của "${label}" (${dataStart}..${dataEnd}) vượt quá ranh giới hợp lệ (${cdBoundary} byte) — tệp ZIP bị cắt cụt hoặc sai lệch offset.`,
      { entryPath: label, dataStart, dataEnd, cdBoundary, fileLength: allBytes.length }
    );
  }

  return {
    localFlags,
    localMethod,
    localCrc32,
    dataStart,
    dataEnd,
    hasDataDescriptor
  };
}

/**
 * Kiểm tra chồng lấn vùng byte giữa các entry trong toàn bộ archive.
 * @param {Array<{ path: string, start: number, end: number }>} spans
 */
export function validateNoOverlappingSpans(spans) {
  if (spans.length < 2) return;
  const sorted = spans.slice().sort((a, b) => a.start - b.start || a.end - b.end);
  for (let i = 1; i < sorted.length; i++) {
    const prev = sorted[i - 1];
    const curr = sorted[i];
    if (curr.start < prev.end) {
      throw new ZipError(
        ZipErrorCategory.FORMAT_ERROR,
        'OVERLAPPING_ENTRIES',
        `Phát hiện vùng dữ liệu chồng lấn giữa "${prev.path}" (${prev.start}..${prev.end}) và "${curr.path}" (${curr.start}..${curr.end}). Cấu trúc ZIP không hợp lệ hoặc bị chế tạo bất thường.`,
        { first: prev, second: curr }
      );
    }
  }
}
