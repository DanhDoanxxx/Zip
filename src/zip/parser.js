import {
  IMAGE_EXTS,
  KNOWN_BINARY_EXTS,
  KNOWN_TEXT_EXTS
} from '../constants.js';
import { getExtension, classifyFileKind, formatBytes } from '../utils.js';
import { ZipError, ZipErrorCategory } from './errors.js';
import { createCrc32Stream, formatCrc32 } from './crc32.js';
import { decodeZipFilename, checkZipSlip, isSystemJunkPath } from './encoding.js';
import { normalizeResourceLimits } from './limits.js';
import {
  SIG_CDH,
  SIG_EOCD,
  SIG_ZIP64_EOCD,
  SIG_ZIP64_LOCATOR,
  UINT16_MAX,
  UINT32_MAX,
  inspectMagicBytes,
  readUint64BigIntLE,
  bigIntToSafeNumber,
  parseZip64ExtraField,
  validateLocalHeaderConsistency,
  validateNoOverlappingSpans
} from './validator.js';

const STREAM_INPUT_CHUNK_BYTES = 16 * 1024;

function throwIfAborted(signal, entryPath) {
  if (signal && signal.aborted) {
    throw new ZipError(
      ZipErrorCategory.ABORTED,
      'EXTRACTION_ABORTED',
      `Quá trình giải nén "${entryPath}" đã bị hủy theo yêu cầu người dùng.`,
      { entryPath }
    );
  }
}

/**
 * Tìm và xác thực End of Central Directory (EOCD) cùng ZIP64 EOCD nếu có.
 */
function parseEocdAndZip64(view, bytes) {
  const len = bytes.length;
  if (len < 22) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'EOCD_TOO_SMALL',
      'Tệp ZIP bị cắt cụt (kích thước nhỏ hơn 22 byte tối thiểu của EOCD).',
      { byteLength: len }
    );
  }

  const minEocdPos = Math.max(0, len - 22 - 65535);
  let eocdOffset = -1;
  for (let pos = len - 22; pos >= minEocdPos; pos--) {
    if (view.getUint32(pos, true) === SIG_EOCD) {
      const commentLen = view.getUint16(pos + 20, true);
      if (pos + 22 + commentLen === len) {
        eocdOffset = pos;
        break;
      }
    }
  }

  if (eocdOffset === -1) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'EOCD_NOT_FOUND',
      'Không tìm thấy cấu trúc End of Central Directory (EOCD). Tệp ZIP có thể bị cắt cụt hoặc hỏng.',
      { byteLength: len }
    );
  }

  let diskNumber = view.getUint16(eocdOffset + 4, true);
  let cdStartDisk = view.getUint16(eocdOffset + 6, true);
  let entriesOnDisk = view.getUint16(eocdOffset + 8, true);
  let totalEntries = view.getUint16(eocdOffset + 10, true);
  let cdSize = view.getUint32(eocdOffset + 12, true);
  let cdOffset = view.getUint32(eocdOffset + 16, true);
  const commentLen = view.getUint16(eocdOffset + 20, true);
  const archiveComment = commentLen > 0
    ? new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(eocdOffset + 22, eocdOffset + 22 + commentLen))
    : '';

  const needsZip64 =
    diskNumber === UINT16_MAX ||
    cdStartDisk === UINT16_MAX ||
    entriesOnDisk === UINT16_MAX ||
    totalEntries === UINT16_MAX ||
    cdSize === UINT32_MAX ||
    cdOffset === UINT32_MAX;

  let isZip64 = false;
  let cdEndBoundary = eocdOffset;
  const hasZip64Locator = eocdOffset >= 20 && view.getUint32(eocdOffset - 20, true) === SIG_ZIP64_LOCATOR;

  if (needsZip64 && !hasZip64Locator) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'ZIP64_LOCATOR_MISSING',
      'EOCD chứa giá trị đánh dấu ZIP64 (0xFFFF/0xFFFFFFFF) nhưng thiếu ZIP64 EOCD Locator (0x07064B50).',
      { eocdOffset }
    );
  }

  if (hasZip64Locator) {
    isZip64 = true;
    const locOffset = eocdOffset - 20;
    const diskWithZip64Eocd = view.getUint32(locOffset + 4, true);
    const zip64EocdOffsetBig = readUint64BigIntLE(view, locOffset + 8);
    const totalDisks = view.getUint32(locOffset + 16, true);

    if (diskWithZip64Eocd !== 0 || (totalDisks !== 1 && totalDisks !== 0)) {
      throw new ZipError(
        ZipErrorCategory.UNSUPPORTED_ERROR,
        'MULTI_DISK_UNSUPPORTED',
        `Tệp ZIP64 nhiều đĩa (disk=${diskWithZip64Eocd}, totalDisks=${totalDisks}) chưa được hỗ trợ.`,
        { diskWithZip64Eocd, totalDisks }
      );
    }

    const zip64EocdOffset = bigIntToSafeNumber(zip64EocdOffsetBig, 'zip64EocdOffset');
    if (zip64EocdOffset + 56 > locOffset || view.getUint32(zip64EocdOffset, true) !== SIG_ZIP64_EOCD) {
      throw new ZipError(
        ZipErrorCategory.FORMAT_ERROR,
        'INVALID_ZIP64_EOCD',
        `ZIP64 EOCD tại offset ${zip64EocdOffset} không hợp lệ hoặc bị cắt cụt.`,
        { zip64EocdOffset, locOffset }
      );
    }

    const zip64RecordSizeBig = readUint64BigIntLE(view, zip64EocdOffset + 4);
    if (zip64RecordSizeBig < 44n) {
      throw new ZipError(
        ZipErrorCategory.FORMAT_ERROR,
        'INVALID_ZIP64_EOCD_SIZE',
        `Kích thước bản ghi ZIP64 EOCD (${zip64RecordSizeBig.toString()}) nhỏ hơn mức tối thiểu 44 byte.`,
        { zip64RecordSize: zip64RecordSizeBig.toString() }
      );
    }

    const zip64RecordSize = bigIntToSafeNumber(zip64RecordSizeBig, 'zip64RecordSize');
    if (zip64EocdOffset + 12 + zip64RecordSize > locOffset) {
      throw new ZipError(
        ZipErrorCategory.FORMAT_ERROR,
        'ZIP64_EOCD_OVERLAP',
        'Bản ghi ZIP64 EOCD tràn vào ZIP64 Locator hoặc vượt quá biên tệp.',
        { zip64EocdOffset, zip64RecordSize, locOffset }
      );
    }

    diskNumber = view.getUint32(zip64EocdOffset + 16, true);
    cdStartDisk = view.getUint32(zip64EocdOffset + 20, true);
    entriesOnDisk = bigIntToSafeNumber(readUint64BigIntLE(view, zip64EocdOffset + 24), 'zip64EntriesOnDisk');
    totalEntries = bigIntToSafeNumber(readUint64BigIntLE(view, zip64EocdOffset + 32), 'zip64TotalEntries');
    cdSize = bigIntToSafeNumber(readUint64BigIntLE(view, zip64EocdOffset + 40), 'zip64CdSize');
    cdOffset = bigIntToSafeNumber(readUint64BigIntLE(view, zip64EocdOffset + 48), 'zip64CdOffset');
    cdEndBoundary = zip64EocdOffset;
  }

  if (diskNumber !== 0 || cdStartDisk !== 0 || entriesOnDisk !== totalEntries) {
    throw new ZipError(
      ZipErrorCategory.UNSUPPORTED_ERROR,
      'MULTI_DISK_UNSUPPORTED',
      `Tệp ZIP nhiều đĩa (disk=${diskNumber}, cdStartDisk=${cdStartDisk}, entriesOnDisk=${entriesOnDisk}/${totalEntries}) chưa được hỗ trợ.`,
      { diskNumber, cdStartDisk, entriesOnDisk, totalEntries }
    );
  }

  if (cdOffset < 0 || cdSize < 0 || cdOffset + cdSize > len || cdOffset + cdSize > cdEndBoundary) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'CD_OUT_OF_BOUNDS',
      `Vùng Central Directory (${cdOffset}..${cdOffset + cdSize}) vượt quá ranh giới hợp lệ (${cdEndBoundary} byte). Tệp ZIP bị cắt cụt hoặc sai lệch cấu trúc.`,
      { cdOffset, cdSize, cdEndBoundary, fileLength: len }
    );
  }

  return {
    eocdOffset,
    cdOffset,
    cdSize,
    totalEntries,
    archiveComment,
    isZip64
  };
}

/**
 * Parse và xác thực toàn bộ cấu trúc ZIP cùng kiểm tra giới hạn tài nguyên chống ZIP Bomb.
 * @param {ArrayBuffer} arrayBuffer
 * @param {string} fileName
 * @param {{ limits?: object }} [options]
 */
export function parseZipArchive(arrayBuffer, fileName = 'archive.zip', options = {}) {
  const limits = normalizeResourceLimits(options.limits);
  const bytes = new Uint8Array(arrayBuffer);
  const view = new DataView(arrayBuffer);
  const len = bytes.length;

  // Giới hạn 1: Kích thước tệp ZIP đầu vào
  if (len > limits.maxZipFileBytes) {
    throw new ZipError(
      ZipErrorCategory.LIMIT_ERROR,
      'MAX_ZIP_SIZE_EXCEEDED',
      `Tệp "${fileName}" có dung lượng ${formatBytes(len)}, vượt quá giới hạn tối đa ${formatBytes(limits.maxZipFileBytes)}.`,
      { fileName, fileSize: len, maxZipFileBytes: limits.maxZipFileBytes }
    );
  }

  inspectMagicBytes(bytes);
  const eocd = parseEocdAndZip64(view, bytes);

  // Giới hạn 2: Số lượng entry tối đa (chặn trước khi lặp để tránh treo trình duyệt)
  if (eocd.totalEntries > limits.maxEntries) {
    throw new ZipError(
      ZipErrorCategory.LIMIT_ERROR,
      'MAX_ENTRIES_EXCEEDED',
      `Archive "${fileName}" chứa ${eocd.totalEntries} mục, vượt quá giới hạn tối đa ${limits.maxEntries} mục. Đã chặn để tránh treo trình duyệt.`,
      { fileName, totalEntries: eocd.totalEntries, maxEntries: limits.maxEntries }
    );
  }

  const entries = [];
  const blockedEntries = [];
  const spans = [];

  let cursor = eocd.cdOffset;
  const cdEnd = eocd.cdOffset + eocd.cdSize;
  let parsedCount = 0;
  let totalUncompressed = 0;
  let totalCompressedEntries = 0;
  let junkCount = 0;
  let encryptedCount = 0;
  let repairedEncodingCount = 0;
  let folderEntriesCount = 0;
  let oversizedEntriesCount = 0;
  let highRatioEntriesCount = 0;
  let hasZip64Entries = eocd.isZip64;

  while (cursor < cdEnd && parsedCount < eocd.totalEntries) {
    if (cursor + 46 > cdEnd || view.getUint32(cursor, true) !== SIG_CDH) {
      throw new ZipError(
        ZipErrorCategory.FORMAT_ERROR,
        'INVALID_CD_ENTRY',
        `Central Directory bị lỗi chữ ký hoặc bị cắt cụt tại byte ${cursor} (entry thứ ${parsedCount + 1}).`,
        { cursor, entryIndex: parsedCount }
      );
    }

    const flags = view.getUint16(cursor + 8, true);
    const compressionMethod = view.getUint16(cursor + 10, true);
    const crc32 = view.getUint32(cursor + 16, true);
    const rawCompressedSize = view.getUint32(cursor + 20, true);
    const rawUncompressedSize = view.getUint32(cursor + 24, true);
    const nameLen = view.getUint16(cursor + 28, true);
    const extraLen = view.getUint16(cursor + 30, true);
    const fileCommentLen = view.getUint16(cursor + 32, true);
    const rawDiskStartNumber = view.getUint16(cursor + 34, true);
    const rawLocalHeaderOffset = view.getUint32(cursor + 42, true);

    const nameStart = cursor + 46;
    const extraStart = nameStart + nameLen;
    const nextCursor = extraStart + extraLen + fileCommentLen;

    if (nextCursor > cdEnd) {
      throw new ZipError(
        ZipErrorCategory.FORMAT_ERROR,
        'CD_ENTRY_TRUNCATED',
        `Entry thứ ${parsedCount + 1} trong Central Directory vượt quá kích thước vùng Central Directory.`,
        { entryIndex: parsedCount, nextCursor, cdEnd }
      );
    }

    const rawNameBytes = bytes.subarray(nameStart, extraStart);
    const isUtf8 = (flags & 0x0800) !== 0;
    const isEncrypted = (flags & 0x0001) !== 0;
    const decoded = decodeZipFilename(rawNameBytes, isUtf8);
    const rawName = decoded.name;

    const resolved = parseZip64ExtraField(
      view,
      extraStart,
      extraLen,
      {
        uncompressedSize: rawUncompressedSize,
        compressedSize: rawCompressedSize,
        localHeaderOffset: rawLocalHeaderOffset,
        diskStartNumber: rawDiskStartNumber
      },
      `CD("${rawName || `entry#${parsedCount}`}")`
    );

    if (resolved.isZip64) hasZip64Entries = true;

    if (resolved.diskStartNumber !== 0) {
      throw new ZipError(
        ZipErrorCategory.UNSUPPORTED_ERROR,
        'MULTI_DISK_UNSUPPORTED',
        `Entry "${rawName}" thuộc đĩa #${resolved.diskStartNumber} (tệp ZIP nhiều đĩa chưa được hỗ trợ).`,
        { entryPath: rawName, diskStartNumber: resolved.diskStartNumber }
      );
    }

    const compressedSize = resolved.compressedSize;
    const uncompressedSize = resolved.uncompressedSize;
    const localHeaderOffset = resolved.localHeaderOffset;

    const slipReason = checkZipSlip(rawName);
    const normalizedPath = rawName.replace(/\\/g, '/').replace(/\/+/g, '/');
    const isDir = normalizedPath.endsWith('/');

    if (decoded.repaired) repairedEncodingCount++;

    const cdRecordForValidation = {
      index: parsedCount,
      rawName,
      path: normalizedPath,
      rawNameBytes,
      flags,
      compressionMethod,
      crc32,
      compressedSize,
      uncompressedSize,
      localHeaderOffset
    };

    const localLayout = validateLocalHeaderConsistency(view, bytes, cdRecordForValidation, eocd.cdOffset);
    spans.push({
      path: normalizedPath || `entry#${parsedCount}`,
      start: localHeaderOffset,
      end: localLayout.dataEnd
    });

    if (slipReason) {
      blockedEntries.push({
        id: `blocked_${parsedCount}`,
        rawName,
        path: rawName,
        reason: slipReason,
        compressedSize,
        uncompressedSize,
        isDir,
        isBlocked: true
      });
    } else if (isDir) {
      folderEntriesCount++;
    } else {
      const isJunk = isSystemJunkPath(normalizedPath);
      if (isJunk) junkCount++;
      if (isEncrypted) encryptedCount++;

      totalUncompressed += uncompressedSize;
      totalCompressedEntries += compressedSize;

      const entryRatio = compressedSize > 0 ? uncompressedSize / compressedSize : 1;
      const exceedsEntrySize = uncompressedSize > limits.maxEntryUncompressedBytes;
      const exceedsEntryRatio =
        uncompressedSize >= limits.minBytesForRatioCheck &&
        compressedSize > 0 &&
        entryRatio > limits.maxCompressionRatio;

      if (exceedsEntrySize) oversizedEntriesCount++;
      if (exceedsEntryRatio) highRatioEntriesCount++;

      const ext = getExtension(normalizedPath);
      const baseName = normalizedPath.split('/').pop() || normalizedPath;
      const kind = classifyFileKind(baseName, ext);

      entries.push({
        id: `e_${parsedCount}`,
        index: parsedCount,
        path: normalizedPath,
        rawName,
        rawNameBytes: rawNameBytes.slice(),
        name: baseName,
        ext,
        kind,
        isBinaryByExt: KNOWN_BINARY_EXTS.has(ext),
        isImage: IMAGE_EXTS.has(ext),
        isSvg: ext === 'svg',
        flags,
        isEncrypted,
        isJunk,
        isBlocked: false,
        isZip64: resolved.isZip64,
        hasDataDescriptor: localLayout.hasDataDescriptor,
        encoding: decoded.encoding,
        encodingRepaired: decoded.repaired,
        compressionMethod,
        crc32,
        compressedSize,
        uncompressedSize,
        entryRatio,
        exceedsEntrySize,
        exceedsEntryRatio,
        localHeaderOffset,
        dataStart: localLayout.dataStart,
        dataEnd: localLayout.dataEnd,
        headerValidated: true,
        crcVerified: false
      });
    }

    cursor = nextCursor;
    parsedCount++;
  }

  if (parsedCount !== eocd.totalEntries) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'CD_ENTRY_COUNT_MISMATCH',
      `Số lượng entry trong Central Directory không khớp EOCD: đọc được ${parsedCount}, khai báo ${eocd.totalEntries}.`,
      { parsedCount, declaredTotalEntries: eocd.totalEntries }
    );
  }

  if (cursor !== cdEnd) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'CD_TRAILING_BYTES',
      `Central Directory còn dư ${cdEnd - cursor} byte không thuộc entry nào (cấu trúc có thể bị hỏng hoặc chèn dữ liệu bất thường).`,
      { cursor, cdEnd, trailingBytes: cdEnd - cursor }
    );
  }

  validateNoOverlappingSpans(spans);
  entries.sort((a, b) => a.path.localeCompare(b.path, 'vi', { numeric: true, sensitivity: 'base' }));

  const ratio = totalCompressedEntries > 0
    ? totalUncompressed / totalCompressedEntries
    : (len > 0 ? totalUncompressed / len : 1);

  const safetyViolations = [];
  if (totalUncompressed > limits.maxTotalUncompressedBytes) {
    safetyViolations.push({
      code: 'MAX_TOTAL_UNCOMPRESSED_EXCEEDED',
      message: `Tổng dung lượng giải nén khai báo (${formatBytes(totalUncompressed)}) vượt giới hạn ${formatBytes(limits.maxTotalUncompressedBytes)}.`
    });
  }
  if (totalUncompressed >= limits.minBytesForRatioCheck && ratio > limits.maxCompressionRatio) {
    safetyViolations.push({
      code: 'MAX_COMPRESSION_RATIO_EXCEEDED',
      message: `Tỷ lệ nén tổng thể (${ratio.toFixed(1)}:1) vượt ngưỡng an toàn ${limits.maxCompressionRatio}:1.`
    });
  }
  if (oversizedEntriesCount > 0) {
    safetyViolations.push({
      code: 'MAX_ENTRY_UNCOMPRESSED_EXCEEDED',
      message: `Có ${oversizedEntriesCount} tệp vượt quá giới hạn giải nén mỗi tệp (${formatBytes(limits.maxEntryUncompressedBytes)}).`
    });
  }
  if (highRatioEntriesCount > 0) {
    safetyViolations.push({
      code: 'ENTRY_COMPRESSION_RATIO_EXCEEDED',
      message: `Có ${highRatioEntriesCount} tệp có tỷ lệ nén bất thường vượt quá ${limits.maxCompressionRatio}:1.`
    });
  }

  const zipBombRisk = safetyViolations.length > 0;

  return {
    fileName,
    compressedFileSize: len,
    totalCompressedEntries,
    totalUncompressed,
    ratio,
    zipBombRisk,
    safetyViolations,
    appliedLimits: limits,
    oversizedEntriesCount,
    highRatioEntriesCount,
    isZip64: hasZip64Entries,
    cdOffset: eocd.cdOffset,
    cdSize: eocd.cdSize,
    eocdOffset: eocd.eocdOffset,
    totalCentralEntries: parsedCount,
    folderEntriesCount,
    fileCount: entries.length,
    entries,
    blockedEntries,
    junkCount,
    encryptedCount,
    repairedEncodingCount,
    archiveComment: eocd.archiveComment,
    integrity: {
      headersVerified: true,
      layoutVerified: true,
      noOverlaps: true
    }
  };
}

/**
 * Gộp danh sách các chunk đã đọc thành một Uint8Array duy nhất.
 */
function concatChunks(chunks, totalBytes) {
  if (chunks.length === 0) return new Uint8Array(0);
  if (chunks.length === 1 && chunks[0].byteLength === totalBytes) return chunks[0];
  const out = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

/**
 * Kiểm tra mỗi chunk thực tế sau giải nén để chặn ZIP Bomb / metadata khai báo sai ngay lập tức.
 */
function checkStreamChunkSafety(chunkLen, stateObj, entry, limits, tracker) {
  stateObj.totalRead += chunkLen;

  // 1. Kiểm tra giới hạn giải nén mỗi entry (dựa trên dữ liệu THỰC TẾ)
  if (stateObj.totalRead > limits.maxEntryUncompressedBytes) {
    throw new ZipError(
      ZipErrorCategory.LIMIT_ERROR,
      'MAX_ENTRY_UNCOMPRESSED_EXCEEDED',
      `Dữ liệu giải nén thực tế của "${entry.path}" vượt quá giới hạn tối đa ${formatBytes(limits.maxEntryUncompressedBytes)} cho mỗi tệp. Luồng giải nén đã bị ngắt ngay để bảo vệ RAM.`,
      { entryPath: entry.path, actualBytes: stateObj.totalRead, limitBytes: limits.maxEntryUncompressedBytes }
    );
  }

  // 2. Kiểm tra ngân sách tổng giải nén tích lũy (nếu có tracker)
  if (tracker) {
    tracker.consume(chunkLen, entry.path);
  }

  // 3. Kiểm tra tỷ lệ nén THỰC TẾ (ngay cả khi metadata khai báo nhỏ hơn thực tế)
  if (
    stateObj.totalRead >= limits.minBytesForRatioCheck &&
    entry.compressedSize > 0 &&
    (stateObj.totalRead / entry.compressedSize) > limits.maxCompressionRatio
  ) {
    const actualRatio = stateObj.totalRead / entry.compressedSize;
    throw new ZipError(
      ZipErrorCategory.LIMIT_ERROR,
      'MAX_COMPRESSION_RATIO_EXCEEDED',
      `Tỷ lệ nén thực tế của "${entry.path}" (${actualRatio.toFixed(1)}:1) vượt quá ngưỡng an toàn ${limits.maxCompressionRatio}:1. Luồng giải nén đã bị ngắt ngay.`,
      { entryPath: entry.path, actualRatio, maxCompressionRatio: limits.maxCompressionRatio }
    );
  }

  // 4. Phát hiện metadata khai báo sai kích thước nhỏ hơn luồng thực tế ngay giữa luồng
  if (stateObj.totalRead > entry.uncompressedSize) {
    throw new ZipError(
      ZipErrorCategory.DATA_ERROR,
      'UNCOMPRESSED_SIZE_MISMATCH',
      `Luồng giải nén thực tế của "${entry.path}" đã vượt quá kích thước khai báo trong Central Directory (${entry.uncompressedSize} byte) — dấu hiệu metadata khai báo sai hoặc bị giả mạo.`,
      { entryPath: entry.path, actualSize: stateObj.totalRead, expectedSize: entry.uncompressedSize }
    );
  }
}

/**
 * Giải nén Deflate-raw theo luồng bằng Web DecompressionStream (ưu tiên trên trình duyệt).
 */
async function inflateWithWebStream(ds, compressedSlice, entry, limits, signal, tracker) {
  let feedOffset = 0;
  const source = new ReadableStream({
    pull(controller) {
      if (signal && signal.aborted) {
        controller.close();
        return;
      }
      if (feedOffset >= compressedSlice.byteLength) {
        controller.close();
        return;
      }
      const end = Math.min(feedOffset + STREAM_INPUT_CHUNK_BYTES, compressedSlice.byteLength);
      controller.enqueue(compressedSlice.subarray(feedOffset, end));
      feedOffset = end;
    }
  });

  const readable = source.pipeThrough(ds);
  const reader = readable.getReader();
  const chunks = [];
  const crcStream = createCrc32Stream();
  const readState = { totalRead: 0 };

  const onAbort = () => {
    reader.cancel('aborted').catch(() => {});
  };
  if (signal) signal.addEventListener('abort', onAbort, { once: true });

  try {
    while (true) {
      throwIfAborted(signal, entry.path);
      let step;
      try {
        step = await reader.read();
      } catch (err) {
        throwIfAborted(signal, entry.path);
        throw new ZipError(
          ZipErrorCategory.DATA_ERROR,
          'DEFLATE_DECODE_FAILED',
          `Không thể giải nén luồng Deflate của "${entry.path}": dữ liệu nén bị hỏng hoặc cắt cụt.`,
          { entryPath: entry.path, cause: err && err.message ? err.message : String(err) }
        );
      }

      if (step.done) break;
      const chunk = step.value;
      if (!chunk || chunk.byteLength === 0) continue;

      throwIfAborted(signal, entry.path);
      checkStreamChunkSafety(chunk.byteLength, readState, entry, limits, tracker);
      crcStream.update(chunk);
      chunks.push(chunk);
    }

    return {
      bytes: concatChunks(chunks, readState.totalRead),
      actualCrc32: crcStream.digest()
    };
  } catch (err) {
    await reader.cancel().catch(() => {});
    throw err;
  } finally {
    if (signal) signal.removeEventListener('abort', onAbort);
    reader.releaseLock();
  }
}

/**
 * Phương án giải nén theo luồng cho Node.js < 20.12 (khi DecompressionStream chưa hỗ trợ deflate-raw).
 * Dùng zlib.createInflateRaw theo từng chunk 16 KB, cắt luồng ngay khi vượt giới hạn hoặc bị hủy.
 */
async function inflateWithNodeStream(compressedSlice, entry, limits, signal, tracker) {
  const [{ createInflateRaw }, { Readable }] = await Promise.all([
    import('node:zlib'),
    import('node:stream')
  ]);

  return new Promise((resolve, reject) => {
    throwIfAborted(signal, entry.path);

    const chunks = [];
    const crcStream = createCrc32Stream();
    const readState = { totalRead: 0 };
    let settled = false;
    let feedOffset = 0;

    const source = new Readable({
      read() {
        if (settled || (signal && signal.aborted)) {
          this.push(null);
          return;
        }
        if (feedOffset >= compressedSlice.byteLength) {
          this.push(null);
          return;
        }
        const end = Math.min(feedOffset + STREAM_INPUT_CHUNK_BYTES, compressedSlice.byteLength);
        const slice = compressedSlice.subarray(feedOffset, end);
        feedOffset = end;
        this.push(slice);
      }
    });

    const inflater = createInflateRaw({ chunkSize: STREAM_INPUT_CHUNK_BYTES });

    const cleanup = () => {
      if (signal) signal.removeEventListener('abort', onAbort);
    };

    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      source.destroy();
      inflater.destroy();
      reject(err);
    };

    const onAbort = () => {
      fail(new ZipError(
        ZipErrorCategory.ABORTED,
        'EXTRACTION_ABORTED',
        `Quá trình giải nén "${entry.path}" đã bị hủy theo yêu cầu người dùng.`,
        { entryPath: entry.path }
      ));
    };

    if (signal) signal.addEventListener('abort', onAbort, { once: true });

    inflater.on('data', (buf) => {
      if (settled) return;
      if (signal && signal.aborted) {
        onAbort();
        return;
      }
      const chunk = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
      try {
        checkStreamChunkSafety(chunk.byteLength, readState, entry, limits, tracker);
        crcStream.update(chunk);
        chunks.push(chunk);
      } catch (err) {
        fail(err);
      }
    });

    inflater.on('error', (err) => {
      fail(new ZipError(
        ZipErrorCategory.DATA_ERROR,
        'DEFLATE_DECODE_FAILED',
        `Không thể giải nén luồng Deflate của "${entry.path}": dữ liệu nén bị hỏng hoặc cắt cụt.`,
        { entryPath: entry.path, cause: err && err.message ? err.message : String(err) }
      ));
    });

    inflater.on('end', () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve({
        bytes: concatChunks(chunks, readState.totalRead),
        actualCrc32: crcStream.digest()
      });
    });

    source.pipe(inflater);
  });
}

/**
 * Giải nén một entry theo yêu cầu, thực thi chặt chẽ giới hạn tài nguyên (không thể bỏ qua),
 * hỗ trợ hủy bằng AbortSignal, giải nén theo luồng và xác thực kích thước + CRC32.
 *
 * @param {ArrayBuffer} rawBuffer
 * @param {object} entry
 * @param {number} [cdBoundary]
 * @param {{ limits?: object, signal?: AbortSignal, tracker?: import('./limits.js').ExtractionBudgetTracker }} [options]
 * @returns {Promise<Uint8Array>}
 */
export async function extractEntryBytes(rawBuffer, entry, cdBoundary = rawBuffer.byteLength, options = {}) {
  const limits = normalizeResourceLimits(options.limits);
  const { signal, tracker } = options;

  throwIfAborted(signal, entry.path);

  if (entry.isBlocked) {
    throw new ZipError(
      ZipErrorCategory.FORMAT_ERROR,
      'BLOCKED_ZIP_SLIP',
      `Tệp bị chặn bởi Pre-flight Guard: ${entry.reason}`,
      { entryPath: entry.path }
    );
  }
  if (entry.isEncrypted) {
    throw new ZipError(
      ZipErrorCategory.UNSUPPORTED_ERROR,
      'ENCRYPTED_ENTRY_UNSUPPORTED',
      'Tệp được bảo vệ bằng mật khẩu (cờ mã hóa bit 0 đang bật) — giải mã mật khẩu chưa được hỗ trợ.',
      { entryPath: entry.path }
    );
  }
  if (entry.compressionMethod !== 0 && entry.compressionMethod !== 8) {
    throw new ZipError(
      ZipErrorCategory.UNSUPPORTED_ERROR,
      'UNSUPPORTED_COMPRESSION_METHOD',
      `Phương thức nén #${entry.compressionMethod} trên "${entry.path}" chưa được hỗ trợ (chỉ hỗ trợ 0-Stored và 8-Deflate).`,
      { entryPath: entry.path, compressionMethod: entry.compressionMethod }
    );
  }

  // Kiểm tra giới hạn theo metadata trước khi cấp phát bộ nhớ
  if (entry.uncompressedSize > limits.maxEntryUncompressedBytes) {
    throw new ZipError(
      ZipErrorCategory.LIMIT_ERROR,
      'MAX_ENTRY_UNCOMPRESSED_EXCEEDED',
      `Tệp "${entry.path}" khai báo dung lượng giải nén ${formatBytes(entry.uncompressedSize)}, vượt quá giới hạn bảo vệ ${formatBytes(limits.maxEntryUncompressedBytes)} mỗi tệp.`,
      { entryPath: entry.path, declaredSize: entry.uncompressedSize, limitBytes: limits.maxEntryUncompressedBytes }
    );
  }

  if (
    entry.uncompressedSize >= limits.minBytesForRatioCheck &&
    entry.compressedSize > 0 &&
    (entry.uncompressedSize / entry.compressedSize) > limits.maxCompressionRatio
  ) {
    const declaredRatio = entry.uncompressedSize / entry.compressedSize;
    throw new ZipError(
      ZipErrorCategory.LIMIT_ERROR,
      'MAX_COMPRESSION_RATIO_EXCEEDED',
      `Tệp "${entry.path}" có tỷ lệ nén ${declaredRatio.toFixed(1)}:1, vượt quá giới hạn bảo vệ ${limits.maxCompressionRatio}:1.`,
      { entryPath: entry.path, declaredRatio, maxCompressionRatio: limits.maxCompressionRatio }
    );
  }

  if (tracker && entry.uncompressedSize > tracker.remainingBytes) {
    throw new ZipError(
      ZipErrorCategory.LIMIT_ERROR,
      'MAX_TOTAL_UNCOMPRESSED_EXCEEDED',
      `Giải nén "${entry.path}" (${formatBytes(entry.uncompressedSize)}) sẽ vượt quá ngân sách tổng giải nén tối đa (${formatBytes(tracker.maxTotalBytes)}).`,
      { entryPath: entry.path, declaredSize: entry.uncompressedSize, remainingBytes: tracker.remainingBytes }
    );
  }

  const view = new DataView(rawBuffer);
  const allBytes = new Uint8Array(rawBuffer);
  const localLayout = validateLocalHeaderConsistency(view, allBytes, entry, cdBoundary);
  const compressedSlice = allBytes.subarray(localLayout.dataStart, localLayout.dataEnd);

  let outputBytes;
  let actualCrc32;

  if (entry.compressionMethod === 0) {
    // Stored: kiểm tra ngân sách thực tế trước khi copy slice
    if (tracker) tracker.consume(compressedSlice.byteLength, entry.path);
    outputBytes = compressedSlice.slice();
    const crc = createCrc32Stream();
    crc.update(outputBytes);
    actualCrc32 = crc.digest();
  } else {
    if (compressedSlice.byteLength === 0 && entry.uncompressedSize === 0) {
      outputBytes = new Uint8Array(0);
      actualCrc32 = 0;
    } else {
      let ds = null;
      if (typeof DecompressionStream !== 'undefined') {
        try {
          ds = new DecompressionStream('deflate-raw');
        } catch (_) {
          ds = null;
        }
      }

      if (ds) {
        const res = await inflateWithWebStream(ds, compressedSlice, entry, limits, signal, tracker);
        outputBytes = res.bytes;
        actualCrc32 = res.actualCrc32;
      } else if (typeof process !== 'undefined' && process.versions && process.versions.node) {
        const res = await inflateWithNodeStream(compressedSlice, entry, limits, signal, tracker);
        outputBytes = res.bytes;
        actualCrc32 = res.actualCrc32;
      } else {
        throw new ZipError(
          ZipErrorCategory.UNSUPPORTED_ERROR,
          'MISSING_DECOMPRESSION_STREAM',
          'Trình duyệt hiện tại không hỗ trợ DecompressionStream("deflate-raw") để giải nén theo luồng an toàn.'
        );
      }
    }
  }

  throwIfAborted(signal, entry.path);

  if (outputBytes.length !== entry.uncompressedSize) {
    throw new ZipError(
      ZipErrorCategory.DATA_ERROR,
      'UNCOMPRESSED_SIZE_MISMATCH',
      `Kích thước sau giải nén của "${entry.path}" không khớp Central Directory: thực tế ${outputBytes.length} byte, khai báo ${entry.uncompressedSize} byte.`,
      { entryPath: entry.path, actualSize: outputBytes.length, expectedSize: entry.uncompressedSize }
    );
  }

  const expectedCrc32 = entry.crc32 >>> 0;
  if (actualCrc32 !== expectedCrc32) {
    throw new ZipError(
      ZipErrorCategory.DATA_ERROR,
      'CRC32_MISMATCH',
      `Kiểm tra toàn vẹn CRC32 thất bại đối với "${entry.path}": thực tế ${formatCrc32(actualCrc32)}, khai báo trong Central Directory ${formatCrc32(expectedCrc32)}. Dữ liệu có thể đã bị hỏng hoặc bị chỉnh sửa.`,
      { entryPath: entry.path, actualCrc32, expectedCrc32 }
    );
  }

  entry.crcVerified = true;
  return outputBytes;
}

export function looksLikeBinary(bytes, ext) {
  if (KNOWN_TEXT_EXTS.has(ext)) {
    const sampleLen = Math.min(bytes.length, 4096);
    for (let i = 0; i < sampleLen; i++) {
      if (bytes[i] === 0) return true;
    }
    return false;
  }
  const sampleLen = Math.min(bytes.length, 8192);
  if (sampleLen === 0) return false;
  let suspicious = 0;
  for (let i = 0; i < sampleLen; i++) {
    const b = bytes[i];
    if (b === 0) return true;
    if ((b < 7) || (b > 13 && b < 32 && b !== 27)) {
      suspicious++;
    }
  }
  return (suspicious / sampleLen) > 0.12;
}
