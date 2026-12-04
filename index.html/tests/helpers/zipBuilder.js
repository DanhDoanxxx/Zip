import zlib from 'node:zlib';
import { computeCrc32 } from '../../src/zip/crc32.js';

function u16(val) {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(val & 0xFFFF, 0);
  return b;
}

function u32(val) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(val >>> 0, 0);
  return b;
}

function u64(val) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(val), 0);
  return b;
}

/**
 * Xây dựng tệp ZIP nhị phân tùy biến (hỗ trợ cả ZIP hợp lệ lẫn các trường hợp cố tình tạo lỗi để test).
 */
export function buildCustomZip(entrySpecs, archiveOpts = {}) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;

  for (const spec of entrySpecs) {
    const contentBuf = Buffer.isBuffer(spec.content)
      ? spec.content
      : Buffer.from(spec.content ?? '', 'utf8');

    const method = spec.method ?? 0; // 0 = Stored, 8 = Deflate
    let compressedBuf;
    if (spec.rawCompressed !== undefined) {
      compressedBuf = Buffer.from(spec.rawCompressed);
    } else if (method === 8) {
      compressedBuf = zlib.deflateRawSync(contentBuf);
    } else {
      compressedBuf = contentBuf;
    }

    const actualCrc = computeCrc32(new Uint8Array(contentBuf));
    const cdCrc = spec.cdCrc ?? actualCrc;
    const lfhCrc = spec.lfhCrc ?? (spec.dataDescriptor ? 0 : actualCrc);

    const cdNameBuf = Buffer.isBuffer(spec.name) ? spec.name : Buffer.from(spec.name, 'utf8');
    const lfhNameBuf = spec.lfhName !== undefined
      ? (Buffer.isBuffer(spec.lfhName) ? spec.lfhName : Buffer.from(spec.lfhName, 'utf8'))
      : cdNameBuf;

    const baseFlags = (spec.utf8 === false ? 0 : 0x0800)
      | (spec.encrypted ? 0x0001 : 0)
      | (spec.dataDescriptor ? 0x0008 : 0);
    const cdFlags = spec.cdFlags ?? baseFlags;
    const lfhFlags = spec.lfhFlags ?? baseFlags;

    const cdMethod = spec.cdMethod ?? method;
    const lfhMethod = spec.lfhMethod ?? method;

    const cdCompSize = spec.cdCompressedSize ?? compressedBuf.length;
    const cdUncompSize = spec.cdUncompressedSize ?? contentBuf.length;

    const lfhCompSize = spec.lfhCompressedSize ?? (spec.dataDescriptor ? 0 : compressedBuf.length);
    const lfhUncompSize = spec.lfhUncompressedSize ?? (spec.dataDescriptor ? 0 : contentBuf.length);

    let lfhExtra = spec.lfhExtra ?? Buffer.alloc(0);
    let cdExtra = spec.cdExtra ?? Buffer.alloc(0);

    let lfhCompField = lfhCompSize;
    let lfhUncompField = lfhUncompSize;
    let cdCompField = cdCompSize;
    let cdUncompField = cdUncompSize;
    let cdOffsetField = spec.cdLocalHeaderOffset ?? offset;

    if (spec.forceZip64Extra) {
      const z64Uncomp = spec.zip64UncompressedSize ?? BigInt(cdUncompSize);
      const z64Comp = spec.zip64CompressedSize ?? BigInt(cdCompSize);
      const z64Off = spec.zip64LocalHeaderOffset ?? BigInt(offset);

      lfhUncompField = 0xFFFFFFFF;
      lfhCompField = 0xFFFFFFFF;
      lfhExtra = spec.lfhExtra ?? Buffer.concat([u16(0x0001), u16(16), u64(z64Uncomp), u64(z64Comp)]);

      cdUncompField = 0xFFFFFFFF;
      cdCompField = 0xFFFFFFFF;
      cdOffsetField = 0xFFFFFFFF;
      cdExtra = spec.cdExtra ?? Buffer.concat([u16(0x0001), u16(24), u64(z64Uncomp), u64(z64Comp), u64(z64Off)]);
    }

    const lfh = Buffer.concat([
      u32(spec.lfhSignature ?? 0x04034B50),
      u16(spec.forceZip64Extra ? 45 : 20),
      u16(lfhFlags),
      u16(lfhMethod),
      u16(0), // mod time
      u16(0), // mod date
      u32(lfhCrc),
      u32(lfhCompField),
      u32(lfhUncompField),
      u16(lfhNameBuf.length),
      u16(lfhExtra.length),
      lfhNameBuf,
      lfhExtra
    ]);

    const dd = spec.dataDescriptor
      ? Buffer.concat([u32(0x08074B50), u32(cdCrc), u32(compressedBuf.length), u32(contentBuf.length)])
      : Buffer.alloc(0);

    const localChunk = Buffer.concat([lfh, compressedBuf, dd]);
    const currentOffset = offset;
    localParts.push(localChunk);
    offset += localChunk.length;

    const cd = Buffer.concat([
      u32(spec.cdSignature ?? 0x02014B50),
      u16(spec.forceZip64Extra ? 45 : 20),
      u16(spec.forceZip64Extra ? 45 : 20),
      u16(cdFlags),
      u16(cdMethod),
      u16(0),
      u16(0),
      u32(cdCrc),
      u32(cdCompField),
      u32(cdUncompField),
      u16(cdNameBuf.length),
      u16(cdExtra.length),
      u16(0), // comment len
      u16(spec.diskStartNumber ?? 0),
      u16(0),
      u32(0),
      u32(spec.forceZip64Extra ? 0xFFFFFFFF : (spec.cdLocalHeaderOffset ?? currentOffset)),
      cdNameBuf,
      cdExtra
    ]);
    cdParts.push(cd);
  }

  const localBlob = Buffer.concat(localParts);
  const cdExtraTrailing = archiveOpts.cdTrailingBytes ?? Buffer.alloc(0);
  const cdBlob = Buffer.concat([...cdParts, cdExtraTrailing]);
  const cdOffset = archiveOpts.cdOffset ?? localBlob.length;
  const cdSize = archiveOpts.cdSize ?? cdBlob.length;
  const totalEntries = archiveOpts.totalEntries ?? entrySpecs.length;
  const entriesOnDisk = archiveOpts.entriesOnDisk ?? totalEntries;

  let zip64Parts = Buffer.alloc(0);
  let eocdTotalEntries = totalEntries;
  let eocdEntriesOnDisk = entriesOnDisk;
  let eocdCdSize = cdSize;
  let eocdCdOffset = cdOffset;

  if (archiveOpts.forceZip64Eocd) {
    const zip64EocdOffset = localBlob.length + cdBlob.length;
    const z64EntriesOnDisk = archiveOpts.zip64EntriesOnDisk ?? BigInt(entriesOnDisk);
    const z64TotalEntries = archiveOpts.zip64TotalEntries ?? BigInt(totalEntries);
    const z64CdSize = archiveOpts.zip64CdSize ?? BigInt(cdSize);
    const z64CdOffset = archiveOpts.zip64CdOffset ?? BigInt(cdOffset);

    const zip64Eocd = Buffer.concat([
      u32(0x06064B50),
      u64(44n),
      u16(45),
      u16(45),
      u32(archiveOpts.diskNumber ?? 0),
      u32(archiveOpts.cdStartDisk ?? 0),
      u64(z64EntriesOnDisk),
      u64(z64TotalEntries),
      u64(z64CdSize),
      u64(z64CdOffset)
    ]);

    const zip64Locator = Buffer.concat([
      u32(0x07064B50),
      u32(archiveOpts.zip64LocatorDisk ?? 0),
      u64(archiveOpts.zip64EocdOffsetOverride ?? BigInt(zip64EocdOffset)),
      u32(archiveOpts.zip64TotalDisks ?? 1)
    ]);

    zip64Parts = Buffer.concat([zip64Eocd, zip64Locator]);
    eocdEntriesOnDisk = 0xFFFF;
    eocdTotalEntries = 0xFFFF;
    eocdCdSize = 0xFFFFFFFF;
    eocdCdOffset = 0xFFFFFFFF;
  }

  const commentBuf = Buffer.from(archiveOpts.comment ?? '', 'utf8');
  const eocd = Buffer.concat([
    u32(0x06054B50),
    u16(archiveOpts.diskNumber ?? 0),
    u16(archiveOpts.cdStartDisk ?? 0),
    u16(eocdEntriesOnDisk),
    u16(eocdTotalEntries),
    u32(eocdCdSize),
    u32(eocdCdOffset),
    u16(commentBuf.length),
    commentBuf
  ]);

  const finalBuf = Buffer.concat([localBlob, cdBlob, zip64Parts, eocd]);
  return finalBuf.buffer.slice(finalBuf.byteOffset, finalBuf.byteOffset + finalBuf.byteLength);
}
