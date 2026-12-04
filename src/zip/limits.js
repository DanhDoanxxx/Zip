import { ZipError, ZipErrorCategory } from './errors.js';

const MB = 1024 * 1024;

/**
 * Giới hạn tài nguyên mặc định (ưu tiên an toàn & khả năng phục hồi trên trình duyệt).
 */
export const DEFAULT_RESOURCE_LIMITS = Object.freeze({
  maxZipFileBytes: 100 * MB,           // 100 MB kích thước file ZIP tối đa
  maxEntries: 5000,                    // 5.000 entry tối đa trong 1 archive
  maxEntryUncompressedBytes: 25 * MB,  // 25 MB giải nén tối đa cho mỗi entry
  maxTotalUncompressedBytes: 150 * MB, // 150 MB tổng dung lượng giải nén tối đa
  maxCompressionRatio: 100,            // Tỷ lệ nén tối đa 100:1
  maxCacheBytes: 32 * MB,              // 32 MB bộ nhớ đệm LRU tối đa
  minBytesForRatioCheck: 64 * 1024     // Chỉ áp dụng kiểm tra tỷ lệ nén khi dữ liệu giải nén >= 64 KB
});

/**
 * Trần cứng an toàn KHÔNG THỂ VƯỢT QUA hoặc tắt từ cấu hình người dùng.
 * Ngăn người dùng vô tình tắt cơ chế bảo vệ chống ZIP Bomb / cạn kiệt RAM.
 */
export const HARD_RESOURCE_LIMITS = Object.freeze({
  maxZipFileBytes: 512 * MB,
  maxEntries: 50000,
  maxEntryUncompressedBytes: 100 * MB,
  maxTotalUncompressedBytes: 500 * MB,
  maxCompressionRatio: 200,
  maxCacheBytes: 128 * MB,
  minBytesForRatioCheck: 256 * 1024
});

export const MIN_RESOURCE_LIMITS = Object.freeze({
  maxZipFileBytes: 1024,
  maxEntries: 1,
  maxEntryUncompressedBytes: 1024,
  maxTotalUncompressedBytes: 1024,
  maxCompressionRatio: 2,
  maxCacheBytes: 64 * 1024,
  minBytesForRatioCheck: 1024
});

function clampLimit(rawValue, fallback, minVal, maxVal) {
  if (rawValue === undefined || rawValue === null || rawValue === '') return fallback;
  const num = Number(rawValue);
  if (!Number.isFinite(num) || num <= 0) return fallback;
  return Math.min(maxVal, Math.max(minVal, Math.floor(num)));
}

/**
 * Chuẩn hóa cấu hình giới hạn tài nguyên và kẹp chặt trong [MIN, HARD].
 * Không cho phép đặt 0, Infinity, NaN hoặc vượt trần cứng.
 */
export function normalizeResourceLimits(custom = {}) {
  const input = custom && typeof custom === 'object' ? custom : {};
  const maxTotal = clampLimit(
    input.maxTotalUncompressedBytes,
    DEFAULT_RESOURCE_LIMITS.maxTotalUncompressedBytes,
    MIN_RESOURCE_LIMITS.maxTotalUncompressedBytes,
    HARD_RESOURCE_LIMITS.maxTotalUncompressedBytes
  );
  const maxEntry = Math.min(
    maxTotal,
    clampLimit(
      input.maxEntryUncompressedBytes,
      DEFAULT_RESOURCE_LIMITS.maxEntryUncompressedBytes,
      MIN_RESOURCE_LIMITS.maxEntryUncompressedBytes,
      HARD_RESOURCE_LIMITS.maxEntryUncompressedBytes
    )
  );

  return Object.freeze({
    maxZipFileBytes: clampLimit(
      input.maxZipFileBytes,
      DEFAULT_RESOURCE_LIMITS.maxZipFileBytes,
      MIN_RESOURCE_LIMITS.maxZipFileBytes,
      HARD_RESOURCE_LIMITS.maxZipFileBytes
    ),
    maxEntries: clampLimit(
      input.maxEntries,
      DEFAULT_RESOURCE_LIMITS.maxEntries,
      MIN_RESOURCE_LIMITS.maxEntries,
      HARD_RESOURCE_LIMITS.maxEntries
    ),
    maxEntryUncompressedBytes: maxEntry,
    maxTotalUncompressedBytes: maxTotal,
    maxCompressionRatio: clampLimit(
      input.maxCompressionRatio,
      DEFAULT_RESOURCE_LIMITS.maxCompressionRatio,
      MIN_RESOURCE_LIMITS.maxCompressionRatio,
      HARD_RESOURCE_LIMITS.maxCompressionRatio
    ),
    maxCacheBytes: clampLimit(
      input.maxCacheBytes,
      DEFAULT_RESOURCE_LIMITS.maxCacheBytes,
      MIN_RESOURCE_LIMITS.maxCacheBytes,
      HARD_RESOURCE_LIMITS.maxCacheBytes
    ),
    minBytesForRatioCheck: clampLimit(
      input.minBytesForRatioCheck,
      DEFAULT_RESOURCE_LIMITS.minBytesForRatioCheck,
      MIN_RESOURCE_LIMITS.minBytesForRatioCheck,
      HARD_RESOURCE_LIMITS.minBytesForRatioCheck
    )
  });
}

/**
 * Bộ theo dõi ngân sách giải nén tích lũy thực tế trong một phiên làm việc hoặc một tác vụ hàng loạt.
 * Đảm bảo tổng số byte giải nén thực tế không bao giờ vượt quá maxTotalUncompressedBytes.
 */
export class ExtractionBudgetTracker {
  constructor(maxTotalBytes) {
    this.maxTotalBytes = maxTotalBytes;
    this.totalExtractedBytes = 0;
  }

  get remainingBytes() {
    return Math.max(0, this.maxTotalBytes - this.totalExtractedBytes);
  }

  consume(deltaBytes, entryPath) {
    const next = this.totalExtractedBytes + deltaBytes;
    if (next > this.maxTotalBytes) {
      throw new ZipError(
        ZipErrorCategory.LIMIT_ERROR,
        'MAX_TOTAL_UNCOMPRESSED_EXCEEDED',
        `Tổng dung lượng giải nén thực tế (${next} byte) vượt quá giới hạn tối đa ${this.maxTotalBytes} byte khi xử lý "${entryPath}". Tiến trình đã dừng để bảo vệ bộ nhớ.`,
        { entryPath, actualTotalBytes: next, maxTotalBytes: this.maxTotalBytes }
      );
    }
    this.totalExtractedBytes = next;
  }

  reset(newMaxTotalBytes) {
    if (typeof newMaxTotalBytes === 'number' && newMaxTotalBytes > 0) {
      this.maxTotalBytes = newMaxTotalBytes;
    }
    this.totalExtractedBytes = 0;
  }
}
