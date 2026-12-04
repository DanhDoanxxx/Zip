/**
 * Phân loại lỗi chuẩn cho ZIP Integrity & Safety Engine (v1.2).
 * - FORMAT_ERROR: Cấu trúc nhị phân ZIP sai chuẩn, bị cắt cụt, chồng lấn hoặc header không nhất quán.
 * - DATA_ERROR: Dữ liệu sau giải nén hỏng (CRC32 sai, kích thước thực tế không khớp, luồng Deflate lỗi).
 * - UNSUPPORTED_ERROR: Định dạng hoặc tính năng ZIP hợp lệ nhưng chưa được hỗ trợ.
 * - LIMIT_ERROR: Archive hoặc tiến trình giải nén vượt giới hạn tài nguyên bảo vệ (ZIP Bomb / RAM).
 * - ABORTED: Quá trình giải nén hoặc quét bị người dùng hủy giữa chừng.
 */
export const ZipErrorCategory = Object.freeze({
  FORMAT_ERROR: 'FORMAT_ERROR',
  DATA_ERROR: 'DATA_ERROR',
  UNSUPPORTED_ERROR: 'UNSUPPORTED_ERROR',
  LIMIT_ERROR: 'LIMIT_ERROR',
  ABORTED: 'ABORTED'
});

export const ZipErrorCategoryLabel = Object.freeze({
  FORMAT_ERROR: 'Lỗi định dạng ZIP',
  DATA_ERROR: 'Lỗi toàn vẹn dữ liệu',
  UNSUPPORTED_ERROR: 'Định dạng chưa hỗ trợ',
  LIMIT_ERROR: 'Vượt giới hạn an toàn tài nguyên',
  ABORTED: 'Đã hủy thao tác'
});

export class ZipError extends Error {
  /**
   * @param {'FORMAT_ERROR'|'DATA_ERROR'|'UNSUPPORTED_ERROR'|'LIMIT_ERROR'|'ABORTED'} category
   * @param {string} code
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(category, code, message, details = {}) {
    super(message);
    this.name = 'ZipError';
    this.category = category;
    this.code = code;
    this.details = details;
  }
}

export function isZipError(err) {
  return err instanceof ZipError || (err && err.name === 'ZipError' && typeof err.category === 'string');
}

export function formatZipErrorLabel(err) {
  if (isZipError(err)) {
    return ZipErrorCategoryLabel[err.category] || err.category;
  }
  return 'Lỗi xử lý tệp';
}
