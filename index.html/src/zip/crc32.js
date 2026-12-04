/**
 * Thuật toán CRC32 chuẩn IEEE 802.3 (polynomial 0xEDB88320, reflected)
 * hỗ trợ cả tính một lần và cập nhật theo luồng (streaming chunks).
 */
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

/**
 * Tạo bộ tính CRC32 theo luồng cho từng chunk byte.
 */
export function createCrc32Stream() {
  let crc = 0xFFFFFFFF;
  return {
    update(bytes) {
      for (let i = 0; i < bytes.length; i++) {
        crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xFF] ^ (crc >>> 8);
      }
    },
    digest() {
      return (crc ^ 0xFFFFFFFF) >>> 0;
    }
  };
}

/**
 * Tính CRC32 không dấu 32-bit cho một mảng byte.
 * @param {Uint8Array} bytes
 * @returns {number} Unsigned 32-bit integer
 */
export function computeCrc32(bytes) {
  const stream = createCrc32Stream();
  stream.update(bytes);
  return stream.digest();
}

/**
 * Định dạng giá trị CRC32 thành chuỗi hex 8 ký tự in hoa (ví dụ: 0xCBF43926).
 * @param {number} value
 * @returns {string}
 */
export function formatCrc32(value) {
  return '0x' + ((value >>> 0).toString(16).padStart(8, '0').toUpperCase());
}
