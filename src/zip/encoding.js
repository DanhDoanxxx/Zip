/**
 * Giải mã tên tệp trong ZIP, tự sửa lỗi font tiếng Việt khi cờ UTF-8 (bit 11) không bật,
 * và kiểm tra bảo vệ đường dẫn (Zip Slip, tệp rác hệ thống).
 */

export function decodeZipFilename(nameBytes, utf8Flag) {
  if (utf8Flag) {
    return {
      name: new TextDecoder('utf-8', { fatal: false }).decode(nameBytes),
      encoding: 'UTF-8',
      repaired: false
    };
  }

  let hasNonAscii = false;
  for (let i = 0; i < nameBytes.length; i++) {
    if (nameBytes[i] >= 0x80) {
      hasNonAscii = true;
      break;
    }
  }
  if (!hasNonAscii) {
    return {
      name: new TextDecoder('utf-8').decode(nameBytes),
      encoding: 'ASCII',
      repaired: false
    };
  }

  // Bước 1: Thử UTF-8 nghiêm ngặt
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(nameBytes);
    return { name: text, encoding: 'UTF-8 (tự nhận diện)', repaired: false };
  } catch (_) {
    // Không phải UTF-8 hợp lệ -> thử bảng mã tiếng Việt
  }

  // Bước 2: Thử Windows-1258 (tiếng Việt)
  try {
    const text = new TextDecoder('windows-1258', { fatal: true }).decode(nameBytes);
    return { name: text, encoding: 'Windows-1258 (đã sửa font)', repaired: true };
  } catch (_) {
    // Fallback Windows-1252
  }

  // Bước 3: Fallback Windows-1252
  try {
    const text = new TextDecoder('windows-1252', { fatal: false }).decode(nameBytes);
    return { name: text, encoding: 'Windows-1252 (đã sửa font)', repaired: true };
  } catch (_) {
    return {
      name: new TextDecoder('utf-8', { fatal: false }).decode(nameBytes),
      encoding: 'UTF-8 (dự phòng)',
      repaired: false
    };
  }
}

/**
 * Kiểm tra đường dẫn có dấu hiệu Zip Slip hay không.
 * @param {string} rawName
 * @returns {string|null} Lý do chặn hoặc null nếu an toàn
 */
export function checkZipSlip(rawName) {
  if (!rawName || rawName.includes('\0')) {
    return 'Tên đường dẫn rỗng hoặc chứa ký tự NUL';
  }
  if (rawName.startsWith('/') || rawName.startsWith('\\')) {
    return 'Đường dẫn tuyệt đối bắt đầu bằng dấu / hoặc \\';
  }
  if (/^[A-Za-z]:/.test(rawName)) {
    return 'Chứa ký tự ổ đĩa tuyệt đối (ví dụ C:)';
  }
  const normalized = rawName.replace(/\\/g, '/');
  const segments = normalized.split('/');
  for (const seg of segments) {
    if (seg === '..') {
      return 'Chứa đoạn đường dẫn ngược (..) — nguy cơ ghi đè ngoài thư mục đích';
    }
  }
  return null;
}

/**
 * Kiểm tra tệp rác hệ thống (__MACOSX/, .DS_Store, Thumbs.db).
 * @param {string} normalizedPath
 * @returns {boolean}
 */
export function isSystemJunkPath(normalizedPath) {
  const segments = normalizedPath.split('/').filter(Boolean);
  for (const seg of segments) {
    if (seg === '__MACOSX') return true;
  }
  const base = (segments[segments.length - 1] || '').toLowerCase();
  return base === '.ds_store' || base === 'thumbs.db';
}
