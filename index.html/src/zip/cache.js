/**
 * Bộ nhớ đệm LRU giới hạn dung lượng chặt chẽ cho dữ liệu đã giải nén (Uint8Array).
 * - Chỉ lưu duy nhất 1 bản sao nhị phân (tránh giữ song song Uint8Array + String trong RAM).
 * - Tự động loại bỏ mục cũ nhất khi vượt quá maxBytes.
 * - Không lưu vào cache các tệp đơn lẻ chiếm hơn 50% dung lượng cache.
 */
export class BoundedEntryCache {
  constructor(maxBytes) {
    this.maxBytes = Math.max(64 * 1024, maxBytes);
    this.currentBytes = 0;
    this.map = new Map();
    this.evictions = 0;
  }

  get(key) {
    const item = this.map.get(key);
    if (!item) return undefined;
    // Cập nhật thứ tự LRU (đưa về cuối Map)
    this.map.delete(key);
    this.map.set(key, item);
    return item;
  }

  has(key) {
    return this.map.has(key);
  }

  set(key, bytes) {
    if (!(bytes instanceof Uint8Array)) return false;
    const size = bytes.byteLength;

    // Không lưu mục đơn lẻ quá lớn vào cache để tránh đẩy toàn bộ mục khác ra khỏi RAM
    if (size > Math.floor(this.maxBytes / 2)) {
      if (this.map.has(key)) this.delete(key);
      return false;
    }

    if (this.map.has(key)) {
      const old = this.map.get(key);
      this.currentBytes -= old.byteLength;
      this.map.delete(key);
    }

    while (this.currentBytes + size > this.maxBytes && this.map.size > 0) {
      const oldestKey = this.map.keys().next().value;
      const oldestVal = this.map.get(oldestKey);
      this.map.delete(oldestKey);
      this.currentBytes -= oldestVal.byteLength;
      this.evictions++;
    }

    this.map.set(key, bytes);
    this.currentBytes += size;
    return true;
  }

  delete(key) {
    const old = this.map.get(key);
    if (!old) return false;
    this.currentBytes -= old.byteLength;
    return this.map.delete(key);
  }

  setMaxBytes(newMaxBytes) {
    this.maxBytes = Math.max(64 * 1024, newMaxBytes);
    while (this.currentBytes > this.maxBytes && this.map.size > 0) {
      const oldestKey = this.map.keys().next().value;
      const oldestVal = this.map.get(oldestKey);
      this.map.delete(oldestKey);
      this.currentBytes -= oldestVal.byteLength;
      this.evictions++;
    }
  }

  clear() {
    this.map.clear();
    this.currentBytes = 0;
  }

  getStats() {
    return {
      entries: this.map.size,
      currentBytes: this.currentBytes,
      maxBytes: this.maxBytes,
      evictions: this.evictions
    };
  }
}
