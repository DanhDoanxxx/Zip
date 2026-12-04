/**
 * Chunked Progressive Code Renderer planner (v1.4):
 * - Chia tệp nhiều dòng thành các lát cắt (chunk) để tránh đóng băng luồng UI.
 * - Khi cần nhảy tới một dòng mục tiêu (targetLine), ưu tiên render ngay vùng chứa dòng đó.
 */

export function planCodeChunks(totalLines, chunkSize = 300, targetLine = null) {
  if (totalLines <= 0) return [];
  const size = Math.max(50, chunkSize);
  const chunks = [];
  for (let start = 0; start < totalLines; start += size) {
    chunks.push({ start, end: Math.min(totalLines, start + size) });
  }

  if (targetLine && targetLine >= 1 && targetLine <= totalLines) {
    const targetIdx = Math.floor((targetLine - 1) / size);
    if (targetIdx > 0 && targetIdx < chunks.length) {
      // Đưa chunk mục tiêu lên đầu để người dùng thấy ngay, giữ thứ tự tăng dần cho phần còn lại
      const priority = chunks[targetIdx];
      return {
        chunks,
        priorityIndex: targetIdx,
        priorityChunk: priority
      };
    }
  }

  return {
    chunks,
    priorityIndex: 0,
    priorityChunk: chunks[0]
  };
}
