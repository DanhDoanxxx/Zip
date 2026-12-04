# Changelog

## [2.0.0] — Code Intelligence & Project Analysis

### Thêm mới
- `src/intelligence/structureAnalyzer.js`: Phân loại tệp theo vai trò, thống kê thư mục cấp 1, phát hiện tệp trùng lặp nội dung chính xác và tệp có vẻ chưa được tham chiếu tĩnh (gắn nhãn suy đoán).
- `src/intelligence/dependencyAnalyzer.js`: Phân tích import/export/require/HTML, tách bạch `verified_static` và `inferred_dynamic`, phát hiện phụ thuộc vòng.
- `src/intelligence/architectureAnalyzer.js`: Sinh sơ đồ quan hệ module Mermaid (`flowchart LR`), nhận diện điểm vào, thành phần cốt lõi, điểm tập trung logic và module phụ thuộc quá mức.
- `src/intelligence/qualityAnalyzer.js`: Phát hiện hàm dài, khối logic trùng lặp chuẩn hóa, hàm cục bộ có dấu hiệu chưa dùng và cấu trúc lồng sâu.
- `src/intelligence/projectIntelligence.js`: Điều phối phân tích 1 lượt (chỉ đọc) kết hợp Security Overview v1.3 và xuất báo cáo `Project Intelligence Report (.md)`.
- Tab thứ 4 **Phân tích kiến trúc** trên giao diện (`index.html`, `src/app.js`) và bộ test `tests/codeIntelligence.test.js`.


## [1.4.0] — UX, Accessibility & Performance

### Thêm mới
- `src/ui/a11y.js`: `ModalFocusManager` (focus trap, Escape, trả focus về trigger/fallback), `setupTablistKeyboard()` (WAI-ARIA Tablist), `computeContrastRatio()` (WCAG 2.1).
- `src/ui/virtualTree.js`: Virtualized File Tree (`flattenVisibleTree`, `computeVirtualWindow`, `resolveTreeKeyAction`) giúp cây thư mục mượt với 5.000+ tệp và hỗ trợ điều hướng bàn phím đầy đủ.
- `src/ui/codeRenderer.js`: `planCodeChunks()` hỗ trợ render từng phần (progressive chunking) qua `requestAnimationFrame` cho tệp mã nguồn lớn.
- `tests/uxA11yPerf.test.js`: 6 ca kiểm thử tự động cho độ tương phản WCAG AA Light/Dark, focus trap/restore, hiệu năng cây 5.000 tệp, bàn phím TreeView, chunking 10.000 dòng và cấu trúc semantic HTML/ARIA.
- Thanh trạng thái nạp ZIP `#archiveLoadingBanner` (`role="status"`, `aria-live="polite"`) và skip-link "Bỏ qua tới nội dung chính".

### Cải thiện
- Nâng độ tương phản `--text-muted`, `--text-secondary`, `--tok-comment` trong cả Light Mode và Dark Mode đạt chuẩn WCAG AA (>= 4.5:1).
- Tối ưu kích thước vùng chạm (>= 40–44px) cho nút bấm, chip lọc, tab và hàng cây thư mục trên thiết bị cảm ứng và màn hình `<= 900px`.
- Bổ sung `aria-expanded` và khôi phục focus khi đóng Mobile Drawer; loại bỏ `backdrop-filter: blur(2px)` không cần thiết.


## [1.3.0] — Static Audit Engine

### Thêm mới
- `src/audit/lexicalScanner.js`: Bộ quét trạng thái từ vựng (`CODE`, `COMMENT`, `STRING`, `TEMPLATE` với `${...}`), tính chính xác `line:column`, nhận diện tệp minify và trích đoạn bằng chứng cửa sổ quanh cột phát hiện.
- `src/audit/rules.js`: Mô hình phân loại 4 mức (`confirmed_issue`, `potential_issue`, `informational`, `false_positive_candidate`), giải thích lý do và hướng xác minh thủ công cho từng quy tắc.
- `src/audit/analyzerRegistry.js`: Kiến trúc `AnalyzerRegistry` mở rộng cho phép tích hợp plugin AST parser (`kind: 'ast'`) sau này mà không phụ thuộc thư viện ngoài ở bản mặc định.
- `formatAuditReportMarkdown()` trong `src/audit/staticAudit.js` và nút **Xuất báo cáo Audit (.md)** trên giao diện.
- `tests/staticAudit.test.js`: 9 ca kiểm thử cho đa phát hiện/dòng, vị trí `line:column`, `innerHTML`, `eval` trong code vs comment/chuỗi/template, dòng minify > 10.000 ký tự, `TODO/FIXME`, `localStorage`, plugin AST trên `AnalyzerRegistry`, và cảnh báo 0 phát hiện.

### Thay đổi
- Không còn bỏ qua dòng dài (> 4.000 ký tự); áp trần 400 phát hiện/tệp kèm cờ `truncated`.
- Không còn gán cứng `innerHTML` là lỗ hổng XSS xác nhận.
- Giao diện Tab Static Audit bổ sung bộ lọc 4 mức phân loại, nhãn loại bộ phân tích (`lexical`), cảnh báo giới hạn bảo mật và chi tiết lý do/hướng xác minh trên từng mục.


## v1.2.0 — ZIP Bomb & Memory Safety

### Nâng cấp chính
- **Giới hạn tài nguyên cấu hình được kèm trần cứng (`src/zip/limits.js`)**: Bổ sung 6 tham số giới hạn (`maxZipFileBytes`, `maxEntries`, `maxEntryUncompressedBytes`, `maxTotalUncompressedBytes`, `maxCompressionRatio`, `maxCacheBytes`), kẹp chặt trong `HARD_RESOURCE_LIMITS` để người dùng không thể vô tình tắt hoặc vượt ngưỡng bảo vệ.
- **Giải nén Deflate theo luồng an toàn (`src/zip/parser.js`, `src/zip/crc32.js`)**: Thay `new Response(stream).arrayBuffer()` bằng đọc từng chunk qua `ReadableStream.getReader()` (và `zlib.createInflateRaw` theo chunk 16 KB cho Node < 20.12), cập nhật CRC32 theo luồng và ngắt luồng ngay khi dữ liệu thực tế vượt giới hạn hoặc vượt metadata khai báo.
- **Hủy quá trình giải nén & quét (`AbortController` / `AbortSignal`)**: Hỗ trợ hủy tức thì khi mở tệp, chạy Static Audit và xuất gói Markdown.
- **Quản lý RAM & giải phóng phiên (`src/zip/cache.js`, `src/app.js`)**: Thay 2 Map cache không giới hạn (`inflateCache` + `textCache`) bằng 1 `BoundedEntryCache` chuẩn LRU chỉ lưu `Uint8Array`; tự động giải phóng cache, `rawBuffer` và `Blob` URL khi đổi ZIP, bấm **Đóng phiên**, hoặc sự kiện `pagehide`.
- **Gỡ bỏ nút bỏ qua cảnh báo ZIP Bomb**: Archive vượt ngưỡng vẫn có thể duyệt cây thư mục an toàn, nhưng mọi tệp vượt giới hạn bị chặn giải nén cứng kèm cảnh báo rõ ràng.
- **Mở rộng phân loại lỗi (`src/zip/errors.js`)**: Bổ sung nhóm `LIMIT_ERROR` và `ABORTED`.
- **Bộ kiểm thử mới (`tests/zipSafety.test.js`)**: Bổ sung 9 ca kiểm thử chuyên sâu cho ZIP Bomb, metadata giả mạo, nhiều entry nhỏ, ngân sách tổng, hủy giữa chừng, trần cứng và LRU cache.

## v1.1.0 — ZIP Integrity & Validation
- Tách kiến trúc ES Modules, bổ sung CRC32, kiểm tra nhất quán CD ↔ LFH, xử lý ZIP64 bằng `BigInt`, phát hiện cắt cụt/chồng lấn và phân loại lỗi `FORMAT_ERROR` / `DATA_ERROR` / `UNSUPPORTED_ERROR`.
