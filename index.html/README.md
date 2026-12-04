# ZIP Code Inspector & Extractor (v2.0.0)

Công cụ thuần trình duyệt (không cần backend, không phụ thuộc thư viện bên ngoài) hỗ trợ kiểm tra tính toàn vẹn tệp ZIP, phòng vệ ZIP Bomb cơ bản, quét tĩnh bảo mật và **phân tích kiến trúc & chất lượng dự án (Code Intelligence)** ở chế độ chỉ đọc.

## Tổng hợp các phiên bản

- **v1.1 — ZIP Integrity & Validation**: Kiểm tra CRC32 sau giải nén, đối chiếu Central Directory & Local File Header, phát hiện chồng lấn/cắt cụt dữ liệu, xử lý ZIP64 an toàn.
- **v1.2 — ZIP Bomb & Memory Safety**: 6 giới hạn tài nguyên bị khóa trần cứng (`HARD_RESOURCE_LIMITS`), giải nén Deflate theo luồng (streaming), `AbortController`, `BoundedEntryCache` (LRU).
- **v1.3 — Static Audit Engine**: Bộ quét ngữ cảnh từ vựng (`kind: 'lexical'`), đa phát hiện/dòng (`file:line:column`), quét dòng minify, phân loại 4 mức, lý do + hướng xác minh thủ công, kiến trúc `AnalyzerRegistry` sẵn sàng tích hợp AST.
- **v1.4 — UX, Accessibility & Performance**: `ModalFocusManager` (focus trap & khôi phục focus), điều hướng bàn phím Tablist/TreeView, skip-link, tương phản WCAG AA+ Light/Dark, Virtualized File Tree (5.000+ tệp), Chunked Progressive Code Reader, tối ưu vùng chạm mobile.
- **v2.0 — Code Intelligence & Project Analysis**:
  - **Project Structure Analysis (`src/intelligence/structureAnalyzer.js`)**: Nhận diện cấu trúc thư mục, phân loại tệp, phát hiện tệp trùng lặp nội dung chính xác và đánh dấu tệp có vẻ chưa được tham chiếu tĩnh (gắn nhãn `[Suy đoán]`).
  - **Dependency Analysis (`src/intelligence/dependencyAnalyzer.js`)**: Xây dựng đồ thị phụ thuộc, phát hiện phụ thuộc vòng (circular dependencies), tách bạch `verified_static` và `inferred_dynamic`.
  - **Architecture Overview (`src/intelligence/architectureAnalyzer.js`)**: Sinh sơ đồ quan hệ module dạng Mermaid (`flowchart LR`), nhận diện điểm vào, thành phần cốt lõi, điểm tập trung logic và module có dấu hiệu phụ thuộc quá mức.
  - **Code Quality (`src/intelligence/qualityAnalyzer.js`)**: Phát hiện hàm dài, khối logic trùng lặp, hàm cục bộ có dấu hiệu chưa dùng (`[Suy đoán]`) và tệp lồng khối sâu.
  - **Security Overview & Export (`src/intelligence/projectIntelligence.js`)**: Tích hợp tổng quan bảo mật v1.3 và xuất **Project Intelligence Report (`.md`)** đầy đủ.

## Cách chạy & Kiểm thử

```bash
# Chạy bằng HTTP server tĩnh bất kỳ
npx serve .

# Chạy toàn bộ bộ kiểm thử tự động (Node.js >= 18)
npm test
```

## Nguyên tắc & Giới hạn phân tích (v2.0)

- Chế độ phân tích là **chỉ đọc (read-only)**, không bao giờ tự động sửa mã nguồn.
- Không kết luận dependency không tồn tại chỉ vì không thấy import tĩnh (còn có event bus, DI, global, plugin động).
- Không kết luận tệp thừa khi chưa kiểm tra cơ chế tải động, router hoặc cấu hình build.
- Mọi kết luận đều kèm bằng chứng (`file:line`, kích thước, CRC32, số bậc đồ thị) hoặc gắn nhãn rõ `[Suy đoán]`.
