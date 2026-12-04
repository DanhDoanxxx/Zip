import { LexContext } from './lexicalScanner.js';

export const FindingClassification = Object.freeze({
  CONFIRMED_ISSUE: 'confirmed_issue',
  POTENTIAL_ISSUE: 'potential_issue',
  INFORMATIONAL: 'informational',
  FALSE_POSITIVE_CANDIDATE: 'false_positive_candidate'
});

export const ClassificationMeta = Object.freeze({
  confirmed_issue: { label: 'Vấn đề đã xác nhận', pillClass: 'pill-danger' },
  potential_issue: { label: 'Vấn đề tiềm ẩn', pillClass: 'pill-warn' },
  informational: { label: 'Thông tin tham khảo', pillClass: 'pill-accent' },
  false_positive_candidate: { label: 'Nghi vấn dương tính giả', pillClass: '' }
});

export const SeverityMeta = Object.freeze({
  high: { label: 'Cao', pillClass: 'pill-danger' },
  medium: { label: 'Trung bình', pillClass: 'pill-warn' },
  low: { label: 'Thấp', pillClass: 'pill-accent' },
  info: { label: 'Thông tin', pillClass: '' }
});

/**
 * Kiểm tra nhanh xem phía sau `innerHTML =` có phải gán chuỗi hằng số tĩnh (không có nội suy ${...}) hay không.
 */
function isStaticDomAssignment(afterText) {
  const m = /^\s*=\s*(['"])(?:\\.|(?!\1)[^\\\r\n])*\1\s*[;,\n\r)]/.exec(afterText);
  if (m) return true;
  const tpl = /^\s*=\s*`([^`$\\]|\\.)*`\s*[;,\n\r)]/.exec(afterText);
  if (tpl) return true;
  const empty = /^\s*=\s*(?:''|""|``)\s*(?:[;,\n\r)]|$)/.exec(afterText);
  return Boolean(empty);
}

/**
 * Bộ quy tắc phân tích tĩnh v1.3:
 * - Hỗ trợ nhiều match trên cùng một dòng (global regex).
 * - Phân loại rõ 4 mức: confirmed_issue, potential_issue, informational, false_positive_candidate.
 * - Không đánh đồng innerHTML với lỗ hổng XSS đã xác nhận.
 * - Kèm giải thích lý do và hướng xác minh thủ công cụ thể.
 */
export const AUDIT_RULES = [
  {
    id: 'xss',
    label: 'DOM / XSS Sink',
    regex: /\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/g,
    evaluate({ matchText, lexContext, afterText }) {
      if (lexContext === LexContext.COMMENT || lexContext === LexContext.STRING || lexContext === LexContext.TEMPLATE) {
        return {
          classification: FindingClassification.FALSE_POSITIVE_CANDIDATE,
          severity: 'low',
          reason: `Từ khóa "${matchText}" xuất hiện bên trong comment hoặc chuỗi văn bản, nhiều khả năng không phải lệnh ghi DOM thực thi.`,
          verification: 'Xác nhận đoạn khớp nằm trong ghi chú/chuỗi tĩnh và không được truyền vào cơ chế đánh giá mã động.'
        };
      }

      if ((matchText === 'innerHTML' || matchText === 'outerHTML') && isStaticDomAssignment(afterText)) {
        return {
          classification: FindingClassification.FALSE_POSITIVE_CANDIDATE,
          severity: 'low',
          reason: `Sử dụng "${matchText}" để gán chuỗi hằng số tĩnh (hoặc xóa rỗng DOM), không thấy biến động trực tiếp ngay tại phép gán.`,
          verification: 'Kiểm tra nhanh xem chuỗi gán có hoàn toàn cố định hay không; nếu chỉ xóa rỗng, có thể ưu tiên dùng textContent = "".'
        };
      }

      if (matchText === 'document.write') {
        return {
          classification: FindingClassification.POTENTIAL_ISSUE,
          severity: 'high',
          reason: '"document.write" ghi trực tiếp HTML vào luồng tài liệu, có rủi ro XSS nếu dữ liệu chứa đầu vào chưa lọc và dễ làm hỏng DOM sau khi trang đã tải.',
          verification: 'Truy ngược nguồn dữ liệu truyền vào document.write(); kiểm tra xem dữ liệu có đến từ URL/storage/API không tin cậy hay không.'
        };
      }

      return {
        classification: FindingClassification.POTENTIAL_ISSUE,
        severity: 'medium',
        reason: `Ghi HTML qua "${matchText}" có thể dẫn tới XSS nếu dữ liệu chèn vào chứa đầu vào không đáng tin cậy chưa được escape/sanitize. (Lưu ý: chỉ sử dụng ${matchText} chưa đủ để kết luận là lỗ hổng XSS đã xác nhận.)`,
        verification: 'Kiểm tra nguồn dữ liệu gán vào sink này: đã qua hàm escapeHtml/DOMPurify chưa, hay chỉ dựng từ dữ liệu tin cậy nội bộ? Cân nhắc dùng textContent hoặc DOM API nếu không cần HTML.'
      };
    }
  },
  {
    id: 'eval',
    label: 'Thực thi mã động (eval / Function)',
    regex: /\b(eval\s*\(|new\s+Function\s*\()/g,
    evaluate({ matchText, lexContext }) {
      if (lexContext !== LexContext.CODE) {
        return {
          classification: FindingClassification.FALSE_POSITIVE_CANDIDATE,
          severity: 'low',
          reason: `Mẫu "${matchText.trim()}" nằm trong comment hoặc chuỗi văn bản, không phải lời gọi thực thi trực tiếp.`,
          verification: 'Xác nhận đây chỉ là tài liệu, chuỗi mô tả hoặc pattern kiểm thử.'
        };
      }
      return {
        classification: FindingClassification.CONFIRMED_ISSUE,
        severity: 'high',
        reason: `Lời gọi "${matchText.trim()}" biên dịch và thực thi chuỗi như mã JavaScript, tạo rủi ro Code Injection nghiêm trọng và vi phạm Content Security Policy (CSP) chuẩn.`,
        verification: 'Kiểm tra nguồn chuỗi truyền vào và thay thế bằng giải pháp an toàn hơn (ví dụ JSON.parse, bảng ánh xạ hàm hoặc bộ parser chuyên dụng).'
      };
    }
  },
  {
    id: 'network',
    label: 'Mạng & URL ngoài',
    regex: /(\bfetch\s*\(|new\s+XMLHttpRequest\b|https?:\/\/[^\s"'`)<>]+)/g,
    evaluate({ matchText, lexContext }) {
      const isUrl = /^https?:\/\//i.test(matchText);
      if (isUrl) {
        if (lexContext === LexContext.COMMENT) {
          return {
            classification: FindingClassification.FALSE_POSITIVE_CANDIDATE,
            severity: 'info',
            reason: `URL ngoài (${matchText.slice(0, 60)}) nằm trong comment, thường là liên kết tài liệu tham khảo.`,
            verification: 'Không cần xử lý bảo mật trừ khi URL trỏ tới tài nguyên nội bộ nhạy cảm.'
          };
        }
        return {
          classification: FindingClassification.INFORMATIONAL,
          severity: 'info',
          reason: `Phát hiện URL ngoài "${matchText.slice(0, 70)}" trong mã nguồn/cấu hình.`,
          verification: 'Kiểm tra xem URL có được gọi lúc chạy (gửi dữ liệu ra ngoài) hay chỉ là liên kết tĩnh, và xác nhận tên miền đáng tin cậy (ưu tiên HTTPS).'
        };
      }

      if (lexContext !== LexContext.CODE) {
        return {
          classification: FindingClassification.FALSE_POSITIVE_CANDIDATE,
          severity: 'low',
          reason: `Từ khóa "${matchText.trim()}" xuất hiện trong comment hoặc chuỗi văn bản.`,
          verification: 'Xác nhận không phải lệnh gọi mạng thực tế.'
        };
      }

      return {
        classification: FindingClassification.POTENTIAL_ISSUE,
        severity: 'medium',
        reason: `Lời gọi mạng "${matchText.trim()}" gửi hoặc nhận dữ liệu qua HTTP/HTTPS — cần kiểm tra quyền riêng tư, xác thực và rủi ro SSRF/rò rỉ dữ liệu.`,
        verification: 'Kiểm tra URL đích (có bị người dùng kiểm soát không), dữ liệu gửi đi (payload/header/token) và cách xử lý phản hồi.'
      };
    }
  },
  {
    id: 'storage',
    label: 'Lưu trữ trình duyệt',
    regex: /\b(localStorage|sessionStorage)\b/g,
    evaluate({ matchText, lexContext, afterText }) {
      if (lexContext !== LexContext.CODE) {
        return {
          classification: FindingClassification.FALSE_POSITIVE_CANDIDATE,
          severity: 'info',
          reason: `"${matchText}" nằm trong comment hoặc chuỗi văn bản.`,
          verification: 'Xác nhận không có thao tác đọc/ghi Web Storage thực tế.'
        };
      }

      if (/^\s*\.\s*setItem\s*\(/.test(afterText)) {
        return {
          classification: FindingClassification.POTENTIAL_ISSUE,
          severity: 'low',
          reason: `Ghi dữ liệu vào "${matchText}.setItem(...)" — dữ liệu trong Web Storage có thể bị đọc bởi mọi script cùng origin nếu có XSS.`,
          verification: 'Kiểm tra dữ liệu được lưu: nếu chỉ là tùy chọn giao diện (theme/ngôn ngữ) thì an toàn; tránh lưu access token, mật khẩu hoặc dữ liệu nhạy cảm.'
        };
      }

      return {
        classification: FindingClassification.INFORMATIONAL,
        severity: 'info',
        reason: `Truy cập "${matchText}" trong mã nguồn.`,
        verification: 'Kiểm tra khóa lưu trữ và đảm bảo có xử lý ngoại lệ (try/catch) khi trình duyệt chặn storage.'
      };
    }
  },
  {
    id: 'import_static',
    label: 'Import tĩnh',
    regex: /\bimport\s+(?:[\s\S]{0,160}?\s+from\s+)?['"][^'"\r\n]+['"]/g,
    evaluate({ lexContext }) {
      if (lexContext !== LexContext.CODE) {
        return {
          classification: FindingClassification.FALSE_POSITIVE_CANDIDATE,
          severity: 'info',
          reason: 'Cú pháp import xuất hiện trong comment hoặc chuỗi văn bản.',
          verification: 'Xác nhận đây chỉ là ví dụ minh họa hoặc mã đã bị comment.'
        };
      }
      return {
        classification: FindingClassification.INFORMATIONAL,
        severity: 'info',
        reason: 'Khai báo phụ thuộc module tĩnh (ES Module import).',
        verification: 'Kiểm tra đường dẫn module đích (cục bộ hay CDN/thư viện ngoài) và tính độc lập của dự án.'
      };
    }
  },
  {
    id: 'import_dynamic',
    label: 'Import động',
    regex: /\bimport\s*\(/g,
    evaluate({ lexContext, afterText }) {
      if (lexContext !== LexContext.CODE) {
        return {
          classification: FindingClassification.FALSE_POSITIVE_CANDIDATE,
          severity: 'info',
          reason: 'Mẫu "import(" xuất hiện trong comment hoặc chuỗi văn bản.',
          verification: 'Xác nhận không phải lệnh nạp module động thực tế.'
        };
      }
      const isStaticSpecifier = /^\s*['"][^'"\r\n]+['"]\s*\)/.test(afterText);
      if (isStaticSpecifier) {
        return {
          classification: FindingClassification.INFORMATIONAL,
          severity: 'info',
          reason: 'Nạp module động (lazy-loading) với đường dẫn hằng số tĩnh.',
          verification: 'Kiểm tra xử lý lỗi khi tải module thất bại.'
        };
      }
      return {
        classification: FindingClassification.POTENTIAL_ISSUE,
        severity: 'medium',
        reason: 'Nạp module động "import(...)" với đường dẫn có thể chứa biến động — tiềm ẩn rủi ro nạp nhầm module ngoài ý muốn nếu đầu vào không được kiểm soát.',
        verification: 'Kiểm tra biến truyền vào import() có được giới hạn trong danh sách cho phép (allowlist) hay không.'
      };
    }
  },
  {
    id: 'todo',
    label: 'TODO / FIXME',
    regex: /\b(TODO|FIXME)\b/g,
    evaluate({ matchText, lexContext }) {
      if (lexContext === LexContext.COMMENT) {
        return {
          classification: FindingClassification.INFORMATIONAL,
          severity: 'info',
          reason: `Ghi chú "${matchText}" trong comment cho thấy phần việc chưa hoàn tất hoặc cần rà soát lại.`,
          verification: 'Đọc nội dung ghi chú để đánh giá xem có ảnh hưởng tới tính đúng đắn hoặc bảo mật trước khi phát hành hay không.'
        };
      }
      return {
        classification: FindingClassification.FALSE_POSITIVE_CANDIDATE,
        severity: 'info',
        reason: `Từ khóa "${matchText}" xuất hiện trong mã thực thi hoặc chuỗi văn bản (ví dụ tên biến/nhãn UI) thay vì comment.`,
        verification: 'Xác nhận đây là chuỗi giao diện/nhãn dữ liệu chứ không phải ghi chú công việc còn dang dở.'
      };
    }
  }
];
