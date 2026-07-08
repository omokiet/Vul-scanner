# CODING RULES
- CẤM LOCAL IMPORT: Cấm import cục bộ trong thân hàm trừ khi bắt buộc và phải hỏi ý kiến.
- CẤM COMMENT THỪA: Chỉ giải thích TẠI SAO (why) ở các đoạn xử lý cực kỳ phức tạp, không giải thích code đang làm gì.
- BẮT BUỘC DÙNG CODEGRAPH MCP: Luôn ưu tiên dùng `codegraph_explore` đầu tiên để tìm hiểu code ("X hoạt động thế nào?", "X nằm ở đâu?"). Cấm dùng `grep` hoặc `view_file` mò mẫm thủ công khi chưa query qua `codegraph`.
- SỬ DỤNG CODEGRAPH_NODE: Dùng `codegraph_node` khi cần xem chi tiết code một class/hàm cụ thể thay vì view nguyên file.
