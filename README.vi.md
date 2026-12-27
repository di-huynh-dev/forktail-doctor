<p align="center">
  <img src="docs/brand/forktail-doctor.png" width="112" height="112" alt="Biểu tượng Forktail Doctor" />
</p>

<h1 align="center">Forktail Doctor</h1>

<p align="center">Rà soát bảo mật cục bộ cho các repository bạn quản lý.</p>

<p align="center">
  <a href="README.md">English</a> · <strong>Tiếng Việt</strong> ·
  <a href="docs/user-guide.md">Hướng dẫn chi tiết (EN)</a> ·
  <a href="crates/doctor-sdk/README.md">Rust SDK</a> ·
  <a href="bench/README.md">Benchmark</a>
</p>

Forktail Doctor tập hợp các vấn đề được báo cáo, phạm vi kiểm tra và lịch sử xử lý ở một nơi. Bạn có thể dùng CLI để chạy công cụ đã cài hoặc nhập báo cáo, dùng dashboard để chọn việc cần sửa trước, rồi áp dụng chính sách phát hành cho một revision cụ thể. Dữ liệu được lưu trên máy và ứng dụng không yêu cầu tài khoản.

Doctor hoạt động độc lập. [Forktail](https://github.com/di-huynh-dev/forktail) là ứng dụng Git desktop trong cùng bộ công cụ, dùng để quản lý repo và review pull request.

## Bắt đầu

Cài Git, Rust stable, Node.js 24 và pnpm 11.25.0. Từ thư mục gốc của repo, build ứng dụng rồi nhập báo cáo mẫu vào một thư mục dữ liệu riêng.

```sh
pnpm install --frozen-lockfile
pnpm build
cargo build --release --locked

./target/release/forktail-doctor import --project . --data-dir ../forktail-doctor-demo-data \
  --format sarif --input fixtures/sample.sarif
./target/release/forktail-doctor web --project . --data-dir ../forktail-doctor-demo-data
```

Mở địa chỉ cục bộ mà CLI in ra. Demo dùng báo cáo đi kèm, không cần cài công cụ quét. Dùng thư mục dữ liệu mới cho lần thử đầu tiên. Trên Windows, tên tệp thực thi là `forktail-doctor.exe`. Xem [hướng dẫn build](docs/user-guide.md#development) nếu bạn chỉ cần CLI.

## Phạm vi hỗ trợ

| Nhóm | Khả năng hiện tại |
| --- | --- |
| Dependency | Chạy Yarn, Bun hoặc npm audit đã cài cho [các lockfile được hỗ trợ](docs/user-guide.md#scanning-a-project). Bộ đánh giá offline riêng đang ở mức **preview** cho Yarn Classic với snapshot npm OSV do bạn cung cấp. |
| Mã nguồn và secret | Chạy Semgrep, Gitleaks đã cài hoặc nhập báo cáo. Trang Coverage hiển thị công cụ thiếu, lần kiểm tra lỗi và phạm vi còn thiếu. |
| Container và hạ tầng | Nhập báo cáo SARIF tương ứng. |
| So sánh với OSV-Scanner | Nhập JSON và thông tin lần chạy. So sánh với kết quả Doctor khi revision, phạm vi, lockfile và dữ liệu advisory trùng nhau. Tích hợp đang ở mức **preview**. |
| Review và theo dõi | Xem Findings, Coverage và Fix Center. Lưu quyết định và đối chiếu các báo cáo theo thời gian. Xác nhận đã sửa cần bằng chứng từ lần kiểm tra sau có thể so sánh. |
| Chính sách và giám sát | Khai báo phạm vi bắt buộc cho gate. Lưu kết quả offline cùng thông tin snapshot và đánh giá lại inventory đã lưu khi có dữ liệu mới và lệnh định kỳ được chạy. |

## Luồng sử dụng

- **Kiểm tra repo.** Xem [công cụ, tùy chọn mạng và phạm vi](docs/user-guide.md#scanning-a-project). Mở Coverage trước khi diễn giải số vấn đề trong báo cáo.
- **Đánh giá dependency offline.** Chuẩn bị lockfile Yarn Classic, manifest tương ứng và tệp advisory npm OSV. Lưu kết quả cùng thông tin snapshot để xem trong dashboard. [Hướng dẫn đánh giá offline](docs/user-guide.md#offline-dependency-assessment-preview)
- **So sánh hoặc xét duyệt revision.** Đối chiếu revision, phạm vi và dữ liệu advisory trước khi so sánh. Khi quyết định phát hành, khai báo phạm vi bắt buộc và chọn policy phù hợp. [So sánh OSV-Scanner](docs/user-guide.md#comparing-with-osv-scanner) · [Kiểm tra phát hành](docs/user-guide.md#checking-a-change)
- **Đọc kết quả đo.** Benchmark đo riêng độ chính xác khi nhập báo cáo, độ đầy đủ của inventory và kết quả phát hiện theo nhãn. Số liệu công bố của bộ dò áp dụng cho các mẫu Yarn Classic tổng hợp đã đo. [Phương pháp và kết quả](bench/README.md)

## Dữ liệu và quyền riêng tư

Báo cáo và lịch sử nằm trong SQLite trên máy. Dùng `--data-dir` nếu muốn đổi thư mục. Luồng đánh giá Yarn Classic đọc tệp advisory do bạn cung cấp. Audit online, tra cứu advisory và tải bộ rule mặc định có yêu cầu kết nối riêng. Xem [mô tả dữ liệu và công cụ](docs/user-guide.md#your-data) trước khi cấu hình.

[Phát triển và kiểm thử](docs/user-guide.md#development) · [Giấy phép Apache 2.0](LICENSE)
