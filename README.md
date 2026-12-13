# Công cụ phân biệt thư rác (Spam Classifier) — VietOps Microservice

Ứng dụng phân loại thư rác (SPAM) song ngữ Việt - Anh và tự động quản lý danh sách đen (Blacklist), xây dựng bằng Python thuần (`scikit-learn` + `joblib` + ASGI router không phụ thuộc framework ngoài), tích hợp chuẩn **VietOps SuperTools (`FORM_API` & `EMBED_PROXY`)** và deploy trực tiếp lên **Vercel**.

## Nguồn dữ liệu & Mô hình ML

1. [KayT22/all_email_provider_domains.txt](https://gist.github.com/KayT22/e63f5753098231395e13d049ec3ae41e) — danh sách tên miền nhà cung cấp email tin cậy.
2. [said7388/suspicious-email-domains](https://github.com/said7388/suspicious-email-domains) — 234.000+ tên miền đáng ngờ / dùng một lần.
3. [sefinek/Blacklisted-Emails](https://github.com/sefinek/Blacklisted-Emails) — danh sách email spam thực tế và nội dung mẫu.

Kết hợp 5 lớp phân tích: tra cứu Blacklist cục bộ, tra cứu CSDL tên miền đáng ngờ, quét URL/email nhúng trong nội dung, mô hình ML tên miền (`char_wb` TF-IDF + LogisticRegression) và mô hình ML nội dung song ngữ + từ khóa lừa đảo.

## Cấu trúc thư mục

```text
├── api/
│   └── index.py                  # Entrypoint Vercel Python Function
├── core/
│   ├── constants.py              # URL 3 nguồn dữ liệu, danh sách provider công cộng, regex & mẫu song ngữ
│   ├── datasets.py               # Tải & cache dữ liệu GitHub/Gist, chuẩn hóa email/domain
│   ├── blacklist.py              # Quản lý blacklist JSON + TXT (thread-safe, fallback /tmp trên serverless)
│   └── classifier.py             # SpamClassifier (Domain ML + Content ML + Threat-Intel)
├── service/
│   ├── app.py                    # Application factory create_app() mount các domain router
│   ├── router.py                 # Lõi ASGI Router (prefix, middleware, alias ?route=, 404/405 Allow)
│   ├── context.py                # RequestContext đóng gói ASGI scope/headers/body/response
│   ├── http.py                   # Response helpers gắn sẵn header chuẩn VietOps
│   ├── security.py               # Xác thực chữ ký HMAC (/health, /v1/execute) & Embed Proxy (/ui/api/*)
│   ├── config.py                 # Đọc cấu hình từ biến môi trường
│   ├── routes/
│   │   ├── health.py             # GET /health (nhẹ, không load sklearn lúc cold-start)
│   │   ├── v1.py                 # POST /v1/execute (FORM_API xác thực HMAC)
│   │   ├── session.py            # GET /ui/api/session
│   │   ├── classify.py           # POST /ui/api/classify, /ui/api/batch, /ui/api/demo, GET /ui/api/stats
│   │   ├── blacklist.py          # GET/POST/DELETE /ui/api/blacklist
│   │   └── ui.py                 # GET /, /ui, /ui/
│   ├── services/
│   │   └── spam_service.py       # SpamGuardService (lazy-load model, thread-safe)
│   └── templates/
│       └── ui.py                 # Giao diện người dùng cuối (4 tab: Kiểm tra, Hàng loạt, Blacklist, Lịch sử)
├── tests/
│   └── test_service.py           # Bộ kiểm thử unit test
├── data/                         # Mô hình đã huấn luyện (spam_model.joblib) & blacklist
├── server.py                     # Chạy HTTP server cục bộ (ThreadingHTTPServer nối ASGI)
├── code.py                       # CLI (serve, train, check, demo, blacklist, interactive)
├── vercel.json                   # Rewrite route cho Vercel
└── requirements.txt
```

## Chạy cục bộ

```bash
# Chạy web app cục bộ ngay bằng Python thuần (không cần cài thư viện ngoài!)
python server.py
# hoặc qua CLI:
python code.py serve --port 4102

# Nếu cần huấn luyện lại mô hình ML cục bộ:
pip install -r requirements-train.txt
python code.py train
```

Các lệnh CLI:

```bash
python code.py train
python code.py demo
python code.py check --sender "promo@0-mail.com" --subject "Trúng thưởng" --body "Nhận quà ngay"
python code.py parse-eml path/to/email.eml --json
python code.py check-eml path/to/email.eml path/to/folder_of_emls/
python code.py check-file messages.csv inbox.xlsx archive.zip
python code.py blacklist list
python code.py interactive
```

## Endpoints

| Method | Path | Mô tả |
| --- | --- | --- |
| `GET` | `/health` | Health check chuẩn VietOps (`X-VietOps-Health-Check: 1` + HMAC `timestamp.health`) |
| `POST` | `/v1/execute` | Headless `FORM_API` (HMAC `timestamp.rawBody`), hỗ trợ `classify`, `batch_classify`, `blacklist_list`, `blacklist_add`, `blacklist_remove`, `stats` |
| `GET` | `/`, `/ui`, `/ui/` | Giao diện phân loại thư rác (Sáng/Tối theo `VIETOPS_THEME_CHANGE`, song ngữ VI/EN) |
| `GET` | `/ui/api/session` | Thông tin phiên người dùng từ VietOps Embed Proxy |
| `POST` | `/ui/api/classify` | Phân loại 1 thư và tự động cập nhật blacklist |
| `POST` | `/ui/api/parse-eml` | Trích xuất email từ tệp `.eml` / `.mbox` (JSON base64/text hoặc raw `message/rfc822`) |
| `POST` | `/ui/api/classify-eml` | Trích xuất và phân loại trực tiếp tệp `.eml` / `.mbox` (tận dụng header SPF/DKIM/DMARC & đính kèm) |
| `POST` | `/ui/api/parse-file` | Trích xuất tin nhắn từ mọi tệp tải lên (`.eml`, `.mbox`, `.csv`, `.tsv`, `.xlsx`, `.docx`, `.json`, `.jsonl`, `.txt`, `.html`, `.zip`) |
| `POST` | `/ui/api/classify-file` | Quét & phân loại SPAM trực tiếp trên mọi tệp người dùng tải lên |
| `GET` | `/ui/api/inbox/domains` | Lấy danh sách domain hộp thư tạm từ TMail (`imail.edu.vn`) |
| `POST` | `/ui/api/inbox/create` | Tạo ngẫu nhiên địa chỉ `...@imail.edu.vn` để nhận email chuyển tiếp |
| `GET` | `/ui/api/inbox/messages` | Đọc email chuyển tiếp từ hộp thư tạm, tách nguồn gửi gốc & phân tích SPAM |
| `DELETE` | `/ui/api/inbox/message` | Xóa email đã kiểm tra khỏi hộp thư tạm |
| `POST` | `/ui/api/batch` | Phân loại hàng loạt hoặc chạy 5 mẫu song ngữ (`{"demo": true}`) |
| `GET` | `/ui/api/stats` | Thống kê độ chính xác mô hình ML, CSDL miền đáng ngờ và blacklist |
| `GET`/`POST`/`DELETE` | `/ui/api/blacklist` | Tra cứu, thêm và gỡ email/tên miền khỏi blacklist |

## Triển khai Vercel & Tích hợp VietOps

1. Trên **Vercel → Project → Settings → Environment Variables**, đặt:
   - `VIETOPS_SHARED_SECRET`: khớp 100% với `sharedSecret` (`vhmac_...`) của tool trên VietOps Admin.
   - `VIETOPS_TOOL_SLUG`: slug tool đã đăng ký trên VietOps (mặc định `spam-classifying-tool`).
   - *(Tùy chọn)* `TMAIL_BASE_URL` (mặc định `https://imail.edu.vn`), `TMAIL_DEFAULT_DOMAIN` (mặc định `imail.edu.vn`), `TMAIL_API_KEY` (khóa API TMail).
2. Trên **Vercel → Project → Settings → Deployment Protection**: tắt **Vercel Authentication** để `api.vietops.com` gọi được `GET /health` không bị chặn HTTP 401.
3. Sau khi thay đổi biến môi trường, bấm **Redeploy**.

## Chạy kiểm thử

```bash
python -m unittest discover -s tests -v
```
