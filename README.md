# Đánh giá Độ mạnh Mật khẩu bằng Mô hình Đoán Ngoại tuyến có Giới hạn

> **Bài báo tham chiếu (Q1)**: McGregor, R., Reaiche, C., Boyle, S., & Corral de Zubielqui, G. (2025). *"Consumer perceptions of personal cyber awareness, knowledge, and risk"*. *Journal of Cybersecurity*, 11(1), `tyaf029`, 1–14 — DOI: [10.1093/cybsec/tyaf029](https://doi.org/10.1093/cybsec/tyaf029)

---

## Nguồn Dữ liệu và Giấy phép

- **Tên bộ dữ liệu**: **Password Weakness and Level Dataset (PWLDS)** — Phiên bản **1.2** (*Infinitode Pty Ltd*).
- **Nguồn tải công khai (cố định commit tái lập)**:
  - GitHub: `https://github.com/Infinitode/PWLDS/tree/c16f18d080e41b54da727445d0505f2c74d53f6a`
  - Hugging Face: `https://huggingface.co/datasets/InfinitodeLTD/PWLDS` (revision `25057b798c9866c3705591985d7965b2b9fc2760`)
- **Giấy phép sử dụng**: **Creative Commons Attribution 4.0 International (`CC-BY-4.0`)** — cho phép tải, sao chép, trích xuất dẫn xuất và tái phân phối hợp pháp phục vụ nghiên cứu học thuật khi ghi rõ nguồn tác giả.
- **Ràng buộc an toàn & đạo đức**:
  - Là dữ liệu mật khẩu tổng hợp (synthetic benchmark), **0% mật khẩu thật của người dùng**, **0% dữ liệu rò rỉ trái phép** và **không chứa thông tin định danh cá nhân (Zero PII)**.
  - Tập kiểm thử chỉ được đánh giá thông qua kho băm an toàn có `salt` ngẫu nhiên 16 byte riêng biệt (`SHA-256(salt || pwd)` và `Argon2id` chuẩn OWASP).
- **Kiểm chứng toàn vẹn & chống rò rỉ**:
  - Mã băm kiểm chứng **SHA-256**, ngày tải, schema và thống kê dữ liệu gốc được lưu tự động trong `data/raw/raw_manifest.json`.
  - Mỗi seed (`42`, `123`, `2026`) lấy mẫu phân tầng `6.000` mật khẩu từ 5 phân lớp (`very_weak`, `weak`, `average`, `strong`, `very_strong`), khử trùng lặp toàn cục và chia `4.200 Train / 1.800 Test` đảm bảo **Zero Data Leakage** (`Train ∩ Test = ∅`, lưu xác nhận tại `artifacts/manifest_seed_*.json`).

---

## Câu lệnh Chạy Đồ án và Chạy Demo

### Chạy toàn bộ đồ án tự động
```powershell
.\run_all.bat
```
### Chạy từng bước của đồ án (Thủ công)
```powershell
# Bước 1: Tạo môi trường ảo và cài đặt thư viện (chỉ cần chạy lần đầu)
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt

# Bước 2: Chuẩn bị dữ liệu PWLDS, kiểm tra SHA-256 và chia Train/Test (3 seed)
.\venv\Scripts\python.exe -m scripts.prepare_data

# Bước 3: Chạy bộ 26 bài kiểm thử tự động (Unit / Integration / Negative)
.\venv\Scripts\python.exe -m pytest tests/ -v

# Bước 4: Chạy pipeline thực nghiệm chính qua 3 seed và xuất bảng/biểu đồ
.\venv\Scripts\python.exe run_experiments.py
```
.venv\Scripts\Activate.ps1
### Câu lệnh chạy Demo (`demo_cli.py`)
```powershell
# 1. Demo chế độ tương tác (nhập mật khẩu trực tiếp từ bàn phím)
.\venv\Scripts\python.exe demo_cli.py

# 2. Demo mật khẩu "Ảo tưởng an toàn" (Entropy cao > 70 bits nhưng bị Hybrid bẻ khóa)
.\venv\Scripts\python.exe demo_cli.py -p '{aaccidently'
.\venv\Scripts\python.exe demo_cli.py -p Acalepha7

# 3. Demo mật khẩu ngắn thuần chữ/số (Brute-force/Mask vét cạn nhanh trong ngân sách)
.\venv\Scripts\python.exe demo_cli.py -p hqky
```
