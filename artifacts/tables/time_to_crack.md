# ƯỚC LƯỢNG THỜI GIAN BẺ KHÓA (TIME-TO-CRACK ESTIMATE)

## Bảng A — TTC thực nghiệm theo Guess Rank (chỉ trên phần ĐÃ bẻ trong ngân sách)

> Phân vị thứ hạng tính trên các mật khẩu có rank ≤ 1,000,000. Lớp có 0% bị bẻ ghi "—" (không quan sát được trong ngân sách).

| Loại | % bị bẻ | p10 Rank | p25 Rank | Median (đã bẻ) | TTC@p25 · SHA-256 (GPU nhanh) | TTC@p25 · Bcrypt cost12 (GPU) | TTC@p25 · Argon2id (GPU) | TTC@p25 · Online (giới hạn 10 H/s) |
|:---|---:|---:|---:|---:|---:|---:|---:|---:|
| very_weak | 5.3% | 53,325 | 289,298 | 386,961 | 28.9 µs | 6.4 giây | 19.3 giây | 8.0 giờ |
| weak | 6.4% | 93,532 | 174,642 | 261,467 | 17.5 µs | 3.9 giây | 11.6 giây | 4.9 giờ |
| average | 7.8% | 11,181 | 38,233 | 132,580 | 3.8 µs | 849.6 ms | 2.5 giây | 1.1 giờ |
| strong | 0.0% | — | — | — | — | — | — | — |
| very_strong | 0.0% | — | — | — | — | — | — | — |

## Bảng B — TTC LÝ THUYẾT (entropy) đặt cạnh TTC THỰC NGHIỆM (guess rank)

> Trọng tâm đề tài: entropy lý thuyết dự báo số lần đoán 2^(H−1) (H = median Pool Entropy của lớp); so với thứ hạng đoán thực nghiệm (p25 nếu có mẫu bẻ được, ngược lại lấy chặn trần ngân sách). Chênh lệch = mức entropy ĐÁNH GIÁ QUÁ CAO.

| Loại | Median Pool Entropy (bits) | Số đoán lý thuyết 2^(H-1) | Thứ hạng thực nghiệm (đại diện) | TTC lý thuyết (SHA-256 GPU) | TTC thực nghiệm (SHA-256 GPU) | Hệ số đánh giá quá cao |
|:---|---:|---:|---:|---:|---:|---:|
| very_weak | 20.7 | 8.40e+05 | 289,298 | 84.0 µs | 28.9 µs | 2.9e+00× |
| weak | 62.0 | 2.37e+18 | 174,642 | 7.5 năm | 17.5 µs | 1.4e+13× |
| average | 70.5 | 8.37e+20 | 38,233 | 2,653.2 năm | 3.8 µs | 2.2e+16× |
| strong | 64.1 | 9.84e+18 | ≥ 1,000,000 | 31.2 năm | 100.0 µs | ≤ (cận dưới) |
| very_strong | 160.2 | 8.60e+47 | ≥ 1,000,000 | 2.7e+30 năm | 100.0 µs | ≤ (cận dưới) |

> Diễn giải: ở các lớp `weak`/`average`, entropy lý thuyết dự báo cần tới ~2^(H-1) lần đoán nhưng thực tế mô hình có cấu trúc bẻ được chỉ sau vài trăm nghìn lần — chênh lệch nhiều bậc độ lớn, đúng hiện tượng 'ảo tưởng an toàn'. Các lớp `strong`/`very_strong` không bị bẻ trong ngân sách nên cột thực nghiệm là cận dưới và KHÔNG kết luận entropy sai ở các lớp này.
