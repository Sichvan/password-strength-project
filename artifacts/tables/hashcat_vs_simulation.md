# ĐỐI CHIẾU HASHCAT THẬT ↔ MÔ PHỎNG

> Hashcat mode 1420 (sha256($salt.$pass), --hex-salt), attack 0 (dictionary), 1,800 hash có salt của seed 42, từ điển = 100,000 ứng viên do Hybrid sinh (đúng thứ tự đoán).

| Chỉ số | Giá trị |
|:---|---:|
| Hash mục tiêu | 1,800 |
| Hashcat bẻ được | 21 (1.17%) |
| Mô phỏng dự đoán bẻ được (rank ≤ 100,000) | 21 (1.17%) |
| Trùng khớp cả hai | 21 |
| Chỉ Hashcat / chỉ mô phỏng | 0 / 0 |
| Vị trí trong từ điển = guess rank mô phỏng | 21/21 |
| Plaintext băm lại sai hash | 0 |
| **Kết luận** | **KHỚP HOÀN TOÀN** |

## Theo loại mật khẩu

| Loại | n | Hashcat | Mô phỏng |
|:---|---:|---:|---:|
| average | 450 | 15 | 15 |
| strong | 270 | 0 | 0 |
| very_strong | 270 | 0 | 0 |
| very_weak | 360 | 3 | 3 |
| weak | 450 | 3 | 3 |

## Trích log Hashcat

Speed.#1.........:  2819.9 kH/s (0.14ms) @ Accel:512 Loops:1 Thr:1 Vec:16  
Started: Mon Dec  7 21:53:16 2026  
Stopped: Mon Dec  7 21:54:22 2026
