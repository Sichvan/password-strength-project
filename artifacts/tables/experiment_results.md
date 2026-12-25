# BÁO CÁO KẾT QUẢ THỰC NGHIỆM ĐÁNH GIÁ ĐỘ MẠNH MẬT KHẨU

> **Tài liệu tham chiếu**: DOI 10.1093/cybsec/tyaf029
> **Dữ liệu**: Password Weakness and Level Dataset (PWLDS v1.2, CC-BY-4.0)
> **Phương pháp**: Bounded Offline Guessing — Hybrid PCFG-Markov vs Baseline mạnh nhất (Dictionary+Rule ⊕ Brute-force/Mask)

## 1. Tỷ lệ Bẻ khóa (Coverage at Budget) — Trung bình qua các Seed Độc lập

> So sánh CHÍNH là Hybrid vs **Baseline mạnh nhất** = tốt nhất giữa Dictionary+Rule và Brute-force/Mask trên từng mật khẩu.

| Ngân sách $B$ | Dict+Rule (%) | Brute-force (%) | Baseline mạnh nhất (%) | Hybrid (%) | CI95% Hybrid | Kết hợp (%) | Đánh giá vs Baseline mạnh nhất |
|---:|---:|---:|---:|---:|:---:|---:|:---|
| 100 | 0.00% | 0.00% | 0.00% | 0.00% | [0.00; 0.00] | 0.00% | Tương đương |
| 500 | 0.00% | 0.00% | 0.00% | 0.04% | [0.00; 0.11] | 0.04% | Hybrid vượt (+0.04%) |
| 1,000 | 0.00% | 0.00% | 0.00% | 0.06% | [0.00; 0.17] | 0.06% | Hybrid vượt (+0.06%) |
| 5,000 | 0.04% | 0.04% | 0.04% | 0.11% | [0.00; 0.28] | 0.15% | Hybrid vượt (+0.07%) |
| 10,000 | 0.13% | 0.08% | 0.13% | 0.21% | [0.02; 0.45] | 0.33% | Hybrid vượt (+0.08%) |
| 100,000 | 0.31% | 1.33% | 1.35% | 1.21% | [0.72; 1.72] | 2.48% | Baseline mạnh hơn (+0.14%) |
| 500,000 | 0.44% | 9.59% | 9.74% | 3.31% | [2.50; 4.13] | 12.35% | Baseline mạnh hơn (+6.43%) |
| 1,000,000 | 0.53% | 9.59% | 9.83% | 4.81% | [3.82; 5.82] | 13.56% | Baseline mạnh hơn (+5.02%) |

## 2. Kiểm định Thống kê (Hybrid vs Baseline mạnh nhất)

> Dữ liệu bị **kiểm duyệt** (censored): ~95% mật khẩu không bị bẻ trong ngân sách nên thứ hạng thật là "> B". Vì vậy kiểm định CHÍNH là **McNemar** trên biến nhị phân cracked@B (bắt cặp), bổ sung **Wilcoxon censored** (kẹp > B về B+1) với effect size **rank-biserial** tính trực tiếp từ thống kê.

### 2a. McNemar — cracked@B tối đa (kiểm định chính)

| Seed | Chỉ Baseline bẻ | Chỉ Hybrid bẻ | Cả hai | Không ai | $p$ (nhị thức) | Kết luận |
|:---|---:|---:|---:|---:|---:|:---|
| Seed 42 | 147 | 66 | 17 | 1570 | 2.902e-08 | Khác biệt có ý nghĩa — **Baseline** bẻ nhiều hơn |
| Seed 123 | 167 | 65 | 23 | 1545 | 1.572e-11 | Khác biệt có ý nghĩa — **Baseline** bẻ nhiều hơn |
| Seed 2026 | 158 | 70 | 19 | 1553 | 5.432e-09 | Khác biệt có ý nghĩa — **Baseline** bẻ nhiều hơn |

### 2b. Wilcoxon signed-rank (censored) + Effect size rank-biserial

> Kiểm định một phía ($H_1$: $\text{Rank}_{\text{Hybrid}} < \text{Rank}_{\text{Best-Baseline}}$ trên toàn tập Test) sau khi kẹp mọi thứ hạng ngoài ngân sách về $B+1$. Vì Brute-force bẻ nhiều mật khẩu ngắn (`very_weak`) ở thứ hạng thấp hơn nên rank-biserial $r < 0$ và $p_{\text{1-phía}} = 1.0$ (nếu kiểm định hai phía thì $p_{\text{2-phía}} < 10^{-6}$ nghiêng về Baseline trên nhóm mật khẩu ngắn).

| Seed | $W$ | $p$ (1-phía) | $p$ (2-phía) | Cặp hiệu quả $N$ | Rank-biserial $r$ | Kết luận (1-phía: Hybrid < Baseline) |
|:---|---:|---:|---:|---:|---:|:---|
| Seed 42 | 7,802.0 | 1.000e+00 | 5.793e-08 | 230 | -0.413 | Không vượt tổng thể ($r < 0$) |
| Seed 123 | 8,478.0 | 1.000e+00 | 2.897e-11 | 255 | -0.480 | Không vượt tổng thể ($r < 0$) |
| Seed 2026 | 9,574.0 | 1.000e+00 | 3.278e-07 | 247 | -0.375 | Không vượt tổng thể ($r < 0$) |

### 2c. Tính bổ sung & Kiểm định McNemar trên nhóm Entropy cao (≥ 50 bits — Kiểm chứng $H_1$)

> Về TỔNG số mật khẩu bẻ được, baseline brute-force/mask thắng (chủ yếu vét cạn lớp `very_weak` cực ngắn). Giá trị RIÊNG của Hybrid nằm ở phân khúc **Pool Entropy ≥ 50 bits** (nhóm 'ảo tưởng an toàn' / *perception gap* trong McGregor et al., 2025): kiểm định McNemar nhị thức chính xác trên tập con này chứng minh Hybrid vượt trội tuyệt đối so với Baseline mạnh nhất.

| Seed | Combined Cov@1M | Chỉ Hybrid bẻ (toàn tập) | MK ≥50 bits: Hybrid bẻ | MK ≥50 bits: Best-Baseline bẻ | MK ≥50 bits: Brute-force bẻ | McNemar $p$ (nhóm ≥50 bits) |
|:---|---:|---:|---:|---:|---:|---:|
| Seed 42 | 12.78% | 66 | 58 (riêng Hybrid: 56) | 4 | 0 | 1.188e-14 (**Hybrid ưu thế**) |
| Seed 123 | 14.17% | 65 | 61 (riêng Hybrid: 59) | 3 | 0 | 1.058e-16 (**Hybrid ưu thế**) |
| Seed 2026 | 13.72% | 70 | 55 (riêng Hybrid: 54) | 1 | 0 | 1.110e-16 (**Hybrid ưu thế**) |

- **McNemar toàn tập ($\alpha=0.05$)**: 3/3 seed có khác biệt ý nghĩa (nghiêng về Best-Baseline ở nhóm mật khẩu cực ngắn).
- **McNemar phân khúc Pool Entropy ≥ 50 bits ($\alpha=0.05$)**: **3/3 seed bác bỏ $H_0$ nghiêng tuyệt đối về Hybrid** ($p < 10^{-13}$).
- **Kết luận trung thực**: (1) Entropy lý thuyết KHÔNG phản ánh đúng thứ hạng đoán — chứng minh hai chiều: brute-force bẻ nhanh lớp entropy thấp, còn Hybrid bẻ được mật khẩu entropy CAO (70–77 bits) có cấu trúc. (2) Hybrid không vượt baseline về tổng coverage, nhưng vượt có ý nghĩa thống kê tuyệt đối trên nhóm 'ảo tưởng an toàn' (Pool Entropy ≥ 50 bits). (3) Kẻ tấn công mạnh nhất thực tế = kết hợp cả hai (Combined ~13.6%). (4) Mọi thứ hạng ngoài ngân sách bị kiểm duyệt; đồ án không tuyên bố vượt bài báo gốc.

## 3. Tương quan giữa Entropy Lý thuyết và Thứ hạng Đoán Thực tế

| Thước đo Entropy | Spearman $\rho$ (TB ± SD) | Spearman $p$ (Seed 42) | Pearson $r$ (TB ± SD) | Pearson $p$ (Seed 42) | MAE (Bits, TB) |
|:---|---:|---:|---:|---:|---:|
| **shannon_entropy** | 0.5132 ± 0.0119 | 1.984e-114 | 0.2295 ± 0.0102 | 2.379e-21 | 22.26 |
| **pool_entropy** | 0.5652 ± 0.0117 | 6.561e-144 | 0.2625 ± 0.0124 | 1.971e-27 | 48.17 |

## 4. Nghiên cứu Loại bỏ Thành phần (Ablation Study)

| Biến thể | Cov@10K (%) | Cov@100K (%) | Cov@500K (%) | Cov@1M (%) | Δ Cov@1M vs Full |
|:---|---:|---:|---:|---:|---:|
| **1. Full Hybrid PCFG-Markov (Proposed)** | 0.21% | 1.21% | 3.31% | 4.81% | +0.00% |
| **2. w/o Subword & Leet Normalization** | 0.17% | 0.69% | 1.69% | 1.69% | -3.13% |
| **3. w/o PCFG Structure (Markov-Only)** | 0.15% | 1.02% | 1.24% | 1.24% | -3.57% |
| **4. w/o Markov Context (PCFG-Only)** | 0.22% | 0.98% | 2.70% | 3.76% | -1.05% |
| **5. w/o Laplace Smoothing** | 0.22% | 1.22% | 3.35% | 4.81% | +0.00% |

> Ghi chú trung thực: các biến thể `5. w/o Laplace Smoothing` có |Δ Cov@1M| < 0.05 điểm % → thành phần tương ứng KHÔNG đóng góp đáng kể trong cấu hình hiện tại (không tính là đóng góp của mô hình).

## 5. Phân tích Lỗi — Mật khẩu "Ảo tưởng An toàn" (Perception Gap)

> Định nghĩa: Pool Entropy ≥ 50 bits nhưng vẫn bị Hybrid đoán trúng trong ngân sách tối đa.

| Seed | Số mẫu | % tập test | Phân bố theo lớp PWLDS |
|:---|---:|---:|:---|
| Seed 42 | 58 | 3.22% | average: 34, weak: 24 |
| Seed 123 | 61 | 3.39% | average: 34, weak: 23, strong: 4 |
| Seed 2026 | 55 | 3.06% | average: 26, weak: 26, strong: 3 |

Ví dụ tiêu biểu trên tập Test (Seed 42):

| Mật khẩu (PWLDS) | Độ dài | Pool Entropy (bits) | log2(Rank) | Độ lệch (bits) | Guess Rank |
|:---|---:|---:|---:|---:|---:|
| `Acalepha7xxxx` | 13 | 77.4 | 19.7 | 57.7 | 829,894 |
| `qwerty9acheilia` | 15 | 77.5 | 19.9 | 57.7 | 942,639 |
| `=Nacervately` | 12 | 76.9 | 19.6 | 57.3 | 794,668 |
| `$Oabridgeabl` | 12 | 76.9 | 19.6 | 57.3 | 795,785 |
| `?Eaccelerate` | 12 | 76.9 | 19.6 | 57.3 | 810,147 |
| `Oachondrite/` | 12 | 76.9 | 19.6 | 57.3 | 817,394 |
| `{aaccidently` | 12 | 70.6 | 16.3 | 54.2 | 82,810 |
| `&rabranchian` | 12 | 70.6 | 17.0 | 53.6 | 132,580 |
| `kkkk3Abassin` | 12 | 71.5 | 18.4 | 53.1 | 342,706 |
| `3Abassinqwer` | 12 | 71.5 | 19.0 | 52.4 | 530,990 |

## 6. Phân tích Chính sách Mật khẩu (Policy Analysis)

> Với mỗi chính sách (trung bình qua 3 seed độc lập, ngân sách $B = 1,000,000$): tỷ lệ mật khẩu tuân thủ và tỷ lệ VẪN bị bẻ trong nhóm tuân thủ (bởi riêng Hybrid và bởi Kẻ tấn công kết hợp).

| Chính sách | % tuân thủ (TB) | Số tuân thủ/seed | Bị Hybrid bẻ/seed (tổng 3 seed) | % Hybrid bẻ (trong nhóm đạt) | % Kết hợp bẻ (trong nhóm đạt) |
|:---|---:|---:|---:|---:|---:|
| Không chính sách | 100.0% | 1800 | 86.7 (260) | 4.81% | 13.56% |
| Chỉ độ dài ≥ 8 | 78.9% | 1421 | 65.3 (196) | 4.60% | 4.72% |
| ≥8 + Hoa + Số | 25.8% | 464 | 4.3 (13) | 0.94% | 1.01% |
| ≥8 + Hoa/Thường/Số/Đặc biệt | 17.6% | 317 | 0.0 (0) | 0.00% | 0.00% |
| Chỉ độ dài ≥ 12 | 42.1% | 758 | 18.7 (56) | 2.46% | 2.46% |

> **Nhận xét trung thực**: Các chính sách chỉ kiểm tra độ dài (`≥8`, `≥12` chưa kèm sàng lọc cấu trúc: vẫn bị Hybrid bẻ 2.46%) hoặc độ phức tạp vừa (`≥8 + Hoa + Số`) vẫn để lọt nhiều mật khẩu có khuôn mẫu dự đoán được. Riêng `full_complexity` (đủ 4 lớp ký tự) có tỷ lệ bị bẻ 0.00% trên PWLDS vì trong thiết kế của PWLDS, lớp `average` (70–77 bits, dễ bị bẻ) chỉ dùng 3 lớp ký tự (không chứa chữ số), chỉ lớp `strong`/`very_strong` mới đủ 4 lớp — do đó kết quả 0.00% phản ánh ranh giới sinh dữ liệu của PWLDS chứ không có nghĩa thêm '1!' vào từ điển sẽ an toàn. Kết quả này phù hợp với khuyến nghị đầy đủ của NIST SP 800-63B (kết hợp độ dài tối thiểu với kiểm tra danh sách mật khẩu yếu/có cấu trúc) và kết luận của McGregor et al. (2025, H1 bị bác bỏ): nhận thức bề mặt về quy tắc đặt mật khẩu không tự động giảm rủi ro nếu thiếu kiến thức thực chất về cấu trúc tấn công.

## 7. Băm an toàn & Xác minh trên mã băm

> Kẻ tấn công chỉ thấy `hashed_test_seed_*.csv`: mỗi người dùng 1 salt 16 byte, SHA-256(salt‖pwd) và Argon2id (m=19 MiB, t=2, p=1). Mọi mật khẩu Hybrid báo bẻ được đều được xác minh lại: lấy ứng viên tại đúng guess rank, băm với salt của người đó và so với hash lưu trữ.

| Seed | Báo bẻ được | Khớp SHA-256+salt | Khớp Argon2id | Thời gian dựng kho băm (s) | Thời gian xác minh (s) |
|:---|---:|---:|---:|---:|---:|
| Seed 42 | 83 | 83 | 83 | 92.3 | 3.0 |
| Seed 123 | 88 | 88 | 88 | 60.9 | 3.0 |
| Seed 2026 | 89 | 89 | 89 | 61.6 | 3.0 |

### 7b. Tấn công THẬT trên SHA-256 có salt (seed 42, tập con)

> Với mỗi mục tiêu: duyệt ứng viên của Hybrid theo đúng thứ tự, băm SHA-256(salt‖ứng viên) và so với hash lưu trữ, dừng khi khớp (ngân sách 100,000). Nếu rank tìm được trùng rank tra cứu của pipeline thì cách tính guess rank bằng tra cứu là tương đương với tấn công trên hash.

| Mục tiêu | Trong đó bị bẻ (≤ B) | Rank trùng khớp | Số hash đã tính | Thời gian (s) | Tốc độ Python (hash/s) |
|---:|---:|---:|---:|---:|---:|
| 40 | 20 | **40/40** | 2,666,536 | 2.5 | 1,048,598 |
