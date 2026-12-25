# BÁO CÁO NGHIÊN CỨU LOẠI BỎ THÀNH PHẦN (ABLATION STUDY)

> Trung bình qua 3 seed độc lập. Mỗi biến thể BẬT/TẮT một thành phần của chính mô hình đề xuất. Cột Δ Cov@1M kèm độ lệch chuẩn giữa các seed để thể hiện độ ổn định.

| Biến thể | Cov@10K (%) | Cov@100K (%) | Cov@500K (%) | Cov@1M (%) | Δ Cov@1M vs Full | SD(Δ) |
|:---|---:|---:|---:|---:|---:|---:|
| **1. Full Hybrid PCFG-Markov (Proposed)** | 0.21% | 1.21% | 3.31% | 4.81% | +0.00% | ±0.00 |
| **2. w/o Subword & Leet Normalization** | 0.17% | 0.69% | 1.69% | 1.69% | -3.13% | ±0.20 |
| **3. w/o PCFG Structure (Markov-Only)** | 0.15% | 1.02% | 1.24% | 1.24% | -3.57% | ±0.16 |
| **4. w/o Markov Context (PCFG-Only)** | 0.22% | 0.98% | 2.70% | 3.76% | -1.05% | ±0.15 |
| **5. w/o Laplace Smoothing** | 0.22% | 1.22% | 3.35% | 4.81% | +0.00% | ±0.10 |
