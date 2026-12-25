# -*- coding: utf-8 -*-
"""
src/time_to_crack.py
Ước lượng Time-to-Crack (metric bắt buộc) theo từng loại mật khẩu.

Hai góc nhìn, trình bày song song đúng trọng tâm đề tài "so sánh entropy lý thuyết
với thứ hạng đoán":

  • BẢNG A — TTC thực nghiệm (theo guess rank): chỉ dùng các mật khẩu ĐÃ bị bẻ trong
    ngân sách (rank <= B). Báo các phân vị p10/p25/median của thứ hạng để tránh bị
    méo bởi giá trị chặn trần của phần chưa bẻ.
  • BẢNG B — TTC lý thuyết (theo entropy) ĐẶT CẠNH TTC thực nghiệm: với mỗi lớp lấy
    median Pool Entropy -> số lần đoán kỳ vọng 2^(H-1) -> TTC lý thuyết; so với TTC
    suy từ thứ hạng đoán thực nghiệm. Khoảng cách giữa hai cột chính là "khoảng cách
    nhận thức" được lượng hóa.

Lưu ý: thứ hạng ngoài ngân sách bị chặn trần nên TTC thực nghiệm ở các lớp mạnh là
CẬN DƯỚI (lower-bound) — đã ghi chú rõ trong bảng.
"""

from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import pandas as pd

HASH_LABELS = {
    "md5_fast_gpu": "MD5 (GPU nhanh)",
    "sha256_fast_gpu": "SHA-256 (GPU nhanh)",
    "sha256_cpu": "SHA-256 (CPU)",
    "bcrypt_cost12_gpu": "Bcrypt cost12 (GPU)",
    "argon2id_hardened_gpu": "Argon2id (GPU)",
    "online_throttled": "Online (giới hạn 10 H/s)",
}


def format_duration(seconds: float) -> str:
    """Định dạng thời gian dễ đọc (giây -> năm)."""
    if seconds < 1e-3:
        return f"{seconds * 1e6:.1f} µs"
    if seconds < 1.0:
        return f"{seconds * 1e3:.1f} ms"
    if seconds < 60:
        return f"{seconds:.1f} giây"
    if seconds < 3600:
        return f"{seconds / 60:.1f} phút"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} giờ"
    if seconds < 86400 * 365:
        return f"{seconds / 86400:.1f} ngày"
    years = seconds / (86400 * 365)
    if years >= 1e6:
        return f"{years:.1e} năm"
    return f"{years:,.1f} năm"


def build_time_to_crack_table(
    res_df: pd.DataFrame,
    hashing_sim: Any,
    output_md_path: str = "artifacts/tables/time_to_crack.md",
    hash_types: List[str] = None,
    max_budget: int = 1_000_000,
) -> Dict[str, Any]:
    """Tính TTC thực nghiệm (theo guess rank) và TTC lý thuyết (theo entropy)."""
    hash_types = hash_types or [
        "sha256_fast_gpu", "bcrypt_cost12_gpu",
        "argon2id_hardened_gpu", "online_throttled",
    ]
    preferred_order = ["very_weak", "weak", "average", "strong", "very_strong"]
    present = {str(c) for c in res_df["category"].unique()}
    categories = [c for c in preferred_order if c in present] + sorted(
        present - set(preferred_order)
    )

    rows: List[Dict[str, Any]] = []
    for cat in categories:
        sub = res_df[res_df["category"] == cat]
        ranks = sub["variant_rank"].astype(float).to_numpy()
        cracked = ranks[ranks <= max_budget]
        pct_cracked = round(float((ranks <= max_budget).mean() * 100.0), 1)

        # Phân vị thứ hạng CHỈ trên phần đã bẻ (tránh méo bởi giá trị chặn trần).
        if cracked.size > 0:
            p10 = int(np.percentile(cracked, 10))
            p25 = int(np.percentile(cracked, 25))
            med_cracked = int(np.percentile(cracked, 50))
        else:
            p10 = p25 = med_cracked = None

        # Entropy lý thuyết: median Pool Entropy -> số lần đoán kỳ vọng 2^(H-1).
        pool_bits = float(np.median(sub["pool_entropy"].astype(float)))
        theo_guesses = 2.0 ** (pool_bits - 1.0)

        entry: Dict[str, Any] = {
            "category": cat,
            "pct_cracked_in_budget": pct_cracked,
            "p10_rank": p10,
            "p25_rank": p25,
            "median_cracked_rank": med_cracked,
            "median_pool_entropy_bits": round(pool_bits, 1),
            "theoretical_guesses": theo_guesses,
            "ttc_empirical_sec": {},
            "ttc_theoretical_sec": {},
        }
        # Thứ hạng đại diện cho TTC thực nghiệm: p25 nếu có mẫu bẻ được, nếu không -> chặn trần.
        rep_rank = p25 if p25 is not None else int(max_budget)
        for ht in hash_types:
            entry["ttc_empirical_sec"][ht] = hashing_sim.estimate_time_to_crack_seconds(
                max(rep_rank, 1), ht
            )
            entry["ttc_theoretical_sec"][ht] = hashing_sim.estimate_time_to_crack_seconds(
                max(int(theo_guesses), 1), ht
            )
        rows.append(entry)

    _write_markdown(rows, hash_types, output_md_path, max_budget)
    return {"rows": rows, "hash_types": hash_types, "path": str(output_md_path)}


def _write_markdown(
    rows: List[Dict[str, Any]], hash_types: List[str], output_md_path: str, max_budget: int
) -> None:
    out = Path(output_md_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# ƯỚC LƯỢNG THỜI GIAN BẺ KHÓA (TIME-TO-CRACK ESTIMATE)",
        "",
        "## Bảng A — TTC thực nghiệm theo Guess Rank (chỉ trên phần ĐÃ bẻ trong ngân sách)",
        "",
        f"> Phân vị thứ hạng tính trên các mật khẩu có rank ≤ {max_budget:,}. Lớp có "
        "0% bị bẻ ghi \"—\" (không quan sát được trong ngân sách).",
        "",
        "| Loại | % bị bẻ | p10 Rank | p25 Rank | Median (đã bẻ) | "
        + " | ".join(f"TTC@p25 · {HASH_LABELS[h]}" for h in hash_types) + " |",
        "|:---|---:|---:|---:|---:|" + "|".join(["---:"] * len(hash_types)) + "|",
    ]
    for r in rows:
        if r["p25_rank"] is None:
            cells = ["—"] * len(hash_types)
            p10s = p25s = meds = "—"
        else:
            cells = [format_duration(float(r["ttc_empirical_sec"][h])) for h in hash_types]
            p10s = f"{r['p10_rank']:,}"
            p25s = f"{r['p25_rank']:,}"
            meds = f"{r['median_cracked_rank']:,}"
        lines.append(
            f"| {r['category']} | {r['pct_cracked_in_budget']:.1f}% | {p10s} | {p25s} | "
            f"{meds} | " + " | ".join(cells) + " |"
        )

    lines += [
        "",
        "## Bảng B — TTC LÝ THUYẾT (entropy) đặt cạnh TTC THỰC NGHIỆM (guess rank)",
        "",
        "> Trọng tâm đề tài: entropy lý thuyết dự báo số lần đoán 2^(H−1) (H = median "
        "Pool Entropy của lớp); so với thứ hạng đoán thực nghiệm (p25 nếu có mẫu bẻ được, "
        "ngược lại lấy chặn trần ngân sách). Chênh lệch = mức entropy ĐÁNH GIÁ QUÁ CAO.",
        "",
        "| Loại | Median Pool Entropy (bits) | Số đoán lý thuyết 2^(H-1) | "
        "Thứ hạng thực nghiệm (đại diện) | TTC lý thuyết (SHA-256 GPU) | "
        "TTC thực nghiệm (SHA-256 GPU) | Hệ số đánh giá quá cao |",
        "|:---|---:|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        theo = r["theoretical_guesses"]
        rep_rank = r["p25_rank"] if r["p25_rank"] is not None else max_budget
        over_factor = theo / max(rep_rank, 1)
        ttc_theo = format_duration(float(r["ttc_theoretical_sec"]["sha256_fast_gpu"]))
        ttc_emp = format_duration(float(r["ttc_empirical_sec"]["sha256_fast_gpu"]))
        rep_label = (
            f"{rep_rank:,}" if r["p25_rank"] is not None else f"≥ {max_budget:,}"
        )
        factor_label = (
            f"{over_factor:.1e}×" if r["p25_rank"] is not None else "≤ (cận dưới)"
        )
        lines.append(
            f"| {r['category']} | {r['median_pool_entropy_bits']:.1f} | {theo:.2e} | "
            f"{rep_label} | {ttc_theo} | {ttc_emp} | {factor_label} |"
        )
    lines += [
        "",
        "> Diễn giải: ở các lớp `weak`/`average`, entropy lý thuyết dự báo cần tới "
        "~2^(H-1) lần đoán nhưng thực tế mô hình có cấu trúc bẻ được chỉ sau vài trăm "
        "nghìn lần — chênh lệch nhiều bậc độ lớn, đúng hiện tượng 'ảo tưởng an toàn'. "
        "Các lớp `strong`/`very_strong` không bị bẻ trong ngân sách nên cột thực nghiệm "
        "là cận dưới và KHÔNG kết luận entropy sai ở các lớp này.",
    ]
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
