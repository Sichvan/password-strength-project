# -*- coding: utf-8 -*-
"""
src/policy_analysis.py
Phân tích định lượng 5 CHÍNH SÁCH MẬT KHẨU (hỗ trợ cả 1 seed hoặc tổng hợp đa seed):
  - tỷ lệ mật khẩu TUÂN THỦ chính sách (compliance rate),
  - trong số mật khẩu tuân thủ, tỷ lệ VẪN BỊ BẺ trong ngân sách (residual crack rate)
    bởi Hybrid PCFG-Markov và bởi Kẻ tấn công kết hợp (Best-Baseline ∪ Hybrid).

Điều này trả lời câu hỏi chính sách: "chỉ dựa vào độ dài hoặc luật độ phức tạp bề mặt
có thực sự chặn được tấn công đoán có cấu trúc không?".
"""

from typing import Any, Dict, List, Sequence, Union

import numpy as np
import pandas as pd

POLICY_LABELS = {
    "policy_no_policy": "Không chính sách",
    "policy_length_only_8": "Chỉ độ dài ≥ 8",
    "policy_basic_complexity": "≥8 + Hoa + Số",
    "policy_full_complexity": "≥8 + Hoa/Thường/Số/Đặc biệt",
    "policy_length_only_12": "Chỉ độ dài ≥ 12",
}


def analyze_policies(
    res_data: Union[pd.DataFrame, Sequence[pd.DataFrame]],
    budget: int = 1_000_000,
) -> List[Dict[str, Any]]:
    """Trả về thống kê theo từng chính sách (1 DataFrame hoặc danh sách đa seed)."""
    dfs: List[pd.DataFrame] = (
        [res_data] if isinstance(res_data, pd.DataFrame) else list(res_data)
    )
    if not dfs:
        return []

    n_seeds = len(dfs)
    rows: List[Dict[str, Any]] = []
    for col, label in POLICY_LABELS.items():
        if col not in dfs[0].columns:
            continue
        comp_pcts: List[float] = []
        n_complies: List[int] = []
        hyb_cracked_counts: List[int] = []
        hyb_residual_pcts: List[float] = []
        comb_cracked_counts: List[int] = []
        comb_residual_pcts: List[float] = []

        for df in dfs:
            n_total = max(len(df), 1)
            comply = df[col].to_numpy(dtype=bool)
            n_comp = int(comply.sum())

            v_ranks = df["variant_rank"].to_numpy(dtype=np.float64)
            hyb_cracked = v_ranks <= budget
            c_hyb = int((comply & hyb_cracked).sum())

            if "best_baseline_rank" in df.columns:
                b_ranks = df["best_baseline_rank"].to_numpy(dtype=np.float64)
                comb_cracked = np.minimum(b_ranks, v_ranks) <= budget
            else:
                comb_cracked = hyb_cracked
            c_comb = int((comply & comb_cracked).sum())

            comp_pcts.append(n_comp / n_total * 100.0)
            n_complies.append(n_comp)
            hyb_cracked_counts.append(c_hyb)
            hyb_residual_pcts.append(c_hyb / max(n_comp, 1) * 100.0)
            comb_cracked_counts.append(c_comb)
            comb_residual_pcts.append(c_comb / max(n_comp, 1) * 100.0)

        rows.append({
            "policy_key": col,
            "policy": label,
            "n_seeds": n_seeds,
            "compliance_pct": round(float(np.mean(comp_pcts)), 2),
            "n_compliant": int(round(float(np.mean(n_complies)))),
            "total_compliant_all_seeds": int(sum(n_complies)),
            "cracked_among_compliant": round(float(np.mean(hyb_cracked_counts)), 1),
            "total_cracked_all_seeds": int(sum(hyb_cracked_counts)),
            "residual_crack_pct": round(float(np.mean(hyb_residual_pcts)), 2),
            "residual_crack_std": round(
                float(np.std(hyb_residual_pcts, ddof=1)) if n_seeds > 1 else 0.0, 2
            ),
            "combined_cracked_among_compliant": round(float(np.mean(comb_cracked_counts)), 1),
            "combined_residual_crack_pct": round(float(np.mean(comb_residual_pcts)), 2),
        })
    return rows


def build_policy_markdown(rows: List[Dict[str, Any]], budget: int = 1_000_000) -> List[str]:
    """Dựng khối Markdown cho bảng chính sách (ghép vào experiment_results.md)."""
    if not rows:
        return []
    n_seeds = int(rows[0].get("n_seeds", 1))
    scope_note = (
        f"trung bình qua {n_seeds} seed độc lập" if n_seeds > 1 else "Seed 42"
    )
    lines = [
        "",
        "## 6. Phân tích Chính sách Mật khẩu (Policy Analysis)",
        "",
        f"> Với mỗi chính sách ({scope_note}, ngân sách $B = {budget:,}$): tỷ lệ mật khẩu "
        "tuân thủ và tỷ lệ VẪN bị bẻ trong nhóm tuân thủ (bởi riêng Hybrid và bởi Kẻ tấn công kết hợp).",
        "",
        "| Chính sách | % tuân thủ (TB) | Số tuân thủ/seed | Bị Hybrid bẻ/seed (tổng 3 seed) | % Hybrid bẻ (trong nhóm đạt) | % Kết hợp bẻ (trong nhóm đạt) |",
        "|:---|---:|---:|---:|---:|---:|",
    ]
    full_row = None
    len12_row = None
    for r in rows:
        if r.get("policy_key") == "policy_full_complexity":
            full_row = r
        elif r.get("policy_key") == "policy_length_only_12":
            len12_row = r
        tot_hyb = r.get("total_cracked_all_seeds", int(r["cracked_among_compliant"]))
        lines.append(
            f"| {r['policy']} | {r['compliance_pct']:.1f}% | {r['n_compliant']} | "
            f"{r['cracked_among_compliant']:.1f} ({tot_hyb}) | "
            f"{r['residual_crack_pct']:.2f}% | "
            f"{r.get('combined_residual_crack_pct', r['residual_crack_pct']):.2f}% |"
        )
    lines.append("")

    full_tot = full_row["total_cracked_all_seeds"] if full_row else 0
    full_pct = full_row["residual_crack_pct"] if full_row else 0.0
    len12_pct = len12_row["residual_crack_pct"] if len12_row else 0.0

    if full_tot > 0:
        full_comment = (
            f"Ngay cả chính sách 4 lớp ký tự khắt khe nhất (`full_complexity`) vẫn có "
            f"{full_tot} lượt mật khẩu bị Hybrid bẻ qua {n_seeds} seed ({full_pct:.2f}%), "
            f"và chính sách chỉ yêu cầu độ dài ≥ 12 (chưa kèm sàng lọc từ điển/cấu trúc) "
            f"vẫn bị Hybrid bẻ {len12_pct:.2f}%."
        )
    else:
        full_comment = (
            f"Các chính sách chỉ kiểm tra độ dài (`≥8`, `≥12` chưa kèm sàng lọc cấu trúc: "
            f"vẫn bị Hybrid bẻ {len12_pct:.2f}%) hoặc độ phức tạp vừa (`≥8 + Hoa + Số`) vẫn để lọt nhiều "
            "mật khẩu có khuôn mẫu dự đoán được. Riêng `full_complexity` (đủ 4 lớp ký tự) có tỷ lệ bị bẻ "
            "0.00% trên PWLDS vì trong thiết kế của PWLDS, lớp `average` (70–77 bits, dễ bị bẻ) chỉ dùng "
            "3 lớp ký tự (không chứa chữ số), chỉ lớp `strong`/`very_strong` mới đủ 4 lớp — do đó kết quả "
            "0.00% phản ánh ranh giới sinh dữ liệu của PWLDS chứ không có nghĩa thêm '1!' vào từ điển sẽ an toàn."
        )

    lines.append(
        f"> **Nhận xét trung thực**: {full_comment} Kết quả này phù hợp với khuyến nghị đầy đủ của "
        "NIST SP 800-63B (kết hợp độ dài tối thiểu với kiểm tra danh sách mật khẩu yếu/có cấu trúc) "
        "và kết luận của McGregor et al. (2025, H1 bị bác bỏ): nhận thức bề mặt về quy tắc đặt mật khẩu "
        "không tự động giảm rủi ro nếu thiếu kiến thức thực chất về cấu trúc tấn công."
    )
    return lines
