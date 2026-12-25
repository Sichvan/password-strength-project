# -*- coding: utf-8 -*-
"""
src/stats_tests.py
Các kiểm định thống kê ĐÚNG PHƯƠNG PHÁP cho dữ liệu đoán mật khẩu bị KIỂM DUYỆT
(censored): phần lớn mật khẩu không bị bẻ trong ngân sách nên thứ hạng thật là
"> B" (không quan sát được). Ba công cụ:

1. mcnemar_cracked       — So khả năng bẻ (nhị phân cracked@B) giữa hai mô hình trên
                           cùng tập Test (dữ liệu bắt cặp). Đây là kiểm định phù hợp
                           nhất cho câu hỏi "mô hình nào bẻ được nhiều hơn tại B".
2. censored_wilcoxon     — Wilcoxon signed-rank sau khi kẹp (clamp) mọi thứ hạng > B
                           về B+1 cho CẢ HAI mô hình, để test chỉ phản ánh khác biệt
                           TRONG ngân sách, kèm effect size rank-biserial tính trực
                           tiếp từ thống kê (không suy ngược từ p-value).
3. bootstrap_coverage_diff — Khoảng tin cậy bootstrap cho hiệu coverage@B giữa hai mô hình.
"""

import math
from typing import Any, Dict

import numpy as np
from scipy import stats


def mcnemar_cracked(
    cracked_a: np.ndarray,
    cracked_b: np.ndarray,
    name_a: str = "Best-Baseline",
    name_b: str = "Hybrid PCFG-Markov",
    alpha: float = 0.05,
) -> Dict[str, Any]:
    """McNemar trên cracked@B (nhị phân, bắt cặp). b = chỉ A bẻ, c = chỉ B bẻ."""
    a = np.asarray(cracked_a, dtype=bool)
    b = np.asarray(cracked_b, dtype=bool)
    only_a = int(np.sum(a & ~b))   # b trong ký hiệu McNemar
    only_b = int(np.sum(~a & b))   # c trong ký hiệu McNemar
    both = int(np.sum(a & b))
    neither = int(np.sum(~a & ~b))
    n_disc = only_a + only_b

    # Binomial chính xác hai phía trên các cặp bất đồng (chuẩn cho mẫu nhỏ).
    if n_disc == 0:
        p_val = 1.0
    else:
        k = min(only_a, only_b)
        p_val = float(min(1.0, 2.0 * stats.binom.cdf(k, n_disc, 0.5)))

    return {
        "test": "McNemar (exact binomial)",
        "comparison": f"{name_b} vs {name_a}",
        "only_%s" % name_a: only_a,
        "only_%s" % name_b: only_b,
        "both_cracked": both,
        "neither_cracked": neither,
        "n_discordant": n_disc,
        "p_value": p_val,
        "significant": bool(p_val < alpha),
        "favored_model": name_b if only_b > only_a else (name_a if only_a > only_b else "tie"),
    }


def censored_wilcoxon(
    ranks_baseline: np.ndarray,
    ranks_hybrid: np.ndarray,
    max_budget: int,
    alpha: float = 0.05,
) -> Dict[str, Any]:
    """Wilcoxon một phía (Hybrid < Baseline) sau khi kẹp thứ hạng > B về B+1.

    Effect size dùng rank-biserial r = (R+ - R-)/(R+ + R-), tính trực tiếp từ
    thống kê bắt cặp — KHÔNG suy ngược từ p-value.
    """
    cap = float(max_budget + 1)
    r1 = np.minimum(np.asarray(ranks_baseline, dtype=np.float64), cap)
    r2 = np.minimum(np.asarray(ranks_hybrid, dtype=np.float64), cap)
    diffs = r1 - r2
    nonzero = diffs[diffs != 0]
    n_eff = int(nonzero.size)

    if n_eff == 0:
        return {
            "test": "Wilcoxon signed-rank (censored tại B+1)",
            "statistic": 0.0, "p_value": 1.0, "n_effective_pairs": 0,
            "effect_size_rank_biserial": 0.0, "significant": False,
            "note": "Không có cặp bất đồng sau kiểm duyệt.",
        }

    abs_ranks = stats.rankdata(np.abs(nonzero))
    r_plus = float(np.sum(abs_ranks[nonzero > 0]))   # Hybrid thấp hơn (tốt hơn)
    r_minus = float(np.sum(abs_ranks[nonzero < 0]))
    total = r_plus + r_minus
    rank_biserial = (r_plus - r_minus) / total if total > 0 else 0.0

    try:
        res = stats.wilcoxon(r1, r2, zero_method="wilcox", alternative="greater")
        stat_val, p_val = float(res.statistic), float(res.pvalue)
        res_two = stats.wilcoxon(r1, r2, zero_method="wilcox", alternative="two-sided")
        p_two = float(res_two.pvalue)
    except ValueError:
        stat_val, p_val, p_two = 0.0, 1.0, 1.0

    return {
        "test": "Wilcoxon signed-rank (censored tại B+1)",
        "statistic": stat_val,
        "p_value": p_val,
        "p_value_two_sided": p_two,
        "n_effective_pairs": n_eff,
        "effect_size_rank_biserial": round(rank_biserial, 4),
        "significant": bool(p_val < alpha),
        "significant_two_sided": bool(p_two < alpha),
    }


def bootstrap_coverage_diff(
    ranks_baseline: np.ndarray,
    ranks_hybrid: np.ndarray,
    budget: int,
    n_boot: int = 2000,
    seed: int = 42,
    ci: float = 95.0,
) -> Dict[str, Any]:
    """CI bootstrap cho hiệu coverage@B = Cov_Hybrid - Cov_Baseline (điểm %)."""
    rng = np.random.default_rng(seed)
    hit_b = (np.asarray(ranks_baseline) <= budget).astype(np.float64)
    hit_h = (np.asarray(ranks_hybrid) <= budget).astype(np.float64)
    n = hit_b.size
    diffs = np.empty(n_boot, dtype=np.float64)
    for i in range(n_boot):
        idx = rng.integers(0, n, n)
        diffs[i] = (hit_h[idx].mean() - hit_b[idx].mean()) * 100.0
    lo = float(np.percentile(diffs, (100 - ci) / 2))
    hi = float(np.percentile(diffs, 100 - (100 - ci) / 2))
    return {
        "coverage_diff_pct": round(float((hit_h.mean() - hit_b.mean()) * 100.0), 3),
        "ci95_low": round(lo, 3),
        "ci95_high": round(hi, 3),
        "significant_diff": bool(lo > 0.0),
    }
