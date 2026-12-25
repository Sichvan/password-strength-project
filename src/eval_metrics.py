# -*- coding: utf-8 -*-
"""
src/eval_metrics.py
Các thước đo đánh giá cốt lõi: Guess Rank, Coverage@Budget, kiểm định Wilcoxon
Signed-Rank, tương quan Entropy–Rank, phân tích lỗi và bootstrap CI.
"""

import math
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from scipy import stats


class PasswordEvaluator:
    """Bộ đánh giá định lượng hiệu năng bẻ khóa và độ chính xác của Entropy."""

    def __init__(self, budgets: Optional[List[int]] = None, alpha: float = 0.05):
        self.budgets = budgets or [100, 1_000, 10_000, 100_000, 1_000_000]
        self.alpha = alpha

    @staticmethod
    def compute_guess_ranks(
        test_passwords: List[str],
        guesses: List[str],
        fallback_prob_fn: Optional[Any] = None,
        max_budget: int = 1_000_000,
    ) -> np.ndarray:
        """Thứ hạng đoán cho từng mật khẩu test (1-indexed nếu nằm trong danh sách sinh).

        Mật khẩu không có trong danh sách luôn nhận thứ hạng > max_budget, kể cả khi
        danh sách ngắn hơn ngân sách, để không bị tính nhầm là đã bẻ.
        """
        guess_to_rank = {pwd: idx + 1 for idx, pwd in enumerate(guesses)}
        ranks = np.zeros(len(test_passwords), dtype=np.float64)
        ceiling = float(max_budget * 10)
        first_outside = float(max(len(guesses), max_budget) + 1)

        for i, pwd in enumerate(test_passwords):
            if pwd in guess_to_rank:
                ranks[i] = float(guess_to_rank[pwd])
            elif fallback_prob_fn is not None:
                try:
                    prob = float(fallback_prob_fn(pwd))
                    if prob > 0:
                        ranks[i] = max(first_outside, min(1.0 / prob, ceiling))
                    else:
                        ranks[i] = ceiling
                except Exception:
                    ranks[i] = ceiling
            else:
                ranks[i] = ceiling
        return ranks

    def compute_coverage_at_budgets(self, ranks: np.ndarray) -> Dict[int, float]:
        """Tỷ lệ bẻ khóa (Coverage@B - %) tại từng ngưỡng ngân sách B."""
        total = len(ranks)
        if total == 0:
            return {b: 0.0 for b in self.budgets}
        return {
            int(b): float(np.sum(ranks <= b) / total * 100.0) for b in self.budgets
        }

    @staticmethod
    def bootstrap_coverage_ci(
        ranks: np.ndarray,
        budget: int,
        n_boot: int = 2000,
        ci: float = 0.95,
        seed: int = 42,
    ) -> Tuple[float, float]:
        """Khoảng tin cậy bootstrap (percentile) cho Coverage@budget (đơn vị %)."""
        n = len(ranks)
        if n == 0:
            return 0.0, 0.0
        rng = np.random.default_rng(seed)
        hits = (ranks <= budget).astype(np.float64)
        boot = [
            float(np.mean(rng.choice(hits, size=n, replace=True)) * 100.0)
            for _ in range(n_boot)
        ]
        lo = float(np.percentile(boot, (1.0 - ci) / 2.0 * 100.0))
        hi = float(np.percentile(boot, (1.0 + ci) / 2.0 * 100.0))
        return round(lo, 2), round(hi, 2)

    def evaluate_model(
        self,
        model_name: str,
        test_passwords: List[str],
        guesses: List[str],
        fallback_prob_fn: Optional[Any] = None,
        hash_rate_gps: float = 1e9,
    ) -> Dict[str, Any]:
        """Đánh giá toàn diện một mô hình đoán trên tập test."""
        max_b = max(self.budgets)
        ranks = self.compute_guess_ranks(
            test_passwords, guesses, fallback_prob_fn, max_budget=max_b
        )
        coverage = self.compute_coverage_at_budgets(ranks)
        log10_ranks = np.log10(np.maximum(ranks, 1.0))
        ttc_seconds = ranks / max(hash_rate_gps, 1.0)
        return {
            "model_name": model_name,
            "num_samples": len(test_passwords),
            "ranks": ranks,
            "log10_ranks": log10_ranks,
            "coverage_at_budgets": coverage,
            "median_rank": float(np.median(ranks)),
            "mean_log10_rank": float(np.mean(log10_ranks)),
            "std_log10_rank": float(np.std(log10_ranks)),
            "median_ttc_sec": float(np.median(ttc_seconds)),
        }

    def run_wilcoxon_test(
        self,
        ranks_baseline: np.ndarray,
        ranks_hybrid: np.ndarray,
        baseline_name: str = "Baseline",
        hybrid_name: str = "Hybrid PCFG-Markov",
    ) -> Dict[str, Any]:
        """Kiểm định phi tham số Wilcoxon Signed-Rank (one-sided) + Effect Size r."""
        r1 = np.asarray(ranks_baseline, dtype=np.float64)
        r2 = np.asarray(ranks_hybrid, dtype=np.float64)
        diffs = r1 - r2

        if np.all(diffs == 0):
            stat_val, p_val = 0.0, 1.0
            n_eff = 0
        else:
            try:
                res = stats.wilcoxon(
                    r1, r2, zero_method="wilcox", alternative="greater"
                )
                stat_val, p_val = float(res.statistic), float(res.pvalue)
            except ValueError:
                stat_val, p_val = 0.0, 1.0
            n_eff = int(np.sum(diffs != 0))

        # Effect size r = |Z| / sqrt(N_eff), Z suy từ p-value một phía.
        if p_val < 0.5 and n_eff > 0:
            z_approx = stats.norm.ppf(1.0 - min(max(p_val, 1e-16), 0.999999))
        else:
            z_approx = 0.0
        effect_size_r = float(abs(z_approx) / math.sqrt(max(n_eff, 1)))

        return {
            "comparison": f"{hybrid_name} vs. {baseline_name}",
            "statistic": stat_val,
            "p_value": p_val,
            "significant": bool(p_val < self.alpha),
            "alpha": self.alpha,
            "n_effective_pairs": n_eff,
            "effect_size_r": effect_size_r,
            "median_rank_reduction": float(np.median(r1) - np.median(r2)),
        }

    @staticmethod
    def analyze_entropy_correlation(
        entropy_df: pd.DataFrame,
        empirical_ranks: np.ndarray,
        entropy_cols: Optional[List[str]] = None,
    ) -> pd.DataFrame:
        """Tương quan Spearman/Pearson giữa Entropy lý thuyết và log2(Guess Rank)."""
        log2_ranks = np.log2(np.maximum(empirical_ranks, 1.0))
        if entropy_cols is None:
            entropy_cols = [
                c for c in entropy_df.columns
                if "entropy" in c.lower() or "bits" in c.lower()
            ]
        records = []
        for col in entropy_cols:
            vals = pd.to_numeric(entropy_df[col], errors="coerce").fillna(0.0).to_numpy()
            if np.std(vals) < 1e-9 or np.std(log2_ranks) < 1e-9:
                sp_r, sp_p, pe_r, pe_p = 0.0, 1.0, 0.0, 1.0
            else:
                sp_r, sp_p = stats.spearmanr(vals, log2_ranks)
                pe_r, pe_p = stats.pearsonr(vals, log2_ranks)
            records.append({
                "Metric": col,
                "Spearman_rho": float(sp_r),
                "Spearman_p": float(sp_p),
                "Pearson_r": float(pe_r),
                "Pearson_p": float(pe_p),
                "MAE_Bits": float(np.mean(np.abs(vals - log2_ranks))),
            })
        return pd.DataFrame(records)

    @staticmethod
    def error_analysis_false_strong_passwords(
        passwords: List[str],
        shannon_bits: np.ndarray,
        hybrid_ranks: np.ndarray,
        entropy_threshold: float = 45.0,
        early_crack_budget: int = 10_000,
        top_k: int = 15,
    ) -> pd.DataFrame:
        """Lọc mật khẩu 'ảo tưởng an toàn': Entropy cao nhưng bị đoán trúng sớm.

        `shannon_bits` có thể là bất kỳ thước đo entropy lý thuyết nào (bits);
        pipeline chính truyền Pool Entropy với ngưỡng 50 bits.
        """
        rows = []
        for pwd, bits, rank in zip(passwords, shannon_bits, hybrid_ranks):
            if bits >= entropy_threshold and rank <= early_crack_budget:
                empirical_bits = math.log2(max(float(rank), 1.0))
                rows.append({
                    "Password": pwd,
                    "Length": len(pwd),
                    "Theoretical_Bits": round(float(bits), 2),
                    "Empirical_Log2_Rank": round(empirical_bits, 2),
                    "Overestimation_Gap_Bits": round(float(bits) - empirical_bits, 2),
                    "Hybrid_Guess_Rank": int(rank),
                })
        df_err = pd.DataFrame(rows)
        if not df_err.empty:
            df_err = df_err.sort_values(
                by=["Overestimation_Gap_Bits", "Hybrid_Guess_Rank"],
                ascending=[False, True],
            ).head(top_k)
        return df_err
