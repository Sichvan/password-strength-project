# -*- coding: utf-8 -*-
"""
src/eval_experiment.py
Điều phối đánh giá thực nghiệm: chạy từng seed, bootstrap CI95% cho coverage,
kiểm định Wilcoxon, tương quan Entropy–Rank, phân tích lỗi và tổng hợp đa seed.
"""

import os
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import pandas as pd

from src.eval_metrics import PasswordEvaluator
from src.guesser_bruteforce import BruteForceMaskGuesser
from src.stats_tests import (
    bootstrap_coverage_diff,
    censored_wilcoxon,
    mcnemar_cracked,
)


class ExperimentEvaluator:
    """Bộ điều phối đánh giá đa seed + xuất bảng Markdown."""

    def __init__(self, budgets: List[int], hashing_sim: Any = None):
        self.budgets = budgets
        self.hashing_sim = hashing_sim
        self.pe = PasswordEvaluator(budgets=budgets)

    def evaluate_single_run(
        self,
        train_df: pd.DataFrame,
        test_df: pd.DataFrame,
        baseline_model: Any,
        variant_model: Any,
        seed: int = 42,
    ) -> Tuple[pd.DataFrame, Dict[str, Any]]:
        """Đánh giá một seed: train 2 mô hình, tính rank, coverage, CI95%, Wilcoxon."""
        train_pwds = train_df["password"].tolist()
        test_pwds = test_df["password"].tolist()

        baseline_model.fit_and_generate(train_pwds)
        variant_model.fit_and_generate(train_pwds)
        max_b = max(self.budgets)

        # Baseline thứ hai: vét cạn theo mask (không huấn luyện) để tạo "chặn trên hợp lý"
        # cho các lớp mật khẩu ngắn/đơn giản mà Dictionary+Rule bỏ sót.
        bruteforce_model = BruteForceMaskGuesser(max_budget=max_b)
        bruteforce_model.fit_and_generate(train_pwds)

        baseline_ranks = self.pe.compute_guess_ranks(
            test_pwds, baseline_model.ranked_candidates, max_budget=max_b
        )
        bruteforce_ranks = self.pe.compute_guess_ranks(
            test_pwds, bruteforce_model.ranked_candidates, max_budget=max_b
        )
        variant_ranks = self.pe.compute_guess_ranks(
            test_pwds,
            variant_model.ranked_candidates,
            fallback_prob_fn=lambda p: 2 ** variant_model.score_log_probability(p),
            max_budget=max_b,
        )
        # Baseline mạnh nhất = tốt nhất (thứ hạng nhỏ nhất) giữa Dict+Rule và Brute-force.
        best_baseline_ranks = np.minimum(baseline_ranks, bruteforce_ranks)

        res_df = test_df.copy()
        res_df["baseline_rank"] = baseline_ranks
        res_df["bruteforce_rank"] = bruteforce_ranks
        res_df["best_baseline_rank"] = best_baseline_ranks
        res_df["variant_rank"] = variant_ranks
        self._attach_zxcvbn(res_df, test_pwds)

        baseline_cov = self.pe.compute_coverage_at_budgets(baseline_ranks)
        bruteforce_cov = self.pe.compute_coverage_at_budgets(bruteforce_ranks)
        best_baseline_cov = self.pe.compute_coverage_at_budgets(best_baseline_ranks)
        variant_cov = self.pe.compute_coverage_at_budgets(variant_ranks)
        # Kẻ tấn công KẾT HỢP: chạy song song baseline mạnh nhất và Hybrid (cận trên thực tế).
        combined_cov = self.pe.compute_coverage_at_budgets(
            np.minimum(best_baseline_ranks, variant_ranks)
        )
        variant_ci = {
            f"B_{b}": self.pe.bootstrap_coverage_ci(variant_ranks, b, seed=seed)
            for b in self.budgets
        }

        # So sánh chính: Hybrid vs BASELINE MẠNH NHẤT, bằng các kiểm định đúng cho dữ
        # liệu kiểm duyệt (censored): McNemar trên cracked@B + Wilcoxon censored.
        mcnemar = mcnemar_cracked(
            best_baseline_ranks <= max_b, variant_ranks <= max_b,
        )
        cens_wilcoxon = censored_wilcoxon(best_baseline_ranks, variant_ranks, max_b)
        cov_diff_ci = bootstrap_coverage_diff(
            best_baseline_ranks, variant_ranks, max_b, seed=seed
        )
        # Giữ Wilcoxon cũ (Hybrid vs Dict+Rule) để tương thích ngược, nhưng không còn
        # là kiểm định chính của báo cáo.
        wilcoxon = self.pe.run_wilcoxon_test(baseline_ranks, variant_ranks)

        # Phân tích TÍNH BỔ SUNG (complementary): đóng góp DUY NHẤT của Hybrid là bẻ các
        # mật khẩu entropy cao mà brute-force không chạm tới (bằng chứng perception gap).
        pool_bits = res_df["pool_entropy"].to_numpy(dtype=float)
        bf_crack = bruteforce_ranks <= max_b
        hy_crack = variant_ranks <= max_b
        best_crack = best_baseline_ranks <= max_b
        combined = best_crack | hy_crack
        high_ent = pool_bits >= 50.0
        mcnemar_high_ent = mcnemar_cracked(
            best_crack[high_ent],
            hy_crack[high_ent],
            name_a="Best-Baseline",
            name_b="Hybrid PCFG-Markov",
        )
        complementary = {
            "combined_attacker_coverage_pct": round(float(combined.mean() * 100.0), 2),
            "unique_hybrid_vs_best_baseline": int((hy_crack & ~best_crack).sum()),
            "unique_hybrid_high_entropy": int((hy_crack & ~best_crack & high_ent).sum()),
            "unique_baseline_high_entropy": int((best_crack & ~hy_crack & high_ent).sum()),
            "both_high_entropy": int((best_crack & hy_crack & high_ent).sum()),
            "high_entropy_total": int(high_ent.sum()),
            "high_entropy_cracked_by_hybrid": int((high_ent & hy_crack).sum()),
            "high_entropy_cracked_by_best_baseline": int((high_ent & best_crack).sum()),
            "high_entropy_cracked_by_bruteforce": int((high_ent & bf_crack).sum()),
            "mcnemar_high_entropy_p_value": mcnemar_high_ent["p_value"],
            "mcnemar_high_entropy_significant": mcnemar_high_ent["significant"],
            "mcnemar_high_entropy_favored": mcnemar_high_ent["favored_model"],
        }
        corr_df = self.pe.analyze_entropy_correlation(
            res_df, variant_ranks, ["shannon_entropy", "pool_entropy"]
        )

        # Phân tích lỗi "ảo tưởng an toàn": Pool Entropy >= 50 bits nhưng bị bẻ trong ngân sách
        error_df = self.pe.error_analysis_false_strong_passwords(
            test_pwds, res_df["pool_entropy"].to_numpy(), variant_ranks,
            entropy_threshold=50.0, early_crack_budget=max_b, top_k=15,
        )
        false_strong_mask = (res_df["pool_entropy"].to_numpy() >= 50.0) & (
            variant_ranks <= max_b
        )

        summary = {
            "seed": seed,
            "test_size": len(test_pwds),
            "train_size": len(train_pwds),
            "coverage_baseline_pct": {f"B_{b}": round(baseline_cov[b], 2) for b in self.budgets},
            "coverage_bruteforce_pct": {f"B_{b}": round(bruteforce_cov[b], 2) for b in self.budgets},
            "coverage_best_baseline_pct": {f"B_{b}": round(best_baseline_cov[b], 2) for b in self.budgets},
            "coverage_variant_pct": {f"B_{b}": round(variant_cov[b], 2) for b in self.budgets},
            "coverage_combined_pct": {f"B_{b}": round(combined_cov[b], 2) for b in self.budgets},
            "coverage_variant_ci95": {k: list(v) for k, v in variant_ci.items()},
            "statistical_test_wilcoxon": wilcoxon,
            "mcnemar_vs_best_baseline": mcnemar,
            "mcnemar_high_entropy_vs_best_baseline": mcnemar_high_ent,
            "censored_wilcoxon_vs_best_baseline": cens_wilcoxon,
            "coverage_diff_ci_vs_best_baseline": cov_diff_ci,
            "complementary_analysis": complementary,
            "entropy_correlation": corr_df.to_dict(orient="records")
            if not corr_df.empty else [],
            "error_analysis_count": int(false_strong_mask.sum()),
            "error_analysis_pct_of_test": round(
                float(false_strong_mask.mean() * 100.0), 2
            ),
            "error_analysis_by_category": {
                str(k): int(v)
                for k, v in res_df.loc[false_strong_mask, "category"]
                .value_counts().items()
            },
            "error_analysis_top_examples": error_df.to_dict(orient="records")
            if not error_df.empty else [],
            "median_baseline_rank": float(np.median(baseline_ranks)),
            "median_best_baseline_rank": float(np.median(best_baseline_ranks)),
            "median_variant_rank": float(np.median(variant_ranks)),
        }
        return res_df, summary

    @staticmethod
    def _attach_zxcvbn(res_df: pd.DataFrame, test_pwds: List[str]) -> None:
        if "zxcvbn_score" in res_df.columns:
            return
        from src.entropy_calculators import evaluate_zxcvbn

        zx = [evaluate_zxcvbn(p) for p in test_pwds]
        res_df["zxcvbn_score"] = [z["zxcvbn_score"] for z in zx]
        res_df["zxcvbn_log10"] = [z["zxcvbn_log10"] for z in zx]
        res_df["zxcvbn_guesses"] = [z["zxcvbn_guesses"] for z in zx]
        res_df["zxcvbn_patterns"] = [z["zxcvbn_patterns"] for z in zx]

    def aggregate_multi_seed_results(
        self, all_summaries: List[Dict[str, Any]], budgets: List[int]
    ) -> Dict[str, Any]:
        """Tổng hợp đa seed: mean, std, hệ số biến thiên CV và CI95% trung bình."""
        result: Dict[str, Any] = {"seeds": [s["seed"] for s in all_summaries]}

        for model_key in [
            "coverage_baseline_pct", "coverage_bruteforce_pct",
            "coverage_best_baseline_pct", "coverage_variant_pct",
            "coverage_combined_pct",
        ]:
            for b in budgets:
                bk = f"B_{b}"
                vals = [s.get(model_key, {}).get(bk, 0.0) for s in all_summaries]
                mean_v = float(np.mean(vals))
                std_v = float(np.std(vals, ddof=1)) if len(vals) > 1 else 0.0
                result[f"{model_key}_{bk}_mean"] = round(mean_v, 2)
                result[f"{model_key}_{bk}_std"] = round(std_v, 3)
                result[f"{model_key}_{bk}_cv"] = round(std_v / max(mean_v, 1e-5), 4)

        for b in budgets:
            bk = f"B_{b}"
            los = [s["coverage_variant_ci95"][bk][0] for s in all_summaries]
            his = [s["coverage_variant_ci95"][bk][1] for s in all_summaries]
            result[f"coverage_variant_{bk}_ci95_low"] = round(float(np.mean(los)), 2)
            result[f"coverage_variant_{bk}_ci95_high"] = round(float(np.mean(his)), 2)

        # Ý nghĩa thống kê CHÍNH: McNemar (Hybrid vs baseline mạnh nhất) tại B tối đa.
        result["all_seeds_statistically_significant"] = all(
            s["mcnemar_vs_best_baseline"]["significant"] for s in all_summaries
        )
        result["n_seeds_significant"] = int(
            sum(s["mcnemar_vs_best_baseline"]["significant"] for s in all_summaries)
        )
        result["n_seeds_high_entropy_hybrid_significant"] = int(
            sum(
                bool(
                    s.get("mcnemar_high_entropy_vs_best_baseline", {}).get("significant")
                    and "Hybrid"
                    in str(s.get("mcnemar_high_entropy_vs_best_baseline", {}).get("favored_model", ""))
                )
                for s in all_summaries
            )
        )
        result["n_seeds_significant_legacy_wilcoxon"] = int(
            sum(s["statistical_test_wilcoxon"]["significant"] for s in all_summaries)
        )
        result["mean_median_baseline_rank"] = round(
            float(np.mean([s["median_baseline_rank"] for s in all_summaries])), 1
        )
        result["mean_median_best_baseline_rank"] = round(
            float(np.mean([s.get("median_best_baseline_rank", s["median_baseline_rank"])
                           for s in all_summaries])), 1
        )
        result["mean_median_variant_rank"] = round(
            float(np.mean([s["median_variant_rank"] for s in all_summaries])), 1
        )
        return result

    def export_markdown_tables(
        self,
        multi_seed_report: Dict[str, Any],
        summaries: Any,
        ablation_report: Any,
        budgets: List[int],
        output_dir: str,
        policy_rows: Any = None,
    ) -> str:
        """Xuất bảng Markdown tổng hợp kết quả thực nghiệm."""
        from src.report_writer import write_experiment_tables

        tables_dir = os.path.join(output_dir, "tables")
        os.makedirs(tables_dir, exist_ok=True)
        md_path = os.path.join(tables_dir, "experiment_results.md")
        content = write_experiment_tables(
            multi_seed_report,
            summaries if isinstance(summaries, list) else [summaries],
            ablation_report,
            budgets,
            policy_rows=policy_rows,
        )
        Path(md_path).write_text(content, encoding="utf-8")
        return md_path
