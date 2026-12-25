# -*- coding: utf-8 -*-
"""
src/eda_visualizer.py
Thực hiện EDA, kiểm tra Class Imbalance / Zero-Leakage trên PWLDS và sinh
4 biểu đồ cốt lõi chuẩn học thuật (300 DPI):
  1. fig1_eda_dataset_overview.png        : Phân phối độ dài & Pool Entropy theo 5 lớp PWLDS
  2. fig2_coverage_at_budget_ablation.png : Đường cong Coverage@Budget (Baseline vs Hybrid & Ablation)
  3. fig3_entropy_vs_guess_rank.png       : Pool Entropy vs log10(Rank) & vùng "Ảo tưởng an toàn"
  4. fig4_policy_and_zxcvbn_analysis.png  : Tuân thủ 5 chính sách mật khẩu & đối chiếu zxcvbn
"""

import os
from typing import Any, Dict, List, Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns  # type: ignore

CATEGORY_ORDER = ["very_weak", "weak", "average", "strong", "very_strong"]


class EDAAndVisualizer:
    """Bộ phân tích khám phá dữ liệu (EDA) và sinh 4 biểu đồ cốt lõi (300 DPI)."""

    def __init__(self, output_dir: str):
        self.figures_dir = os.path.join(output_dir, "figures")
        os.makedirs(self.figures_dir, exist_ok=True)
        sns.set_theme(style="whitegrid", palette="deep")

    @staticmethod
    def _ordered_categories(df: pd.DataFrame) -> List[str]:
        present = set(df["category"].astype(str).unique())
        ordered = [c for c in CATEGORY_ORDER if c in present]
        extras = sorted(present - set(ordered))
        return ordered + extras

    @staticmethod
    def perform_eda_and_imbalance_check(
        train_df: pd.DataFrame, test_df: pd.DataFrame
    ) -> Dict[str, Any]:
        """Thống kê chất lượng dữ liệu, phân phối lớp và kiểm chứng chống rò rỉ."""
        combined = pd.concat([train_df, test_df], ignore_index=True)
        cat_counts = combined["category"].value_counts()
        max_c, min_c = int(cat_counts.max()), int(cat_counts.min())
        imbalance_ratio = round(max_c / max(min_c, 1), 2)

        length_stats: Dict[str, Dict[str, float]] = {}
        for cat_name, grp in combined.groupby("category"):
            s_len = grp["length"].astype(float)
            length_stats[str(cat_name)] = {
                "count": float(len(s_len)),
                "mean": round(float(s_len.mean()), 2),
                "std": round(float(s_len.std(ddof=1)) if len(s_len) > 1 else 0.0, 2),
                "min": float(s_len.min()),
                "max": float(s_len.max()),
            }

        train_set = set(train_df["password"].astype(str))
        test_set = set(test_df["password"].astype(str))
        cat_dist_pct = {
            str(k): round(float(v) / max(len(combined), 1) * 100.0, 2)
            for k, v in cat_counts.items()
        }
        return {
            "total_unique_passwords": int(len(combined)),
            "train_size": int(len(train_df)),
            "test_size": int(len(test_df)),
            "exact_leakage_count": int(len(train_set.intersection(test_set))),
            "class_imbalance_ratio_max_to_min": imbalance_ratio,
            "is_severely_imbalanced": bool(imbalance_ratio > 3.0),
            "category_distribution_pct": cat_dist_pct,
            "pct_has_lower": round(float(combined["has_lower"].mean() * 100.0), 1),
            "pct_has_upper": round(float(combined["has_upper"].mean() * 100.0), 1),
            "pct_has_digit": round(float(combined["has_digit"].mean() * 100.0), 1),
            "pct_has_special": round(float(combined["has_special"].mean() * 100.0), 1),
            "length_statistics_by_category": length_stats,
        }

    def _plot_eda_overview(self, res_df: pd.DataFrame) -> str:
        """Hình 1: Phân phối độ dài mật khẩu & Box/Violin Entropy theo 5 lớp PWLDS."""
        cats = self._ordered_categories(res_df)
        fig, axes = plt.subplots(1, 2, figsize=(13.2, 5.2))

        sns.boxplot(
            data=res_df, x="category", y="length", hue="category",
            order=cats, hue_order=cats, palette="deep", legend=False, ax=axes[0],
        )
        axes[0].set_title("Phân phối Độ dài Mật khẩu theo Lớp PWLDS", fontweight="bold")
        axes[0].set_xlabel("Phân lớp gốc PWLDS (Strength Level 0 → 4)")
        axes[0].set_ylabel("Độ dài (số ký tự)")
        axes[0].tick_params(axis="x", rotation=18)

        sns.violinplot(
            data=res_df, x="category", y="pool_entropy", hue="category",
            order=cats, hue_order=cats, cut=0, inner="quartile",
            palette="muted", legend=False, ax=axes[1],
        )
        axes[1].set_title("Phân phối Pool Entropy Lý thuyết (bits)", fontweight="bold")
        axes[1].set_xlabel("Phân lớp gốc PWLDS")
        axes[1].set_ylabel("Pool Entropy (bits)")
        axes[1].tick_params(axis="x", rotation=18)

        plt.tight_layout()
        path = os.path.join(self.figures_dir, "fig1_eda_dataset_overview.png")
        plt.savefig(path, dpi=300)
        plt.close()
        return path

    def _plot_coverage_curves(
        self,
        ablation_res: Dict[str, Dict[str, float]],
        budgets: List[int],
        multi_seed_summaries: Optional[List[Dict[str, Any]]] = None,
    ) -> str:
        """Hình 2: (a) So sánh chính — TB ± SD qua các seed: Dict+Rule, Brute-force,
        Baseline mạnh nhất, Hybrid, Kết hợp; (b) Ablation các thành phần của Hybrid."""
        fig, axes = plt.subplots(1, 2, figsize=(14.5, 5.6))
        ax = axes[0]
        series = [
            ("coverage_baseline_pct", "Baseline 1: Dict+Rule", "#6b7280", ":", "X"),
            ("coverage_bruteforce_pct", "Baseline 2: Brute-force/Mask", "#d97706", "--", "s"),
            ("coverage_best_baseline_pct", "Baseline mạnh nhất (min 1,2)", "#111827", "-.", "P"),
            ("coverage_variant_pct", "Hybrid PCFG-Markov (đề xuất)", "#2563eb", "-", "o"),
            ("coverage_combined_pct", "Kết hợp (Baseline mạnh nhất $\\cup$ Hybrid)", "#dc2626", "-", "D"),
        ]
        for key, label, color, ls, mk in series:
            rows = [s_.get(key) for s_ in (multi_seed_summaries or []) if s_.get(key)]
            if not rows:
                continue
            arr = np.array([[float(r.get(f"B_{b}", 0.0)) for b in budgets] for r in rows])
            mean, sd = arr.mean(axis=0), arr.std(axis=0, ddof=1) if len(arr) > 1 else np.zeros(len(budgets))
            ax.plot(budgets, mean, marker=mk, linestyle=ls, color=color, linewidth=2.2, label=label)
            ax.fill_between(budgets, mean - sd, mean + sd, color=color, alpha=0.12)
        ax.set_xscale("log")
        ax.set_xlabel("Ngân sách đoán ngoại tuyến $B$ (log scale)", fontsize=11)
        ax.set_ylabel("Coverage@B (%) — TB ± SD qua các seed", fontsize=11)
        ax.set_title("(a) Hybrid vs Baseline & Kẻ tấn công kết hợp", fontsize=12, fontweight="bold")
        ax.legend(frameon=True, fontsize=8.6, loc="upper left")

        ax = axes[1]
        markers = ["o", "s", "^", "D", "v"]
        linestyles = ["-", "--", "-.", (0, (5, 2)), (0, (3, 1, 1, 1))]
        for idx, (model_name, metrics) in enumerate(ablation_res.items()):
            y_vals = [float(metrics[f"B_{b}"]) for b in budgets]
            ax.plot(budgets, y_vals, marker=markers[idx % len(markers)],
                    linestyle=linestyles[idx % len(linestyles)], linewidth=2.0, label=model_name)
        ax.set_xscale("log")
        ax.set_xlabel("Ngân sách đoán ngoại tuyến $B$ (log scale)", fontsize=11)
        ax.set_ylabel("Coverage@B (%) — TB qua các seed", fontsize=11)
        ax.set_title("(b) Ablation các thành phần của Hybrid", fontsize=12, fontweight="bold")
        ax.legend(frameon=True, fontsize=8.4, loc="upper left")

        fig.suptitle("Coverage at Budget trên PWLDS v1.2 (3 seed)", fontsize=13.5, fontweight="bold")
        fig.tight_layout()
        path = os.path.join(self.figures_dir, "fig2_coverage_at_budget_ablation.png")
        fig.savefig(path, dpi=300)
        plt.close(fig)
        return path

    def _plot_entropy_vs_rank_scatter(
        self,
        res_df: pd.DataFrame,
        entropy_threshold: float = 50.0,
        max_budget: int = 1_000_000,
    ) -> str:
        """Hình 3: Pool Entropy vs log10(Guess Rank) & vùng 'Ảo tưởng bảo mật'."""
        fig, ax = plt.subplots(figsize=(9.6, 5.6))
        df_plot = res_df.copy()
        df_plot["log10_variant_rank"] = np.log10(
            df_plot["variant_rank"].astype(float).clip(lower=1.0)
        )
        log_b = float(np.log10(max_budget))
        x_max = max(float(df_plot["pool_entropy"].max()) * 1.04, entropy_threshold + 20.0)
        y_top = float(df_plot["log10_variant_rank"].max()) + 0.7

        ax.axvspan(
            entropy_threshold, x_max, ymin=0.0, ymax=min(log_b / y_top, 1.0),
            color="#fde2e2", alpha=0.55, zorder=0,
        )
        ax.axhspan(log_b, y_top, color="#e5e7eb", alpha=0.45, zorder=0)

        cats = self._ordered_categories(df_plot)
        sns.scatterplot(
            data=df_plot, x="pool_entropy", y="log10_variant_rank",
            hue="category", hue_order=cats, alpha=0.72, s=42, ax=ax,
        )
        ax.axvline(entropy_threshold, color="red", linestyle="--", alpha=0.75)
        ax.axhline(log_b, color="red", linestyle="--", alpha=0.75)

        mask = (df_plot["pool_entropy"] >= entropy_threshold) & (
            df_plot["variant_rank"] <= max_budget
        )
        n_zone, n_all = int(mask.sum()), max(len(df_plot), 1)
        ax.text(
            entropy_threshold + 2.5, 0.55,
            f"Vùng 'Ảo tưởng an toàn': {n_zone} mẫu ({n_zone / n_all * 100:.1f}%)\n"
            f"Pool Entropy ≥ {entropy_threshold:.0f} bits nhưng bị bẻ trong B = {max_budget:,}",
            color="darkred", fontsize=9.2, fontweight="bold",
            bbox=dict(boxstyle="round,pad=0.3", facecolor="#ffe6e6",
                      edgecolor="red", alpha=0.9),
        )
        ax.text(
            x_max * 0.98, log_b + 0.18,
            f"Ngoài ngân sách B = {max_budget:,} (rank ước lượng)",
            ha="right", fontsize=8.5, color="#374151", style="italic",
        )
        ax.set_xlim(0, x_max)
        ax.set_ylim(0, y_top)
        ax.set_xlabel("Pool Entropy lý thuyết (bits)", fontsize=11)
        ax.set_ylabel("$\\log_{10}(\\text{Guess Rank})$ — Hybrid PCFG-Markov", fontsize=11)
        ax.set_title("Pool Entropy Lý thuyết vs Thứ hạng Đoán Thực nghiệm trên PWLDS",
                     fontsize=12.5, fontweight="bold")
        ax.legend(title="Lớp PWLDS", fontsize=8.5, title_fontsize=9, loc="upper left")
        plt.tight_layout()
        path = os.path.join(self.figures_dir, "fig3_entropy_vs_guess_rank.png")
        plt.savefig(path, dpi=300)
        plt.close()
        return path

    def _plot_policy_and_zxcvbn(
        self,
        res_df: pd.DataFrame,
        max_budget: int = 1_000_000,
        policy_df: Optional[pd.DataFrame] = None,
    ) -> str:
        """Hình 4: Phân tích 5 chính sách mật khẩu & đối chiếu zxcvbn vs Rank thực tế."""
        fig, axes = plt.subplots(1, 2, figsize=(13.6, 5.4))
        pol_src = policy_df if policy_df is not None else res_df

        policy_cols = [
            str(c) for c in pol_src.columns
            if str(c).startswith("policy_") and str(c) != "policy_group"
        ]
        p_labels = [c.replace("policy_", "") for c in policy_cols]
        comp_rates, crack_given_comp = [], []
        for col in policy_cols:
            sub = pol_src[pol_src[col].astype(bool)]
            comp_rates.append(float(len(sub)) / max(len(pol_src), 1) * 100.0)
            if len(sub) > 0:
                cracked = float((sub["variant_rank"] <= max_budget).mean() * 100.0)
            else:
                cracked = 0.0
            crack_given_comp.append(cracked)

        x = np.arange(len(p_labels))
        w = 0.36
        b1 = axes[0].bar(x - w / 2, comp_rates, w, label="% Đạt chính sách", color="#3b82f6")
        b2 = axes[0].bar(
            x + w / 2, crack_given_comp, w,
            label="% Đạt nhưng vẫn bị bẻ (≤ B)", color="#ef4444",
        )
        for bar in list(b1) + list(b2):
            h = float(bar.get_height())
            axes[0].text(
                float(bar.get_x()) + float(bar.get_width()) / 2.0, h + 1.0,
                f"{h:.1f}%", ha="center", va="bottom", fontsize=7.5,
            )
        axes[0].set_ylim(0, 112)
        axes[0].set_xticks(x)
        axes[0].set_xticklabels(p_labels, rotation=20)
        axes[0].set_ylabel("Tỷ lệ (%)")
        axes[0].set_title(
            "Đánh giá 5 Chính sách Mật khẩu trên PWLDS (3 seed)"
            if policy_df is not None
            else "Đánh giá 5 Chính sách Mật khẩu trên PWLDS",
            fontweight="bold",
        )
        axes[0].legend(fontsize=8.8)

        df_plot = res_df.copy()
        df_plot["log10_variant_rank"] = np.log10(
            df_plot["variant_rank"].astype(float).clip(lower=1.0)
        )
        cats = self._ordered_categories(df_plot)
        sns.scatterplot(
            data=df_plot, x="zxcvbn_log10", y="log10_variant_rank",
            hue="category", hue_order=cats, alpha=0.68, s=36, ax=axes[1],
        )
        log_b = float(np.log10(max_budget))
        axes[1].axhline(log_b, color="red", linestyle=":", alpha=0.75, label=f"B = {max_budget:,}")
        axes[1].set_xlabel("zxcvbn $\\log_{10}(\\text{guesses})$")
        axes[1].set_ylabel("Thực nghiệm $\\log_{10}(\\text{Guess Rank})$")
        axes[1].set_title("Đối chiếu zxcvbn và Thứ hạng Đoán Thực tế", fontweight="bold")
        axes[1].legend(fontsize=8, loc="lower right")

        plt.tight_layout()
        path = os.path.join(self.figures_dir, "fig4_policy_and_zxcvbn_analysis.png")
        plt.savefig(path, dpi=300)
        plt.close()
        return path

    def generate_all_plots(
        self,
        res_df: pd.DataFrame,
        ablation_res: Dict[str, Dict[str, float]],
        budgets: List[int],
        multi_seed_summaries: List[Dict[str, Any]],
        all_res_dfs: Optional[List[pd.DataFrame]] = None,
    ) -> List[str]:
        """Sinh 4 biểu đồ cốt lõi (300 DPI)."""
        max_b = max(budgets) if budgets else 1_000_000
        merged_pol = (
            pd.concat(all_res_dfs, ignore_index=True)
            if all_res_dfs and len(all_res_dfs) > 1
            else None
        )
        return [
            self._plot_eda_overview(res_df),
            self._plot_coverage_curves(ablation_res, budgets, multi_seed_summaries),
            self._plot_entropy_vs_rank_scatter(res_df, max_budget=max_b),
            self._plot_policy_and_zxcvbn(res_df, max_budget=max_b, policy_df=merged_pol),
        ]
