# -*- coding: utf-8 -*-
"""
src/ablation_study.py
Nghiên cứu loại bỏ thành phần (Ablation Study).

Khác với phiên bản cũ (cài đặt mô hình song song, dẫn tới cấu hình "Full" lệch
so với bảng kết quả chính), module này BẬT/TẮT trực tiếp các thành phần của
CHÍNH mô hình đề xuất `HybridPCFGMarkovGuesser`. Nhờ đó dòng "Full" của Ablation
trùng khớp với cột Hybrid PCFG-Markov trong bảng kết quả chính (cùng max_budget).
"""

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from src.guesser_hybrid import HybridPCFGMarkovGuesser


class AblationHybridVariant:
    """Lớp cấu hình mỏng: một biến thể ablation dựng trên mô hình Hybrid thật."""

    def __init__(
        self,
        name: str,
        use_pcfg: bool = True,
        use_markov: bool = True,
        use_leet: bool = True,
        smoothing: float = 1.0,
    ):
        self.name = name
        self.use_pcfg = use_pcfg
        self.use_markov = use_markov
        self.use_leet = use_leet
        self.smoothing = smoothing
        self.model: Optional[HybridPCFGMarkovGuesser] = None

    def fit(self, train_passwords: List[str], max_budget: int) -> "AblationHybridVariant":
        self.model = HybridPCFGMarkovGuesser(
            max_budget=max_budget,
            smoothing=self.smoothing,
            use_pcfg=self.use_pcfg,
            use_markov=self.use_markov,
            use_leet=self.use_leet,
        )
        self.model.fit_and_generate(train_passwords)
        return self

    def rank_of(self, pwd: str) -> Tuple[float, bool]:
        assert self.model is not None, "Phải gọi fit() trước."
        rank, hit = self.model.evaluate_password(pwd)
        return float(rank), hit


def _default_variants() -> List[AblationHybridVariant]:
    return [
        AblationHybridVariant("1. Full Hybrid PCFG-Markov (Proposed)"),
        AblationHybridVariant("2. w/o Subword & Leet Normalization", use_leet=False),
        AblationHybridVariant("3. w/o PCFG Structure (Markov-Only)", use_pcfg=False),
        AblationHybridVariant("4. w/o Markov Context (PCFG-Only)", use_markov=False),
        AblationHybridVariant("5. w/o Laplace Smoothing", smoothing=1e-9),
    ]


class AblationStudyRunner:
    """Điều phối chạy Ablation Study trên mô hình đề xuất và xuất báo cáo Markdown."""

    def __init__(self, budgets: Optional[List[int]] = None):
        self.budgets = budgets or [100, 500, 1000, 5000, 10000, 100000, 500000, 1000000]

    def run_study(
        self,
        train_passwords: List[str],
        test_passwords: List[str],
        max_guesses: int = 30000,
        output_md_path: str = "artifacts/tables/ablation_study.md",
        write_md: bool = True,
    ) -> Tuple[pd.DataFrame, Dict[str, Dict[str, float]]]:
        rows: List[Dict[str, Any]] = []
        result_dict: Dict[str, Dict[str, float]] = {}
        base_cov_10k: Optional[float] = None
        base_cov_max: Optional[float] = None
        max_b = max(self.budgets)

        for var in _default_variants():
            var.fit(train_passwords, max_budget=max_guesses)
            ranks = np.asarray(
                [var.rank_of(pwd)[0] for pwd in test_passwords], dtype=np.float64
            )

            metrics: Dict[str, float] = {}
            for b in self.budgets:
                metrics[f"B_{b}"] = round(float(np.mean(ranks <= b) * 100.0), 2)
            metrics["Median_Rank"] = round(float(np.median(ranks)), 1)

            cov_10k = metrics.get("B_10000", float(np.mean(ranks <= 10000) * 100.0))
            cov_max = metrics.get(f"B_{max_b}", float(np.mean(ranks <= max_b) * 100.0))
            if base_cov_10k is None:
                base_cov_10k, delta_10k = cov_10k, 0.0
                base_cov_max, delta_max = cov_max, 0.0
            else:
                delta_10k = cov_10k - base_cov_10k
                delta_max = cov_max - (base_cov_max or 0.0)
            metrics["Delta_Cov@10K (%)"] = round(delta_10k, 2)
            metrics["Delta_Cov@Max (%)"] = round(delta_max, 2)

            rows.append({
                "Variant": var.name,
                "PCFG": "Có" if var.use_pcfg else "Không",
                "Markov": "Có" if var.use_markov else "Không",
                "Leet": "Có" if var.use_leet else "Không",
                "Smoothing": "Không" if var.smoothing <= 1e-6 else "Có",
                "Cov@10K (%)": cov_10k,
                "Cov@100K (%)": metrics.get("B_100000", 0.0),
                "Cov@1M (%)": metrics.get("B_1000000", cov_max),
                "Delta_Cov@1M (%)": round(delta_max, 2),
                "Median_Rank": metrics["Median_Rank"],
            })
            result_dict[var.name] = metrics

        df = pd.DataFrame(rows)
        if write_md:
            self._export_markdown(df, output_md_path)
        return df, result_dict

    @staticmethod
    def _export_markdown(df: pd.DataFrame, output_md_path: str) -> None:
        out = Path(output_md_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            "# BÁO CÁO NGHIÊN CỨU LOẠI BỎ THÀNH PHẦN (ABLATION STUDY)",
            "",
            "> Mỗi biến thể BẬT/TẮT một thành phần của chính mô hình đề xuất.",
            "> Dòng *Full* trùng với cột Hybrid trong bảng kết quả chính (cùng max_budget).",
            "",
            "| Biến thể | PCFG | Markov | Subword/Leet | Smoothing | Cov@10K (%) | Cov@100K (%) | Cov@1M (%) | Δ Cov@1M (%) | Median Rank |",
            "|---|:---:|:---:|:---:|:---:|---:|---:|---:|---:|---:|",
        ]
        for _, r in df.iterrows():
            lines.append(
                f"| **{r['Variant']}** | {r['PCFG']} | {r['Markov']} | {r['Leet']} | "
                f"{r.get('Smoothing', 'Có')} | "
                f"{r['Cov@10K (%)']:.2f}% | {r['Cov@100K (%)']:.2f}% | {r['Cov@1M (%)']:.2f}% | "
                f"{r['Delta_Cov@1M (%)']:+.2f}% | {r['Median_Rank']:,.1f} |"
            )
        out.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_ablation_experiment(
    train_df: pd.DataFrame,
    test_df: pd.DataFrame,
    budgets: Optional[List[int]] = None,
    max_budget: int = 30000,
    output_md_path: str = "artifacts/tables/ablation_study.md",
    write_md: bool = True,
) -> Dict[str, Dict[str, float]]:
    """Hàm tiện ích gọi từ run_experiments.py."""
    runner = AblationStudyRunner(budgets=budgets)
    _, result_dict = runner.run_study(
        train_passwords=train_df["password"].tolist(),
        test_passwords=test_df["password"].tolist(),
        max_guesses=max_budget,
        output_md_path=output_md_path,
        write_md=write_md,
    )
    return result_dict


def aggregate_ablation_reports(
    reports: List[Dict[str, Dict[str, float]]],
    output_md_path: str = "artifacts/tables/ablation_study.md",
) -> Dict[str, Dict[str, float]]:
    """Trung bình các metric ablation qua nhiều seed + ghi Markdown (kèm std Δ Cov@1M)."""
    if not reports:
        return {}
    names = list(reports[0].keys())
    agg: Dict[str, Dict[str, float]] = {}
    for name in names:
        keys = reports[0][name].keys()
        merged: Dict[str, float] = {}
        for k in keys:
            vals = [r[name][k] for r in reports if name in r and k in r[name]]
            merged[k] = round(float(np.mean(vals)), 2)
        d_vals = [r[name].get("Delta_Cov@Max (%)", 0.0) for r in reports if name in r]
        merged["Delta_Cov@Max_std"] = round(float(np.std(d_vals, ddof=1)) if len(d_vals) > 1 else 0.0, 3)
        agg[name] = merged

    out = Path(output_md_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# BÁO CÁO NGHIÊN CỨU LOẠI BỎ THÀNH PHẦN (ABLATION STUDY)",
        "",
        f"> Trung bình qua {len(reports)} seed độc lập. Mỗi biến thể BẬT/TẮT một thành "
        "phần của chính mô hình đề xuất. Cột Δ Cov@1M kèm độ lệch chuẩn giữa các seed "
        "để thể hiện độ ổn định.",
        "",
        "| Biến thể | Cov@10K (%) | Cov@100K (%) | Cov@500K (%) | Cov@1M (%) | Δ Cov@1M vs Full | SD(Δ) |",
        "|:---|---:|---:|---:|---:|---:|---:|",
    ]
    for name, vals in agg.items():
        lines.append(
            f"| **{name}** | {vals.get('B_10000', 0.0):.2f}% | "
            f"{vals.get('B_100000', 0.0):.2f}% | {vals.get('B_500000', 0.0):.2f}% | "
            f"{vals.get('B_1000000', 0.0):.2f}% | {vals.get('Delta_Cov@Max (%)', 0.0):+.2f}% | "
            f"±{vals.get('Delta_Cov@Max_std', 0.0):.2f} |"
        )
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return agg
