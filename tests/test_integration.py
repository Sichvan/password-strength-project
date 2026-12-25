# -*- coding: utf-8 -*-
"""tests/test_integration.py — Integration: PWLDS loader, chống rò rỉ, ablation, CI."""

import numpy as np

from src.ablation_study import AblationStudyRunner
from src.data_loader import PWLDSDatasetLoader
from src.eval_experiment import ExperimentEvaluator
from src.eval_metrics import PasswordEvaluator
from src.guesser_baseline import BaselineDictionaryRuleGuesser
from src.guesser_hybrid import HybridPCFGMarkovGuesser
from src.hashing_sim import SafeHashingSimulator

DIST = {
    "very_weak": 0.20,
    "weak": 0.25,
    "average": 0.25,
    "strong": 0.15,
    "very_strong": 0.15,
}


def _mock_pwlds_pools():
    return {
        "very_weak": [f"vw{i:03d}" for i in range(120)],
        "weak": [f"aaaa{w}{i}" for i, w in enumerate(["active", "adapt", "abide", "admire"] * 30)],
        "average": [f"@F{w}{i}" for i, w in enumerate(["absorb", "accept", "accord", "accuse"] * 30)],
        "strong": [f"StR#{i:03d}xQ!" for i in range(100)],
        "very_strong": [f"9$kL~2pQ!{i:04d}_zR^7mW" for i in range(100)],
    }


def test_zero_train_test_leakage_and_manifest(tmp_path):
    loader = PWLDSDatasetLoader(seed=42)
    df = loader.sample_corpus(total_size=200, distribution=DIST, raw_pools=_mock_pwlds_pools())
    assert df["password"].nunique() == len(df)
    assert set(df["category"].unique()) == set(DIST.keys())

    train_df, test_df = loader.split_train_test_no_leakage(df, train_ratio=0.7)
    assert len(set(train_df["password"]) & set(test_df["password"])) == 0

    manifest = loader.save_with_manifest(train_df, test_df, str(tmp_path), seed=42)
    assert manifest["quality_statistics"]["duplicate_count"] == 0
    assert manifest["quality_statistics"]["train_test_overlap_count"] == 0
    for fmeta in manifest["derived_files"].values():
        assert len(fmeta["sha256"]) == 64


def test_variant_cracks_structured_password():
    model = HybridPCFGMarkovGuesser(max_budget=5000)
    model.fit_and_generate(
        ["Dragon123!", "Monkey123!", "Shadow123!", "Summer2026!", "Winter2026!"]
    )
    rank, cracked = model.evaluate_password("Dragon2026!")
    assert cracked is True and rank <= 5000


def test_evaluator_coverage_at_budgets():
    pe = PasswordEvaluator(budgets=[10, 100, 1000])
    cov = pe.compute_coverage_at_budgets(np.array([5.0, 50.0, 500.0, 5000.0]))
    assert cov[10] == 25.0 and cov[100] == 50.0 and cov[1000] == 75.0

    # Danh sách đoán ngắn hơn ngân sách: mật khẩu ngoài danh sách không được tính là đã bẻ.
    ranks = pe.compute_guess_ranks(["a", "zz"], ["a", "b"], lambda _p: 0.9, max_budget=1000)
    assert ranks[0] == 1.0 and ranks[1] > 1000


def test_bootstrap_ci_bounds():
    pe = PasswordEvaluator(budgets=[100])
    ranks = np.array([1.0, 2.0, 3.0, 5000.0, 6000.0])
    lo, hi = pe.bootstrap_coverage_ci(ranks, 100, n_boot=500, seed=1)
    assert 0.0 <= lo <= hi <= 100.0


def test_wilcoxon_significant():
    pe = PasswordEvaluator()
    r1 = np.array([100, 200, 300, 400, 500], dtype=float)
    r2 = np.array([10, 20, 30, 40, 50], dtype=float)
    res = pe.run_wilcoxon_test(r1, r2)
    assert res["significant"] is True and res["p_value"] < 0.05


def test_ablation_uses_real_model_and_full_matches(tmp_path):
    """Ablation 'Full' phải trùng coverage của Hybrid thật (cùng max_budget)."""
    loader = PWLDSDatasetLoader(seed=7)
    df = loader.sample_corpus(total_size=200, distribution=DIST, raw_pools=_mock_pwlds_pools())
    train_df, test_df = loader.split_train_test_no_leakage(df, 0.7)
    train = train_df["password"].tolist()
    test = test_df["password"].tolist()

    runner = AblationStudyRunner(budgets=[100, 1000, 5000])
    out_df, result = runner.run_study(
        train, test, max_guesses=5000,
        output_md_path=str(tmp_path / "test_ablation.md"),
    )
    assert len(out_df) == 5 and "Variant" in out_df.columns

    model = HybridPCFGMarkovGuesser(max_budget=5000)
    model.fit_and_generate(train)
    ranks = np.array([model.evaluate_password(p)[0] for p in test], dtype=float)
    full_cov_1k = result["1. Full Hybrid PCFG-Markov (Proposed)"]["B_1000"]
    assert abs(full_cov_1k - float(np.mean(ranks <= 1000) * 100.0)) < 0.05


def test_experiment_evaluator_end_to_end():
    loader = PWLDSDatasetLoader(seed=42)
    df = loader.sample_corpus(total_size=120, distribution=DIST, raw_pools=_mock_pwlds_pools())
    train_df, test_df = loader.split_train_test_no_leakage(df, 0.7)
    ev = ExperimentEvaluator(
        budgets=[100, 1000], hashing_sim=SafeHashingSimulator({"sha256_fast_gpu": 1e9})
    )
    res_df, summary = ev.evaluate_single_run(
        train_df, test_df,
        BaselineDictionaryRuleGuesser(max_budget=1000),
        HybridPCFGMarkovGuesser(max_budget=1000), seed=42,
    )
    assert "baseline_rank" in res_df.columns
    assert "variant_rank" in res_df.columns
    assert "coverage_variant_ci95" in summary
    assert summary["seed"] == 42


def test_secure_hash_store_and_verification():
    """Kho băm có salt: mỗi mật khẩu bẻ được phải khớp lại qua SHA-256+salt và Argon2id."""
    from src.secure_store import build_secure_store, verify_cracked_by_hash
    pwds = ["password1", "dragon7", "Zx9Qw!v3mKpL"]
    store = build_secure_store(pwds, seed=42, with_argon2=True)
    assert len(store) == 3
    assert all(len(r["salt_hex"]) == 32 and len(r["sha256_salted"]) == 64 for r in store)
    # salt phải khác nhau giữa các mật khẩu (chống rainbow table)
    assert len({r["salt_hex"] for r in store}) == 3
    # Danh sách đoán chứa đúng 2 mật khẩu đầu ở rank 1 và 2; cái thứ 3 ngoài ngân sách.
    ranked = ["password1", "dragon7", "other"]
    ranks = [1, 2, 10]
    res = verify_cracked_by_hash(store, ranks, ranked, max_budget=3, check_argon2=True)
    assert res["n_reported_cracked"] == 2
    assert res["sha256_salted_verified"] == 2
    assert res["argon2id_verified"] == 2
    assert res["all_verified"] is True
