# -*- coding: utf-8 -*-
"""tests/test_units.py — Unit tests: công thức toán học, parser PWLDS và hàm đơn lẻ."""

from src.data_loader import PWLDSDatasetLoader
from src.entropy_calculators import (
    calculate_pool_entropy,
    calculate_shannon_entropy,
    evaluate_all_policies,
    evaluate_zxcvbn,
)
from src.hashing_sim import SafeHashingSimulator
from src.time_to_crack import format_duration


def test_entropy_calculations_valid():
    assert calculate_shannon_entropy("aaaaaa") == 0.0
    assert 37.5 <= calculate_pool_entropy("abcdefgh") <= 37.7


def test_zxcvbn_integration():
    zx = evaluate_zxcvbn("P@ssw0rd123!")
    assert "zxcvbn_log10" in zx
    assert 0 <= zx["zxcvbn_score"] <= 4
    assert zx["zxcvbn_guesses"] > 0


def test_hashing_time_to_crack():
    sim = SafeHashingSimulator({"sha256_fast_gpu": 1000.0})
    assert sim.estimate_time_to_crack_seconds(5000, "sha256_fast_gpu") == 5.0


def test_pool_entropy_strong_password():
    assert calculate_pool_entropy("Abcd12#$") > calculate_pool_entropy("abcdefgh")


def test_policy_evaluation():
    p = evaluate_all_policies("Ab1!")
    assert p["policy_no_policy"] is True
    assert p["policy_length_only_8"] is False
    p2 = evaluate_all_policies("MyP@ssw0rd12")
    assert p2["policy_full_complexity"] is True
    assert p2["policy_length_only_12"] is True
    # Thiếu chữ thường -> không đạt full_complexity (đòi đủ 4 lớp Hoa + Thường + Số + Đặc biệt)
    p3 = evaluate_all_policies("MYP@SSW0RD12")
    assert p3["policy_full_complexity"] is False
    assert p3["policy_basic_complexity"] is True


def test_format_duration_ranges():
    assert "µs" in format_duration(1e-7) or "ms" in format_duration(1e-7)
    assert "năm" in format_duration(60 * 60 * 24 * 365 * 5)


def test_pwlds_csv_parser_handles_quotes_and_dedup():
    raw = b'Password,Strength_Level\nActivate9999,1\nActivate9999,1\n"a,b""c123",1\n'
    parsed = PWLDSDatasetLoader._parse_csv_passwords(raw, expected_level=1)
    assert parsed == ["Activate9999", 'a,b"c123']


def test_bruteforce_mask_generates_short_lowercase():
    from src.guesser_bruteforce import BruteForceMaskGuesser

    bf = BruteForceMaskGuesser(max_budget=1_000_000)
    bf.fit_and_generate([])
    # Chuỗi chữ thường ngắn (<=4) phải nằm trong không gian vét cạn ở ngân sách 10^6.
    assert bf.evaluate_password("abc")[1] is True
    assert bf.evaluate_password("lezz")[1] is True
    # Không trùng ứng viên và không vượt ngân sách.
    assert len(bf.ranked_candidates) == len(set(bf.ranked_candidates)) <= 1_000_000


def test_mcnemar_detects_difference():
    import numpy as np
    from src.stats_tests import mcnemar_cracked

    base = np.array([True] * 30 + [False] * 70)   # baseline bẻ 30
    hyb = np.array([False] * 100)                  # hybrid bẻ 0
    res = mcnemar_cracked(base, hyb)
    assert res["significant"] is True
    assert "Baseline" in res["favored_model"]


def test_censored_wilcoxon_caps_out_of_budget():
    import numpy as np
    from src.stats_tests import censored_wilcoxon

    # Hybrid thấp hơn (tốt hơn) ở vài mẫu, phần còn lại đều ngoài ngân sách.
    base = np.array([5e6, 5e6, 500.0, 800.0, 5e6])
    hyb = np.array([5e6, 5e6, 100.0, 200.0, 5e6])
    res = censored_wilcoxon(base, hyb, max_budget=1_000_000)
    assert res["n_effective_pairs"] == 2
    assert res["effect_size_rank_biserial"] > 0.0
    assert "p_value_two_sided" in res


def test_multi_seed_policy_analysis():
    import pandas as pd
    from src.policy_analysis import analyze_policies

    df1 = pd.DataFrame({
        "variant_rank": [100, 2_000_000],
        "best_baseline_rank": [2_000_000, 50],
        "policy_no_policy": [True, True],
        "policy_length_only_8": [True, False],
    })
    df2 = pd.DataFrame({
        "variant_rank": [2_000_000, 2_000_000],
        "best_baseline_rank": [2_000_000, 2_000_000],
        "policy_no_policy": [True, True],
        "policy_length_only_8": [True, True],
    })
    rows = analyze_policies([df1, df2], budget=1_000_000)
    assert len(rows) == 2
    assert rows[0]["n_seeds"] == 2
    assert rows[0]["total_cracked_all_seeds"] == 1
    assert rows[0]["combined_residual_crack_pct"] == 50.0
