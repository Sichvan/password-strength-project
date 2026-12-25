# -*- coding: utf-8 -*-
"""tests/test_negative.py — Negative tests: đầu vào rỗng/bất thường, lỗi hợp lệ."""

import pytest

from src.data_loader import PWLDSDatasetLoader
from src.entropy_calculators import (
    calculate_pool_entropy,
    calculate_shannon_entropy,
    evaluate_zxcvbn,
)
from src.guesser_baseline import BaselineDictionaryRuleGuesser
from src.guesser_hybrid import HybridPCFGMarkovGuesser
from src.hashing_sim import SafeHashingSimulator


def test_empty_input_handling():
    assert calculate_shannon_entropy("") == 0.0
    assert calculate_pool_entropy("") == 0.0
    assert evaluate_zxcvbn("")["zxcvbn_score"] == 0


def test_models_reject_empty_training_corpus():
    with pytest.raises(ValueError):
        BaselineDictionaryRuleGuesser(max_budget=100).fit_and_generate([])
    with pytest.raises(ValueError):
        HybridPCFGMarkovGuesser(max_budget=100).fit_and_generate([])


def test_negative_guess_rank_raises_error():
    sim = SafeHashingSimulator({"sha256_fast_gpu": 1e9})
    with pytest.raises(ValueError):
        sim.estimate_time_to_crack_seconds(0)
    with pytest.raises(ValueError):
        sim.estimate_time_to_crack_seconds(-100)


def test_single_character_password():
    assert calculate_shannon_entropy("a") == 0.0


def test_very_long_password():
    long_pwd = "A1b2C3d4!" * 20
    assert calculate_shannon_entropy(long_pwd) > 0
    assert calculate_pool_entropy(long_pwd) > 0
    assert evaluate_zxcvbn(long_pwd)["zxcvbn_score"] >= 0


def test_unicode_non_ascii_password():
    """Mật khẩu chứa ký tự Unicode ngoài ASCII không gây crash."""
    pwd = "Mậtkhẩu2026!"
    assert calculate_shannon_entropy(pwd) > 0
    assert calculate_pool_entropy(pwd) >= 0


def test_pwlds_parser_ignores_corrupted_or_mismatched_rows():
    """Dòng rỗng, quá ngắn (<3), sai nhãn lớp hoặc chứa ký tự điều khiển bị loại bỏ an toàn."""
    bad_raw = b"Password,Strength_Level\nab,0\nwronglevel,3\nbad\x00char,0\nvalidpwd,0\n"
    res = PWLDSDatasetLoader._parse_csv_passwords(bad_raw, expected_level=0)
    assert res == ["validpwd"]
