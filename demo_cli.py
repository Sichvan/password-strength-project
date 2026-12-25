# -*- coding: utf-8 -*-
"""
demo_cli.py
Công cụ Demo dòng lệnh: đánh giá 1 mật khẩu bất kỳ bằng khung đoán ngoại tuyến
có ngân sách huấn luyện trên tập Train của PWLDS (CC-BY-4.0).
"""

import argparse
import os
import pandas as pd
import yaml

from src.data_loader import PWLDSDatasetLoader
from src.entropy_calculators import (
    calculate_pool_entropy,
    calculate_shannon_entropy,
    evaluate_zxcvbn,
)
from src.guesser_baseline import BaselineDictionaryRuleGuesser
from src.guesser_bruteforce import BruteForceMaskGuesser
from src.guesser_hybrid import HybridPCFGMarkovGuesser
from src.hashing_sim import SafeHashingSimulator


def format_duration(seconds: float) -> str:
    if seconds < 1e-3:
        return f"{seconds * 1e6:.2f} micro-giây (Tức thì)"
    if seconds < 1.0:
        return f"{seconds * 1e3:.2f} mili-giây (Tức thì)"
    if seconds < 60:
        return f"{seconds:.2f} giây"
    if seconds < 3600:
        return f"{seconds / 60:.2f} phút"
    if seconds < 86400:
        return f"{seconds / 3600:.2f} giờ"
    if seconds < 86400 * 365:
        return f"{seconds / 86400:.2f} ngày"
    return f"{seconds / (86400 * 365):,.2f} năm"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Demo Đánh giá Độ mạnh Mật khẩu bằng Mô hình Đoán Ngoại tuyến có Giới hạn (PWLDS)"
    )
    parser.add_argument(
        "-p", "--password", nargs="?", const=None, type=str,
        help="Mật khẩu thử nghiệm cần kiểm tra", default=None,
    )
    args = parser.parse_args()

    with open("config.yaml", "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    exp = config["experiment"]
    seed, budget = exp["seeds"][0], int(exp["max_candidate_pool"])
    train_csv = os.path.join(config["paths"]["output_dir"], f"train_seed_{seed}.csv")

    print(f"[*] Huấn luyện Baseline & Hybrid trên PWLDS (seed {seed}, ngân sách B = {budget:,})...")
    if os.path.exists(train_csv):
        train_df = pd.read_csv(train_csv, keep_default_na=False)
    else:
        loader = PWLDSDatasetLoader(dataset_cfg=config["dataset"], seed=seed)
        corpus = loader.sample_corpus(exp["corpus_size_per_run"], config["category_distribution"])
        train_df, _ = loader.split_train_test_no_leakage(corpus, exp["train_ratio"])

    baseline = BaselineDictionaryRuleGuesser(max_budget=budget)
    bruteforce = BruteForceMaskGuesser(max_budget=budget)
    variant = HybridPCFGMarkovGuesser(max_budget=budget)
    baseline.fit_and_generate(train_df["password"].tolist())
    bruteforce.fit_and_generate(train_df["password"].tolist())
    variant.fit_and_generate(train_df["password"].tolist())

    sim = SafeHashingSimulator(config["threat_model_hashrates"])

    pwd = args.password
    if not pwd:
        pwd = input("\n[?] Nhập một mật khẩu thử nghiệm (VD: Activate9999 hoặc @Fabscisse): ").strip()

    in_train = pwd in set(train_df["password"])
    shannon = calculate_shannon_entropy(pwd)
    pool_ent = calculate_pool_entropy(pwd)
    zx = evaluate_zxcvbn(pwd)
    struct_key, _ = variant._parse_structure(pwd)
    log_prob = variant.score_log_probability(pwd)
    base_rank, base_hit = baseline.evaluate_password(pwd)
    bf_rank, bf_hit = bruteforce.evaluate_password(pwd)
    var_rank, var_hit = variant.evaluate_password(pwd)

    hits = [r for r, h in ((base_rank, base_hit), (bf_rank, bf_hit), (var_rank, var_hit)) if h]
    best_rank = int(min(hits)) if hits else int(var_rank)
    ttc_sha = sim.estimate_time_to_crack_seconds(best_rank, "sha256_fast_gpu")
    ttc_bcr = sim.estimate_time_to_crack_seconds(best_rank, "bcrypt_cost12_gpu")
    ttc_arg = sim.estimate_time_to_crack_seconds(best_rank, "argon2id_hardened_gpu")

    print("\n" + "=" * 72)
    print(f"KẾT QUẢ PHÂN TÍCH ĐỘ MẠNH MẬT KHẨU: '{pwd}' (Độ dài: {len(pwd)})")
    print("=" * 72)
    print("1. CHỈ SỐ LÝ THUYẾT & HEURISTIC:")
    print(f"   - Shannon Entropy         : {shannon:.2f} bits")
    print(f"   - Character-Pool Entropy  : {pool_ent:.2f} bits")
    print(f"   - Điểm zxcvbn (0-4)       : {zx['zxcvbn_score']}/4 (log10 guesses = {zx['zxcvbn_log10']})")
    print(f"\n2. MÔ HÌNH ĐOÁN NGOẠI TUYẾN CÓ NGÂN SÁCH (B = {budget:,}, huấn luyện trên PWLDS):")
    if in_train:
        print("   (Lưu ý: mật khẩu này nằm trong tập Train của PWLDS)")
    print(f"   - Cấu trúc ngữ pháp PCFG  : {struct_key}")
    print(f"   - Điểm Log2-Likelihood    : {log_prob:.2f}")
    print(f"   - Thứ hạng Dict+Rule      : #{base_rank:,} ({'BẺ KHÓA TRONG NGÂN SÁCH' if base_hit else 'Ngoài ngân sách'})")
    print(f"   - Thứ hạng Brute-force    : #{bf_rank:,} ({'BẺ KHÓA TRONG NGÂN SÁCH' if bf_hit else 'Ngoài ngân sách'})")
    print(f"   - Thứ hạng PCFG-Markov    : #{var_rank:,} ({'BẺ KHÓA TRONG NGÂN SÁCH' if var_hit else 'Ngoài ngân sách'})")
    print(f"\n3. ƯỚC LƯỢNG THỜI GIAN BẺ KHÓA (theo rank #{best_rank:,}"
          f"{'' if hits else ' — ước lượng, ngoài ngân sách'}):")
    print(f"   - Nếu băm bằng SHA-256    : {format_duration(ttc_sha)}")
    print(f"   - Nếu băm bằng Bcrypt     : {format_duration(ttc_bcr)}")
    print(f"   - Nếu băm bằng Argon2id   : {format_duration(ttc_arg)}")

    if pool_ent >= 50.0 and hits:
        print("\n[!] CẢNH BÁO PHÂN TÍCH LỖI (Ảo tưởng sức mạnh):")
        print("    Mật khẩu này có Pool Entropy lý thuyết cao (>= 50 bits) nhưng tuân theo")
        print(f"    cấu trúc hình thái dự đoán được nên bị đoán trúng ở thứ hạng #{best_rank:,}!")
    print("=" * 72)


if __name__ == "__main__":
    main()
