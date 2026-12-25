# -*- coding: utf-8 -*-
"""
run_experiments.py
Pipeline thực nghiệm chính (3 seeds cố định) trên bộ dữ liệu công bố hợp pháp
PWLDS (Infinitode/PWLDS v1.2, CC-BY-4.0):
  Tải/kiểm chứng checksum dữ liệu -> chia Train/Test không rò rỉ -> train Baseline
  -> băm an toàn tập Test (salt riêng + SHA-256, Argon2id) -> train 2 baseline
  & Hybrid PCFG-Markov -> đánh giá Guess Rank, Coverage@Budget (+CI95%), McNemar,
  Wilcoxon censored, Tương quan Entropy, Phân tích lỗi -> XÁC MINH mọi mật khẩu bị
  bẻ bằng mã băm có salt + tấn công thật trên hash (tập con) -> Ablation & Hashcat
  sandbox -> 4 biểu đồ 300 DPI -> Time-to-Crack -> bảng Markdown, JSON, log tài nguyên.
"""

import json
import os
import platform
import time

import yaml

from src.ablation_study import aggregate_ablation_reports, run_ablation_experiment
from src.data_loader import PWLDSDatasetLoader
from src.policy_analysis import analyze_policies
from src.eda_visualizer import EDAAndVisualizer
from src.eval_experiment import ExperimentEvaluator
from src.guesser_baseline import BaselineDictionaryRuleGuesser
from src.guesser_hybrid import HybridPCFGMarkovGuesser
from src.hashcat_sandbox import HashcatSandboxIntegration
from src.hashing_sim import SafeHashingSimulator
from src.secure_store import build_secure_store, hash_attack_crosscheck, verify_cracked_by_hash
from src.run_monitor import ResourceMonitor, get_hardware_info, setup_run_logger
from src.time_to_crack import build_time_to_crack_table


def main() -> None:
    start_time_all = time.perf_counter()
    with open("config.yaml", "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    ds_cfg = config["dataset"]
    output_dir = config["paths"]["output_dir"]
    sandbox_dir = config["paths"]["sandbox_dir"]
    os.makedirs(output_dir, exist_ok=True)

    seeds = config["experiment"]["seeds"]
    corpus_size = config["experiment"]["corpus_size_per_run"]
    train_ratio = config["experiment"]["train_ratio"]
    budgets = config["experiment"]["budgets"]
    max_budget = config["experiment"]["max_candidate_pool"]
    dist = config["category_distribution"]

    log = setup_run_logger(output_dir)
    monitor = ResourceMonitor()
    hardware = get_hardware_info()
    log.info("Cấu hình máy: %s", hardware)
    log.info("Dataset: %s v%s (%s)", ds_cfg["name"], ds_cfg["version"], ds_cfg["license"])
    log.info("Cấu hình thí nghiệm: seeds=%s, corpus=%s, train_ratio=%s, budgets=%s",
             seeds, corpus_size, train_ratio, budgets)

    base_loader = PWLDSDatasetLoader(dataset_cfg=ds_cfg, seed=seeds[0])
    raw_manifest = base_loader.ensure_downloaded(force_download=False)
    raw_pools = base_loader.load_raw_pools()

    hashing_sim = SafeHashingSimulator(config["threat_model_hashrates"])
    evaluator = ExperimentEvaluator(budgets=budgets, hashing_sim=hashing_sim)
    eda_viz = EDAAndVisualizer(output_dir=output_dir)

    all_summaries, all_res_dfs, run_timings = [], [], []
    eda_report, saved_figures = {}, []
    ablation_reports_per_seed = []
    first_res_df = None
    hash_verification, hash_crosscheck = [], {}
    with_argon2 = bool(config.get("hashing", {}).get("store_argon2id", True))

    log.info("PIPELINE ĐÁNH GIÁ ĐỘ MẠNH MẬT KHẨU TRÊN PWLDS — bắt đầu")

    for idx, seed in enumerate(seeds):
        t0 = time.perf_counter()
        log.info("[Seed %s] (%d/%d) lấy mẫu phân tầng & chia Train/Test...", seed, idx + 1, len(seeds))

        loader = PWLDSDatasetLoader(dataset_cfg=ds_cfg, seed=seed)
        df_corpus = loader.sample_corpus(
            total_size=corpus_size, distribution=dist, raw_pools=raw_pools
        )
        train_df, test_df = loader.split_train_test_no_leakage(df_corpus, train_ratio)
        t_hash = time.perf_counter()
        secure_store = build_secure_store(test_df["password"].tolist(), seed, with_argon2)
        hash_store_sec = round(time.perf_counter() - t_hash, 3)
        loader.save_with_manifest(train_df, test_df, output_dir, seed, secure_store)
        log.info("[Seed %s] Băm an toàn %d mật khẩu test (salt + SHA-256%s) trong %.1fs",
                 seed, len(test_df), " + Argon2id" if with_argon2 else "", hash_store_sec)
        log.info("[Seed %s] train=%d test=%d -> huấn luyện & đánh giá", seed,
                 len(train_df), len(test_df))

        baseline = BaselineDictionaryRuleGuesser(max_budget=max_budget)
        variant = HybridPCFGMarkovGuesser(max_budget=max_budget, smoothing=1.0)
        res_df, summary = evaluator.evaluate_single_run(
            train_df, test_df, baseline, variant, seed=seed
        )
        # Xác minh bằng mã băm: mọi mật khẩu Hybrid báo bẻ được phải khớp hash có salt.
        hv = verify_cracked_by_hash(
            secure_store, res_df["variant_rank"].tolist(), variant.ranked_candidates,
            max_budget, check_argon2=with_argon2,
        )
        hv.update({"seed": seed, "hash_store_build_sec": hash_store_sec})
        hash_verification.append(hv)
        summary["hash_verification"] = hv
        log.info("[Seed %s] Xác minh hash: %d/%d khớp SHA-256+salt, %s khớp Argon2id",
                 seed, hv["sha256_salted_verified"], hv["n_reported_cracked"],
                 hv["argon2id_verified"])
        res_df.to_csv(
            os.path.join(output_dir, f"raw_results_seed_{seed}.csv"),
            index=False, encoding="utf-8",
        )
        all_res_dfs.append(res_df)

        # Ablation chạy cho MỌI seed để báo độ ổn định (mean ± std giữa các seed).
        log.info("[Seed %s] Ablation Study (5 biến thể)...", seed)
        abl = run_ablation_experiment(
            train_df, test_df, budgets=budgets, max_budget=max_budget, write_md=False
        )
        ablation_reports_per_seed.append(abl)

        if idx == 0:
            first_res_df = res_df.copy()
            log.info("[Seed %s] EDA, Class Imbalance, Hashcat sandbox...", seed)
            eda_report = eda_viz.perform_eda_and_imbalance_check(train_df, test_df)
            HashcatSandboxIntegration.export_sandbox_artifacts(
                secure_store, variant.ranked_candidates, sandbox_dir
            )
            log.info("[Seed %s] Tấn công thật trên SHA-256 có salt (tập con) để đối chiếu rank...", seed)
            hash_crosscheck = hash_attack_crosscheck(
                secure_store, res_df["variant_rank"].tolist(), variant.ranked_candidates,
                budget=100_000, seed=seed,
            )
            log.info("[Seed %s] Đối chiếu: %d/%d mục tiêu cho cùng rank (%.0f hash/s Python)",
                     seed, hash_crosscheck["n_rank_match"], hash_crosscheck["n_targets"],
                     hash_crosscheck["python_hashrate_hps"] or 0)

        elapsed = round(time.perf_counter() - t0, 3)
        summary["execution_time_sec"] = elapsed
        summary["peak_ram_mb_so_far"] = monitor.sample()
        all_summaries.append(summary)
        run_timings.append(elapsed)
        log.info(
            "[Seed %s] xong %.1fs | RAM đỉnh %.1f MB | Cov@1M Dict=%.2f%% BF=%.2f%% "
            "BaselineMạnhNhất=%.2f%% Hybrid=%.2f%% KếtHợp=%.2f%% | McNemar p=%.3e (ưu thế: %s)",
            seed, elapsed, summary["peak_ram_mb_so_far"],
            summary["coverage_baseline_pct"].get("B_1000000", float("nan")),
            summary["coverage_bruteforce_pct"].get("B_1000000", float("nan")),
            summary["coverage_best_baseline_pct"].get("B_1000000", float("nan")),
            summary["coverage_variant_pct"].get("B_1000000", float("nan")),
            summary["coverage_combined_pct"].get("B_1000000", float("nan")),
            summary["mcnemar_vs_best_baseline"]["p_value"],
            summary["mcnemar_vs_best_baseline"]["favored_model"],
        )

    # Tổng hợp ablation đa seed + ghi Markdown (mean ± std Δ Cov@1M).
    ablation_report = aggregate_ablation_reports(
        ablation_reports_per_seed,
        output_md_path=os.path.join(output_dir, "tables", "ablation_study.md"),
    )

    ttc_report, policy_rows = {}, []
    if first_res_df is not None:
        log.info("Vẽ 4 biểu đồ cốt lõi (300 DPI) & tính Time-to-Crack...")
        saved_figures = eda_viz.generate_all_plots(
            first_res_df, ablation_report, budgets, all_summaries, all_res_dfs=all_res_dfs
        )
        ttc_report = build_time_to_crack_table(
            first_res_df, hashing_sim,
            output_md_path=os.path.join(output_dir, "tables", "time_to_crack.md"),
            max_budget=max_budget,
        )
        policy_rows = analyze_policies(all_res_dfs, budget=max_budget)

    hash_bench = hashing_sim.benchmark_local_hashing(
        ["Activate9999", "@Fabscisse", "correct-horse-battery-staple"]
    )
    multi_seed_report = evaluator.aggregate_multi_seed_results(all_summaries, budgets)
    md_table_path = evaluator.export_markdown_tables(
        multi_seed_report, all_summaries, ablation_report, budgets, output_dir,
        policy_rows=policy_rows,
    )

    if hash_crosscheck:
        hc = hash_crosscheck
        with open(md_table_path, "a", encoding="utf-8") as f:
            f.write(
                "\n### 7b. Tấn công THẬT trên SHA-256 có salt (seed %s, tập con)\n\n"
                "> Với mỗi mục tiêu: duyệt ứng viên của Hybrid theo đúng thứ tự, băm "
                "SHA-256(salt‖ứng viên) và so với hash lưu trữ, dừng khi khớp (ngân sách %s). "
                "Nếu rank tìm được trùng rank tra cứu của pipeline thì cách tính guess rank "
                "bằng tra cứu là tương đương với tấn công trên hash.\n\n"
                "| Mục tiêu | Trong đó bị bẻ (≤ B) | Rank trùng khớp | Số hash đã tính | Thời gian (s) | Tốc độ Python (hash/s) |\n"
                "|---:|---:|---:|---:|---:|---:|\n"
                "| %d | %d | **%d/%d** | %s | %.1f | %s |\n"
                % (seeds[0], f"{hc['budget']:,}", hc["n_targets"], hc["n_targets_cracked_by_lookup"],
                   hc["n_rank_match"], hc["n_targets"], f"{hc['hashes_computed']:,}",
                   hc["elapsed_sec"], f"{hc['python_hashrate_hps']:,.0f}")
            )

    total_time = round(time.perf_counter() - start_time_all, 3)
    resources = monitor.summary()
    final_artifact = {
        "experiment_metadata": {
            "project": config["project_name"],
            "version": config.get("version", "3.0.0"),
            "paper_reference_doi": config["paper_doi"],
            "dataset": raw_manifest,
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "total_execution_time_sec": total_time,
            "mean_seed_time_sec": round(sum(run_timings) / len(run_timings), 3),
            "hashing_benchmark_local_ms": hash_bench,
            "hardware": hardware,
            "resource_usage": resources,
            "log_file": getattr(log, "log_path", None),
            "generated_figures": saved_figures,
            "markdown_tables_path": md_table_path,
        },
        "eda_and_data_quality": eda_report,
        "secure_hashing": {
            "scheme": "salt 16 byte/người dùng + SHA-256(salt||pwd) + Argon2id (m=19456 KiB, t=2, p=1)",
            "verification_per_seed": hash_verification,
            "hash_attack_crosscheck_seed0": hash_crosscheck,
        },
        "ablation_study_results": ablation_report,
        "policy_analysis_multi_seed": policy_rows,
        "policy_analysis_seed0": policy_rows,
        "time_to_crack_results": ttc_report,
        "aggregated_multi_seed_results": multi_seed_report,
        "per_seed_details": all_summaries,
    }
    with open(
        os.path.join(output_dir, "experiment_summary_report.json"),
        "w", encoding="utf-8",
    ) as f:
        json.dump(final_artifact, f, indent=2, ensure_ascii=False, default=str)

    log.info("Tài nguyên: %s", resources)
    log.info("Bảng: %s | Biểu đồ: %s/figures/ | TTC: %s/tables/time_to_crack.md",
             md_table_path, output_dir, output_dir)
    log.info("McNemar (Hybrid vs Baseline mạnh nhất) có ý nghĩa (alpha=0.05): %d/%d seed "
             "— xem cột 'ưu thế' ở từng seed; KHÔNG có nghĩa Hybrid thắng về tổng coverage",
             multi_seed_report["n_seeds_significant"], len(seeds))
    log.info("HOÀN TẤT — log lưu tại %s", getattr(log, "log_path", ""))


if __name__ == "__main__":
    main()
