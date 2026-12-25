# -*- coding: utf-8 -*-
"""
scripts/prepare_data.py
Tải bộ dữ liệu công bố hợp pháp PWLDS (Infinitode/PWLDS v1.2, CC-BY-4.0),
kiểm tra SHA-256 checksum, lọc trùng lặp, chia Train/Test không rò rỉ cho từng seed
và xuất raw_manifest.json + manifest_seed_*.json.

Chạy:
  python -m scripts.prepare_data
  python -m scripts.prepare_data --force-download
"""

import argparse
import os
import sys

import yaml

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from src.data_loader import PWLDSDatasetLoader  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Tải & chuẩn bị dữ liệu từ PWLDS (CC-BY-4.0)")
    parser.add_argument(
        "--force-download", action="store_true",
        help="Buộc tải lại dữ liệu gốc từ GitHub/HuggingFace thay vì dùng bản cache đã kiểm checksum",
    )
    args = parser.parse_args()

    with open("config.yaml", "r", encoding="utf-8") as f:
        config = yaml.safe_load(f)

    ds_cfg = config["dataset"]
    output_dir = config["paths"]["output_dir"]
    seeds = config["experiment"]["seeds"]
    corpus_size = config["experiment"]["corpus_size_per_run"]
    train_ratio = config["experiment"]["train_ratio"]
    dist = config["category_distribution"]
    os.makedirs(output_dir, exist_ok=True)

    print("=" * 72)
    print(f"TẢI & CHUẨN BỊ DỮ LIỆU CÔNG BỐ HỢP PHÁP: {ds_cfg['name']} v{ds_cfg['version']}")
    print(f"Nguồn: {ds_cfg['github_repo']} | Giấy phép: {ds_cfg['license']}")
    print("=" * 72)

    base_loader = PWLDSDatasetLoader(dataset_cfg=ds_cfg, seed=seeds[0])
    raw_manifest = base_loader.ensure_downloaded(force_download=args.force_download)
    for cat, meta in raw_manifest["raw_files"].items():
        print(
            f"  [RAW] {meta['filename']:22s} | rows={meta['unique_valid_rows']:6,d} | "
            f"sha256={meta['sha256'][:16]}..."
        )

    raw_pools = base_loader.load_raw_pools()
    for seed in seeds:
        loader = PWLDSDatasetLoader(dataset_cfg=ds_cfg, seed=seed)
        df = loader.sample_corpus(
            total_size=corpus_size, distribution=dist, raw_pools=raw_pools
        )
        train_df, test_df = loader.split_train_test_no_leakage(df, train_ratio)
        manifest = loader.save_with_manifest(train_df, test_df, output_dir, seed)
        q = manifest["quality_statistics"]
        print(
            f"  [Seed {seed:4d}] train={len(train_df):,d} test={len(test_df):,d} "
            f"dup={q['duplicate_count']} overlap={q['train_test_overlap_count']} "
            f"-> {output_dir}/manifest_seed_{seed}.json"
        )
    print("[OK] Đã tải, kiểm chứng checksum và chuẩn bị xong dữ liệu PWLDS.")


if __name__ == "__main__":
    main()
