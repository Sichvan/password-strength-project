# -*- coding: utf-8 -*-
"""
src/data_loader.py
Tải, xác thực SHA-256 checksum và chuẩn bị dữ liệu từ bộ dữ liệu công bố hợp pháp:
Password Weakness and Level Dataset (PWLDS v1.2, CC-BY-4.0 — Infinitode/PWLDS).

Đảm bảo:
  - Không tự chế mật khẩu bằng code: mọi mật khẩu lấy từ PWLDS công khai.
  - Không dùng mật khẩu người dùng thật hoặc dữ liệu rò rỉ trái phép (Zero PII).
  - Loại bỏ trùng lặp tuyệt đối và ngăn rò rỉ Train–Test (Train ∩ Test = ∅).
  - Xuất raw_manifest.json (nguồn, ngày tải, điều khoản, checksum) & manifest_seed_*.json.
"""

import csv
import hashlib
import io
import json
import os
import random
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd

from src.entropy_calculators import (
    calculate_pool_entropy,
    calculate_shannon_entropy,
    evaluate_all_policies,
    get_charset_features,
    sha256_hex,
)

PWLDS_FILES: Dict[str, Tuple[str, int]] = {
    "very_weak": ("pwlds_very_weak.csv", 0),
    "weak": ("pwlds_weak.csv", 1),
    "average": ("pwlds_average.csv", 2),
    "strong": ("pwlds_strong.csv", 3),
    "very_strong": ("pwlds_very_strong.csv", 4),
}

PERSONA_MAP: Dict[str, Tuple[str, str]] = {
    "very_weak": ("low_awareness_weak", "Legacy_Weak"),
    "weak": ("composition_compliant", "Basic_Pattern_Weak"),
    "average": ("composition_compliant", "Composition_Complex"),
    "strong": ("high_awareness_strong", "MultiClass_Strong"),
    "very_strong": ("high_awareness_random", "Cryptographic_Random"),
}


class PWLDSDatasetLoader:
    """Bộ tải, kiểm chứng checksum và chuẩn bị corpus thực nghiệm từ PWLDS."""

    def __init__(self, dataset_cfg: Optional[Dict[str, Any]] = None, seed: int = 42):
        cfg = dataset_cfg or {}
        self.seed = seed
        self.rng = random.Random(seed)
        self.raw_dir = cfg.get("raw_dir", os.path.join("data", "raw"))
        self.commit_sha = cfg.get(
            "commit_sha", "c16f18d080e41b54da727445d0505f2c74d53f6a"
        )
        self.hf_revision = cfg.get(
            "hf_revision", "25057b798c9866c3705591985d7965b2b9fc2760"
        )
        self.raw_bytes_per_class = int(cfg.get("raw_bytes_per_class", 1_000_000))

    @staticmethod
    def file_sha256(filepath: str) -> str:
        h = hashlib.sha256()
        with open(filepath, "rb") as f:
            while chunk := f.read(8192):
                h.update(chunk)
        return h.hexdigest()

    def _download_slice(self, filename: str) -> Tuple[bytes, str]:
        urls = [
            f"https://raw.githubusercontent.com/Infinitode/PWLDS/{self.commit_sha}/{filename}",
            f"https://huggingface.co/datasets/InfinitodeLTD/PWLDS/resolve/{self.hf_revision}/{filename}",
        ]
        last_err: Optional[Exception] = None
        end_byte = max(self.raw_bytes_per_class - 1, 65535)
        for url in urls:
            try:
                req = urllib.request.Request(
                    url,
                    headers={
                        "User-Agent": "PasswordStrengthResearch/3.0",
                        "Range": f"bytes=0-{end_byte}",
                    },
                )
                with urllib.request.urlopen(req, timeout=30) as resp:
                    raw = resp.read(self.raw_bytes_per_class)
                # Bỏ dòng cuối bị cắt dở do giới hạn byte để giữ CSV hợp lệ 100%
                last_nl = raw.rfind(b"\n")
                if last_nl > 0:
                    raw = raw[: last_nl + 1]
                return raw, url
            except Exception as exc:  # pragma: no cover - fallback sang mirror
                last_err = exc
        raise RuntimeError(f"Không thể tải {filename} từ PWLDS: {last_err}")

    @staticmethod
    def _parse_csv_passwords(raw_bytes: bytes, expected_level: int) -> List[str]:
        text = raw_bytes.decode("utf-8", errors="ignore")
        reader = csv.reader(io.StringIO(text))
        header = next(reader, None)
        if not header:
            return []
        passwords: List[str] = []
        for row in reader:
            if len(row) < 2:
                continue
            pwd, lvl_str = row[0].strip(), row[1].strip()
            if not (3 <= len(pwd) <= 64):
                continue
            if any(ord(ch) < 32 or ord(ch) > 126 for ch in pwd):
                continue
            if lvl_str.isdigit() and int(lvl_str) != expected_level:
                continue
            passwords.append(pwd)
        return list(dict.fromkeys(passwords))

    def ensure_downloaded(self, force_download: bool = False) -> Dict[str, Any]:
        """Tải PWLDS về data/raw/ nếu chưa có (hoặc kiểm tra lại SHA-256 nếu đã có)."""
        os.makedirs(self.raw_dir, exist_ok=True)
        manifest_path = os.path.join(self.raw_dir, "raw_manifest.json")

        if not force_download and os.path.exists(manifest_path):
            with open(manifest_path, "r", encoding="utf-8") as f:
                cached = json.load(f)
            files_meta = cached.get("raw_files", {})
            all_valid = len(files_meta) == len(PWLDS_FILES) and all(
                os.path.exists(os.path.join(self.raw_dir, m["filename"]))
                and self.file_sha256(os.path.join(self.raw_dir, m["filename"])) == m["sha256"]
                for m in files_meta.values()
            )
            if all_valid:
                return cached

        raw_files_info: Dict[str, Any] = {}
        for cat, (filename, level) in PWLDS_FILES.items():
            raw_bytes, used_url = self._download_slice(filename)
            local_path = os.path.join(self.raw_dir, filename)
            with open(local_path, "wb") as f:
                f.write(raw_bytes)
            valid_pwds = self._parse_csv_passwords(raw_bytes, level)
            raw_files_info[cat] = {
                "filename": filename,
                "strength_level": level,
                "source_url": used_url,
                "size_bytes": len(raw_bytes),
                "sha256": self.file_sha256(local_path),
                "unique_valid_rows": len(valid_pwds),
            }

        raw_manifest = {
            "dataset_name": "Password Weakness and Level Dataset (PWLDS)",
            "version": "1.2",
            "publisher": "Infinitode Pty Ltd",
            "commit_sha": self.commit_sha,
            "huggingface_mirror": f"https://huggingface.co/datasets/InfinitodeLTD/PWLDS (rev {self.hf_revision})",
            "license": "CC-BY-4.0 (Creative Commons Attribution 4.0 International)",
            "terms_of_use": (
                "Openly published dataset for password security analysis, ML benchmarking, "
                "and academic education. Contains ZERO real user passwords or leaked PII."
            ),
            "downloaded_at_utc": datetime.now(timezone.utc).isoformat(),
            "raw_bytes_limit_per_class": self.raw_bytes_per_class,
            "raw_files": raw_files_info,
        }
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(raw_manifest, f, indent=2, ensure_ascii=False)
        return raw_manifest

    def load_raw_pools(self) -> Dict[str, List[str]]:
        """Đọc các file CSV gốc của PWLDS sau khi đã kiểm chứng SHA-256."""
        self.ensure_downloaded(force_download=False)
        pools: Dict[str, List[str]] = {}
        for cat, (filename, level) in PWLDS_FILES.items():
            local_path = os.path.join(self.raw_dir, filename)
            with open(local_path, "rb") as f:
                pools[cat] = self._parse_csv_passwords(f.read(), level)
        return pools

    @staticmethod
    def build_feature_dataframe(records_in: List[Tuple[str, str]]) -> pd.DataFrame:
        """Gắn nhãn hành vi, mã băm SHA-256, Entropy và 5 chính sách cho từng mật khẩu."""
        rows: List[Dict[str, Any]] = []
        seen = set()
        for pwd, cat in records_in:
            if not pwd or pwd in seen:
                continue
            seen.add(pwd)
            _, level = PWLDS_FILES.get(cat, ("", 2))
            persona_cat, policy_grp = PERSONA_MAP.get(
                cat, ("composition_compliant", "Composition_Complex")
            )
            row: Dict[str, Any] = {
                "password": pwd,
                "category": cat,
                "strength_level": level,
                "persona_category": persona_cat,
                "policy_group": policy_grp,
                "length": len(pwd),
                "shannon_entropy": calculate_shannon_entropy(pwd),
                "pool_entropy": calculate_pool_entropy(pwd),
            }
            row.update(get_charset_features(pwd))
            row.update(evaluate_all_policies(pwd))
            rows.append(row)
        return pd.DataFrame(rows)

    def sample_corpus(
        self,
        total_size: int,
        distribution: Dict[str, float],
        raw_pools: Optional[Dict[str, List[str]]] = None,
    ) -> pd.DataFrame:
        """Lấy mẫu phân tầng không hoàn lại từ PWLDS theo seed, khử trùng lặp toàn cục."""
        pools = raw_pools if raw_pools is not None else self.load_raw_pools()
        weight_sum = sum(distribution.values()) or 1.0
        seen_global = set()
        sampled: List[Tuple[str, str]] = []

        cats = list(distribution.keys())
        targets = {
            c: int(round(total_size * (distribution[c] / weight_sum))) for c in cats
        }
        # Bù sai số làm tròn vào lớp đầu tiên
        diff = total_size - sum(targets.values())
        if cats and diff != 0:
            targets[cats[0]] += diff

        for cat in cats:
            candidates = list(pools.get(cat, []))
            self.rng.shuffle(candidates)
            need = max(0, targets[cat])
            picked = 0
            for pwd in candidates:
                if pwd not in seen_global:
                    seen_global.add(pwd)
                    sampled.append((pwd, cat))
                    picked += 1
                    if picked >= need:
                        break

        self.rng.shuffle(sampled)
        return self.build_feature_dataframe(sampled)

    def split_train_test_no_leakage(
        self, df: pd.DataFrame, train_ratio: float = 0.70
    ) -> Tuple[pd.DataFrame, pd.DataFrame]:
        """Chia Train/Test phân tầng theo `category`, cam kết Train ∩ Test = ∅."""
        df_dedup = df.drop_duplicates(subset=["password"]).reset_index(drop=True)
        train_indices: List[int] = []
        test_indices: List[int] = []

        for _, group in df_dedup.groupby("category", sort=True):
            indices = [int(i) for i in group.index]
            self.rng.shuffle(indices)
            split_idx = int(len(indices) * train_ratio)
            train_indices.extend(indices[:split_idx])
            test_indices.extend(indices[split_idx:])

        train_df = (
            df_dedup.loc[train_indices]
            .sample(frac=1.0, random_state=self.seed)
            .reset_index(drop=True)
        )
        test_df = (
            df_dedup.loc[test_indices]
            .sample(frac=1.0, random_state=self.seed)
            .reset_index(drop=True)
        )

        overlap = set(train_df["password"]).intersection(set(test_df["password"]))
        if overlap:
            raise ValueError(f"Phát hiện rò rỉ dữ liệu Train-Test: {len(overlap)} mẫu!")
        return train_df, test_df

    def save_with_manifest(
        self,
        train_df: pd.DataFrame,
        test_df: pd.DataFrame,
        output_dir: str,
        seed: int,
        secure_store: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Lưu Train/Test/Hashed-Test và xuất manifest_seed_*.json kèm nguồn & SHA-256.

        `hashed_test_seed_*.csv` là thứ DUY NHẤT kẻ tấn công nhìn thấy: mỗi dòng có
        salt riêng 16 byte, SHA-256(salt‖pwd) và Argon2id — KHÔNG có bản rõ, KHÔNG có
        SHA-256 thô không salt.
        """
        os.makedirs(output_dir, exist_ok=True)
        train_path = os.path.join(output_dir, f"train_seed_{seed}.csv")
        test_path = os.path.join(output_dir, f"test_seed_{seed}.csv")
        hashed_test_path = os.path.join(output_dir, f"hashed_test_seed_{seed}.csv")

        train_df.to_csv(train_path, index=False, encoding="utf-8")
        test_df.to_csv(test_path, index=False, encoding="utf-8")
        if secure_store is None:
            from src.secure_store import build_secure_store
            secure_store = build_secure_store(test_df["password"].tolist(), seed)
        meta_cols = ["category", "strength_level", "length", "pool_entropy"]
        hashed_df = pd.concat(
            [pd.DataFrame(secure_store), test_df[meta_cols].reset_index(drop=True)], axis=1
        )
        hashed_df.to_csv(hashed_test_path, index=False, encoding="utf-8")

        train_dupes = int(train_df["password"].duplicated().sum())
        test_dupes = int(test_df["password"].duplicated().sum())
        overlap = len(set(train_df["password"]) & set(test_df["password"]))

        raw_manifest_path = os.path.join(self.raw_dir, "raw_manifest.json")
        raw_meta = {}
        if os.path.exists(raw_manifest_path):
            with open(raw_manifest_path, "r", encoding="utf-8") as f:
                raw_meta = json.load(f)

        manifest: Dict[str, Any] = {
            "dataset_name": "Password Weakness and Level Dataset (PWLDS)",
            "dataset_version": "1.2",
            "source_repository": f"https://github.com/Infinitode/PWLDS/tree/{self.commit_sha}",
            "huggingface_mirror": f"https://huggingface.co/datasets/InfinitodeLTD/PWLDS (rev {self.hf_revision})",
            "downloaded_at_utc": raw_meta.get("downloaded_at_utc"),
            "prepared_at_utc": datetime.now(timezone.utc).isoformat(),
            "seed": seed,
            "license_and_terms": (
                "CC-BY-4.0 (Infinitode Pty Ltd). Publicly published benchmark dataset; "
                "contains ZERO real user passwords or leaked PII."
            ),
            "raw_source_checksums": {
                k: v.get("sha256")
                for k, v in raw_meta.get("raw_files", {}).items()
            },
            "derived_files": {
                name: {
                    "path": path,
                    "sha256": self.file_sha256(path),
                    "row_count": int(n),
                }
                for name, path, n in [
                    ("train_csv", train_path, len(train_df)),
                    ("test_csv", test_path, len(test_df)),
                    ("hashed_test_csv", hashed_test_path, len(test_df)),
                ]
            },
            "hashed_test_scheme": {
                "visible_to_attacker": "hashed_test_csv (user_id, salt_hex, sha256_salted, argon2id + metadata)",
                "salt": "16 byte/người dùng, sinh tất định theo seed (tái lập được)",
                "sha256_salted": "SHA-256(salt || password)",
                "argon2id": "Argon2id m=19456 KiB, t=2, p=1, hash_len=32 (OWASP)",
                "unsalted_hash_stored": False,
            },
            "quality_statistics": {
                "duplicate_count": train_dupes + test_dupes,
                "train_test_overlap_count": overlap,
                "null_values_count": int(
                    train_df.isnull().sum().sum() + test_df.isnull().sum().sum()
                ),
                "category_counts_train": {
                    str(k): int(v) for k, v in train_df["category"].value_counts().items()
                },
                "category_counts_test": {
                    str(k): int(v) for k, v in test_df["category"].value_counts().items()
                },
                "mean_length_test": round(float(test_df["length"].mean()), 2),
                "mean_shannon_entropy_test": round(
                    float(test_df["shannon_entropy"].mean()), 2
                ),
                "mean_pool_entropy_test": round(
                    float(test_df["pool_entropy"].mean()), 2
                ),
            },
            "schema": [str(c) for c in test_df.columns],
        }

        manifest_path = os.path.join(output_dir, f"manifest_seed_{seed}.json")
        with open(manifest_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2, ensure_ascii=False)
        return manifest
