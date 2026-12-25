# -*- coding: utf-8 -*-
"""
src/secure_store.py
KHO BĂM AN TOÀN cho tập Test + KIỂM CHỨNG ĐOÁN TRÊN MÃ BĂM.

Mô hình đe dọa: kẻ tấn công chỉ lấy được file `hashed_test_seed_*.csv`
(user_id, salt, SHA-256(salt‖pwd), Argon2id) — KHÔNG có bản rõ. Bản rõ
`test_seed_*.csv` chỉ dùng làm "đáp án" (oracle) để chấm điểm, nằm ngoài
ranh giới tin cậy của kẻ tấn công.

Ba chức năng:
1. build_secure_store       — mỗi mật khẩu một salt 16 byte (sinh tất định theo seed
                              để tái lập bit-for-bit), lưu SHA-256 có salt và
                              Argon2id (OWASP: m=19 MiB, t=2, p=1).
2. verify_cracked_by_hash   — với MỌI mật khẩu mô hình báo là bẻ được tại rank r,
                              lấy ứng viên thứ r trong danh sách đoán, băm với salt
                              của người dùng đó và so với mã băm lưu trữ
                              (SHA-256+salt và Argon2id). Phải khớp 100%.
3. hash_attack_crosscheck   — tấn công THẬT trên mã băm có salt cho một tập con:
                              duyệt ứng viên theo thứ tự, băm từng ứng viên với salt
                              của mục tiêu, dừng khi khớp. So rank tìm được với rank
                              tra cứu (lookup) của pipeline → chứng minh hai cách tính
                              tương đương, nên dùng lookup cho tốc độ là hợp lệ.
"""

import hashlib
import random
import time
from typing import Any, Dict, List, Optional, Sequence

from argon2 import PasswordHasher, Type  # type: ignore
from argon2.low_level import hash_secret  # type: ignore

ARGON2_PARAMS = {"time_cost": 2, "memory_cost": 19456, "parallelism": 1, "hash_len": 32}


def salted_sha256(salt: bytes, pwd: str) -> str:
    return hashlib.sha256(salt + pwd.encode("utf-8")).hexdigest()


def argon2id_hash(salt: bytes, pwd: str) -> str:
    return hash_secret(
        pwd.encode("utf-8"), salt, type=Type.ID, **ARGON2_PARAMS
    ).decode("ascii")


def build_secure_store(
    passwords: Sequence[str], seed: int, with_argon2: bool = True
) -> List[Dict[str, Any]]:
    """Sinh kho băm có salt cho danh sách mật khẩu (thứ tự giữ nguyên)."""
    rng = random.Random(f"salt-{seed}")
    store: List[Dict[str, Any]] = []
    for i, pwd in enumerate(passwords):
        salt = rng.getrandbits(128).to_bytes(16, "big")
        rec = {
            "user_id": f"u{seed}_{i:05d}",
            "salt_hex": salt.hex(),
            "sha256_salted": salted_sha256(salt, pwd),
        }
        if with_argon2:
            rec["argon2id"] = argon2id_hash(salt, pwd)
        store.append(rec)
    return store


def verify_cracked_by_hash(
    store: List[Dict[str, Any]],
    ranks: Sequence[float],
    ranked_candidates: List[str],
    max_budget: int,
    check_argon2: bool = True,
) -> Dict[str, Any]:
    """Xác minh mỗi mật khẩu 'bị bẻ' bằng cách băm ứng viên tại đúng rank."""
    ph = PasswordHasher()
    n_cracked = n_sha_ok = n_argon_ok = 0
    t0 = time.perf_counter()
    for rec, r in zip(store, ranks):
        r = int(r)
        if r > max_budget or r > len(ranked_candidates):
            continue
        n_cracked += 1
        cand = ranked_candidates[r - 1]
        salt = bytes.fromhex(rec["salt_hex"])
        if salted_sha256(salt, cand) == rec["sha256_salted"]:
            n_sha_ok += 1
        if check_argon2 and "argon2id" in rec:
            try:
                if ph.verify(rec["argon2id"], cand):
                    n_argon_ok += 1
            except Exception:
                pass
    return {
        "n_reported_cracked": n_cracked,
        "sha256_salted_verified": n_sha_ok,
        "argon2id_verified": n_argon_ok if check_argon2 else None,
        "all_verified": bool(
            n_sha_ok == n_cracked and (not check_argon2 or n_argon_ok == n_cracked)
        ),
        "verify_time_sec": round(time.perf_counter() - t0, 3),
    }


def hash_attack_crosscheck(
    store: List[Dict[str, Any]],
    lookup_ranks: Sequence[float],
    ranked_candidates: List[str],
    budget: int = 100_000,
    n_cracked_targets: int = 20,
    n_uncracked_targets: int = 20,
    seed: int = 0,
) -> Dict[str, Any]:
    """Tấn công thật trên SHA-256 có salt cho tập con và so với rank lookup."""
    rng = random.Random(seed)
    idx_in = [i for i, r in enumerate(lookup_ranks) if int(r) <= budget]
    idx_out = [i for i, r in enumerate(lookup_ranks) if int(r) > budget]
    rng.shuffle(idx_in)
    rng.shuffle(idx_out)
    targets = idx_in[:n_cracked_targets] + idx_out[:n_uncracked_targets]
    cands = [c.encode("utf-8") for c in ranked_candidates[:budget]]

    n_match = 0
    n_hashes = 0
    t0 = time.perf_counter()
    details = []
    for i in targets:
        rec = store[i]
        salt = bytes.fromhex(rec["salt_hex"])
        goal = rec["sha256_salted"]
        found: Optional[int] = None
        for k, c in enumerate(cands, start=1):
            n_hashes += 1
            if hashlib.sha256(salt + c).hexdigest() == goal:
                found = k
                break
        lk = int(lookup_ranks[i])
        lk_in = lk if lk <= budget else None
        ok = found == lk_in
        n_match += int(ok)
        details.append({"user_id": rec["user_id"], "hash_attack_rank": found,
                        "lookup_rank": lk_in, "match": ok})
    elapsed = time.perf_counter() - t0
    return {
        "budget": budget,
        "n_targets": len(targets),
        "n_targets_cracked_by_lookup": min(n_cracked_targets, len(idx_in)),
        "n_rank_match": n_match,
        "equivalent": bool(n_match == len(targets)),
        "hashes_computed": n_hashes,
        "elapsed_sec": round(elapsed, 3),
        "python_hashrate_hps": round(n_hashes / elapsed, 1) if elapsed > 0 else None,
        "details": details,
    }
