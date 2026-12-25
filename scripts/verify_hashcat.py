# -*- coding: utf-8 -*-
"""
scripts/verify_hashcat.py
Đối chiếu kết quả Hashcat THẬT (sandbox) với kết quả MÔ PHỎNG của pipeline.

Đầu vào (do run_experiments.py + run_hashcat_sandbox.sh/.bat sinh ra):
  - artifacts/hashcat_sandbox/candidate_budget.dict   : danh sách đoán của Hybrid (seed đầu)
  - artifacts/hashcat_sandbox/results/sandbox.pot     : potfile Hashcat (hash:salt:plain, mode 1420)
  - artifacts/hashed_test_seed_<seed>.csv             : kho băm có salt (cùng thứ tự với test)
  - artifacts/raw_results_seed_<seed>.csv             : rank mô phỏng của từng mật khẩu test

Kiểm tra:
  1. Tập hash Hashcat bẻ được == tập mật khẩu có variant_rank <= số ứng viên (mô phỏng).
  2. Với mỗi mật khẩu bị bẻ, vị trí dòng trong .dict == variant_rank (guess rank thật).
  3. Coverage Hashcat == Coverage@B mô phỏng tại B = số ứng viên.

Chạy:  python scripts/verify_hashcat.py
Xuất:  artifacts/tables/hashcat_vs_simulation.md, artifacts/hashcat_sandbox/results/verification.json
"""

import hashlib
import json
import os
import sys

import pandas as pd
import yaml

SANDBOX = os.path.join("artifacts", "hashcat_sandbox")


def main() -> int:
    with open("config.yaml", "r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    seed = cfg["experiment"]["seeds"][0]
    pot_path = os.path.join(SANDBOX, "results", "sandbox.pot")
    dict_path = os.path.join(SANDBOX, "candidate_budget.dict")
    raw_path = os.path.join("artifacts", f"raw_results_seed_{seed}.csv")
    hashed_path = os.path.join("artifacts", f"hashed_test_seed_{seed}.csv")
    for p in (pot_path, dict_path, raw_path, hashed_path):
        if not os.path.exists(p):
            print(f"[X] Thiếu file {p}. Hãy chạy run_experiments.py rồi run_hashcat_sandbox trước.")
            return 1

    with open(dict_path, encoding="utf-8") as f:
        cands = f.read().split("\n")
    if cands and cands[-1] == "":
        cands.pop()
    dict_rank = {c: i + 1 for i, c in enumerate(cands)}
    n_cand = len(cands)

    cracked = {}
    with open(pot_path, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            parts = line.split(":", 2)
            if len(parts) == 3:
                h, salt_hex, plain = parts
                cracked[h.lower()] = (salt_hex, plain)
    # Tự kiểm: plaintext Hashcat trả về phải băm (salt||plain) đúng ra hash
    bad_hash = [
        h for h, (sh, p) in cracked.items()
        if hashlib.sha256(bytes.fromhex(sh) + p.encode("utf-8")).hexdigest() != h
    ]
    cracked = {h: p for h, (_, p) in cracked.items()}

    raw = pd.read_csv(raw_path, keep_default_na=False)
    hashed = pd.read_csv(hashed_path, keep_default_na=False)
    if len(hashed) != len(raw):
        print("[X] hashed_test và raw_results lệch số dòng.")
        return 1
    raw["sha256"] = hashed["sha256_salted"].str.lower().values
    raw["sim_cracked"] = raw["variant_rank"] <= n_cand
    raw["hc_cracked"] = raw["sha256"].isin(cracked.keys())
    sim_set = set(raw.loc[raw["sim_cracked"], "sha256"])
    hc_set = set(cracked.keys())

    sub = raw[raw["hc_cracked"]]
    rank_match = int(sum(dict_rank.get(p) == int(r) for p, r in zip(sub["password"], sub["variant_rank"])))

    n = len(raw)
    res = {
        "seed": seed,
        "n_target_hashes": n,
        "n_candidates": n_cand,
        "hashcat_cracked": len(hc_set),
        "simulation_cracked": len(sim_set),
        "both": len(hc_set & sim_set),
        "only_hashcat": len(hc_set - sim_set),
        "only_simulation": len(sim_set - hc_set),
        "rank_position_match": rank_match,
        "plaintext_hash_mismatch": len(bad_hash),
        "coverage_hashcat_pct": round(len(hc_set) / n * 100, 2),
        "coverage_simulation_pct": round(len(sim_set) / n * 100, 2),
        "by_category": {
            str(k): {"n": int(len(g)), "hashcat": int(g["hc_cracked"].sum()),
                     "simulation": int(g["sim_cracked"].sum())}
            for k, g in raw.groupby("category")
        },
    }
    res["agreement"] = bool(res["only_hashcat"] == 0 and res["only_simulation"] == 0
                            and rank_match == len(hc_set) and not bad_hash)

    log_path = os.path.join(SANDBOX, "results", "hashcat_run.log")
    speed = ""
    if os.path.exists(log_path):
        with open(log_path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                if line.startswith("Speed.#") or line.startswith("Hardware.Mon") or line.startswith("Started") or line.startswith("Stopped"):
                    speed += line.strip() + "  \n"

    with open(os.path.join(SANDBOX, "results", "verification.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2, ensure_ascii=False)

    lines = [
        "# ĐỐI CHIẾU HASHCAT THẬT ↔ MÔ PHỎNG",
        "",
        f"> Hashcat mode 1420 (sha256($salt.$pass), --hex-salt), attack 0 (dictionary), {n:,} hash có salt của seed {seed}, "
        f"từ điển = {n_cand:,} ứng viên do Hybrid sinh (đúng thứ tự đoán).",
        "",
        "| Chỉ số | Giá trị |",
        "|:---|---:|",
        f"| Hash mục tiêu | {n:,} |",
        f"| Hashcat bẻ được | {len(hc_set):,} ({res['coverage_hashcat_pct']:.2f}%) |",
        f"| Mô phỏng dự đoán bẻ được (rank ≤ {n_cand:,}) | {len(sim_set):,} ({res['coverage_simulation_pct']:.2f}%) |",
        f"| Trùng khớp cả hai | {res['both']:,} |",
        f"| Chỉ Hashcat / chỉ mô phỏng | {res['only_hashcat']} / {res['only_simulation']} |",
        f"| Vị trí trong từ điển = guess rank mô phỏng | {rank_match:,}/{len(hc_set):,} |",
        f"| Plaintext băm lại sai hash | {len(bad_hash)} |",
        f"| **Kết luận** | **{'KHỚP HOÀN TOÀN' if res['agreement'] else 'CÓ SAI LỆCH — xem verification.json'}** |",
        "",
        "## Theo loại mật khẩu",
        "",
        "| Loại | n | Hashcat | Mô phỏng |",
        "|:---|---:|---:|---:|",
    ] + [f"| {k} | {v['n']} | {v['hashcat']} | {v['simulation']} |" for k, v in res["by_category"].items()]
    if speed:
        lines += ["", "## Trích log Hashcat", "", speed.strip()]
    os.makedirs(os.path.join("artifacts", "tables"), exist_ok=True)
    with open(os.path.join("artifacts", "tables", "hashcat_vs_simulation.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"[{'OK' if res['agreement'] else '!!'}] Hashcat bẻ {len(hc_set)}/{n}, mô phỏng {len(sim_set)}/{n}, "
          f"khớp {res['both']}, đúng vị trí {rank_match}. -> artifacts/tables/hashcat_vs_simulation.md")
    return 0 if res["agreement"] else 2


if __name__ == "__main__":
    sys.exit(main())
