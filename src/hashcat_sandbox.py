# -*- coding: utf-8 -*-
"""
src/hashcat_sandbox.py
Xuất artifact cho kiểm chứng ngoài bằng Hashcat trong sandbox CÔ LẬP:
  - target_sha256_salted.hash : "sha256(salt||pwd):salt_hex" của tập Test (mode -m 1420
                                = sha256($salt.$pass), dùng --hex-salt). Đây đúng là dữ liệu
                                kẻ tấn công lấy được từ hashed_test_seed_*.csv — có salt riêng.
  - candidate_budget.dict     : từ điển ứng viên sinh bởi Hybrid, ĐÚNG thứ tự đoán
  - run_hashcat_sandbox.sh/.bat : script chạy (cần cài Hashcat), sau đó gọi verify_hashcat.py

Argon2id không có mode tương ứng hiệu quả trong Hashcat; với Argon2id đồ án chỉ xác minh
bằng thư viện argon2-cffi (src/secure_store.py) và ước lượng TTC theo hashrate.

LƯU Ý ĐẠO ĐỨC: Chỉ dùng cho dữ liệu tổng hợp/công khai (PWLDS) trong môi trường cô lập.
"""

import os
from typing import Any, Dict, List


class HashcatSandboxIntegration:
    """Sinh bộ artifact Hashcat (hash có salt + dict + script)."""

    HASH_FILE = "target_sha256_salted.hash"

    @staticmethod
    def export_sandbox_artifacts(
        secure_store: List[Dict[str, Any]], candidates: List[str], sandbox_dir: str,
        dict_budget: int = 100_000,
    ) -> Dict[str, str]:
        # Giới hạn từ điển để Hashcat chạy xong trên CPU trong môi trường không GPU
        # (SHA-256 CÓ SALT: mỗi ứng viên phải băm lại cho từng salt). Bằng chứng tương
        # đương ở ngân sách đầy đủ 10^6 do tấn công thật trong src/secure_store.py cung cấp.
        candidates = candidates[:dict_budget]
        os.makedirs(sandbox_dir, exist_ok=True)
        hash_file = os.path.join(sandbox_dir, HashcatSandboxIntegration.HASH_FILE)
        dict_file = os.path.join(sandbox_dir, "candidate_budget.dict")
        cmd_file = os.path.join(sandbox_dir, "run_hashcat_sandbox.sh")

        # Xóa file hash thô (không salt) của phiên bản cũ nếu còn sót.
        legacy = os.path.join(sandbox_dir, "target_sha256.hash")
        if os.path.exists(legacy):
            os.remove(legacy)

        with open(hash_file, "w", encoding="utf-8", newline="\n") as f:
            for rec in secure_store:
                f.write(f"{rec['sha256_salted']}:{rec['salt_hex']}\n")

        with open(dict_file, "w", encoding="utf-8", newline="\n") as f:
            for cand in candidates:
                f.write(cand + "\n")

        hc_args = (
            '-m 1420 --hex-salt -a 0 -w 3 --potfile-path="$D/results/sandbox.pot" '
            '-o "$D/results/cracked.txt" --outfile-format=1,2 '
            f'"$D/{HashcatSandboxIntegration.HASH_FILE}" "$D/candidate_budget.dict"'
        )
        script = (
            "#!/bin/bash\n"
            "# Chạy Hashcat trong sandbox cô lập (Offline Dictionary Attack - SHA-256 CÓ SALT)\n"
            "# Mode 1420 = sha256($salt.$pass), --hex-salt; Attack 0 = straight (dictionary).\n"
            "# Kết quả: results/sandbox.pot, results/cracked.txt, results/hashcat_run.log\n"
            "set -e\n"
            'D="artifacts/hashcat_sandbox"\n'
            'mkdir -p "$D/results"\n'
            'rm -f "$D/results/sandbox.pot" "$D/results/cracked.txt"\n'
            '{ echo "# $(date -Is) | $(hashcat --version)"; '
            f"hashcat {hc_args} || [ $? -eq 1 ]; }} "
            '2>&1 | tee "$D/results/hashcat_run.log"\n'
            'python scripts/verify_hashcat.py\n'
        )
        with open(cmd_file, "w", encoding="utf-8", newline="\n") as f:
            f.write(script)

        bat = (
            "@echo off\r\n"
            "REM Chay Hashcat trong sandbox (mode 1420 = sha256($salt.$pass), --hex-salt, attack 0)\r\n"
            "if \"%HASHCAT%\"==\"\" set HASHCAT=hashcat\r\n"
            "set D=artifacts\\hashcat_sandbox\r\n"
            "if not exist %D%\\results mkdir %D%\\results\r\n"
            "del /q %D%\\results\\sandbox.pot %D%\\results\\cracked.txt 2>nul\r\n"
            "%HASHCAT% -m 1420 --hex-salt -a 0 -w 3 --potfile-path=%D%\\results\\sandbox.pot "
            "-o %D%\\results\\cracked.txt --outfile-format=1,2 "
            f"%D%\\{HashcatSandboxIntegration.HASH_FILE} %D%\\candidate_budget.dict "
            "> %D%\\results\\hashcat_run.log 2>&1\r\n"
            "type %D%\\results\\hashcat_run.log\r\n"
            "python scripts\\verify_hashcat.py\r\n"
        )
        with open(os.path.join(sandbox_dir, "run_hashcat_sandbox.bat"), "w",
                  encoding="utf-8", newline="") as f:
            f.write(bat)

        return {"hash_file": hash_file, "dict_file": dict_file, "sandbox_script": cmd_file}
