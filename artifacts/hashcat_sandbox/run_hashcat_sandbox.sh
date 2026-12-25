#!/bin/bash
# Chạy Hashcat trong sandbox cô lập (Offline Dictionary Attack - SHA-256 CÓ SALT)
# Mode 1420 = sha256($salt.$pass), --hex-salt; Attack 0 = straight (dictionary).
# Kết quả: results/sandbox.pot, results/cracked.txt, results/hashcat_run.log
set -e
D="artifacts/hashcat_sandbox"
mkdir -p "$D/results"
rm -f "$D/results/sandbox.pot" "$D/results/cracked.txt"
{ echo "# $(date -Is) | $(hashcat --version)"; hashcat -m 1420 --hex-salt -a 0 -w 3 --potfile-path="$D/results/sandbox.pot" -o "$D/results/cracked.txt" --outfile-format=1,2 "$D/target_sha256_salted.hash" "$D/candidate_budget.dict" || [ $? -eq 1 ]; } 2>&1 | tee "$D/results/hashcat_run.log"
python scripts/verify_hashcat.py
