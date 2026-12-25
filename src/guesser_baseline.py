# -*- coding: utf-8 -*-
"""
src/guesser_baseline.py
Mô hình Baseline: Dictionary + Static Rule-based Guessing.
Học từ gốc chữ cái trực tiếp từ tập Train và áp dụng các luật biến đổi tĩnh cổ điển
(viết hoa, hậu tố chữ số/năm/lặp, ký hiệu phổ biến và vét cạn chuỗi cực ngắn 3 ký tự).
KHÔNG sử dụng bất kỳ thông tin nào từ tập Test.
"""

import itertools
import re
import string
from collections import Counter
from typing import Dict, List, Set, Tuple

UNLEET_TABLE = str.maketrans(
    {"@": "a", "3": "e", "1": "i", "0": "o", "$": "s", "7": "t"}
)


class BaselineDictionaryRuleGuesser:
    """Mô hình cơ sở Dictionary + Rule-based để đối chứng với mô hình đề xuất."""

    def __init__(self, max_budget: int = 1_000_000):
        self.max_budget = max_budget
        self.ranked_candidates: List[str] = []
        self.candidate_to_rank: Dict[str, int] = {}

    @staticmethod
    def _extract_alpha_root(pwd: str) -> str:
        unleet = pwd.translate(UNLEET_TABLE)
        letters = re.findall(r"[a-zA-Z]+", unleet)
        return max(letters, key=len).lower() if letters else ""

    def fit_and_generate(self, train_passwords: List[str]) -> None:
        if not train_passwords:
            raise ValueError("Tập huấn luyện không được rỗng!")

        root_counts: Counter[str] = Counter()
        for pwd in train_passwords:
            root = self._extract_alpha_root(pwd)
            if len(root) >= 3:
                root_counts[root] += 1

        for r in [
            "password", "admin", "welcome", "dragon", "monkey", "qwerty",
            "letmein", "sunshine", "football", "princess", "shadow", "master",
        ]:
            root_counts[r] += 1

        candidates: List[str] = []
        seen: Set[str] = set()

        def add_cand(c: str) -> bool:
            if c and c not in seen:
                seen.add(c)
                candidates.append(c)
                return len(candidates) >= self.max_budget
            return False

        # 1. Các dãy số/PIN kinh điển
        for pin in [
            "123456", "12345678", "1234", "111111", "000000", "654321",
            "123123", "9999", "8888", "0000", "1111", "2222",
        ]:
            if add_cand(pin):
                break

        # 2. Vét cạn chuỗi 3 chữ thường (26^3 = 17,576 mẫu ngắn cơ bản)
        if len(candidates) < self.max_budget:
            for tup in itertools.product(string.ascii_lowercase, repeat=3):
                if add_cand("".join(tup)):
                    break

        # 3. Luật biến đổi từ điển tĩnh: root x case x suffix x symbol
        suffixes = [
            "", "1", "2", "3", "4", "5", "6", "7", "8", "9", "0",
            "12", "123", "1234", "5678", "098",
            "0000", "1111", "2222", "3333", "4444",
            "5555", "6666", "7777", "8888", "9999",
            "2024", "2025", "2026",
        ]
        symbols = ["", "!", "@", "#", "$"]

        if len(candidates) < self.max_budget:
            for root, _ in root_counts.most_common():
                for v in (root, root.capitalize(), root.upper()):
                    for suf in suffixes:
                        for sym in symbols:
                            if add_cand(f"{v}{suf}{sym}"):
                                break
                        if len(candidates) >= self.max_budget:
                            break
                    if len(candidates) >= self.max_budget:
                        break
                if len(candidates) >= self.max_budget:
                    break

        self.ranked_candidates = candidates
        self.candidate_to_rank = {pwd: idx + 1 for idx, pwd in enumerate(candidates)}

    def evaluate_password(self, pwd: str) -> Tuple[int, bool]:
        """Trả về (thứ hạng đoán, cờ bẻ khóa thành công trong ngân sách)."""
        if pwd in self.candidate_to_rank:
            return self.candidate_to_rank[pwd], True
        return self.max_budget * 10, False
