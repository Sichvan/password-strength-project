# -*- coding: utf-8 -*-
"""
src/guesser_bruteforce.py
Baseline VÉT CẠN THEO MASK (Brute-force / Mask attack baseline).

Đây là mô hình đối chứng thứ hai, mô phỏng tấn công vét cạn không cần huấn luyện
theo kiểu mask attack của Hashcat: sinh ứng viên theo thứ tự KEYSPACE TĂNG DẦN
(chuỗi ngắn, bộ ký tự nhỏ trước). Mục đích là tạo một "chặn trên hợp lý" cho
coverage ở các lớp mật khẩu ngắn/đơn giản — vốn bị Baseline Dictionary+Rule bỏ sót
nếu không vét cạn đủ sâu.

Lý do bổ sung: với ngân sách 10^6 lần thử, riêng việc vét cạn chữ thường độ dài
<= 4 (26 + 26^2 + 26^3 + 26^4 = 475,254 ứng viên) đã bẻ được một tỷ lệ đáng kể lớp
`very_weak`. Nếu thiếu baseline này, kết luận "mô hình đề xuất vượt baseline" sẽ
thiếu trung thực. KHÔNG dùng bất kỳ thông tin nào từ tập Test.
"""

import itertools
import string
from typing import Dict, List


class BruteForceMaskGuesser:
    """Baseline vét cạn theo mask, sinh ứng viên theo keyspace tăng dần."""

    def __init__(self, max_budget: int = 1_000_000):
        self.max_budget = max_budget
        self.ranked_candidates: List[str] = []
        self.candidate_to_rank: Dict[str, int] = {}

    def fit_and_generate(self, train_passwords: List[str] = None) -> None:
        """Sinh danh sách ứng viên mask. Không phụ thuộc train (tham số để giữ API chung)."""
        candidates: List[str] = []
        seen = set()

        def add(c: str) -> bool:
            if c not in seen:
                seen.add(c)
                candidates.append(c)
            return len(candidates) >= self.max_budget

        digits = string.digits
        lower = string.ascii_lowercase
        upper = string.ascii_uppercase

        # Vét cạn theo độ dài tăng dần; mỗi độ dài ưu tiên bộ ký tự nhỏ trước
        # (số -> chữ thường -> chữ hoa), đúng tinh thần keyspace tăng dần của mask attack.
        stop = False
        for length in range(1, 7):
            for charset in (digits, lower, upper):
                # Bỏ qua tổ hợp quá lớn so với ngân sách còn lại để không treo bộ nhớ.
                if len(charset) ** length > self.max_budget * 4:
                    continue
                for tup in itertools.product(charset, repeat=length):
                    if add("".join(tup)):
                        stop = True
                        break
                if stop:
                    break
            if stop:
                break

        self.ranked_candidates = candidates[: self.max_budget]
        self.candidate_to_rank = {
            pwd: idx + 1 for idx, pwd in enumerate(self.ranked_candidates)
        }

    def evaluate_password(self, pwd: str):
        """Thứ hạng nếu nằm trong mask đã sinh; ngoài ngân sách trả (max_budget+1, False)."""
        if pwd in self.candidate_to_rank:
            return self.candidate_to_rank[pwd], True
        return self.max_budget + 1, False
