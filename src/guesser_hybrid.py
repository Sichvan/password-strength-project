# -*- coding: utf-8 -*-
"""
src/guesser_hybrid.py
Biến thể cải tiến (Đóng góp riêng): Hybrid Subword-PCFG + Markov Bigram Guesser.

Kết hợp 3 cơ chế học hoàn toàn từ tập Train (Train ∩ Test = ∅):
  1. Ngữ pháp phi ngữ cảnh xác suất (PCFG): học xác suất khuôn mẫu P(T) và phân
     phối đoạn từ vựng P(seg | tag).
  2. Chuẩn hóa hình thái từ con & Leetspeak (`use_leet`): tách chuỗi lặp (R),
     dãy phím (K), phụ tố 1 ký tự (U1/C1) khỏi gốc từ (W), sinh biến thể dịch
     hoa và chuẩn hóa ký tự thay thế leet.
  3. Mô hình Markov bậc 1 (Bigram) có làm trơn Laplace (`use_markov`, `smoothing`)
     để tinh chỉnh xác suất ứng viên và sinh các chuỗi ngắn (3-4 ký tự) chưa từng
     xuất hiện nguyên văn trong tập Train.
"""

import itertools
import math
import re
import string
from collections import Counter, defaultdict
from typing import Dict, List, Tuple

UNLEET = {"@": "a", "3": "e", "1": "i", "0": "o", "$": "s", "7": "t"}
RELEET = {"a": "@", "e": "3", "i": "1", "o": "0", "s": "$", "t": "7"}
_UNLEET_TABLE = str.maketrans(UNLEET)
_RELEET_TABLE = str.maketrans(RELEET)

KEYBOARD_WALKS = (
    "qwerty", "asdfgh", "zxcvbn", "poiuyt", "lkjhgf", "mnbvcx",
    "asdf", "qwer", "zxcv", "poiuy", "lkjh", "cvbn", "rtyu",
    "ghjk", "tyui", "mnbv", "uiop", "hjkl", "vbnm", "dfgh",
    "wert", "xcvb", "sdfg", "qwe", "asd", "zxc", "abc", "xyz",
)


class HybridPCFGMarkovGuesser:
    """Mô hình đoán lai Subword-PCFG + Markov bigram (có cờ cấu hình Ablation)."""

    def __init__(
        self,
        max_budget: int = 1_000_000,
        smoothing: float = 1.0,
        use_pcfg: bool = True,
        use_markov: bool = True,
        use_leet: bool = True,
    ):
        self.max_budget = max_budget
        self.smoothing = smoothing
        self.use_pcfg = use_pcfg
        self.use_markov = use_markov
        self.use_leet = use_leet

        self.structure_probs: Dict[str, float] = {}
        self.segment_counters: Dict[str, Counter] = defaultdict(Counter)
        self.segment_totals: Dict[str, int] = defaultdict(int)
        self.bigram_counts: Dict[str, Counter] = defaultdict(Counter)
        self.bigram_totals: Dict[str, int] = defaultdict(int)
        self.vocab_size = 95
        self.ranked_candidates: List[str] = []
        self.candidate_to_rank: Dict[str, int] = {}

    def _split_alpha_subwords(self, val: str) -> List[Tuple[str, str]]:
        """Tách đoạn chữ cái thành chuỗi lặp (R), dãy phím (K), phụ tố & gốc (W)."""
        if not self.use_leet:
            return [(f"L{len(val)}", val)]

        low = val.lower()
        if len(val) <= 4:
            if len(val) >= 3 and len(set(low)) == 1:
                return [(f"R{len(val)}", val)]
            if low in KEYBOARD_WALKS:
                return [(f"K{len(val)}", val)]
            return [(f"L{len(val)}", val)]

        m_pre = re.match(r"^(([a-zA-Z])\2{2,})([a-zA-Z]{3,})$", val, re.IGNORECASE)
        if m_pre and len(set(m_pre.group(1).lower())) == 1:
            return [(f"R{len(m_pre.group(1))}", m_pre.group(1)), ("W", m_pre.group(3))]

        m_suf = re.match(r"^([a-zA-Z]{3,})(([a-zA-Z])\3{2,})$", val, re.IGNORECASE)
        if m_suf and len(set(m_suf.group(2).lower())) == 1:
            return [("W", m_suf.group(1)), (f"R{len(m_suf.group(2))}", m_suf.group(2))]

        for kw in KEYBOARD_WALKS:
            if low.startswith(kw) and len(val) >= len(kw) + 4:
                return [(f"K{len(kw)}", val[: len(kw)]), ("W", val[len(kw) :])]
            if low.endswith(kw) and len(val) >= len(kw) + 4:
                return [("W", val[: -len(kw)]), (f"K{len(kw)}", val[-len(kw) :])]

        if len(val) >= 6 and val[:-1].islower() and val[-1].isupper():
            return [("W", val[:-1]), ("U1", val[-1])]

        return [("W", val)]

    def _parse_structure(self, pwd: str) -> Tuple[str, List[Tuple[str, str]]]:
        """Phân tách mật khẩu thành chuỗi token ngữ pháp PCFG."""
        if not pwd:
            return "EMPTY", []

        def char_type(c: str) -> str:
            if c in string.ascii_letters:
                return "L"
            if c in string.digits:
                return "D"
            return "S"

        raw_runs: List[Tuple[str, str]] = []
        curr_t = char_type(pwd[0])
        curr_chars = [pwd[0]]
        for ch in pwd[1:]:
            t = char_type(ch)
            if t == curr_t:
                curr_chars.append(ch)
            else:
                raw_runs.append((curr_t, "".join(curr_chars)))
                curr_t = t
                curr_chars = [ch]
        raw_runs.append((curr_t, "".join(curr_chars)))

        segments: List[Tuple[str, str]] = []
        n_runs = len(raw_runs)
        for idx, (rtype, val) in enumerate(raw_runs):
            if rtype == "L":
                has_sym_prev = idx > 0 and raw_runs[idx - 1][0] == "S"
                has_sym_next = idx + 1 < n_runs and raw_runs[idx + 1][0] == "S"
                if (
                    self.use_leet
                    and has_sym_prev
                    and len(val) >= 6
                    and (
                        (val[0].isupper() and val[1:].islower())
                        or (val[0].islower() and val[1].isupper() and val[2:].islower())
                    )
                ):
                    aff_tag = "U1" if val[0].isupper() else "C1"
                    segments.append((aff_tag, val[0]))
                    segments.append(("W", val[1:]))
                elif (
                    self.use_leet
                    and has_sym_next
                    and len(val) >= 6
                    and val[0].isupper()
                    and val[1:].islower()
                ):
                    segments.append(("U1", val[0]))
                    segments.append(("W", val[1:]))
                else:
                    segments.extend(self._split_alpha_subwords(val))
            else:
                segments.append((f"{rtype}{len(val)}", val))

        struct_key = "_".join(seg[0] for seg in segments)
        return struct_key, segments

    def _record_segment(self, tag: str, val: str) -> None:
        self.segment_counters[tag][val] += 3
        if self.use_leet and (tag == "W" or tag.startswith("L")):
            unleet = val.translate(_UNLEET_TABLE)
            low = unleet.lower()
            cap = unleet.capitalize()
            self.segment_counters[tag][low] += 2
            if len(val) >= 4:
                self.segment_counters[tag][cap] += 2
                self.segment_counters[tag][low[:-1] + low[-1].upper()] += 1
                if tag == "W" and len(low) >= 7 and val.islower():
                    self.segment_counters["W"][low[1:]] += 1
                    self.segment_counters["W"][low[:-1]] += 1
                leet_cap = cap[0] + cap[1:].translate(_RELEET_TABLE)
                if leet_cap != cap and len(leet_cap) == len(val):
                    self.segment_counters[tag][leet_cap] += 1

    def fit_and_generate(self, train_passwords: List[str]) -> None:
        if not train_passwords:
            raise ValueError("Tập huấn luyện không được rỗng!")

        self.segment_counters.clear()
        self.segment_totals.clear()
        self.bigram_counts.clear()
        self.bigram_totals.clear()

        struct_counter: Counter[str] = Counter()
        for pwd in train_passwords:
            struct_key, segments = self._parse_structure(pwd)
            struct_counter[struct_key] += 1
            for tag, val in segments:
                self._record_segment(tag, val)
                if self.use_leet and tag == "W" and len(val) >= 7 and val.islower():
                    self.segment_counters["C1"][val[0]] += 1
                    self.segment_counters["C1"][val[-1]] += 1

            padded = f"^{pwd}$"
            for i in range(len(padded) - 1):
                self.bigram_counts[padded[i]][padded[i + 1]] += 1

        if self.use_leet:
            for s_key, cnt in list(struct_counter.items()):
                if s_key == "S1_W":
                    struct_counter["S1_C1_W"] += max(1, cnt // 2)
                elif s_key == "W_S1":
                    struct_counter["W_C1_S1"] += max(1, cnt // 2)

        for ctx, cnts in self.bigram_counts.items():
            self.bigram_totals[ctx] = sum(cnts.values())
        for tag, cnts in self.segment_counters.items():
            self.segment_totals[tag] = max(sum(cnts.values()), 1)

        total_structs = max(sum(struct_counter.values()), 1)
        self.structure_probs = {k: v / total_structs for k, v in struct_counter.items()}

        self._generate_candidates(train_passwords, struct_counter)

    def _markov_sum_log2(self, pwd: str) -> float:
        """Tổng log2 xác suất chuyển tiếp Markov bigram của chuỗi `pwd`."""
        padded = f"^{pwd}$"
        denom_add = self.smoothing * self.vocab_size
        s = 0.0
        b_tot = self.bigram_totals
        b_cnt = self.bigram_counts
        sm = self.smoothing
        for i in range(len(padded) - 1):
            ctx, nxt = padded[i], padded[i + 1]
            s += math.log2((b_cnt.get(ctx, {}).get(nxt, 0) + sm) / (b_tot.get(ctx, 0) + denom_add))
        return s

    def _markov_avg_log2(self, pwd: str) -> float:
        """Trung bình log2 xác suất chuyển tiếp trên mỗi bước ký tự."""
        return self._markov_sum_log2(pwd) / max(len(pwd) + 1, 1)

    def _expand_markov_short_tokens(self, candidate_scores: Dict[str, float]) -> None:
        """Sinh các chuỗi ngắn 3-4 ký tự theo xác suất cấu trúc ngắn * Markov."""
        p_short3 = (
            self.structure_probs.get("L3", 1e-5)
            if self.use_pcfg else 0.05
        )
        p_short4 = (
            (
                self.structure_probs.get("L4", 0.0)
                + self.structure_probs.get("L3_D1", 0.0)
                + self.structure_probs.get("D1_L3", 0.0)
            )
            if self.use_pcfg else 0.15
        )
        lp3_prior = math.log2(max(p_short3, 1e-6))
        lp4_prior = math.log2(max(p_short4, 1e-6))

        if p_short3 >= 1e-4 or not self.use_pcfg:
            for tup in itertools.product(string.ascii_lowercase, repeat=3):
                w = "".join(tup)
                candidate_scores.setdefault(w, lp3_prior + self._markov_sum_log2(w))

        if p_short4 >= 1e-4 or not self.use_pcfg:
            alphabet = string.ascii_lowercase + string.digits
            beams: List[Tuple[float, str]] = [(0.0, "^")]
            beam_widths = [26, 200, 1400, min(55000, max(2000, self.max_budget // 4))]
            denom_add = self.smoothing * self.vocab_size
            for step in range(4):
                nxt_beams: List[Tuple[float, str]] = []
                for score, prefix in beams:
                    ctx = prefix[-1]
                    tot = self.bigram_totals.get(ctx, 0) + denom_add
                    cnt_map = self.bigram_counts.get(ctx, {})
                    for ch in alphabet:
                        p = (cnt_map.get(ch, 0) + self.smoothing) / tot
                        nxt_beams.append((score + math.log2(p), prefix + ch))
                nxt_beams.sort(key=lambda x: x[0], reverse=True)
                beams = nxt_beams[: beam_widths[step]]

            for score, prefix in beams:
                cand = prefix[1:]
                ctx = cand[-1]
                tot = self.bigram_totals.get(ctx, 0) + denom_add
                p_end = (self.bigram_counts.get(ctx, {}).get("$", 0) + self.smoothing) / tot
                candidate_scores.setdefault(cand, lp4_prior + score + math.log2(p_end))

    def _generate_candidates(
        self, train_passwords: List[str], struct_counter: Counter
    ) -> None:
        candidate_scores: Dict[str, float] = {}

        if self.use_markov:
            self._expand_markov_short_tokens(candidate_scores)
        else:
            for pwd in train_passwords:
                if len(pwd) <= 5:
                    candidate_scores.setdefault(pwd, -20.0)

        if self.use_pcfg:
            self._expand_pcfg_structures(struct_counter, candidate_scores)
        else:
            roots = [w for w, _ in self.segment_counters.get("W", Counter()).most_common(1000)]
            if not roots:
                roots = [
                    w for tag, cnt in self.segment_counters.items()
                    if tag.startswith("L") for w, _ in cnt.most_common(80)
                ][:1000]
            sufs = ["", "1", "2", "3", "4", "8", "9", "0", "123", "1234", "8888", "9999", "2026"]
            syms = ["", "!", "@", "#"]
            for r in roots:
                for s in sufs:
                    for sym in syms:
                        c = f"{r}{s}{sym}"
                        sc = (self._markov_avg_log2(c) * 3.5 if self.use_markov else -15.0) - 0.3 * len(s + sym)
                        candidate_scores.setdefault(c, sc)
                        if len(candidate_scores) >= self.max_budget * 1.4:
                            break
                if len(candidate_scores) >= self.max_budget * 1.4:
                    break

        sorted_cands = sorted(
            candidate_scores.items(), key=lambda x: x[1], reverse=True
        )[: self.max_budget]
        self.ranked_candidates = [c for c, _ in sorted_cands]
        self.candidate_to_rank = {
            pwd: idx + 1 for idx, pwd in enumerate(self.ranked_candidates)
        }

    def _expand_pcfg_structures(
        self, struct_counter: Counter, candidate_scores: Dict[str, float]
    ) -> None:
        """Mở rộng cấu trúc PCFG theo log2 P(T) + sum log2 P(seg|tag) + Markov trung bình."""
        seg_top: Dict[str, List[Tuple[str, float, float]]] = {}
        for tag, cnt_map in self.segment_counters.items():
            tot = self.segment_totals[tag]
            lim = 1400 if tag == "W" else (30 if tag in ("S1", "U1", "C1", "D1") else 75)
            scored_list: List[Tuple[str, float, float]] = []
            for val, cnt in cnt_map.most_common(lim):
                p_seg = math.log2(cnt / tot)
                m_avg = self._markov_avg_log2(val) if self.use_markov else 0.0
                scored_list.append((val, p_seg, m_avg))
            scored_list.sort(key=lambda x: x[1] + 0.35 * x[2], reverse=True)
            seg_top[tag] = scored_list

        max_pool_raw = int(self.max_budget * 1.35)
        for struct_key, _ in struct_counter.most_common(90):
            tags = struct_key.split("_")
            n_tags = len(tags)
            if n_tags > 4 or any(t not in seg_top or not seg_top[t] for t in tags):
                continue

            p_struct = self.structure_probs.get(struct_key, 1e-5)
            base_lp = math.log2(p_struct)
            struct_cap = max(2000, min(85000, int(self.max_budget * p_struct * 2.0)))
            m_weight = (0.8 / n_tags) if self.use_markov else 0.0

            partials: List[Tuple[str, float]] = [("", base_lp)]
            for t in tags:
                t_items = seg_top[t]
                if t == "W" and n_tags >= 3:
                    t_items = t_items[:420]
                nxt: List[Tuple[str, float]] = []
                for pref_str, pref_sc in partials:
                    for val, p_seg, m_avg in t_items:
                        nxt.append((pref_str + val, pref_sc + p_seg + m_weight * m_avg))
                        if len(nxt) >= struct_cap * 2:
                            break
                    if len(nxt) >= struct_cap * 2:
                        break
                nxt.sort(key=lambda x: x[1], reverse=True)
                partials = nxt[:struct_cap]

            for cand, sc in partials:
                if cand not in candidate_scores or sc > candidate_scores[cand]:
                    candidate_scores[cand] = sc
                if len(candidate_scores) >= max_pool_raw:
                    return

    def score_log_probability(self, pwd: str) -> float:
        """Điểm Log2-Likelihood kết hợp PCFG generative prior và Markov bigram."""
        if not pwd:
            return -999.0
        log_prob = 0.0
        if self.use_pcfg:
            struct_key, segments = self._parse_structure(pwd)
            struct_prob = self.structure_probs.get(struct_key, 1e-5)
            seg_lp = 0.0
            for tag, val in segments:
                tot = self.segment_totals.get(tag, 0)
                cnt = self.segment_counters.get(tag, {}).get(val, 0)
                seg_lp += math.log2(cnt / tot) if (tot > 0 and cnt > 0) else -14.0
            log_prob += math.log2(struct_prob) + seg_lp
        if self.use_markov:
            w = 0.8 if self.use_pcfg else 3.5
            log_prob += w * self._markov_avg_log2(pwd)
        return log_prob

    def evaluate_password(self, pwd: str) -> Tuple[int, bool]:
        """Thứ hạng thực nghiệm nếu trong ngân sách, hoặc ước lượng nếu ngoài ngân sách."""
        if pwd in self.candidate_to_rank:
            return self.candidate_to_rank[pwd], True
        log_prob = self.score_log_probability(pwd)
        est = int(max(self.max_budget + 1, min(1e14, 2 ** (-log_prob * 0.85))))
        return est, False
