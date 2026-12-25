import hashlib
import math
import string
from collections import Counter
from typing import Any, Dict
from zxcvbn import zxcvbn  # type: ignore


PASSWORD_POLICIES: Dict[str, Dict[str, Any]] = {
    "no_policy": {
        "min_length": 1,
        "require_lower": False,
        "require_upper": False,
        "require_digit": False,
        "require_special": False,
        "description": "Không có chính sách (>=1 ký tự)",
    },
    "length_only_8": {
        "min_length": 8,
        "require_lower": False,
        "require_upper": False,
        "require_digit": False,
        "require_special": False,
        "description": "Chỉ yêu cầu độ dài >= 8 ký tự",
    },
    "basic_complexity": {
        "min_length": 8,
        "require_lower": False,
        "require_upper": True,
        "require_digit": True,
        "require_special": False,
        "description": ">= 8 ký tự + Chữ hoa + Chữ số",
    },
    "full_complexity": {
        "min_length": 8,
        "require_lower": True,
        "require_upper": True,
        "require_digit": True,
        "require_special": True,
        "description": ">= 8 ký tự + Hoa + Thường + Số + Đặc biệt",
    },
    "length_only_12": {
        "min_length": 12,
        "require_lower": False,
        "require_upper": False,
        "require_digit": False,
        "require_special": False,
        "description": "Chỉ yêu cầu độ dài >= 12 ký tự, không ép buộc loại ký tự",
    },
}


def sha256_hex(password: str) -> str:
    """Tính mã băm SHA-256 dạng hex cho mật khẩu."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def calculate_shannon_entropy(password: str) -> float:
    """
    Tính Shannon Entropy thực nghiệm dựa trên phân phối tần suất ký tự:
    H(X) = - L * sum(p_i * log2(p_i)) (bits).
    Nếu mật khẩu chỉ gồm 1 ký tự lặp lại (vd: 'aaaaaa'), H(X) = 0.0.
    """
    if not password or len(set(password)) <= 1:
        return 0.0
    length = len(password)
    counts = Counter(password)
    entropy_per_char = -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )
    return round(entropy_per_char * length, 4)


def get_charset_features(password: str) -> Dict[str, Any]:
    """Trích xuất các lớp ký tự và kích thước bảng chữ cái."""
    has_lower = any(c in string.ascii_lowercase for c in password)
    has_upper = any(c in string.ascii_uppercase for c in password)
    has_digit = any(c in string.digits for c in password)
    has_special = any(
        c not in string.ascii_letters and c not in string.digits for c in password
    )

    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_special:
        pool_size += 33

    n_classes = int(has_lower) + int(has_upper) + int(has_digit) + int(has_special)
    return {
        "charset_size": pool_size,
        "has_lower": has_lower,
        "has_upper": has_upper,
        "has_digit": has_digit,
        "has_special": has_special,
        "n_classes": n_classes,
    }


def calculate_pool_entropy(password: str) -> float:
    """
    Tính Entropy không gian ký tự lý thuyết (Character-Pool Entropy):
    E = L * log2(R), với L là độ dài và R là kích thước bảng chữ cái kích hoạt.
    """
    if not password:
        return 0.0
    features = get_charset_features(password)
    pool_size = int(features["charset_size"])
    if pool_size <= 0:
        return 0.0
    return round(len(password) * math.log2(pool_size), 4)


def check_single_policy(password: str, policy_def: Dict[str, Any]) -> bool:
    """Kiểm tra một mật khẩu có tuân thủ quy định của một chính sách cụ thể không."""
    if len(password) < int(policy_def["min_length"]):
        return False
    if policy_def.get("require_lower", False) and not any(c.islower() for c in password):
        return False
    if policy_def["require_upper"] and not any(c.isupper() for c in password):
        return False
    if policy_def["require_digit"] and not any(c.isdigit() for c in password):
        return False
    if policy_def["require_special"] and not any(
        c not in string.ascii_letters and c not in string.digits for c in password
    ):
        return False
    return True


def evaluate_all_policies(password: str) -> Dict[str, bool]:
    """Trả về kết quả kiểm tra tuân thủ cả 5 chính sách mật khẩu."""
    return {
        f"policy_{pname}": check_single_policy(password, pdef)
        for pname, pdef in PASSWORD_POLICIES.items()
    }


def evaluate_zxcvbn(password: str) -> Dict[str, Any]:
    """Đánh giá mật khẩu bằng thư viện zxcvbn (điểm 0-4, số lần đoán ước tính và pattern)."""
    if not password:
        return {
            "zxcvbn_score": 0,
            "zxcvbn_guesses": 1.0,
            "zxcvbn_log10": 0.0,
            "zxcvbn_patterns": "empty",
        }

    res = zxcvbn(password[:72])
    guesses = float(res.get("guesses", 1.0))
    guesses_log10 = float(res.get("guesses_log10", math.log10(max(guesses, 1.0))))
    score = int(res.get("score", 0))
    seq = res.get("sequence", [])
    patterns = (
        ", ".join(str(p.get("pattern", "unknown")) for p in seq)
        if seq
        else "bruteforce"
    )

    return {
        "zxcvbn_score": score,
        "zxcvbn_guesses": guesses,
        "zxcvbn_log10": round(guesses_log10, 4),
        "zxcvbn_patterns": patterns,
    }