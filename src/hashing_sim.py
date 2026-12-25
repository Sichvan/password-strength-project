import hashlib
import os
import time
from typing import Dict, List
import bcrypt  # type: ignore
from argon2 import PasswordHasher  # type: ignore


class SafeHashingSimulator:
    """
    Thực hiện băm mật khẩu an toàn trong sandbox (SHA-256+Salt, Bcrypt, Argon2id)
    và ước lượng thời gian bẻ khóa (Time-to-Crack) dưới các tốc độ phần cứng khác nhau.
    """

    def __init__(self, hashrates: Dict[str, float]):
        self.hashrates = hashrates
        self.argon2_hasher = PasswordHasher(
            time_cost=2, memory_cost=19456, parallelism=1
        )

    def benchmark_local_hashing(self, sample_passwords: List[str]) -> Dict[str, float]:
        """Đo thời gian băm trung bình (ms/hash) trên máy cục bộ."""
        sample = sample_passwords[:8] if len(sample_passwords) >= 8 else sample_passwords
        if not sample:
            return {"sha256_ms": 0.0, "bcrypt_ms": 0.0, "argon2id_ms": 0.0}

        t0 = time.perf_counter()
        for pwd in sample:
            salt = os.urandom(16)
            hashlib.sha256(salt + pwd.encode("utf-8")).hexdigest()
        sha256_ms = ((time.perf_counter() - t0) / len(sample)) * 1000.0

        t0 = time.perf_counter()
        for pwd in sample:
            bcrypt.hashpw(pwd.encode("utf-8"), bcrypt.gensalt(rounds=10))
        bcrypt_ms = ((time.perf_counter() - t0) / len(sample)) * 1000.0

        t0 = time.perf_counter()
        for pwd in sample:
            self.argon2_hasher.hash(pwd)
        argon2_ms = ((time.perf_counter() - t0) / len(sample)) * 1000.0

        return {
            "sha256_ms": round(sha256_ms, 4),
            "bcrypt_ms": round(bcrypt_ms, 2),
            "argon2id_ms": round(argon2_ms, 2),
        }

    def estimate_time_to_crack_seconds(
        self, guess_rank: int, hash_type: str = "sha256_fast_gpu"
    ) -> float:
        """Tính thời gian cần thiết (giây) để đạt tới thứ hạng đoán `guess_rank`."""
        if guess_rank <= 0:
            raise ValueError("Guess rank phải là số nguyên dương!")
        rate = float(self.hashrates.get(hash_type, 1e9))
        return float(guess_rank) / rate