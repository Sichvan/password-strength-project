# -*- coding: utf-8 -*-
"""
src/run_monitor.py
Ghi log ra file và đo tài nguyên (RAM đỉnh, CPU) + cấu hình máy cho mục tái lập.
"""

import logging
import os
import platform
import sys
import time
from datetime import datetime
from typing import Any, Dict

import psutil


def setup_run_logger(output_dir: str) -> logging.Logger:
    """Logger ghi đồng thời ra màn hình và artifacts/logs/run_<thời điểm>.log."""
    log_dir = os.path.join(output_dir, "logs")
    os.makedirs(log_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_path = os.path.join(log_dir, f"run_{stamp}.log")

    logger = logging.getLogger("pipeline")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    fmt = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s", "%Y-%m-%d %H:%M:%S")
    for h in (logging.FileHandler(log_path, encoding="utf-8"), logging.StreamHandler(sys.stdout)):
        h.setFormatter(fmt)
        logger.addHandler(h)
    logger.log_path = log_path  # type: ignore[attr-defined]
    return logger


def _cpu_model() -> str:
    """Tên CPU: /proc/cpuinfo (Linux) hoặc platform.processor() (Windows/macOS)."""
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            for line in f:
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or platform.machine()


def get_hardware_info() -> Dict[str, Any]:
    """Cấu hình phần cứng/phần mềm của máy chạy thí nghiệm."""
    vm = psutil.virtual_memory()
    freq = psutil.cpu_freq()
    return {
        "os": platform.platform(),
        "python_version": platform.python_version(),
        "cpu_model": _cpu_model(),
        "cpu_physical_cores": psutil.cpu_count(logical=False),
        "cpu_logical_cores": psutil.cpu_count(logical=True),
        "cpu_max_freq_mhz": round(freq.max, 1) if freq and freq.max else None,
        "ram_total_gb": round(vm.total / 1024 ** 3, 2),
        "gpu_used": False,
    }


class ResourceMonitor:
    """Đo thời gian, CPU time và RAM đỉnh (peak RSS) của tiến trình."""

    def __init__(self) -> None:
        self.proc = psutil.Process(os.getpid())
        self.t0 = time.perf_counter()
        self.cpu0 = self.proc.cpu_times()
        self.peak_rss = self.proc.memory_info().rss

    def sample(self) -> float:
        """Cập nhật và trả về RAM đỉnh (MB). Gọi sau mỗi bước nặng."""
        self.peak_rss = max(self.peak_rss, self.proc.memory_info().rss)
        return round(self.peak_rss / 1024 ** 2, 1)

    def summary(self) -> Dict[str, Any]:
        mi = self.proc.memory_info()
        # Windows có peak_wset (đỉnh thật do OS ghi nhận); Linux/macOS dùng mẫu đo.
        os_peak = getattr(mi, "peak_wset", None)
        if os_peak is None:
            try:
                import resource  # type: ignore

                ru = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                os_peak = ru if sys.platform == "darwin" else ru * 1024
            except ImportError:
                os_peak = None
        self.sample()
        peak = max(self.peak_rss, os_peak or 0)
        cpu = self.proc.cpu_times()
        wall = time.perf_counter() - self.t0
        cpu_sec = (cpu.user - self.cpu0.user) + (cpu.system - self.cpu0.system)
        return {
            "wall_time_sec": round(wall, 3),
            "cpu_time_sec": round(cpu_sec, 3),
            "avg_cpu_utilization_pct": round(cpu_sec / max(wall, 1e-9) * 100.0, 1),
            "peak_ram_mb": round(peak / 1024 ** 2, 1),
        }
