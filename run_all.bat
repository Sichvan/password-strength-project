@echo off
setlocal
chcp 65001 >nul
set PYTHONUTF8=1
set PYTHONIOENCODING=utf-8
echo ============================================================
echo   PIPELINE DANH GIA DO MANH MAT KHAU (Bounded Offline Guessing)
echo   Dataset: PWLDS v1.2 (CC-BY-4.0) ^| Paper: DOI 10.1093/cybsec/tyaf029
echo ============================================================
echo.

REM 1) Kiem tra Python (3.10 - 3.13)
python --version >nul 2>&1
if errorlevel 1 (
    echo [LOI] Khong tim thay Python. Vui long cai dat Python 3.10 - 3.13.
    pause
    exit /b 1
)

REM 2) Tao moi truong ao neu chua co
if not exist "venv\Scripts\python.exe" (
    echo [1/5] Dang tao moi truong ao venv...
    python -m venv venv
    if errorlevel 1 exit /b 1
) else (
    echo [1/5] Phat hien moi truong ao venv da ton tai.
)
set "PY=venv\Scripts\python.exe"

REM 3) Kiem tra / cai dat thu vien (chi goi pip khi thieu thu vien de tranh xung dot khoa file Windows)
"%PY%" -c "import numpy, pandas, scipy, yaml, zxcvbn, bcrypt, argon2, matplotlib, seaborn, tabulate, pytest, psutil, dateutil.parser" >nul 2>&1
if errorlevel 1 (
    echo [2/5] Dang cai dat thu vien tu requirements.txt...
    "%PY%" -m pip install -r requirements.txt --quiet
    if errorlevel 1 (
        echo [LOI] Cai dat thu vien that bai. Hay dong cac cua so dang chay pip va thu lai.
        pause
        exit /b 1
    )
) else (
    echo [2/5] Thu vien trong venv da day du va san sang.
)

REM 4) Tai & chuan bi du lieu PWLDS + kiem thu
echo [3/5] Tai/kiem chung checksum du lieu PWLDS va chia Train/Test...
"%PY%" -m scripts.prepare_data
if errorlevel 1 (
    pause
    exit /b 1
)

echo [4/5] Chay Unit / Integration / Negative tests (26 tests)...
"%PY%" -m pytest tests/ -q
if errorlevel 1 (
    pause
    exit /b 1
)

REM 5) Chay pipeline thuc nghiem chinh (3 seed) + Hashcat sandbox (neu co)
echo [5/5] Chay pipeline thuc nghiem chinh (3 seed)...
"%PY%" run_experiments.py
if errorlevel 1 (
    pause
    exit /b 1
)

where hashcat >nul 2>&1
if not errorlevel 1 (
    echo [*] Phat hien Hashcat - dang chay doi chieu trong sandbox...
    call artifacts\hashcat_sandbox\run_hashcat_sandbox.bat
)

echo.
echo ============================================================
echo   HOAN TAT! Ket qua luu tai thu muc: artifacts\
echo   - Du lieu PWLDS goc:  data\raw\raw_manifest.json
echo   - Bang ket qua MD:    artifacts\tables\
echo   - 4 Bieu do 300 DPI:  artifacts\figures\
echo   - Bao cao JSON:       artifacts\experiment_summary_report.json
echo ============================================================
pause
