@echo off
REM Chay Hashcat trong sandbox (mode 1420 = sha256($salt.$pass), --hex-salt, attack 0)
if "%HASHCAT%"=="" set HASHCAT=hashcat
set D=artifacts\hashcat_sandbox
if not exist %D%\results mkdir %D%\results
del /q %D%\results\sandbox.pot %D%\results\cracked.txt 2>nul
%HASHCAT% -m 1420 --hex-salt -a 0 -w 3 --potfile-path=%D%\results\sandbox.pot -o %D%\results\cracked.txt --outfile-format=1,2 %D%\target_sha256_salted.hash %D%\candidate_budget.dict > %D%\results\hashcat_run.log 2>&1
type %D%\results\hashcat_run.log
python scripts\verify_hashcat.py
