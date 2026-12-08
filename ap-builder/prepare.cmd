@echo off
setlocal
cd /d "%~dp0"
if "%~1"=="" (
 echo Usage: prepare.cmd "D:\donor.zip" [--base-ap "D:\Alpha64.tar" --extract] [--lz4 "D:\Tools\lz4.exe"]
 exit /b 2
)
python -u prepare_ap.py %*
exit /b %errorlevel%
