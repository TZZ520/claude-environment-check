@echo off
chcp 65001 >nul
setlocal
set "SCAN_EXE=%~dp0build\bin\claude-env-check.exe"
if not exist "%SCAN_EXE%" set "SCAN_EXE=%~dp0claude-env-check.exe"
if not exist "%SCAN_EXE%" (
  echo 未找到 claude-env-check.exe，请先完整解压发行包。
  pause
  exit /b 1
)
if /i "%~1"=="--no-open" (
  "%SCAN_EXE%" serve-ui --no-open
) else (
  "%SCAN_EXE%" serve-ui
)
if errorlevel 1 (
  echo 本机网页服务未能启动，请查看上面的错误信息。
  pause
)
