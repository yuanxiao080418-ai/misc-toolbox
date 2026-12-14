@echo off
chcp 65001 >nul
cd /d "%~dp0"
title 杂货铺 · EBMisc

rem ------------------------------------------------------------------
rem  离线启动：不联网、不下载、不装包。
rem  第一顺位用 tools\python\python.exe —— 随包分发的便携运行时，
rem  对方电脑不必装 Python；其次系统 Python，最后 Node。
rem ------------------------------------------------------------------

if exist "tools\python\python.exe" (
    echo [启动] 使用随包便携 Python...
    "tools\python\python.exe" Start.py %*
    goto :eof
)

where py >nul 2>nul
if %errorlevel%==0 (
    echo [启动] 使用系统 Python...
    py Start.py %*
    goto :eof
)

where python >nul 2>nul
if %errorlevel%==0 (
    echo [启动] 使用系统 Python...
    python Start.py %*
    goto :eof
)

where node >nul 2>nul
if %errorlevel%==0 (
    echo [启动] 未找到 Python，改用 Node（本机工具探测能力不可用，浏览器内功能不受影响）...
    node serve.mjs %*
    goto :eof
)

echo ------------------------------------------------------------------
echo  没有找到可用的运行时，而且 tools\python\python.exe 缺失。
echo.
echo  正常情况下本目录自带便携 Python，解压完整即可直接启动。
echo  若是手动拷贝文件，请确认 tools\python\ 整个目录在包内。
echo.
echo  兜底方案（任选其一装好再重试）：
echo    Python   https://www.python.org/downloads/   勾选 Add to PATH
echo    Node.js  https://nodejs.org/
echo ------------------------------------------------------------------
pause
