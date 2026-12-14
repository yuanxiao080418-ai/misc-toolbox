@echo off
chcp 65001 >nul
cd /d "%~dp0"
title 杂货铺 · EBMisc

rem ------------------------------------------------------------------
rem  离线启动：只找本机已装好的运行时，不联网、不下载、不装包。
rem  优先 Python（功能最全：7-Zip 解包、本机工具探测），其次 Node。
rem ------------------------------------------------------------------

where py >nul 2>nul
if %errorlevel%==0 (
    echo [启动] 使用 Python...
    py Start.py %*
    goto :eof
)

where python >nul 2>nul
if %errorlevel%==0 (
    echo [启动] 使用 Python...
    python Start.py %*
    goto :eof
)

where node >nul 2>nul
if %errorlevel%==0 (
    echo [启动] 未找到 Python，改用 Node（7-Zip 解包等本机工具能力不可用）...
    node serve.mjs %*
    goto :eof
)

echo ------------------------------------------------------------------
echo  没有找到 Python 3 或 Node.js。
echo.
echo  本工具箱不依赖联网，但需要一个本地运行时来下发 .wasm 与 ES module。
echo  任选其一安装后重试：
echo    Python   https://www.python.org/downloads/   勾选 Add to PATH
echo    Node.js  https://nodejs.org/
echo.
echo  已安装但仍提示找不到？把安装目录加进 PATH 后重开本窗口。
echo ------------------------------------------------------------------
pause
