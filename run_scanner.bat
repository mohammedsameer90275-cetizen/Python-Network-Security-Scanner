@echo off
setlocal
cd /d "%~dp0"
title Python Network Security Scanner

echo ============================================
echo        PYTHON NETWORK SECURITY SCANNER
echo ============================================
echo.
where py >nul 2>nul
if errorlevel 1 (
    echo ERROR: Windows Python Launcher "py" was not found.
    echo Check that Python is installed and the Python Launcher is enabled.
    echo.
    pause
    exit /b 1
)

set "TARGET="
set /p TARGET=Enter localhost/private IPv4 address (example 127.0.0.1): 
if not defined TARGET (
    echo ERROR: No target IP was entered.
    echo.
    pause
    exit /b 1
)

echo.
py -3 "%~dp0scanner.py" "%TARGET%"
echo.
pause
endlocal
