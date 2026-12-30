@echo off
title Kasda KW58283 Hardening, Ad-Block Sinkhole & Dynamic UI Deployer
echo ===========================================================================
echo   Kasda KW58283 - Hardening, Ad-Block Sinkhole & Dynamic UI Deployment
echo ===========================================================================
echo.
where python >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Python 3 was not found in PATH. Install Python 3 and re-run.
    pause
    exit /b 1
)
python "%~dp0kasda_deploy.py" %*
echo.
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Deployment failed. Verify Ethernet is connected to LAN Port 1, 2, or 3
    echo         and .env / --password is configured correctly.
) else (
    echo Done! Hard refresh your router Web UI ^(Ctrl+F5, default http://192.168.10.1^) in your browser.
)
pause
