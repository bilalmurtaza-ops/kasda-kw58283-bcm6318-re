@echo off
title Kasda KW58283 Hardening, Ad-Block Sinkhole & Dynamic UI Deployer
echo ===========================================================================
echo   Kasda KW58283 - Hardening, Ad-Block Sinkhole & Dynamic UI Deployment
echo ===========================================================================
echo.
python "%~dp0kasda_deploy.py" %*
echo.
if %ERRORLEVEL% NEQ 0 (
    echo [ERROR] Deployment failed. Verify Ethernet is connected to LAN Port 1, 2, or 3
    echo         and .env / --password is configured correctly.
) else (
    echo Done! Hard refresh http://192.168.10.1 (Ctrl+F5) in your browser.
)
pause
