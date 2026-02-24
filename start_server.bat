@echo off
title Smart Attendance Server
color 0A

echo.
echo ============================================
echo    SMART ATTENDANCE SYSTEM SERVER
echo ============================================
echo.

echo [INFO] Detecting your IP address...
for /f "tokens=2 delims=:" %%a in ('ipconfig ^| findstr /C:"IPv4 Address"') do (
    for /f "tokens=1 delims= " %%b in ("%%a") do (
        set IP=%%b
        goto :found
    )
)
:found

echo [SUCCESS] Your IP Address: %IP%
echo.
echo ============================================
echo    ACCESS YOUR WEBSITE FROM ANY DEVICE
echo ============================================
echo.
echo From your computer:
echo   http://localhost:8000
echo   http://127.0.0.1:8000
echo.
echo From other devices (phone/tablet/computer):
echo   http://%IP%:8000
echo.
echo ============================================
echo.
echo [INFO] Make sure other devices are on the same WiFi network!
echo [INFO] Press Ctrl+C to stop the server
echo.
echo [STARTING] Django server...
echo.

python manage.py runserver 0.0.0.0:8000

pause