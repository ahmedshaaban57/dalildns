@echo off
rem dnsrel: double-click to open the DNS check page in your browser.
cd /d "%~dp0"
if not exist "%~dp0dnsrel.exe" goto noexe
echo ==============================================================================
echo  DalilDNS is starting. Your browser will open the page "Is my DNS working?".
echo  If it does not open, go to the address printed below.
echo  Keep this window open while you use the page. Close it to stop.
echo ==============================================================================
echo.
dnsrel.exe gui
if errorlevel 1 goto failed
exit /b 0
:noexe
echo dnsrel.exe was not found next to this file.
echo Right-click the zip, choose "Extract All...", open the extracted folder
echo and double-click START_DNSREL.bat from there.
pause
exit /b 1
:failed
echo.
echo dnsrel stopped with an error (see the lines above).
echo To check this computer, open Command Prompt in this folder and run:
echo   dnsrel.exe selftest
pause
exit /b 1
