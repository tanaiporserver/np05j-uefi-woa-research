@echo off
setlocal EnableExtensions DisableDelayedExpansion
pushd "%~dp0" || exit /b 11
if not exist "ReadSc8.exe" goto missing
:newfile
set "log=NP05J-SC8-DMA-%RANDOM%-%RANDOM%.txt"
if exist "%log%" goto newfile
".\ReadSc8.exe" > "%log%"
set "rc=%errorlevel%"
if not exist "%log%" goto outputerror
for %%F in ("%log%") do if %%~zF EQU 0 goto outputerror
type "%log%"
echo.
echo Saved to "%CD%\%log%"
echo Return code %rc%
goto done
:outputerror
echo No usable report. Run ReadSc8.exe from a writable folder.
set "rc=11"
goto done
:missing
echo Please extract all files first. ReadSc8.exe is missing.
set "rc=11"
:done
popd
if /I not "%~1"=="--no-pause" pause
exit /b %rc%
