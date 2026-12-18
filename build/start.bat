@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

net session >nul 2>&1
if errorlevel 1 (
    echo Requesting administrator privileges...
    if "%~1"=="" (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -WorkingDirectory '%~dp0' -Verb RunAs"
    ) else (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -WorkingDirectory '%~dp0' -Verb RunAs"
    )
    exit /b 0
)

if exist "%~dp0InternalHost.exe" (
    set "RUN_DIR=%~dp0"
) else if exist "%~dp0build.bat" (
    if not exist "build\solute.pak" (
        call build.bat
        if errorlevel 1 exit /b 1
    )
    if not exist "build\InternalHost.exe" (
        call build.bat
        if errorlevel 1 exit /b 1
    )
    if not exist "build\CoreDrv.sys" (
        call build.bat
        if errorlevel 1 exit /b 1
    )
    if not exist "build\DwmMap.exe" (
        call build.bat
        if errorlevel 1 exit /b 1
    )
    set "RUN_DIR=%~dp0build\"
) else (
    echo InternalHost.exe not found in "%~dp0".
    echo Extract all files from robrun_internal.zip into one folder before running start.bat.
    pause
    exit /b 1
)

cd /d "%RUN_DIR%"
for %%F in (InternalHost.exe solute.pak CoreDrv.sys DwmMap.exe LnvMSRIO.sys) do (
    if not exist "%%F" (
        echo Missing required file: %%F
        echo Keep all files from this folder together before running start.bat.
        pause
        exit /b 1
    )
)

InternalHost.exe %*
set "RC=!errorlevel!"
if not "!RC!"=="0" (
    echo.
    echo solutions loader exited with code !RC!.
    echo Ensure Administrator privileges and Windows Memory Integrity ^(HVCI^) is off.
    pause
    exit /b !RC!
)
