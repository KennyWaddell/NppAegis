@echo off
setlocal EnableExtensions

set "SCRIPT_DIR=%~dp0"
set "SRC_DLL=%SCRIPT_DIR%build\NppAegis.dll"
if not exist "%SRC_DLL%" (
    set "SRC_DLL=%SCRIPT_DIR%NppAegis.dll"
)

:: Fast path: check default Notepad++ x64 folder first without spawning PowerShell
set "NPP_BASE="
if exist "C:\Program Files\Notepad++\notepad++.exe" (
    set "NPP_BASE=C:\Program Files\Notepad++"
) else (
    for /f "usebackq delims=" %%A in (`powershell -NoProfile -Command "$p=(Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Notepad++' -ErrorAction SilentlyContinue).'(default)'; if($p){$p}"`) do set "NPP_BASE=%%A"
)
if "%NPP_BASE%"=="" set "NPP_BASE=C:\Program Files\Notepad++"
set "NPP_PLUGIN_DIR=%NPP_BASE%\plugins\NppAegis"
set "DST_DLL=%NPP_PLUGIN_DIR%\NppAegis.dll"

:: Request Administrator privileges if needed (pass path via env vars to avoid cmd/PowerShell quoting bugs)
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [NppAegis] Requesting Administrator permissions to install into "%NPP_BASE%"...
    set "__AEGIS_BAT=%~f0"
    set "__AEGIS_ARG1=%~1"
    set "__AEGIS_ARG2=%~2"
    if "%~1"=="" (
        powershell -NoProfile -Command "Start-Process -FilePath $env:__AEGIS_BAT -Verb RunAs"
    ) else if "%~2"=="" (
        powershell -NoProfile -Command "Start-Process -FilePath $env:__AEGIS_BAT -ArgumentList $env:__AEGIS_ARG1 -Verb RunAs"
    ) else (
        powershell -NoProfile -Command "Start-Process -FilePath $env:__AEGIS_BAT -ArgumentList @($env:__AEGIS_ARG1, $env:__AEGIS_ARG2) -Verb RunAs"
    )
    exit /b %errorlevel%
)

if /i "%~1"=="/uninstall" (
    if exist "%DST_DLL%" (
        del /f /q "%DST_DLL%"
        if errorlevel 1 (
            echo [ERROR] Failed to remove "%DST_DLL%". Close Notepad++ and try again.
            if /i not "%~2"=="/silent" pause
            exit /b 1
        )
        rmdir "%NPP_PLUGIN_DIR%" 2>nul
        echo [OK] NppAegis removed from "%NPP_PLUGIN_DIR%".
    ) else (
        echo [INFO] NppAegis is not installed at "%DST_DLL%".
    )
    if /i not "%~2"=="/silent" pause
    exit /b 0
)

if not exist "%SRC_DLL%" (
    echo [ERROR] NppAegis.dll not found next to this script or in build\NppAegis.dll.
    echo         Build the project first or place NppAegis.dll alongside install.bat.
    if /i not "%~1"=="/silent" pause
    exit /b 1
)

tasklist /FI "IMAGENAME eq notepad++.exe" 2>nul | find /i "notepad++.exe" >nul
if %errorlevel% equ 0 (
    echo [WARNING] Notepad++ is currently running. Close Notepad++ before updating the DLL.
    if /i not "%~1"=="/silent" pause
)

if not exist "%NPP_PLUGIN_DIR%" (
    mkdir "%NPP_PLUGIN_DIR%"
    if %errorlevel% neq 0 (
        echo [ERROR] Failed to create "%NPP_PLUGIN_DIR%".
        if /i not "%~1"=="/silent" pause
        exit /b 1
    )
)

copy /y "%SRC_DLL%" "%DST_DLL%" >nul
if %errorlevel% neq 0 (
    echo [ERROR] Failed to copy DLL to "%DST_DLL%". Close Notepad++ and try again.
    if /i not "%~1"=="/silent" pause
    exit /b 1
)

echo [OK] NppAegis installed cleanly to:
echo      %DST_DLL%
echo.
echo SHA-256 verification:
certutil -hashfile "%DST_DLL%" SHA256
echo.
echo Restart Notepad++ (64-bit) to load NppAegis.
echo (Run "install.bat /uninstall" to remove the plugin.)
if /i not "%~1"=="/silent" pause
exit /b 0
