@echo off
rem Antivirus launcher on the offline media (folder \AV). No arguments: menu. Otherwise: avscan CLI,
rem e.g. "avscan offline --list" or "avscan offline --target D:\ --quick".
setlocal
set "AV=%~dp0"
set "AV_DATA_DIR=%AV%data"
set "AV_RAM="
rem Read-only media (ISO, DVD): bases go to the RAM disk; reports there are lost on reboot.
type nul > "%AV_DATA_DIR%\.write" 2>nul
if exist "%AV_DATA_DIR%\.write" (
    del "%AV_DATA_DIR%\.write"
) else (
    xcopy "%AV%data" "%TEMP%\AVdata\" /e /i /q /y >nul
    set "AV_DATA_DIR=%TEMP%\AVdata"
    set "AV_RAM=1"
)
set "PYTHONIOENCODING=utf-8"
if "%~1"=="" (
    "%AV%python\python.exe" -s "%AV%menu.py"
) else (
    "%AV%python\python.exe" -s "%AV%app\cli.py" %*
)
exit /b %errorlevel%
