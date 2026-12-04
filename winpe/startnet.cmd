@echo off
rem WinPE startup (X:\Windows\System32\startnet.cmd): init, find the antivirus folder \AV, open its menu.
wpeinit
rem The USB stick letter differs between computers: look at every drive.
for %%d in (C D E F G H I J K L M N O P Q R S T U V W Y Z) do if exist "%%d:\AV\python\python.exe" set "AVROOT=%%d:\AV"
if not defined AVROOT (
    echo Folder \AV with the antivirus was not found on any drive.
    goto :eof
)
set "PATH=%PATH%;%AVROOT%"
call "%AVROOT%\avscan.cmd"
