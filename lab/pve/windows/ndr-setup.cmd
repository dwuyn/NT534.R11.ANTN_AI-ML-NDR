@echo off
rem Runs the NDR lab post-install script from whichever CD-ROM carries it.
setlocal
for %%d in (D E F G H I) do (
    if exist %%d:\ndr-setup.ps1 (
        powershell.exe -NoProfile -ExecutionPolicy Bypass -File %%d:\ndr-setup.ps1 >> C:\ndr-setup.log 2>&1
    )
)
exit /b 0
