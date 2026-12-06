@echo off
setlocal
rem 优先启动图形界面版；命令行请直接运行同目录的 ipcli.exe（控制台版）。
if exist "%~dp0IP检测.exe" (
    start "" "%~dp0IP检测.exe"
    exit /b 0
)
for %%f in ("%~dp0IP*.exe") do (
    start "" "%%f"
    exit /b 0
)
where pythonw >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw "%~dp0ip_monitor.py"
    exit /b 0
)
if exist "C:\Python314\pythonw.exe" (
    start "" "C:\Python314\pythonw.exe" "%~dp0ip_monitor.py"
    exit /b 0
)
echo Python was not found. Please install Python or place IP检测.exe in this folder.
pause
