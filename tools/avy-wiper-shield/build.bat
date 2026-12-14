@echo off
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
if errorlevel 1 (
    call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
)
cd /d "%~dp0"
cl /nologo /O2 /MT /EHsc /LD AvyWiperShield.cpp /Fe:AvyWiperShield.dll || exit /b 1
cl /nologo /O2 /MT /EHsc AvySafeLaunch.cpp /Fe:AvySafeLaunch.exe || exit /b 1
cl /nologo /O2 /MT /EHsc AvyDllHarness.cpp /Fe:AvyDllHarness.exe || exit /b 1
echo [OK] Built AvyWiperShield.dll, AvySafeLaunch.exe, and AvyDllHarness.exe
