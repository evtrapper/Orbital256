@echo off
rem Orbital-256 by MORFMOD
setlocal EnableExtensions DisableDelayedExpansion
pushd "%~dp0" || exit /b 1
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto :missing
for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "ORBITAL_VS=%%i"
if not defined ORBITAL_VS goto :missing
call "%ORBITAL_VS%\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 goto :failed
if exist build (
  echo The build folder already exists. Rename it before building again.
  goto :failed
)
mkdir build || goto :failed
cl /nologo /std:c++23preview /EHsc /O2 /openmp /guard:cf /utf-8 /Fobuild\orb256sum.obj /Fe:build\orb256sum.exe src\orb256sum.cpp bcrypt.lib
if errorlevel 1 goto :failed
cl /nologo /std:c++23preview /EHsc /O2 /openmp /guard:cf /utf-8 /Fobuild\verify.obj /Fe:build\verify.exe src\verify.cpp bcrypt.lib
if errorlevel 1 goto :failed
build\orb256sum.exe --selftest
if errorlevel 1 goto :failed
build\verify.exe
if errorlevel 1 goto :failed
echo Built and tested build\orb256sum.exe
popd
exit /b 0
:missing
echo Install the current Visual Studio 2022 Build Tools with Desktop development with C++ and the Windows SDK.
:failed
popd
exit /b 1
