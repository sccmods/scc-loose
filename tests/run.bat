@echo off
rem Builds and runs the ConvictionLoose out-of-game test. Optional argument: a decoded linear archive
rem (PC_CODE_ header, e.g. an unpacked Conviction.umd), read only. Output: out\obj\Loose-tests.
setlocal
for %%I in ("%~dp0..\..\..") do set "ROOT=%%~fI"
call "%ROOT%\common\msvc.bat"
if errorlevel 1 exit /b 1
set "OBJ=%ROOT%\out\obj\Loose-tests"
if not exist "%OBJ%" mkdir "%OBJ%"
cl /nologo /std:c++17 /O1 /GS- /MT /W4 /EHs-c- /GR- /D_CRT_SECURE_NO_WARNINGS ^
   /I"%ROOT%\common" "%~dp0loose_test.cpp" /Fo"%OBJ%\\" /Fe"%OBJ%\loose_test.exe" ^
   /link /MACHINE:X86 /INCREMENTAL:NO kernel32.lib
if errorlevel 1 exit /b 1
pushd "%OBJ%"
"%OBJ%\loose_test.exe" %1
set "RC=%ERRORLEVEL%"
popd
exit /b %RC%
