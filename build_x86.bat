@echo off
REM ============================================================
REM  MineMarker x86 build script  (ASCII only, no codepage issues)
REM  Output: mine_marker_x86.exe  +  mine_marker_x86.dll
REM
REM  build_x86.bat                 -> MSVC x86  (use "x86 Native Tools")
REM  build_x86.bat mingw           -> MinGW-w64 i686
REM  build_x86.bat [mingw] nopause -> no trailing pause (CI / automation)
REM
REM  This pair is REQUIRED for "-inject" when MineSweeper.exe is a 32-bit
REM  (WOW64) process: a 64-bit DLL can never be loaded into it. Same-bitness
REM  injection avoids all 64->32 remote-thread thunk problems.
REM ============================================================
setlocal
cd /d "%~dp0"

set "NOPAUSE="
if /i "%~1"=="nopause" set "NOPAUSE=1"
if /i "%~2"=="nopause" set "NOPAUSE=1"
if defined CI set "NOPAUSE=1"

if /i "%~1"=="mingw" goto MINGW

REM --- guard against silently producing a 64-bit EXE named "_x86" ---
if not defined VSCMD_ARG_TGT_ARCH goto ARCH_OK
if /i "%VSCMD_ARG_TGT_ARCH%"=="x86" goto ARCH_OK
goto WRONGARCH
:ARCH_OK

echo.
echo [MSVC x86] compiling ...
cl /nologo /W3 /EHsc /O2 /MT /std:c++17 /DUNICODE /D_UNICODE ^
   mine_marker_x64.cpp /Fe:mine_marker_x86.exe /link /SUBSYSTEM:WINDOWS ^
   user32.lib gdi32.lib kernel32.lib advapi32.lib
if errorlevel 1 goto FAIL
if not exist mine_marker_x86.exe goto FAIL

cl /nologo /W3 /EHsc /O2 /MT /std:c++17 /DUNICODE /D_UNICODE /LD ^
   mine_marker_dll.cpp /Fe:mine_marker_x86.dll ^
   user32.lib gdi32.lib kernel32.lib advapi32.lib
if errorlevel 1 goto FAIL
if not exist mine_marker_x86.dll goto FAIL
goto DONE

:MINGW
where i686-w64-mingw32-g++ >nul 2>nul
if errorlevel 1 (
  echo [X] i686-w64-mingw32-g++ not found in PATH
  if not defined NOPAUSE pause
  exit /b 1
)
echo.
echo [MinGW-w64 i686] compiling ...
i686-w64-mingw32-g++ -std=c++17 -O2 -m32 -mwindows -municode -Wall ^
   -static-libgcc -static-libstdc++ ^
   mine_marker_x64.cpp -o mine_marker_x86.exe ^
   -luser32 -lgdi32 -lkernel32 -ladvapi32
if errorlevel 1 goto FAIL
if not exist mine_marker_x86.exe goto FAIL

i686-w64-mingw32-g++ -std=c++17 -O2 -m32 -shared -municode -Wall ^
   -static-libgcc -static-libstdc++ ^
   mine_marker_dll.cpp -o mine_marker_x86.dll ^
   -luser32 -lgdi32 -lkernel32 -ladvapi32
if errorlevel 1 goto FAIL
if not exist mine_marker_x86.dll goto FAIL
goto DONE

:WRONGARCH
echo.
echo [X] This must run in an "x86 Native Tools Command Prompt".
echo     VSCMD_ARG_TGT_ARCH=%VSCMD_ARG_TGT_ARCH% (expected x86).
goto FAIL

:FAIL
echo.
echo [X] build failed, see compiler output above
if not defined NOPAUSE pause
exit /b 1

:DONE
echo.
echo [OK] generated:
echo      mine_marker_x86.exe   x86 injector / external read-only mode
echo      mine_marker_x86.dll   inject mode for a 32-bit (WOW64) target
echo.
if not defined NOPAUSE pause
exit /b 0
