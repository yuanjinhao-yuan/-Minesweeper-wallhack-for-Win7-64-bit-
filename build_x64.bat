@echo off
REM ============================================================
REM  MineMarker x64 build script  (ASCII only, no codepage issues)
REM  Output: mine_marker_x64.exe  +  mine_marker_x64.dll
REM
REM  build_x64.bat                 -> MSVC x64  (use "x64 Native Tools")
REM  build_x64.bat mingw           -> MinGW-w64 x64
REM  build_x64.bat [mingw] nopause -> no trailing pause (CI / automation)
REM
REM  For a complete dual-bitness build (needed by -inject on a 32-bit
REM  MineSweeper.exe) prefer build_all.bat, which also builds the x86 pair.
REM  Both targets link the CRT statically: no VC++ Redistributable / UCRT
REM  dependency on a bare Win7 install.
REM ============================================================
setlocal
cd /d "%~dp0"

set "NOPAUSE="
if /i "%~1"=="nopause" set "NOPAUSE=1"
if /i "%~2"=="nopause" set "NOPAUSE=1"
if defined CI set "NOPAUSE=1"

if /i "%~1"=="mingw" goto MINGW

REM --- guard against silently producing a 32-bit EXE named "_x64" ---
if not defined VSCMD_ARG_TGT_ARCH goto ARCH_OK
if /i "%VSCMD_ARG_TGT_ARCH%"=="x64" goto ARCH_OK
goto WRONGARCH
:ARCH_OK

echo.
echo [MSVC x64] compiling ...
cl /nologo /W3 /EHsc /O2 /MT /std:c++17 /DUNICODE /D_UNICODE ^
   mine_marker_x64.cpp /Fe:mine_marker_x64.exe /link /SUBSYSTEM:WINDOWS ^
   user32.lib gdi32.lib kernel32.lib advapi32.lib
if errorlevel 1 goto FAIL
if not exist mine_marker_x64.exe goto FAIL

cl /nologo /W3 /EHsc /O2 /MT /std:c++17 /DUNICODE /D_UNICODE /LD ^
   mine_marker_dll.cpp /Fe:mine_marker_x64.dll ^
   user32.lib gdi32.lib kernel32.lib advapi32.lib
if errorlevel 1 goto FAIL
if not exist mine_marker_x64.dll goto FAIL
goto DONE

:MINGW
where x86_64-w64-mingw32-g++ >nul 2>nul
if errorlevel 1 (
  echo [X] x86_64-w64-mingw32-g++ not found in PATH
  if not defined NOPAUSE pause
  exit /b 1
)
echo.
echo [MinGW-w64 x64] compiling ...
x86_64-w64-mingw32-g++ -std=c++17 -O2 -m64 -mwindows -municode -Wall ^
   -static-libgcc -static-libstdc++ ^
   mine_marker_x64.cpp -o mine_marker_x64.exe ^
   -luser32 -lgdi32 -lkernel32 -ladvapi32
if errorlevel 1 goto FAIL
if not exist mine_marker_x64.exe goto FAIL

x86_64-w64-mingw32-g++ -std=c++17 -O2 -m64 -shared -municode -Wall ^
   -static-libgcc -static-libstdc++ ^
   mine_marker_dll.cpp -o mine_marker_x64.dll ^
   -luser32 -lgdi32 -lkernel32 -ladvapi32
if errorlevel 1 goto FAIL
if not exist mine_marker_x64.dll goto FAIL
goto DONE

:WRONGARCH
echo.
echo [X] This must run in an "x64 Native Tools Command Prompt".
echo     VSCMD_ARG_TGT_ARCH=%VSCMD_ARG_TGT_ARCH% (expected x64).
goto FAIL

:FAIL
echo.
echo [X] build failed, see compiler output above
if not defined NOPAUSE pause
exit /b 1

:DONE
echo.
echo [OK] generated:
echo      mine_marker_x64.exe   standalone GUI panel (recommended)
echo      mine_marker_x64.dll   inject mode for a 64-bit target
echo.
echo Usage: mine_marker_x64.exe [-overlay] [-inject] [-console]
echo        -console shows live probe output; otherwise see mine_marker_x64.log
echo.
echo NOTE: Win7 MineSweeper.exe is usually 32-bit (WOW64). For that target
echo       run build_all.bat so mine_marker_x86.exe / mine_marker_x86.dll exist.
echo.
if not defined NOPAUSE pause
exit /b 0
