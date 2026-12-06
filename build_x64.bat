@echo off
REM ============================================================
REM  MineMarker 64-bit build script  (ASCII only, no codepage issues)
REM  Output: mine_marker_x64.exe  +  mine_marker_x64.dll
REM  Target: Win7 x64 built-in MineSweeper.exe
REM
REM  build_x64.bat           -> MSVC x64  (run inside "x64 Native Tools")
REM  build_x64.bat mingw     -> MinGW-w64 x64
REM ============================================================
setlocal
cd /d "%~dp0"

if /i "%~1"=="mingw" goto MINGW

echo.
echo [MSVC x64] compiling ...
cl /nologo /W3 /EHsc /O2 /std:c++17 /DUNICODE /D_UNICODE ^
   mine_marker_x64.cpp /Fe:mine_marker_x64.exe ^
   user32.lib gdi32.lib kernel32.lib advapi32.lib
if errorlevel 1 goto FAIL
if not exist mine_marker_x64.exe goto FAIL

cl /nologo /W3 /EHsc /O2 /std:c++17 /DUNICODE /D_UNICODE /LD ^
   mine_marker_dll.cpp /Fe:mine_marker_x64.dll ^
   user32.lib gdi32.lib kernel32.lib advapi32.lib
if errorlevel 1 goto FAIL
if not exist mine_marker_x64.dll goto FAIL
goto DONE

:MINGW
where x86_64-w64-mingw32-g++ >nul 2>nul
if errorlevel 1 (
  echo [X] x86_64-w64-mingw32-g++ not found in PATH
  pause & exit /b 1
)
echo.
echo [MinGW-w64 x64] compiling ...
x86_64-w64-mingw32-g++ -std=c++17 -O2 -m64 -municode -Wall ^
   mine_marker_x64.cpp -o mine_marker_x64.exe ^
   -luser32 -lgdi32 -lkernel32 -ladvapi32
if errorlevel 1 goto FAIL
x86_64-w64-mingw32-g++ -std=c++17 -O2 -m64 -shared -Wall ^
   mine_marker_dll.cpp -o mine_marker_x64.dll ^
   -luser32 -lgdi32 -lkernel32 -ladvapi32
if errorlevel 1 goto FAIL
goto DONE

:FAIL
echo.
echo [X] build failed, see compiler output above
pause & exit /b 1

:DONE
echo.
echo [OK] generated:
echo      mine_marker_x64.exe   external read-only mode (recommended)
echo      mine_marker_x64.dll   inject mode (used by: exe -inject)
echo.
echo Usage:
echo      mine_marker_x64.exe               standalone minefield panel
echo      mine_marker_x64.exe -overlay      click-through overlay on game
echo      mine_marker_x64.exe -inject       inject the DLL
echo.
pause
