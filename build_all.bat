@echo off
REM ============================================================
REM  MineMarker one-shot build: x64 EXE+DLL and x86 EXE+DLL.
REM
REM  build_all.bat                 -> MSVC (auto-locates vcvarsall via vswhere)
REM  build_all.bat mingw           -> MinGW-w64 (needs x86_64 AND i686 g++)
REM  build_all.bat [mingw] nopause -> no trailing pause (CI / automation)
REM
REM  Produces:
REM    mine_marker_x64.exe  mine_marker_x64.dll
REM    mine_marker_x86.exe  mine_marker_x86.dll
REM
REM  Why two bitnesses: Win7 MineSweeper.exe is normally a 32-bit (WOW64)
REM  process. The x64 EXE detects that and launches mine_marker_x86.exe
REM  -inject, which loads mine_marker_x86.dll with a same-bitness thread.
REM  Both CRTs are linked statically, so a bare Win7 install needs no
REM  VC++ Redistributable / UCRT.
REM ============================================================
setlocal
cd /d "%~dp0"

set "NOPAUSE="
if /i "%~1"=="nopause" set "NOPAUSE=1"
if /i "%~2"=="nopause" set "NOPAUSE=1"
if defined CI set "NOPAUSE=1"

if /i "%~1"=="mingw" goto MINGW
if /i "%~2"=="mingw" goto MINGW

REM ------------------------------------------------------------ MSVC path
set "VCVARS="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" (
  for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -property installationPath`) do set "VSDIR=%%i"
)
if defined VSDIR set "VCVARS=%VSDIR%\VC\Auxiliary\Build\vcvarsall.bat"
if not defined VCVARS if defined VSINSTALLDIR set "VCVARS=%VSINSTALLDIR%VC\Auxiliary\Build\vcvarsall.bat"
if not defined VCVARS goto NOVCVARS
if not exist "%VCVARS%" goto NOVCVARS

echo.
echo [1/2] building the x64 pair ...
call :MSVC_PAIR x64 build_x64.bat || goto FAIL

echo.
echo [2/2] building the x86 pair ...
call :MSVC_PAIR x86 build_x86.bat || goto FAIL
goto CHECK

:NOVCVARS
echo.
echo [X] vcvarsall.bat not found. Either:
echo      1) run build_x64.bat in an "x64 Native Tools" prompt, then
echo         build_x86.bat in an "x86 Native Tools" prompt; or
echo      2) install MinGW-w64 and run: build_all.bat mingw
goto FAIL

REM ------------------------------------------------------------ MSVC helper
REM  %~1 = x64 / x86, %~2 = build script name.
REM  No nested "cmd /c" here: quoting a path such as
REM  "C:\Program Files (x86)\...\vcvarsall.bat" inside cmd /c makes cmd strip
REM  the outer quotes and try to run ""C:\Program as a command. Instead each
REM  pair runs in its own SETLOCAL, so the second vcvarsall call starts from a
REM  clean environment (no x64 toolchain left in PATH for the x86 build).
:MSVC_PAIR
setlocal
call "%VCVARS%" %~1
where cl >nul 2>nul
if errorlevel 1 (
  echo [X] cl.exe not available after "vcvarsall %~1"
  echo     Install the "Desktop development with C++" %~1 toolset in VS Installer
  endlocal
  exit /b 1
)
call "%~dp0%~2" nopause
if errorlevel 1 (
  endlocal
  exit /b 1
)
endlocal
exit /b 0

REM ------------------------------------------------------------ MinGW path
:MINGW
where x86_64-w64-mingw32-g++ >nul 2>nul
if errorlevel 1 goto NOMINGW64
where i686-w64-mingw32-g++ >nul 2>nul
if errorlevel 1 goto NOMINGW32

echo.
echo [MinGW-w64] compiling the x64 pair ...
x86_64-w64-mingw32-g++ -std=c++17 -O2 -m64 -mwindows -municode -Wall ^
   -static-libgcc -static-libstdc++ ^
   mine_marker_x64.cpp -o mine_marker_x64.exe ^
   -luser32 -lgdi32 -lkernel32 -ladvapi32
if errorlevel 1 goto FAIL
x86_64-w64-mingw32-g++ -std=c++17 -O2 -m64 -shared -municode -Wall ^
   -static-libgcc -static-libstdc++ ^
   mine_marker_dll.cpp -o mine_marker_x64.dll ^
   -luser32 -lgdi32 -lkernel32 -ladvapi32
if errorlevel 1 goto FAIL

echo.
echo [MinGW-w64] compiling the x86 pair ...
i686-w64-mingw32-g++ -std=c++17 -O2 -m32 -mwindows -municode -Wall ^
   -static-libgcc -static-libstdc++ ^
   mine_marker_x64.cpp -o mine_marker_x86.exe ^
   -luser32 -lgdi32 -lkernel32 -ladvapi32
if errorlevel 1 goto FAIL
i686-w64-mingw32-g++ -std=c++17 -O2 -m32 -shared -municode -Wall ^
   -static-libgcc -static-libstdc++ ^
   mine_marker_dll.cpp -o mine_marker_x86.dll ^
   -luser32 -lgdi32 -lkernel32 -ladvapi32
if errorlevel 1 goto FAIL
goto CHECK

:NOMINGW64
echo [X] x86_64-w64-mingw32-g++ not found in PATH
goto FAIL
:NOMINGW32
echo [X] i686-w64-mingw32-g++ not found in PATH
echo     Install the i686 MinGW-w64 toolchain too (both bitnesses are required)
goto FAIL

:CHECK
if not exist mine_marker_x64.exe goto FAIL
if not exist mine_marker_x64.dll goto FAIL
if not exist mine_marker_x86.exe goto FAIL
if not exist mine_marker_x86.dll goto FAIL

echo.
echo [OK] generated all four files:
echo      mine_marker_x64.exe   external read-only / overlay / x64 inject
echo      mine_marker_x64.dll   for 64-bit targets
echo      mine_marker_x86.exe   x86 injector (auto-launched by the x64 EXE)
echo      mine_marker_x86.dll   for 32-bit (WOW64) targets
echo.
echo Usage:
echo      mine_marker_x64.exe               opens a standalone GUI panel
echo      mine_marker_x64.exe -overlay      same panel, always-on-top
echo      mine_marker_x64.exe -inject       inject the matching-bitness DLL
echo      mine_marker_x64.exe -console      attach a console for diagnostics
echo.
echo Hotkeys (Ctrl+Alt +):
echo      + / -  cell size    arrows  move   V  layout   0  reset   Q  quit
echo.
echo EXE diagnostics: mine_marker_x64.log / mine_marker_x86.log next to the EXE.
echo Injected DLL:    mine_marker_dll_x64.log / mine_marker_dll_x86.log next to the DLL.
echo.
if not defined NOPAUSE pause
exit /b 0

:FAIL
echo.
echo [X] build failed, see compiler output above
if not defined NOPAUSE pause
exit /b 1
