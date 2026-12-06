// mine_marker_dll.cpp --- built TWICE: mine_marker_x64.dll / mine_marker_x86.dll
// Loaded by "mine_marker_*.exe -inject" (or by any injector that calls the
// exported MineMarkerStart). Once started: read this process's minefield and
// draw a panel. No writes to the game, no clicks.
//
// IMPORTANT: DllMain does NOT create a thread. Starting UI work from
// DLL_PROCESS_ATTACH runs under the loader lock and can deadlock on CRT/user32
// initialization. The injector starts MineMarkerStart in a second remote
// thread, after LoadLibraryW has returned and the lock is released.
//
// The export name may be decorated on x86 (_MineMarkerStart@4 with MSVC,
// MineMarkerStart@4 with MinGW). The injector parses the PE export table and
// accepts all three spellings, so GetProcAddress("MineMarkerStart") is not
// required. On x64 there is no stdcall decoration.

#include "mm_core.h"

using namespace mm;

static DWORD WINAPI Worker(LPVOID) {
    MM_PRINT(L"[MineMarker DLL] worker started, PID=%lu", GetCurrentProcessId());

    HANDLE p = GetCurrentProcess();   // still RPM, so a bad pointer cannot crash us
    uintptr_t base = (uintptr_t)GetModuleHandleW(L"MineSweeper.exe");
    if (!base) base = (uintptr_t)GetModuleHandleW(L"winmine.exe");
    if (!base) base = (uintptr_t)GetModuleHandleW(nullptr);

    bool is64 = false;
    // GetModuleHandleW is authoritative here; FindModule only runs if the
    // handle did not point at a valid PE image, and never clobbers a good base.
    if (!LooksLikeModule(p, base, is64)) {
        if (!FindModule(p, GetCurrentProcessId(), base, is64)) {
            MM_PRINT(L"[X] cannot resolve the game module base");
            return 1;
        }
    }
#ifdef _WIN64
    if (!is64) {
        MM_PRINT(L"[X] 64-bit DLL loaded into a 32-bit process - wrong DLL");
        return 1;
    }
#else
    if (is64) {
        MM_PRINT(L"[X] 32-bit DLL loaded into a 64-bit process - wrong DLL");
        return 1;
    }
#endif

    wchar_t exeName[32768] = {};
    GetModuleFileNameW(nullptr, exeName, 32768);
    const wchar_t* name = wcsrchr(exeName, L'\\');
    name = name ? name + 1 : exeName;
    bool isClassic = (lstrcmpiW(name, L"winmine.exe") == 0);

    ScanCtx ctx;
    ctx.p = p;
    ctx.base = base;
    ctx.is64 = is64;
    ctx.allowClassic = isClassic;
    ctx.pid = GetCurrentProcessId();
    ctx.injected = true;

    Board b;
    MM_PRINT(L"[MineMarker DLL] probing layout variants:");
    ProbeResult r = Probe(ctx, b, true);
    if (r == ProbeResult::Fail) {
        MM_PRINT(L"[X] probe failed, no panel. Use the external EXE mode for diagnostics");
        MM_PRINT(L"    (see the log file next to this DLL)");
        return 1;
    }
    g_board = b;
    MM_PRINT(L"[MineMarker DLL] %ls  %dx%d  mines=%d  state=%ls",
             b.profile, b.w, b.h, b.mines,
             r == ProbeResult::Confirmed ? L"confirmed" : L"pending");

    HWND target = FindMainWindow(GetCurrentProcessId());
    if (!CreateUI(target, false)) {
        MM_PRINT(L"[X] CreateWindow failed %lu", GetLastError());
        return 1;
    }
    return (DWORD)RunUI(ctx);
}

// Exported with extern "C" so the name is stable on both MSVC and MinGW-w64.
extern "C" __declspec(dllexport) DWORD WINAPI MineMarkerStart(LPVOID) {
    InitModule(g_inst, true);         // console -> OutputDebugStringW + log file
    MM_PRINT(L"[MineMarker DLL] MineMarkerStart entered");

    DWORD ret = Worker(nullptr);

    // Window was destroyed by RunUI; now the class is safe to unregister.
    UnregisterClassW(g_className, g_inst);
    MM_PRINT(L"[MineMarker DLL] exiting with code %lu", ret);

    // Unload ourselves and exit the thread in one atomic kernel call. Nothing
    // from this image runs afterwards, so no code is left in freed memory.
    FreeLibraryAndExitThread(g_inst, ret);
    return ret;                       // unreachable
}

extern "C" BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        g_inst = h;
    }
    return TRUE;
}
