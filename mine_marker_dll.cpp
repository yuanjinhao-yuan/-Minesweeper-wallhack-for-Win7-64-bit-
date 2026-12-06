// mine_marker_dll.cpp --- build as 64-bit DLL
// Loaded by mine_marker_x64.exe -inject, or by any x64 injector.
// Once loaded: read own process minefield, draw a panel. No writes, no clicks.

#include "mm_core.h"

using namespace mm;

static DWORD WINAPI Worker(LPVOID) {
    wprintf(L"[MineMarker DLL] attached, PID=%lu\n", GetCurrentProcessId());

    HANDLE p = GetCurrentProcess();     // still uses ReadProcessMemory, so a bad pointer cannot crash us
    uintptr_t base = (uintptr_t)GetModuleHandleW(L"MineSweeper.exe");
    if (!base) base = (uintptr_t)GetModuleHandleW(nullptr);
    bool is64 = false;
    // GetModuleHandleW is authoritative here. Only fall back to the PEB path if
    // it did not yield a valid PE image - never overwrite a good base with 0.
    if (!LooksLikeModule(p, base, is64))
        FindModule(p, GetCurrentProcessId(), base, is64);
    Board b;
    if (!Probe(p, base, b, false)) {
        wprintf(L"[MineMarker DLL] probe failed, no panel. Use the external EXE mode for diagnostics.\n");
        return 1;
    }
    g_board = b;
    wprintf(L"[MineMarker DLL] %s  %dx%d  mines=%d\n", b.profile, b.w, b.h, b.mines);

    HWND target = FindMainWindow(GetCurrentProcessId());
    if (!CreateUI(target, false)) return 1;
    return (DWORD)RunUI(p, base);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        g_inst = h;
        HANDLE t = CreateThread(nullptr, 0, Worker, nullptr, 0, nullptr);
        if (t) CloseHandle(t);
    }
    return TRUE;
}
