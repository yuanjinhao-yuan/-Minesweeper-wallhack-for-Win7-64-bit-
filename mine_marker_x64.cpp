// mine_marker_x64.cpp --- build as 64-bit EXE
// Usage:
//   mine_marker_x64.exe              external read-only mode (default, standalone panel)
//   mine_marker_x64.exe -overlay     layered overlay on the game window (click-through)
//   mine_marker_x64.exe -inject      load mine_marker_x64.dll into the game (also read-only)
//
// No SendMessage / mouse_event / SendInput anywhere. No automated clicking.

#include "mm_core.h"
#include <cwchar>

#ifdef _MSC_VER
#pragma warning(disable: 4191)   // FARPROC -> LPTHREAD_START_ROUTINE (LoadLibraryW case)
#endif

using namespace mm;

static bool InjectDll(DWORD pid) {
    wchar_t path[MAX_PATH] = {};
    GetFullPathNameW(L"mine_marker_x64.dll", MAX_PATH, path, nullptr);
    if (GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES) {
        wprintf(L"[X] mine_marker_x64.dll not found next to the EXE\n"); return false;
    }
    HANDLE p = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
                           PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                           FALSE, pid);
    if (!p) { wprintf(L"[X] OpenProcess failed %lu - run this tool as Administrator too\n", GetLastError()); return false; }

    if (TargetIsWow64(p)) {
        wprintf(L"[X] target is a 32-bit (WOW64) process. A 64-bit DLL cannot be injected.\n"
                L"    Use the default external read-only mode instead - it works on both.\n");
        CloseHandle(p); return false;
    }

    SIZE_T len = (wcslen(path) + 1) * sizeof(wchar_t);
    LPVOID remote = VirtualAllocEx(p, nullptr, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) { CloseHandle(p); return false; }
    SIZE_T wrote = 0;
    BOOL ok = WriteProcessMemory(p, remote, path, len, &wrote) && wrote == len;
    HANDLE th = nullptr;
    if (ok) {
        // LoadLibraryW is valid directly: kernel32 is mapped at the same base in every process
        LPTHREAD_START_ROUTINE fn = (LPTHREAD_START_ROUTINE)GetProcAddress(
            GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
        th = CreateRemoteThread(p, nullptr, 0, fn, remote, 0, nullptr);
    }
    if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); wprintf(L"[OK] DLL injected\n"); }
    else    { wprintf(L"[X] injection failed %lu (is the target 64-bit?)\n", GetLastError()); ok = FALSE; }
    VirtualFreeEx(p, remote, 0, MEM_RELEASE);
    CloseHandle(p);
    return ok && th != nullptr;
}

int wmain(int argc, wchar_t** argv) {
    bool overlay = false, inject = false;
    for (int i = 1; i < argc; ++i) {
        if (lstrcmpiW(argv[i], L"-overlay") == 0) overlay = true;
        if (lstrcmpiW(argv[i], L"-inject") == 0)  inject = true;
    }
    g_inst = GetModuleHandleW(nullptr);

    wprintf(L"=== MineMarker x64 | Win7 minefield viewer (read-only, no auto-click) ===\n");
    wprintf(L"NOTE: Win7 MineSweeper.exe has a completely different layout from XP winmine.exe.\n");
    wprintf(L"      Reads via module base + pointer chain, with automatic profile probing.\n");
    bool dbg = EnableDebugPriv();
    wprintf(L"SeDebugPrivilege: %s\n\n",
            dbg ? L"enabled" : L"not available (non-fatal; run elevated if reads fail)");

    DWORD pid = FindPid();
    if (!pid) {
        wprintf(L"[X] MineSweeper.exe not found. Start the game first (Win7 default:\n"
                L"    %%ProgramFiles%%\\Microsoft Games\\Minesweeper\\MineSweeper.exe).\n");
        return 1;
    }
    wprintf(L"Minesweeper PID = %lu\n", pid);
    if (inject) return InjectDll(pid) ? 0 : 1;

    HANDLE p = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!p) {
        wprintf(L"[X] OpenProcess failed %lu. If the game runs elevated, run this tool elevated too.\n",
                GetLastError());
        return 1;
    }

    uintptr_t base = 0; bool is64 = false;
    if (!FindModule(p, pid, base, is64)) {
        wprintf(L"[X] cannot read module base from the target PEB (%lu).\n"
                L"    Try running this tool elevated (Run as Administrator).\n", GetLastError());
        CloseHandle(p); return 1;
    }
    wprintf(L"Module base = 0x%llX   target PE = %s   WOW64 = %s\n\n",
            (unsigned long long)base,
            is64 ? L"x64 (recommended, this tool is x64 too)" : L"x86 (readable, but DLL injection needs an x86 DLL)",
            TargetIsWow64(p) ? L"yes" : L"no");

    Board b;
    wprintf(L"Probing memory layouts:\n");
    if (!Probe(p, base, b)) {
        wprintf(L"\n[X] No layout resolved. The stage= numbers above show where each chain broke.\n"
                L"  1) Different MineSweeper.exe build (Win7 RTM / SP1 / winaero / language pack);\n"
                L"  2) The game has not started yet - click one cell (Win7 lays mines on first click);\n"
                L"  3) stage=1 everywhere means 0xAAA38 / 0x868B4 is wrong for your build.\n"
                L"  Send the Module base line and all [skip] stage= lines back to me.\n");
        CloseHandle(p); return 1;
    }
    g_board = b;
    wprintf(L"\n[OK] profile: %s   board %dx%d   mines %d   found %d\n",
            b.profile, b.w, b.h, b.mines, CountOnes(b));
    if (CountOnes(b) == 0)
        wprintf(L"     (mine array is all 0 - click one cell in the game, this refreshes within 0.5s)\n");

    HWND target = FindMainWindow(pid);
    if (!CreateUI(target, overlay)) {
        wprintf(L"[X] CreateWindow failed %lu\n", GetLastError()); CloseHandle(p); return 1;
    }
    if (overlay)
        wprintf(L"\nOverlay active. +/- changes cell size, arrow keys nudge offset, 0 resets. Clicks pass through.\n");
    else
        wprintf(L"\nStandalone panel open. Red X = mine. Right-click the flags yourself in the game.\n");
    wprintf(L"Refreshes every 0.5s; exits when the game closes.\n\n");

    int r = RunUI(p, base);
    CloseHandle(p);
    return r;
}
