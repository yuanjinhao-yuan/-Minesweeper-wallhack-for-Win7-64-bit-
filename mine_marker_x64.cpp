// mine_marker_x64.cpp --- built TWICE: as mine_marker_x64.exe (x64 toolchain)
//                                      and as mine_marker_x86.exe (x86 toolchain)
// Usage:
//   mine_marker_x64.exe              proactively opens a standalone GUI panel
//   mine_marker_x64.exe -overlay     same panel, kept always-on-top
//   mine_marker_x64.exe -inject      load the matching-bitness DLL into the game
//   mine_marker_x64.exe -console     attach a console for live probe diagnostics
//
// WINDOWS subsystem: no console window by default. All messages (including the
// [OK]/[skip] stage= lines) go to mine_marker_x64.log / mine_marker_x86.log
// next to the EXE. The board is drawn ONLY in our own window, never over the
// game window, so there is no alignment to get wrong.
//
// No SendMessage / mouse_event / SendInput anywhere. No automated clicking.
// ASCII-only source so MSVC and MinGW-w64 agree on the codepage.
//
// Injection fixes:
//  * Win7 MineSweeper.exe is normally a 32-bit (WOW64) process even on x64
//    Windows. A 64-bit DLL can never be loaded into it. The x64 build now
//    launches mine_marker_x86.exe -inject, which injects mine_marker_x86.dll
//    with a same-bitness remote thread (reliable, no 64->32 thunk guessing).
//  * Remote kernel32 base is picked by PE machine type, so a 32-bit/64-bit
//    module with the same name can no longer produce a bogus LoadLibraryW.
//  * The DLL's export RVA is read straight from the PE file (no LoadLibraryExW
//    in the injector, and it tolerates x86 stdcall decoration such as
//    _MineMarkerStart@4 / MineMarkerStart@4).

#include "mm_core.h"
#include <cwchar>
#include <cstring>
#include <string>
#include <vector>

#ifdef _MSC_VER
#pragma warning(disable: 4191)   // FARPROC -> LPTHREAD_START_ROUTINE
#endif

using namespace mm;

// ---------------------------------------------------------------- PE file reader
// Pure file parsing: no LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES), no DllMain,
// and it works even when the DLL's bitness differs from the injector's.
struct PeFile {
    std::vector<uint8_t> data;
    uint32_t  ntOff = 0;          // e_lfanew
    uint16_t  numSec = 0;
    uint16_t  optSize = 0;
    uint32_t  sizeOfHeaders = 0;
    uint16_t  machine = 0;
    uint16_t  optMagic = 0;
};

template<class T>
static bool CopyAt(const std::vector<uint8_t>& d, size_t off, T& out) {
    if (off + sizeof(T) > d.size()) return false;
    memcpy(&out, d.data() + off, sizeof(T));
    return true;
}

static bool LoadPeFile(const std::wstring& path, PeFile& pf) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz = {};
    if (!GetFileSizeEx(f, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 64 * 1024 * 1024) {
        CloseHandle(f);
        return false;
    }
    pf.data.resize((size_t)sz.QuadPart);
    DWORD rd = 0;
    BOOL ok = ReadFile(f, pf.data.data(), (DWORD)pf.data.size(), &rd, nullptr);
    CloseHandle(f);
    if (!ok || rd != pf.data.size()) return false;

    IMAGE_DOS_HEADER dos = {};
    if (!CopyAt(pf.data, 0, dos)) return false;
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) return false;
    pf.ntOff = (uint32_t)dos.e_lfanew;
    if (pf.ntOff + 4 + 20 + 2 > pf.data.size()) return false;

    uint32_t sig = 0;
    if (!CopyAt(pf.data, pf.ntOff, sig) || sig != IMAGE_NT_SIGNATURE) return false;

    IMAGE_FILE_HEADER fh = {};
    if (!CopyAt(pf.data, pf.ntOff + 4, fh)) return false;
    pf.machine = fh.Machine;
    pf.numSec = fh.NumberOfSections;
    pf.optSize = fh.SizeOfOptionalHeader;
    if (pf.ntOff + 4 + 20 + pf.optSize + 64 > pf.data.size()) return false;

    uint16_t magic = 0;
    if (!CopyAt(pf.data, pf.ntOff + 4 + 20, magic)) return false;
    if (magic != 0x10b && magic != 0x20b) return false;   // PE32 / PE32+
    pf.optMagic = magic;
    uint32_t soh = 0;
    if (!CopyAt(pf.data, pf.ntOff + 4 + 20 + 60, soh)) return false;
    pf.sizeOfHeaders = soh;
    return true;
}

static uint32_t RvaToFileOffset(const PeFile& pf, uint32_t rva) {
    if (!rva) return 0;
    if (rva < pf.sizeOfHeaders && rva < pf.data.size()) return rva;
    const uint32_t secOff = pf.ntOff + 4 + 20 + pf.optSize;
    for (uint16_t i = 0; i < pf.numSec; ++i) {
        const size_t o = (size_t)secOff + (size_t)i * sizeof(IMAGE_SECTION_HEADER);
        if (o + sizeof(IMAGE_SECTION_HEADER) > pf.data.size()) break;
        IMAGE_SECTION_HEADER sh = {};
        memcpy(&sh, pf.data.data() + o, sizeof(sh));
        const uint32_t va = sh.VirtualAddress;
        const uint32_t span = sh.Misc.VirtualSize ? sh.Misc.VirtualSize : sh.SizeOfRawData;
        if (rva >= va && rva < va + span) {
            const uint32_t off = sh.PointerToRawData + (rva - va);
            return off < pf.data.size() ? off : 0;
        }
    }
    return 0;
}

// RVA of a named export. names[] covers the undecorated x64 name and the two
// common x86 __stdcall decorations.
static bool ExportRvaFromFile(const PeFile& pf, const char* const* names, int nNames,
                              uint32_t& outRva) {
    const uint32_t ddFileOff = pf.ntOff + 4 + 20 +
        (pf.optMagic == 0x20b ? 112u : 96u);   // DataDirectory[0] = Export
    if (ddFileOff + 8 > pf.data.size()) return false;
    uint32_t expRva = 0, expSize = 0;
    if (!CopyAt(pf.data, ddFileOff, expRva) ||
        !CopyAt(pf.data, ddFileOff + 4, expSize)) return false;
    if (!expRva || expSize < sizeof(IMAGE_EXPORT_DIRECTORY)) return false;

    const uint32_t edOff = RvaToFileOffset(pf, expRva);
    if (!edOff || edOff + sizeof(IMAGE_EXPORT_DIRECTORY) > pf.data.size()) return false;
    IMAGE_EXPORT_DIRECTORY ed = {};
    if (!CopyAt(pf.data, edOff, ed)) return false;

    const uint32_t namesOff = RvaToFileOffset(pf, ed.AddressOfNames);
    const uint32_t ordsOff  = RvaToFileOffset(pf, ed.AddressOfNameOrdinals);
    const uint32_t funcsOff = RvaToFileOffset(pf, ed.AddressOfFunctions);
    if (!namesOff || !ordsOff || !funcsOff) return false;

    for (uint32_t i = 0; i < ed.NumberOfNames; ++i) {
        if ((size_t)namesOff + ((size_t)i + 1) * 4 > pf.data.size()) break;
        uint32_t nameRva = 0;
        memcpy(&nameRva, pf.data.data() + namesOff + (size_t)i * 4, 4);
        const uint32_t no = RvaToFileOffset(pf, nameRva);
        if (!no || no >= pf.data.size()) continue;
        const char* s = (const char*)pf.data.data() + no;
        for (int k = 0; k < nNames; ++k) {
            const size_t len = strlen(names[k]);
            if (no + len + 1 > pf.data.size()) continue;
            if (memcmp(s, names[k], len) != 0 || s[len] != 0) continue;
            if ((size_t)ordsOff + ((size_t)i + 1) * 2 > pf.data.size()) return false;
            uint16_t ord = 0;
            memcpy(&ord, pf.data.data() + ordsOff + (size_t)i * 2, 2);
            const size_t fo = (size_t)funcsOff + (size_t)ord * 4;
            if (fo + 4 > pf.data.size()) return false;
            uint32_t funcRva = 0;
            memcpy(&funcRva, pf.data.data() + fo, 4);
            if (!funcRva) return false;
            outRva = funcRva;
            return true;
        }
    }
    return false;
}

static std::wstring ModuleDir(HINSTANCE inst) {
    wchar_t exe[32768] = {};
    DWORD n = GetModuleFileNameW(inst, exe, 32768);
    if (!n || n >= 32768) return L"";
    wchar_t* slash = wcsrchr(exe, L'\\');
    if (!slash) return L"";
    return std::wstring(exe, (size_t)(slash + 1 - exe));
}

// Resolve a remote API by "module base in target + local RVA". Local and target
// are guaranteed to be the same bitness here, so kernel32's RVAs agree.
// The remote base is filtered by PE machine type (see FindRemoteModuleBase).
static uintptr_t ResolveRemoteProc(HANDLE p, DWORD pid, const wchar_t* module,
                                   const char* fnName, bool targetIs64) {
    HMODULE local = GetModuleHandleW(module);
    if (!local) return 0;
    FARPROC fp = GetProcAddress(local, fnName);
    if (!fp) return 0;
    uintptr_t rva = (uintptr_t)fp - (uintptr_t)local;
    uintptr_t remoteBase = FindRemoteModuleBase(p, pid, module, targetIs64);
    if (!remoteBase) return 0;
    return remoteBase + rva;
}

static bool InjectDll(DWORD pid, HANDLE p, bool targetIs64) {
#ifdef _WIN64
    const bool injectorIs64 = true;
#else
    const bool injectorIs64 = false;
#endif
    if (injectorIs64 != targetIs64) {
        MM_PRINT(L"[X] injector bitness (%ls) != target bitness (%ls)",
                 injectorIs64 ? L"x64" : L"x86", targetIs64 ? L"x64" : L"x86");
        return false;
    }

    // 1. Resolve the DLL next to THIS executable, not from the current directory.
    const wchar_t* dllName = targetIs64 ? L"mine_marker_x64.dll" : L"mine_marker_x86.dll";
    std::wstring dir = ModuleDir(g_inst);
    if (dir.empty()) {
        MM_PRINT(L"[X] cannot resolve the EXE path");
        return false;
    }
    std::wstring dllPath = dir + dllName;
    if (GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        MM_PRINT(L"[X] %ls not found next to the EXE", dllPath.c_str());
        MM_PRINT(L"    Run build_all.bat so both bitnesses are built");
        return false;
    }

    PeFile pf;
    if (!LoadPeFile(dllPath, pf)) {
        MM_PRINT(L"[X] %ls is not a readable PE file", dllPath.c_str());
        return false;
    }
    const uint16_t expected = targetIs64 ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386;
    if (pf.machine != expected) {
        MM_PRINT(L"[X] %ls is a %ls PE, but the target is %ls; rebuild with the right toolchain",
                 dllPath.c_str(),
                 pf.machine == IMAGE_FILE_MACHINE_AMD64 ? L"64-bit" : L"32-bit",
                 targetIs64 ? L"64-bit" : L"32-bit");
        return false;
    }

    static const char* const kStartNames[] = {
        "MineMarkerStart", "_MineMarkerStart@4", "MineMarkerStart@4"
    };
    uint32_t startRva = 0;
    if (!ExportRvaFromFile(pf, kStartNames, 3, startRva)) {
        MM_PRINT(L"[X] %ls does not export MineMarkerStart (old build?)", dllPath.c_str());
        return false;
    }

    // 2. Remote LoadLibraryW(path).
    SIZE_T len = (dllPath.size() + 1) * sizeof(wchar_t);
    LPVOID remote = VirtualAllocEx(p, nullptr, len,
                                   MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        MM_PRINT(L"[X] VirtualAllocEx failed %lu", GetLastError());
        return false;
    }
    SIZE_T wrote = 0;
    if (!WriteProcessMemory(p, remote, dllPath.c_str(), len, &wrote) || wrote != len) {
        MM_PRINT(L"[X] WriteProcessMemory failed %lu", GetLastError());
        VirtualFreeEx(p, remote, 0, MEM_RELEASE);
        return false;
    }

    uintptr_t fnLoad = ResolveRemoteProc(p, pid, L"kernel32.dll", "LoadLibraryW", targetIs64);
    if (!fnLoad) {
        MM_PRINT(L"  warn: cannot resolve the remote kernel32 base; using the local address");
        fnLoad = (uintptr_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    }
    if (!fnLoad) {
        MM_PRINT(L"[X] LoadLibraryW address unavailable");
        VirtualFreeEx(p, remote, 0, MEM_RELEASE);
        return false;
    }

    HANDLE th = CreateRemoteThread(p, nullptr, 0,
                                   (LPTHREAD_START_ROUTINE)fnLoad, remote, 0, nullptr);
    if (!th) {
        MM_PRINT(L"[X] CreateRemoteThread failed %lu", GetLastError());
        MM_PRINT(L"    If the game runs elevated, run this tool elevated too");
        VirtualFreeEx(p, remote, 0, MEM_RELEASE);
        return false;
    }

    DWORD code = 0;
    DWORD wait = WaitForSingleObject(th, 5000);
    bool loaded = (wait == WAIT_OBJECT_0) &&
                  GetExitCodeThread(th, &code) && code != 0;
    CloseHandle(th);
    // Only free the remote buffer once the thread has definitely finished.
    // On timeout we deliberately leak one page instead of handing the target a
    // dangling pointer to the DLL path.
    if (wait == WAIT_OBJECT_0)
        VirtualFreeEx(p, remote, 0, MEM_RELEASE);
    else
        MM_PRINT(L"  warn: LoadLibraryW still running; remote buffer kept to avoid a dangling pointer");

    if (!loaded) {
        MM_PRINT(L"[X] LoadLibraryW failed in the target (exit=0 / timed out), code=%lu", code);
        return false;
    }

    // 3. Wait for the freshly loaded module to show up, then start the worker
    //    in a *second* thread, well after the loader lock has been released.
    //    DllMain itself never creates a thread.
    uintptr_t remoteMod = 0;
    for (int i = 0; i < 20 && !remoteMod; ++i) {
        remoteMod = FindRemoteModuleBase(p, pid, dllName, targetIs64);
        if (!remoteMod) Sleep(50);
    }
    if (!remoteMod) {
        MM_PRINT(L"[X] injected module not visible in the target's module list");
        return false;
    }

    HANDLE th2 = CreateRemoteThread(p, nullptr, 0,
                                    (LPTHREAD_START_ROUTINE)(remoteMod + startRva),
                                    nullptr, 0, nullptr);
    if (!th2) {
        MM_PRINT(L"[X] cannot start the viewer thread %lu", GetLastError());
        return false;
    }
    CloseHandle(th2);   // MineMarkerStart owns its own loop; do not wait on it
    MM_PRINT(L"[OK] %ls injected and viewer thread started", dllName);
    return true;
}

#ifdef _WIN64
// A 64-bit process cannot reliably start a 32-bit thread in a WOW64 target.
// Hand the job to the same-bitness helper instead.
static bool LaunchX86Injector() {
    std::wstring dir = ModuleDir(g_inst);
    if (dir.empty()) return false;
    std::wstring exe = dir + L"mine_marker_x86.exe";
    if (GetFileAttributesW(exe.c_str()) == INVALID_FILE_ATTRIBUTES) {
        MM_PRINT(L"[!] %ls not found - run build_all.bat (or build_x86.bat)", exe.c_str());
        return false;
    }
    std::wstring cmd = L"\"" + exe + L"\" -inject";
    std::vector<wchar_t> buf(cmd.begin(), cmd.end());
    buf.push_back(0);
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(exe.c_str(), buf.data(), nullptr, nullptr, FALSE, 0,
                        nullptr, nullptr, &si, &pi)) {
        MM_PRINT(L"[X] cannot launch the 32-bit injector (%lu)", GetLastError());
        return false;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code == 0;
}
#endif

// ---------------------------------------------------------------- GUI entry
// WINDOWS-subsystem app: the program proactively opens its OWN window and does
// not create a console. -console is available when live diagnostics are needed.
// Every message is also written to a UTF-16 log next to the EXE.
static std::vector<std::wstring> ParseCommandLine() {
    std::vector<std::wstring> args;
    LPCWSTR s = GetCommandLineW();
    std::wstring cur;
    bool quoted = false, started = false;
    for (; s && *s; ++s) {
        const wchar_t ch = *s;
        if (ch == L'"') { quoted = !quoted; started = true; continue; }
        if (!quoted && (ch == L' ' || ch == L'\t')) {
            if (started) { args.push_back(cur); cur.clear(); started = false; }
            continue;
        }
        cur += ch;
        started = true;
    }
    if (started) args.push_back(cur);
    return args;
}

// extern "C": MinGW's -municode startup code looks up the literal symbol
// "wWinMain"; without C linkage g++ would mangle it and the link would fail.
// MSVC special-cases the name, but C linkage is valid there too.
extern "C" int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int) {
    const std::vector<std::wstring> argv = ParseCommandLine();
    bool overlay = false, inject = false, console = false;
    for (size_t i = 1; i < argv.size(); ++i) {
        if (lstrcmpiW(argv[i].c_str(), L"-overlay") == 0) overlay = true;
        if (lstrcmpiW(argv[i].c_str(), L"-inject")  == 0) inject = true;
        if (lstrcmpiW(argv[i].c_str(), L"-console") == 0) console = true;
    }

    if (console) {
        AllocConsole();
#if defined(_MSC_VER)
        FILE* fp = nullptr;
        _wfreopen_s(&fp, L"CONOUT$", L"w", stdout);
#else
        freopen("CONOUT$", "w", stdout);
#endif
    }
    InitModule(hInst, false, console);

    // A GUI app has no console to report failures on. Pop a message box too,
    // except for the headless -inject helper (the x64 EXE waits on it).
    auto fail = [&](const wchar_t* s) {
        MM_PRINT(L"[X] %ls", s);
        if (!inject) MessageBoxW(nullptr, s, L"MineMarker", MB_OK | MB_ICONERROR);
    };

#ifdef _WIN64
    const wchar_t* kTag = L"x64";
#else
    const wchar_t* kTag = L"x86";
#endif
    MM_PRINT(L"=== MineMarker %ls | Win7 minefield viewer (read-only, no auto-click) ===",
             kTag);
    MM_PRINT(L"Standalone GUI panel opens on its own; no console is attached.");
    MM_PRINT(L"Diagnostics: the .log file next to the EXE (or run with -console).");
    MM_PRINT(L"NOTE: Win7 MineSweeper.exe has a different layout from XP winmine.exe");
    MM_PRINT(L"      Reads via module base + pointer chain, with automatic variant probing");
    MM_PRINT(L"      Expert / custom boards (w != h) are probed for row/column order,");
    MM_PRINT(L"      W/H order and cell stride; the UI scales to fit the whole board.");
    bool dbg = EnableDebugPriv();
    MM_PRINT(L"SeDebugPrivilege: %ls",
             dbg ? L"enabled" : L"not available (non-fatal; run elevated if reads fail)");
    MM_PRINT(L"");

    bool isClassic = false;
    DWORD pid = FindPid(isClassic);
    if (!pid) {
        MM_PRINT(L"[X] MineSweeper.exe / winmine.exe not found. Start the game first (Win7 default:");
        MM_PRINT(L"    %%ProgramFiles%%\\Microsoft Games\\Minesweeper\\MineSweeper.exe)");
        fail(L"MineSweeper.exe / winmine.exe not found. Start the game first.");
        return 1;
    }
    MM_PRINT(L"Game PID = %lu   process = %ls", pid,
             isClassic ? L"XP winmine.exe" : L"Win7 MineSweeper.exe");

    DWORD rights = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;
    if (inject)
        rights |= PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE;
    HANDLE p = OpenProcess(rights, FALSE, pid);
    if (!p) {
        MM_PRINT(L"[X] OpenProcess failed %lu. If the game runs elevated, run this tool elevated too",
                 GetLastError());
        fail(L"OpenProcess failed. Run this tool as Administrator.");
        return 1;
    }

    uintptr_t base = 0;
    bool targetIs64 = false;
    if (!FindModule(p, pid, base, targetIs64)) {
        MM_PRINT(L"[X] cannot read the module base from the target PEB (%lu)", GetLastError());
        MM_PRINT(L"    Try running this tool elevated (Run as Administrator)");
        fail(L"Cannot read the game module base. Run elevated (Administrator).");
        CloseHandle(p);
        return 1;
    }
    MM_PRINT(L"Module base = 0x%llX   target PE = %ls   WOW64 = %ls",
             (unsigned long long)base,
             targetIs64 ? L"x64" : L"x86",
             TargetIsWow64(p) ? L"yes" : L"no");
    MM_PRINT(L"");

    if (inject) {
        bool ok = false;
#ifdef _WIN64
        if (!targetIs64) {
            MM_PRINT(L"  target is a 32-bit (WOW64) process; a 64-bit DLL cannot be loaded into it");
            MM_PRINT(L"  launching mine_marker_x86.exe -inject (same-bitness injection) ...");
            ok = LaunchX86Injector();
            if (!ok) {
                MM_PRINT(L"[!] 32-bit injection unavailable -> falling back to external read-only mode");
                inject = false;
            }
        } else {
            ok = InjectDll(pid, p, true);
        }
#else
        if (targetIs64) {
            MM_PRINT(L"[X] target is 64-bit; use mine_marker_x64.exe -inject instead");
            CloseHandle(p);
            return 1;
        }
        ok = InjectDll(pid, p, false);
#endif
        if (inject) {
            CloseHandle(p);
            return ok ? 0 : 1;
        }
    }

    ScanCtx ctx;
    ctx.p = p;
    ctx.base = base;
    ctx.is64 = targetIs64;
    ctx.allowClassic = isClassic;
    ctx.pid = pid;

    Board b;
    MM_PRINT(L"Probing memory layout variants:");
    ProbeResult r = Probe(ctx, b, true);
    if (r == ProbeResult::Fail) {
        MM_PRINT(L"");
        MM_PRINT(L"[X] No layout resolved. The stage= numbers above show where each chain broke.");
        MM_PRINT(L"  1) Different MineSweeper.exe build (Win7 RTM / SP1 / winaero / language pack);");
        MM_PRINT(L"  2) The game has not started yet - click one cell (Win7 lays mines on first click);");
        MM_PRINT(L"  3) stage=1 everywhere means 0xAAA38 / 0x868B4 is wrong for your build;");
        MM_PRINT(L"  4) stage=9 means a chain resolved but the mine count is inconsistent.");
        MM_PRINT(L"  Send the Module base line and all [skip] stage= lines back to me.");
        fail(L"No memory layout matched. See the .log file for the stage= lines.");
        CloseHandle(p);
        return 1;
    }
    g_board = b;
    MM_PRINT(L"");
    MM_PRINT(L"[OK] variant: %ls   board %dx%d   mines %d   found %d   state=%ls",
             b.profile, b.w, b.h, b.mines, CountOnes(b),
             r == ProbeResult::Confirmed ? L"confirmed" : L"pending (board not laid yet)");
    MM_PRINT(L"      %d layout variant(s) matched; press V to cycle them",
             (int)g_candidates.size());
    if (r == ProbeResult::Pending)
        MM_PRINT(L"     Click one cell in the game; the panel refreshes within 0.5s");

    HWND target = FindMainWindow(pid);
    if (!CreateUI(target, overlay)) {
        MM_PRINT(L"[X] CreateWindow failed %lu", GetLastError());
        fail(L"Cannot create the viewer window.");
        CloseHandle(p);
        return 1;
    }
    MM_PRINT(L"[OK] standalone GUI window opened, cell=%d px, whole board fitted", g_ui.cell);
    MM_PRINT(L"Red X = mine; numbers = neighbouring mine count; ? = waiting for first click");
    MM_PRINT(L"Press V if the mine positions look transposed. Ctrl+Alt +/- cell,");
    MM_PRINT(L"arrows move, 0 reset, Q quit. Refreshes every 0.5s.");
    if (overlay)
        MM_PRINT(L"-overlay: window kept on top (still standalone, NOT attached to the game)");
    MM_PRINT(L"");

    int ret = RunUI(ctx);
    CloseHandle(p);
    return ret;
}
