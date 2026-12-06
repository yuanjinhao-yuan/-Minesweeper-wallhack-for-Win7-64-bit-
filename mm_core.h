// mm_core.h --- shared core (included by EXE and DLL, x64 and x86 builds)
// Target: Windows 7 built-in MineSweeper.exe (x64 and WOW64/x86 builds)
//         and classic XP winmine.exe.
// Read-only: no memory writes to the game, no injected clicks, no window messages.
//
// Changelog (fixed build):
//  * Board layout is no longer hard-wired to "column-major + fixed W/H order +
//    fixed row stride". Expert boards (30x16) and custom boards (up to 30x24)
//    have w != h, which exposed the wrong outer-array direction and W/H order.
//    All combinations are now probed automatically and the winning one cached.
//  * Classic XP no longer uses a difficulty whitelist, so custom/advanced
//    boards are accepted too (range + mine-count consistency checks remain).
//  * UI geometry is computed from the board size and the available screen /
//    target client area, so a 30-column expert board is never clipped.
//  * ASCII-only source to avoid codepage issues (see build_*.bat).

#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cwchar>
#include <cstdarg>
#include <cstring>
#include <vector>
#include <string>
#include <algorithm>

#ifdef _MSC_VER
// OpenProcessToken / AdjustTokenPrivileges / LookupPrivilegeValueW live in advapi32.
#pragma comment(lib, "advapi32.lib")
#endif

#ifndef TH32CS_SNAPMODULE32
#define TH32CS_SNAPMODULE32 0x10
#endif
#ifndef IMAGE_FILE_MACHINE_AMD64
#define IMAGE_FILE_MACHINE_AMD64 0x8664
#endif
#ifndef IMAGE_FILE_MACHINE_I386
#define IMAGE_FILE_MACHINE_I386 0x014c
#endif
#ifndef TOKEN_QUERY
#define TOKEN_QUERY 0x0008
#endif
#ifndef TOKEN_ADJUST_PRIVILEGES
#define TOKEN_ADJUST_PRIVILEGES 0x0020
#endif
#ifndef SE_PRIVILEGE_ENABLED
#define SE_PRIVILEGE_ENABLED 0x00000002L
#endif
#ifndef ERROR_NOT_ALL_ASSIGNED
#define ERROR_NOT_ALL_ASSIGNED 1300L
#endif
#ifndef NT_SUCCESS
#define NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)
#endif
// ProcessWow64Information = 26 (Vista+). Passed as a raw ULONG so we do not
// depend on the SDK enum being present.
#define MM_PROCESS_WOW64_INFORMATION ((ULONG)26)
#define MM_PROCESS_BASIC_INFORMATION ((ULONG)0)

// All user-visible output goes through this. EXE -> console; DLL -> debugger
// output plus a UTF-16 log file next to the DLL (a game process has no console).
#define MM_PRINT(...) mm::TraceFmt(__VA_ARGS__)

namespace mm {

// ---------------------------------------------------------------- module state
inline HINSTANCE g_inst = nullptr;
inline std::wstring g_logPath;
inline bool g_quietConsole = false;
inline wchar_t g_className[64] = L"MineMarkerX64Exe";

static void Trace(const wchar_t* s) {
    if (!g_quietConsole) {
        fputws(s, stdout);
        fputws(L"\n", stdout);
        fflush(stdout);
    } else {
        OutputDebugStringW(s);
        OutputDebugStringW(L"\n");
    }
    if (!g_logPath.empty()) {
        HANDLE f = CreateFileW(g_logPath.c_str(), FILE_APPEND_DATA,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                               OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE) return;
        DWORD wr = 0;
        WriteFile(f, s, (DWORD)(wcslen(s) * sizeof(wchar_t)), &wr, nullptr);
        const wchar_t nl[] = L"\r\n";
        WriteFile(f, nl, (DWORD)(wcslen(nl) * sizeof(wchar_t)), &wr, nullptr);
        CloseHandle(f);
    }
}

static void TraceFmt(const wchar_t* fmt, ...) {
    wchar_t buf[1024] = {};
    va_list ap;
    va_start(ap, fmt);
#if defined(_MSC_VER)
    _vsnwprintf_s(buf, 1023, _TRUNCATE, fmt, ap);
#else
    vswprintf(buf, 1023, fmt, ap);
#endif
    va_end(ap);
    Trace(buf);
}

static void EnableDpiAwareness() {
    // Per-monitor (8.1+) first, then the Win7-compatible process-wide switch.
    HMODULE sh = LoadLibraryW(L"shcore.dll");
    if (sh) {
        typedef HRESULT (WINAPI* MM_SetDpiAwareness_t)(int);
        auto fn = reinterpret_cast<MM_SetDpiAwareness_t>(
            GetProcAddress(sh, "SetProcessDpiAwareness"));
        if (fn && SUCCEEDED(fn(2 /* PROCESS_PER_MONITOR_DPI_AWARE */))) return;
    }
    HMODULE u = GetModuleHandleW(L"user32.dll");
    if (u) {
        typedef BOOL (WINAPI* MM_SetDPIAware_t)(void);
        auto fn = reinterpret_cast<MM_SetDPIAware_t>(
            GetProcAddress(u, "SetProcessDPIAware"));
        if (fn) fn();
    }
}

// Call once from wWinMain (isDll=false) or MineMarkerStart (isDll=true).
// The EXE is a GUI-subsystem app: it always opens its OWN window and never
// attaches to the game window. Console output exists only with -console;
// every message is also written to a UTF-16 log next to the module, so the
// probe diagnostics are never lost.
static void InitModule(HINSTANCE inst, bool isDll, bool console = false) {
    g_inst = inst;
    g_quietConsole = isDll || !console;

#ifdef _WIN64
    const wchar_t* tag = L"X64";
    const wchar_t* logName = isDll ? L"mine_marker_dll_x64.log" : L"mine_marker_x64.log";
#else
    const wchar_t* tag = L"X86";
    const wchar_t* logName = isDll ? L"mine_marker_dll_x86.log" : L"mine_marker_x86.log";
#endif
    std::wstring cn = std::wstring(L"MineMarker") + tag + (isDll ? L"Dll" : L"Exe");
    lstrcpynW(g_className, cn.c_str(), 64);

    wchar_t p[32768] = {};
    DWORD n = GetModuleFileNameW(inst, p, 32768);
    if (n && n < 32768) {
        wchar_t* slash = wcsrchr(p, L'\\');
        if (slash) {
            g_logPath = std::wstring(p, (size_t)(slash + 1 - p)) + logName;
            HANDLE f = CreateFileW(g_logPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                                   nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (f != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WORD bom = 0xFEFF;   // UTF-16LE BOM for Notepad
                WriteFile(f, &bom, 2, &wr, nullptr);
                CloseHandle(f);
            }
        }
    }

    // EnableDpiAwareness() only in the EXE: calling LoadLibrary("shcore.dll")
    // from inside the game process is an unnecessary side effect for a DLL.
    if (!isDll) EnableDpiAwareness();
}

// ---------------------------------------------------------------- privileges
static bool EnableDebugPriv() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return false;
    TOKEN_PRIVILEGES tp = {};
    tp.PrivilegeCount = 1;
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &tp.Privileges[0].Luid)) {
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        SetLastError(0);
        // AdjustTokenPrivileges returns FALSE on failure; GetLastError() alone
        // is not enough (it only catches ERROR_NOT_ALL_ASSIGNED reliably).
        BOOL adjusted = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        ok = adjusted && (GetLastError() != ERROR_NOT_ALL_ASSIGNED);
    }
    CloseHandle(tok);
    return ok;
}

// ---------------------------------------------------------------- raw reads
static bool ReadRaw(HANDLE p, uintptr_t a, void* buf, size_t n) {
    if (!a || !buf || !n) return false;
    SIZE_T got = 0;
    return ReadProcessMemory(p, (LPCVOID)a, buf, n, &got) && got == n;
}
static bool ReadU32(HANDLE p, uintptr_t a, uint32_t& v) {
    return ReadRaw(p, a, &v, 4);
}
static bool ReadPtr(HANDLE p, uintptr_t a, uint8_t ps, uintptr_t& v) {
    if (ps == 8) {
        uint64_t x = 0;
        if (!ReadRaw(p, a, &x, 8)) return false;
        v = (uintptr_t)x;
        return true;
    }
    uint32_t x = 0;
    if (!ReadRaw(p, a, &x, 4)) return false;
    v = (uintptr_t)x;
    return true;
}
// Bounded C-string read, used when walking a remote export name table.
static bool ReadCStringA(HANDLE p, uintptr_t a, char* out, size_t cap) {
    if (!out || cap < 2) return false;
    for (size_t i = 0; i + 1 < cap; ++i) {
        char c = 0;
        if (!ReadRaw(p, a + i, &c, 1)) { out[i] = 0; return i > 0; }
        out[i] = c;
        if (!c) return true;
    }
    out[cap - 1] = 0;
    return true;
}

// ---------------------------------------------------------------- PE helpers
static bool LooksLikeModule(HANDLE p, uintptr_t base, bool& is64) {
    IMAGE_DOS_HEADER dos = {};
    if (!ReadRaw(p, base, &dos, sizeof(dos))) return false;
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos.e_lfanew < 0 || dos.e_lfanew > 0x1000) return false;

    uint32_t sig = 0;
    if (!ReadRaw(p, base + (uintptr_t)dos.e_lfanew, &sig, 4)) return false;
    if (sig != IMAGE_NT_SIGNATURE) return false;    // "PE\0\0"

    IMAGE_FILE_HEADER fh = {};
    if (!ReadRaw(p, base + (uintptr_t)dos.e_lfanew + 4, &fh, sizeof(fh))) return false;
    if (fh.Machine != IMAGE_FILE_MACHINE_AMD64 && fh.Machine != IMAGE_FILE_MACHINE_I386)
        return false;
    is64 = (fh.Machine == IMAGE_FILE_MACHINE_AMD64);
    return true;
}

typedef NTSTATUS (WINAPI* NtQueryInformationProcess_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);

typedef BOOL (WINAPI* IsWow64Process_t)(HANDLE, BOOL*);
static bool TargetIsWow64(HANDLE p) {
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) return false;
    auto fn = reinterpret_cast<IsWow64Process_t>(GetProcAddress(k32, "IsWow64Process"));
    if (!fn) return false;
    BOOL w = FALSE;
    return fn(p, &w) && w != FALSE;
}

// PEB64.ImageBaseAddress = +0x10 (8-byte PVOID)
// PEB32.ImageBaseAddress = +0x08 (4-byte PVOID) -- only valid on PEB32 itself.
static bool BaseFromPeb(HANDLE p, uintptr_t& base, bool& is64) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return false;
    auto fn = reinterpret_cast<NtQueryInformationProcess_t>(
        GetProcAddress(ntdll, "NtQueryInformationProcess"));
    if (!fn) return false;

    PROCESS_BASIC_INFORMATION pbi = {};
    ULONG len = 0;
    if (!NT_SUCCESS(fn(p, MM_PROCESS_BASIC_INFORMATION, &pbi, sizeof(pbi), &len)))
        return false;

    uintptr_t pebs[2]   = { 0, 0 };
    uintptr_t offs[2]   = { 0x10, 0x08 };   // PEB64 / PEB32
    uint8_t   widths[2] = { 8, 4 };
    int count = 1;

    if (TargetIsWow64(p)) {
        ULONG_PTR peb32 = 0;
        ULONG len2 = 0;
        if (!NT_SUCCESS(fn(p, MM_PROCESS_WOW64_INFORMATION, &peb32, sizeof(peb32), &len2)) ||
            !peb32)
            return false;            // never guess PEB32 offsets on PEB64
        pebs[0] = (uintptr_t)peb32;
        offs[0] = 0x08;
        widths[0] = 4;
    } else {
        if (!pbi.PebBaseAddress) return false;
        pebs[0] = (uintptr_t)pbi.PebBaseAddress;   // PEB64.ImageBaseAddress
        pebs[1] = (uintptr_t)pbi.PebBaseAddress;   // native x86 PEB.ImageBaseAddress
        count = 2;
    }

    for (int i = 0; i < count; ++i) {
        uintptr_t v = 0;
        if (!ReadPtr(p, pebs[i] + offs[i], widths[i], v) || !v) continue;
        bool b64 = false;
        if (!LooksLikeModule(p, v, b64)) continue;  // rejects PEB64.Mutant, randomness
        base = v;
        is64 = b64;
        return true;
    }
    return false;
}

static bool IsGameModule(const wchar_t* n) {
    wchar_t low[256];
    lstrcpynW(low, n, 256);
    for (int i = 0; low[i]; ++i)
        if (low[i] >= L'A' && low[i] <= L'Z') low[i] = (wchar_t)(low[i] + 32);
    return wcsstr(low, L"minesweeper") != nullptr || wcsstr(low, L"winmine") != nullptr;
}

// Base of a named module in a remote process, filtered by PE machine type.
// A WOW64 process exposes 32-bit and 64-bit modules in the same snapshot under
// the same name (e.g. kernel32.dll); picking the wrong one used to produce a
// bogus remote LoadLibraryW address. want64 disambiguates it.
static uintptr_t FindRemoteModuleBase(HANDLE p, DWORD pid, const wchar_t* moduleName,
                                      bool want64) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32W me = {};
    me.dwSize = sizeof(me);
    uintptr_t result = 0;
    if (Module32FirstW(snap, &me)) {
        do {
            if (lstrcmpiW(me.szModule, moduleName) != 0) continue;
            uintptr_t b = (uintptr_t)me.modBaseAddr;
            bool b64 = false;
            if (LooksLikeModule(p, b, b64) && b64 == want64) {
                result = b;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return result;
}

// Fallback only; never the primary path. One snapshot, combined flags.
static bool FindGameModuleBySnapshot(HANDLE p, DWORD pid, uintptr_t& base, bool& is64) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return false;
    MODULEENTRY32W me = {};
    me.dwSize = sizeof(me);
    bool found = false;
    if (Module32FirstW(snap, &me)) {
        do {
            if (!IsGameModule(me.szModule)) continue;
            uintptr_t b = (uintptr_t)me.modBaseAddr;
            bool b64 = false;
            if (LooksLikeModule(p, b, b64)) {
                base = b;
                is64 = b64;
                found = true;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

// Only writes back on success, so a caller-supplied good base is never clobbered.
static bool FindModule(HANDLE p, DWORD pid, uintptr_t& base, bool& is64) {
    uintptr_t b = 0;
    bool x = false;
    if (BaseFromPeb(p, b, x) || FindGameModuleBySnapshot(p, pid, b, x)) {
        base = b;
        is64 = x;
        return true;
    }
    return false;
}

// ---------------------------------------------------------------- layout table
// Win7 (VollRagm reversing / CE table), shape shared by x64 and x86 builds:
//   a  = [base + baseRva]
//   gm = [a + offMgr]                    // GameManager
//   mines=[gm+offMines]  dim1/2=[gm+offW/offH]
//   c  = [gm + offRoot]
//   d  = [c + offCols]                  // pointer array (outer dimension)
//   e  = [d + outerStride * i]         // outer entry
//   arr= [e + offInner]                // inner array of cells
//   bomb = *(byte*)(arr + innerStride * j)
//
// Which dimension the outer array represents (rows vs columns), which of the
// two size fields is width, and the byte stride of a cell all vary between
// builds. On 9x9 / 16x16 boards w == h, so a wrong guess is invisible; on the
// 30x16 expert board it breaks. Those three axes are probed as variants below.
struct Layout {
    const wchar_t* name;
    uintptr_t baseRva;      // 0 = classic XP absolute-address build
    uint8_t   ps;           // pointer size in the target
    uintptr_t offMgr;
    uintptr_t offMines, offW, offH;
    uintptr_t offRoot, offCols;
    uintptr_t outerStride;  // stride of the outer pointer array
    uintptr_t offInner;     // [entry + offInner] -> inner cell array
};

static const Layout kLayouts[] = {
    // name        baseRva  ps offMgr mines W     H     root cols outer offInner
    { L"Win7 x64", 0xAAA38, 8, 0x18, 0x08, 0x0C, 0x10, 0x58, 0x10, 8,      0x10 },
    { L"Win7 x86", 0x868B4, 4, 0x10, 0x04, 0x0C, 0x08, 0x44, 0x0C, 4,      0x0C },
};
static const int kLayoutCount = (int)(sizeof(kLayouts) / sizeof(kLayouts[0]));

struct Variant {
    int       layout = -1;   // index into kLayouts; -1 = classic XP winmine
    bool      swapWH = false;
    bool      rowMajor = false;   // true: outer index is y(row), inner is x(col)
    uintptr_t innerStride = 1;    // byte stride between adjacent cells
    wchar_t   name[80] = L"";
};

inline const std::vector<Variant>& Variants() {
    static const std::vector<Variant> v = [] {
        std::vector<Variant> out;
        const uintptr_t strides[] = { 1, 4 };
        for (int li = 0; li < kLayoutCount; ++li) {
            for (uintptr_t st : strides) {
                for (int sw = 0; sw < 2; ++sw) {
                    for (int rm = 0; rm < 2; ++rm) {
                        Variant vv;
                        vv.layout = li;
                        vv.swapWH = (sw != 0);
                        vv.rowMajor = (rm != 0);
                        vv.innerStride = st;
                        std::wstring nm = std::wstring(kLayouts[li].name) +
                            (vv.swapWH ? L" WHswap" : L" WH") +
                            (vv.rowMajor ? L" row" : L" col") +
                            L" s=" + std::to_wstring((unsigned long long)st);
                        lstrcpynW(vv.name, nm.c_str(), 80);
                        out.push_back(vv);
                    }
                }
            }
        }
        Variant cl;
        cl.layout = -1;
        lstrcpynW(cl.name, L"Classic XP winmine", 80);
        out.push_back(cl);
        return out;
    }();
    return v;
}

struct Board {
    int w = 0, h = 0, mines = 0;
    std::vector<uint8_t> cell;       // [y*w+x] : 1 = mine
    wchar_t profile[64] = L"";
};

// stage codes (printed on failure so a wrong build can be diagnosed in one round):
//  1 [base+RVA]       2 [a+offMgr]       3 bad W/H/mines
//  4 [gm+offRoot]     5 [c+offCols]      6 outer pointer is null
//  7 inner pointer    8 value not 0/1    9 mine count mismatch
// 10 XP absolute read failed            11 cell read failed
static const wchar_t* StageText(int s) {
    switch (s) {
    case 1:  return L"base+RVA is null";
    case 2:  return L"a+offMgr is null";
    case 3:  return L"W/H/mines out of range";
    case 4:  return L"gm+offRoot is null";
    case 5:  return L"c+offCols is null";
    case 6:  return L"outer pointer is null";
    case 7:  return L"inner pointer is null";
    case 8:  return L"cell value not 0/1";
    case 9:  return L"mine count mismatch (0 < found != declared)";
    case 10: return L"XP absolute read failed";
    case 11: return L"cell read failed";
    default: return L"unknown";
    }
}

// First non-0/1 cell byte seen while probing; printed with stage=8 so a
// different cell encoding is immediately visible in the log.
inline uint8_t g_stage8Value = 0;

static int CountOnes(const Board& b) {
    int n = 0;
    for (uint8_t v : b.cell) n += v;
    return n;
}

struct ScanCtx {
    HANDLE    p = nullptr;
    uintptr_t base = 0;
    bool      is64 = true;
    bool      allowClassic = false;   // only true when the process is winmine.exe
    DWORD     pid = 0;                // game PID, for window re-enumeration
    bool      injected = false;       // true when running inside the game process
};

static bool VariantAllowed(const ScanCtx& c, const Variant& vv) {
    if (vv.layout < 0) return c.allowClassic;
    if (c.allowClassic) return false;            // winmine.exe: classic only
    return kLayouts[vv.layout].ps == (c.is64 ? 8 : 4);
}

// ---------------------------------------------------------------- classic XP
static inline bool IsClassicMine(uint8_t v) {
    return v == 0x8F || v == 0x8E || v == 0x8D || v == 0x8A || v == 0xCC;
}
static bool ResolveClassic(HANDLE p, Board& b, int& stage) {
    uint32_t w = 0, h = 0, m = 0;
    if (!ReadU32(p, 0x01005334, w) || !ReadU32(p, 0x01005338, h) ||
        !ReadU32(p, 0x010056A4, m)) { stage = 10; return false; }
    // XP winmine also allows custom boards (up to 30x24). The old strict
    // difficulty whitelist rejected every custom/advanced board, so use a
    // range check and rely on the mine-count consistency check below instead.
    if (w < 2 || w > 30 || h < 2 || h > 24 || m < 1 || (uint64_t)m >= (uint64_t)w * h) {
        stage = 3;
        return false;
    }
    const size_t rowBytes = 0x20;                // XP board row is 32 bytes
    std::vector<uint8_t> raw((size_t)h * rowBytes, 0);
    if (!ReadRaw(p, 0x01005340, raw.data(), raw.size())) { stage = 10; return false; }
    b.w = (int)w; b.h = (int)h; b.mines = (int)m;
    b.cell.assign((size_t)w * h, 0);
    for (int r = 0; r < (int)h; ++r)
        for (int c = 0; c < (int)w; ++c)         // c+1 <= 30 < 32, no overrun
            b.cell[(size_t)r * w + c] = IsClassicMine(raw[(size_t)r * rowBytes + c + 1]) ? 1 : 0;
    int ones = CountOnes(b);
    if (ones != 0 && ones != b.mines) { stage = 9; return false; }
    return true;
}

// ---------------------------------------------------------------- pointer chain
static bool ResolveChain(HANDLE p, uintptr_t base, const Variant& vv,
                         Board& b, int& stage) {
    const Layout& L = kLayouts[vv.layout];
    uintptr_t a = 0, gm = 0;
    if (!ReadPtr(p, base + L.baseRva, L.ps, a) || !a) { stage = 1; return false; }
    if (!ReadPtr(p, a + L.offMgr,    L.ps, gm) || !gm) { stage = 2; return false; }

    uint32_t m = 0, d1 = 0, d2 = 0;
    if (!ReadU32(p, gm + L.offMines, m) ||
        !ReadU32(p, gm + L.offW, d1) ||
        !ReadU32(p, gm + L.offH, d2)) { stage = 3; return false; }
    const uint32_t w = vv.swapWH ? d2 : d1;
    const uint32_t h = vv.swapWH ? d1 : d2;
    // Win7/XP custom boards are capped at 30 wide x 24 high. Keeping that
    // bound also removes the "transposed board" false positive: a 30x16 expert
    // field read as 16x30 would otherwise contain exactly the same 480 bytes
    // and the same mine count, so two variants would both look confirmed.
    if (w < 2 || w > 30 || h < 2 || h > 24 || m < 1 || (uint64_t)m >= (uint64_t)w * h) {
        stage = 3;
        return false;
    }

    uintptr_t c = 0, d = 0;
    if (!ReadPtr(p, gm + L.offRoot, L.ps, c) || !c) { stage = 4; return false; }
    if (!ReadPtr(p, c + L.offCols,  L.ps, d) || !d) { stage = 5; return false; }

    const uint32_t outerCount = vv.rowMajor ? h : w;
    const uint32_t innerCount = vv.rowMajor ? w : h;
    std::vector<uint8_t> cells((size_t)w * h, 0);
    int ones = 0;
    for (uint32_t i = 0; i < outerCount; ++i) {
        uintptr_t e = 0, arr = 0;
        if (!ReadPtr(p, d + L.outerStride * i, L.ps, e) || !e) { stage = 6; return false; }
        if (!ReadPtr(p, e + L.offInner,        L.ps, arr) || !arr) { stage = 7; return false; }
        for (uint32_t j = 0; j < innerCount; ++j) {
            uint8_t v = 0;
            if (!ReadRaw(p, arr + vv.innerStride * j, &v, 1)) { stage = 11; return false; }
            if (v > 1) { g_stage8Value = v; stage = 8; return false; }
            const size_t idx = vv.rowMajor ? (size_t)i * w + j
                                           : (size_t)j * w + i;
            cells[idx] = v;
            ones += v;
        }
    }
    // A correct variant must either see the full mine set or an untouched board
    // (Win7 lays mines on the first click). Anything in between is a wrong chain.
    if (ones != 0 && ones != (int)m) { stage = 9; return false; }
    b.w = (int)w; b.h = (int)h; b.mines = (int)m; b.cell = cells;
    return true;
}

inline int  g_chosenProfile = -1;       // index into Variants()
inline bool g_confirmed = false;
inline Board g_board;
inline std::vector<int> g_candidates;   // all variants that matched this board
inline int  g_candidatePos = 0;         // position of g_chosenProfile in g_candidates
inline bool g_variantChanged = false;   // user pressed V, re-read immediately

// When w == h (9x9 / 16x16) several variants produce the SAME board and the
// SAME mine count, so "found == mines" cannot tell them apart. Rank by how
// plausible the interpretation is, then let the user cycle with V.
static int VariantScore(const Variant& vv, const Board& b) {
    int s = 0;
    if (!vv.swapWH) s += 100;   // W/H fields in their documented order
    if (b.w >= b.h) s += 10;    // prefer landscape (expert 30x16)
    return s;
}

static bool ResolveVariant(const ScanCtx& c, const Variant& vv, Board& out, int& stage) {
    return vv.layout < 0 ? ResolveClassic(c.p, out, stage)
                         : ResolveChain(c.p, c.base, vv, out, stage);
}

// Re-read only the variant that already matched (cheap enough for a 0.5s refresh).
static bool ProbeOne(const ScanCtx& c, Board& out) {
    const auto& vs = Variants();
    if (g_chosenProfile < 0 || g_chosenProfile >= (int)vs.size()) return false;
    const Variant& vv = vs[g_chosenProfile];
    if (!VariantAllowed(c, vv)) return false;
    int stage = 0;
    Board t;
    if (!ResolveVariant(c, vv, t, stage)) return false;
    lstrcpynW(t.profile, vv.name, 64);
    out = t;
    g_confirmed = (CountOnes(t) == t.mines);
    return true;
}

enum class ProbeResult { Fail, Pending, Confirmed };

// Try every bitness-compatible variant. A candidate is accepted only if
// found == declared (Confirmed) or found == 0 (Pending, board not laid yet).
// Pending does NOT cache a variant, so a wrong early guess can never stick.
static ProbeResult Probe(const ScanCtx& c, Board& out, bool verbose = true) {
    const auto& vs = Variants();
    int exactIdx = -1, pendingIdx = -1, bestScore = -1;
    std::vector<int> candidates;
    Board exactB, pendingB;

    for (int i = 0; i < (int)vs.size(); ++i) {
        const Variant& vv = vs[i];
        if (!VariantAllowed(c, vv)) continue;

        int stage = 0;
        g_stage8Value = 0;
        Board t;
        bool ok = ResolveVariant(c, vv, t, stage);
        if (verbose) {
            if (ok)
                MM_PRINT(L"  [OK]   %-30ls  %dx%d  mines=%d  found=%d",
                         vv.name, t.w, t.h, t.mines, CountOnes(t));
            else if (stage == 8)
                MM_PRINT(L"  [skip] %-30ls  stage=%d  %ls (byte=0x%02X)",
                         vv.name, stage, StageText(stage), (unsigned)g_stage8Value);
            else
                MM_PRINT(L"  [skip] %-30ls  stage=%d  %ls",
                         vv.name, stage, StageText(stage));
        }
        if (!ok) continue;

        int ones = CountOnes(t);
        if (ones == t.mines) {
            candidates.push_back(i);
            int sc = VariantScore(vv, t);
            if (exactIdx < 0 || sc > bestScore ||
                (sc == bestScore && i < exactIdx)) {
                exactIdx = i;
                bestScore = sc;
                exactB = t;
                lstrcpynW(exactB.profile, vv.name, 64);
            }
        } else if (ones == 0) {
            // Before the first click the board is empty, so several variants
            // can look valid. Prefer the one with width >= height: showing a
            // 16x30 "pending" board for an expert 30x16 game is confusing.
            if (pendingIdx < 0 || (t.w >= t.h && pendingB.w < pendingB.h)) {
                pendingIdx = i;
                pendingB = t;
                lstrcpynW(pendingB.profile, vv.name, 64);
            }
        }
    }

    if (exactIdx >= 0) {
        g_candidates = candidates;
        g_candidatePos = (int)(std::find(g_candidates.begin(), g_candidates.end(),
                                         exactIdx) - g_candidates.begin());
        g_chosenProfile = exactIdx;
        g_confirmed = true;
        out = exactB;
        return ProbeResult::Confirmed;
    }
    g_candidates.clear();
    g_candidatePos = 0;
    if (pendingIdx >= 0) {
        g_chosenProfile = -1;
        g_confirmed = false;
        out = pendingB;
        return ProbeResult::Pending;
    }
    return ProbeResult::Fail;
}

// ---------------------------------------------------------------- process / window
struct EnumCtx { DWORD pid; HWND best; int area; };
static BOOL CALLBACK EnumTop(HWND h, LPARAM lp) {
    EnumCtx* ctx = (EnumCtx*)lp;
    DWORD pid = 0;
    GetWindowThreadProcessId(h, &pid);
    if (pid != ctx->pid || !IsWindowVisible(h) || GetParent(h) != nullptr) return TRUE;
    RECT r = {};
    GetClientRect(h, &r);
    int a = (r.right - r.left) * (r.bottom - r.top);
    if (a > ctx->area) { ctx->area = a; ctx->best = h; }
    return TRUE;
}
static HWND FindMainWindow(DWORD pid) {
    EnumCtx c = { pid, nullptr, 0 };
    EnumWindows(EnumTop, (LPARAM)&c);
    return c.best;
}

struct ProcHit { DWORD pid; bool classic; };
static DWORD FindPid(bool& isClassic) {
    isClassic = false;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    std::vector<ProcHit> hits;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (lstrcmpiW(pe.szExeFile, L"MineSweeper.exe") == 0)
                hits.push_back({ pe.th32ProcessID, false });
            else if (lstrcmpiW(pe.szExeFile, L"winmine.exe") == 0)
                hits.push_back({ pe.th32ProcessID, true });
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    if (hits.empty()) return 0;

    // Prefer the instance that actually owns a visible window (multi-launch).
    for (const auto& hit : hits) {
        if (FindMainWindow(hit.pid)) {
            isClassic = hit.classic;
            if (hits.size() > 1)
                MM_PRINT(L"  note: %zu game processes found; picked PID=%lu",
                         hits.size(), hit.pid);
            return hit.pid;
        }
    }
    isClassic = hits[0].classic;
    return hits[0].pid;
}

// ---------------------------------------------------------------- drawing
// The viewer is ALWAYS a standalone window. We never draw on the game window:
// Aero borders, DPI scaling and client-origin offsets made the old overlay
// misalign with the real cells. Everything is now drawn in our own client area.
static const int kHeader = 46;          // two status lines above the board

struct UI {
    HWND hwnd = nullptr;
    HWND target = nullptr;              // used only to detect that the game closed
    bool overlay = false;               // -overlay => topmost standalone window
    int  cell = 32;                     // effective cell size (auto + user delta)
    int  ox = 8, oy = kHeader;          // effective board origin
    int  autoCell = 32, autoOx = 8, autoOy = kHeader;
    int  cellDelta = 0, dx = 0, dy = 0;
    int  lastWinW = 0, lastWinH = 0;
};
inline UI g_ui;
inline bool g_quitRequested = false;

enum {
    HOT_INC = 1, HOT_DEC, HOT_LEFT, HOT_RIGHT, HOT_UP, HOT_DOWN,
    HOT_RESET, HOT_VARIANT, HOT_QUIT
};

static int ClampInt(int v, int lo, int hi) {
    return v < lo ? lo : (v > hi ? hi : v);
}

static void RecomputeGeometry();
static void UpdateWindowTitle();

static int NeighborMines(int x, int y) {
    int n = 0;
    for (int dy = -1; dy <= 1; ++dy)
        for (int dx = -1; dx <= 1; ++dx) {
            if (!dx && !dy) continue;
            int nx = x + dx, ny = y + dy;
            if (nx < 0 || ny < 0 || nx >= g_board.w || ny >= g_board.h) continue;
            const size_t idx = (size_t)ny * g_board.w + nx;
            if (idx < g_board.cell.size() && g_board.cell[idx] != 0) ++n;
        }
    return n;
}

static COLORREF NumColor(int n) {
    switch (n) {
    case 1: return RGB(0, 0, 230);
    case 2: return RGB(0, 130, 0);
    case 3: return RGB(220, 20, 20);
    case 4: return RGB(0, 0, 130);
    case 5: return RGB(130, 0, 0);
    case 6: return RGB(0, 130, 130);
    case 7: return RGB(20, 20, 20);
    default: return RGB(70, 70, 70);
    }
}

static void DrawBoard(HDC hdc, const RECT& rc) {
    const int pad = 8;
    HBRUSH bg    = CreateSolidBrush(RGB(245, 245, 245));
    HBRUSH red   = CreateSolidBrush(RGB(225, 35, 35));
    HBRUSH safe  = CreateSolidBrush(RGB(238, 238, 238));
    HBRUSH unk   = CreateSolidBrush(RGB(222, 228, 236));
    HPEN   grid  = CreatePen(PS_SOLID, 1, RGB(170, 170, 170));
    HPEN   xp    = CreatePen(PS_SOLID, 2, RGB(255, 255, 255));
    HBRUSH oldB  = (HBRUSH)SelectObject(hdc, bg);
    HPEN   oldP  = (HPEN)SelectObject(hdc, grid);
    COLORREF oldT = SetTextColor(hdc, RGB(30, 30, 30));
    FillRect(hdc, &rc, bg);
    SetBkMode(hdc, TRANSPARENT);

    // std::wstring concatenation avoids the %s / %ls divergence between
    // MSVC and MinGW wide printf implementations.
    std::wstring line1 =
        std::to_wstring(g_board.w) + L" x " + std::to_wstring(g_board.h) +
        L"    mines " + std::to_wstring(g_board.mines) +
        L"    found " + std::to_wstring(CountOnes(g_board)) +
        L"    [" + std::wstring(g_board.profile) + L"]    " +
        (g_confirmed ? L"CONFIRMED" : L"WAITING FOR FIRST CLICK");
    TextOutW(hdc, pad, pad, line1.c_str(), (int)line1.size());
    std::wstring line2 =
        L"V: layout " + std::to_wstring(g_candidates.empty() ? 1 : g_candidatePos + 1) +
        L"/" + std::to_wstring(g_candidates.empty() ? 1 : (int)g_candidates.size()) +
        L"    +/-: cell    arrows: move    0: reset    Q: quit";
    SetTextColor(hdc, RGB(100, 100, 100));
    TextOutW(hdc, pad, pad + 18, line2.c_str(), (int)line2.size());

    const int cs = g_ui.cell;
    for (int y = 0; y < g_board.h; ++y) {
        for (int x = 0; x < g_board.w; ++x) {
            const int l = g_ui.ox + x * cs, t = g_ui.oy + y * cs;
            const int r = l + cs, b = t + cs;
            const size_t idx = (size_t)y * g_board.w + x;
            const bool mine = idx < g_board.cell.size() && g_board.cell[idx] != 0;

            if (mine) {
                SelectObject(hdc, red);
                SelectObject(hdc, grid);
                Rectangle(hdc, l, t, r, b);
                SelectObject(hdc, xp);
                MoveToEx(hdc, l + 6, t + 6, nullptr); LineTo(hdc, r - 6, b - 6);
                MoveToEx(hdc, r - 6, t + 6, nullptr); LineTo(hdc, l + 6, b - 6);
            } else {
                SelectObject(hdc, g_confirmed ? safe : unk);
                SelectObject(hdc, grid);
                Rectangle(hdc, l, t, r, b);
                wchar_t ch[2] = { 0, 0 };
                if (!g_confirmed) {
                    ch[0] = L'?';
                    SetTextColor(hdc, RGB(130, 130, 140));
                } else {
                    int n = NeighborMines(x, y);
                    if (n) { ch[0] = (wchar_t)(L'0' + n); SetTextColor(hdc, NumColor(n)); }
                }
                if (ch[0]) {
                    SIZE sz = {};
                    GetTextExtentPoint32W(hdc, ch, 1, &sz);
                    TextOutW(hdc, l + (cs - (int)sz.cx) / 2,
                             t + (cs - (int)sz.cy) / 2, ch, 1);
                }
            }
        }
    }
    SetTextColor(hdc, oldT);
    SelectObject(hdc, oldB);
    SelectObject(hdc, oldP);
    DeleteObject(bg); DeleteObject(red); DeleteObject(safe); DeleteObject(unk);
    DeleteObject(grid); DeleteObject(xp);
}

static void RecomputeGeometry() {
    const int w = g_board.w, h = g_board.h;
    if (w < 1 || h < 1) return;
    const int pad = 8, header = kHeader;

    // Always size from the SCREEN work area, never from the game window.
    // This is what used to clip a 30x16 expert board and misalign the overlay.
    RECT wa = {};
    if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0)) {
        wa.left = 0; wa.top = 0; wa.right = 1024; wa.bottom = 768;
    }
    const int availW = (wa.right - wa.left) - 2 * pad - 24;
    const int availH = (wa.bottom - wa.top) - header - 2 * pad - 40;
    const int c = std::min(availW / w, availH / h);
    const int maxCell = g_ui.overlay ? 28 : 40;
    g_ui.autoCell = ClampInt(c, 12, maxCell);
    g_ui.autoOx = pad;
    g_ui.autoOy = header;

    g_ui.cell = ClampInt(g_ui.autoCell + g_ui.cellDelta, 8, 72);
    g_ui.ox = g_ui.autoOx + g_ui.dx;
    g_ui.oy = g_ui.autoOy + g_ui.dy;

    if (g_ui.hwnd) {
        RECT r = { 0, 0, g_ui.ox + w * g_ui.cell + pad,
                          g_ui.oy + h * g_ui.cell + pad };
        AdjustWindowRectEx(&r, WS_OVERLAPPEDWINDOW, FALSE, 0);
        const int ww = r.right - r.left, wh = r.bottom - r.top;
        if (ww != g_ui.lastWinW || wh != g_ui.lastWinH) {
            g_ui.lastWinW = ww;
            g_ui.lastWinH = wh;
            SetWindowPos(g_ui.hwnd, nullptr, 0, 0, ww, wh,
                         SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
        }
    }
}

static void UpdateWindowTitle() {
    if (!g_ui.hwnd) return;
    std::wstring t = L"MineMarker - " + std::to_wstring(g_board.w) + L"x" +
        std::to_wstring(g_board.h) + L"  mines " + std::to_wstring(g_board.mines) +
        L"  [" + std::wstring(g_board.profile) + L"]  " +
        (g_confirmed ? L"confirmed" : L"waiting for first click");
    if (g_candidates.size() > 1)
        t += L"  (V " + std::to_wstring(g_candidatePos + 1) + L"/" +
             std::to_wstring((int)g_candidates.size()) + L")";
    SetWindowTextW(g_ui.hwnd, t.c_str());
}

static void ApplyHotkey(int id) {
    switch (id) {
    case HOT_INC:    g_ui.cellDelta += 1; break;
    case HOT_DEC:    g_ui.cellDelta -= 1; break;
    case HOT_LEFT:   g_ui.dx -= 2; break;
    case HOT_RIGHT:  g_ui.dx += 2; break;
    case HOT_UP:     g_ui.dy -= 2; break;
    case HOT_DOWN:   g_ui.dy += 2; break;
    case HOT_RESET:  g_ui.cellDelta = 0; g_ui.dx = 0; g_ui.dy = 0; break;
    case HOT_VARIANT: {
        if (g_candidates.size() < 2) {
            MM_PRINT(L"  only one layout variant matched; nothing to switch");
            return;
        }
        g_candidatePos = (g_candidatePos + 1) % (int)g_candidates.size();
        g_chosenProfile = g_candidates[g_candidatePos];
        g_variantChanged = true;
        MM_PRINT(L"  layout variant %d/%d -> %ls", g_candidatePos + 1,
                 (int)g_candidates.size(), Variants()[g_chosenProfile].name);
        UpdateWindowTitle();
        return;                       // geometry unchanged
    }
    case HOT_QUIT:   g_quitRequested = true; break;
    default: return;
    }
    RecomputeGeometry();
    MM_PRINT(L"  geometry: cell=%d (auto=%d)  offset=(%d,%d)",
             g_ui.cell, g_ui.autoCell, g_ui.ox, g_ui.oy);
}

static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        RECT rc;
        GetClientRect(h, &rc);
        DrawBoard(dc, rc);
        EndPaint(h, &ps);
        return 0;
    }
    case WM_ERASEBKGND:                 // we paint everything ourselves
        return 1;
    case WM_HOTKEY: {
        // Registered with hWnd == NULL, so WM_HOTKEY lands in this thread's
        // queue regardless of focus. Active in every mode, not just -overlay.
        int id = (int)wp;
        if (id == HOT_QUIT) {
            g_quitRequested = true;
            PostMessageW(h, WM_CLOSE, 0, 0);
            return 0;
        }
        ApplyHotkey(id);
        InvalidateRect(h, nullptr, TRUE);
        return 0;
    }
    case WM_KEYDOWN:                    // our own window has focus
        switch (wp) {
        case VK_ADD: case VK_OEM_PLUS:    ApplyHotkey(HOT_INC);   break;
        case VK_SUBTRACT: case VK_OEM_MINUS: ApplyHotkey(HOT_DEC); break;
        case VK_LEFT:  ApplyHotkey(HOT_LEFT);  break;
        case VK_RIGHT: ApplyHotkey(HOT_RIGHT); break;
        case VK_UP:    ApplyHotkey(HOT_UP);    break;
        case VK_DOWN:  ApplyHotkey(HOT_DOWN);  break;
        case '0':      ApplyHotkey(HOT_RESET); break;
        case 'V':      ApplyHotkey(HOT_VARIANT); break;
        case 'Q':
            g_quitRequested = true;
            PostMessageW(h, WM_CLOSE, 0, 0);
            return 0;
        default: break;
        }
        InvalidateRect(h, nullptr, TRUE);
        return 0;
    case WM_CLOSE:
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static bool RegisterClass() {
    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = g_inst;
    wc.lpszClassName = g_className;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    if (RegisterClassExW(&wc)) return true;
    return GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
}

static void SyncOverlay();   // legacy no-op hook, see below

// Always creates OUR OWN window, centered on the screen. It is never moved
// onto the game window, so there is nothing to align and nothing to "mess up".
static bool CreateUI(HWND target, bool topmost) {
    g_ui.target = target;               // only used to detect the game closing
    g_ui.overlay = topmost;             // -overlay => WS_EX_TOPMOST
    g_ui.cellDelta = 0; g_ui.dx = 0; g_ui.dy = 0;
    g_ui.lastWinW = 0; g_ui.lastWinH = 0;
    g_quitRequested = false;
    RecomputeGeometry();                 // no HWND yet: geometry only
    if (!RegisterClass()) return false;

    RECT r = { 0, 0, g_ui.ox + g_board.w * g_ui.cell + 8,
                      g_ui.oy + g_board.h * g_ui.cell + 8 };
    AdjustWindowRectEx(&r, WS_OVERLAPPEDWINDOW, FALSE, 0);
    const int ww = r.right - r.left, wh = r.bottom - r.top;

    RECT wa = {};
    if (!SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0)) {
        wa.left = 0; wa.top = 0; wa.right = 1024; wa.bottom = 768;
    }
    int x = wa.left + ((wa.right - wa.left) - ww) / 2;
    int y = wa.top + ((wa.bottom - wa.top) - wh) / 2;
    if (x < wa.left) x = wa.left;
    if (y < wa.top)  y = wa.top;

    g_ui.hwnd = CreateWindowExW(topmost ? WS_EX_TOPMOST : 0, g_className,
        L"MineMarker - Minefield View",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE,
        x, y, ww, wh, nullptr, nullptr, g_inst, nullptr);
    if (!g_ui.hwnd) return false;
    g_ui.lastWinW = ww;
    g_ui.lastWinH = wh;
    UpdateWindowTitle();
    SetForegroundWindow(g_ui.hwnd);     // proactively bring our panel forward
    return true;
}

static void SyncOverlay() {
    // Intentionally empty. The old code repositioned a transparent window over
    // the game client area; Aero/DPI/client-origin offsets made the markers
    // land between cells. The viewer is now fully standalone.
}

static bool RegisterHotKeys() {
    const UINT mods = MOD_CONTROL | MOD_ALT;
    struct { int id; UINT vk; } keys[] = {
        { HOT_INC,    VK_ADD },        { HOT_DEC,    VK_SUBTRACT },
        { HOT_LEFT,   VK_LEFT },       { HOT_RIGHT,  VK_RIGHT },
        { HOT_UP,     VK_UP },         { HOT_DOWN,   VK_DOWN },
        { HOT_RESET,  (UINT)'0' },     { HOT_VARIANT, (UINT)'V' },
        { HOT_QUIT,   (UINT)'Q' },
    };
    bool all = true;
    for (const auto& k : keys) {
        if (!RegisterHotKey(nullptr, k.id, mods, k.vk)) {
            MM_PRINT(L"  warn: Ctrl+Alt hotkey id=%d is taken by another app", k.id);
            all = false;
        }
    }
    return all;
}

static void UnregisterHotKeys() {
    for (int id = HOT_INC; id <= HOT_QUIT; ++id)
        UnregisterHotKey(nullptr, id);
}

static int RunUI(const ScanCtx& c) {
    RegisterHotKeys();                 // active in every mode, not just -overlay
    MSG msg = {};
    DWORD last = 0;
    int missed = 0;
    for (;;) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) goto EXIT;
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        DWORD ec = 0;                 // process-level exit is the reliable signal
        if (GetExitCodeProcess(c.p, &ec) && ec != STILL_ACTIVE) {
            MM_PRINT(L"Game process exited. Exiting.");
            break;
        }
        if (g_ui.target && !IsWindow(g_ui.target)) {
            MM_PRINT(L"Minesweeper window closed. Exiting.");
            break;
        }
        if (g_quitRequested) break;

        // V was pressed: re-read with the newly chosen variant right away,
        // instead of waiting up to 0.5s for the normal refresh.
        if (g_variantChanged) {
            g_variantChanged = false;
            Board t;
            if (ProbeOne(c, t)) g_board = t;
            UpdateWindowTitle();
            InvalidateRect(g_ui.hwnd, nullptr, TRUE);
        }

        DWORD now = GetTickCount();
        if (now - last >= 500) {
            last = now;
            Board t;
            if (g_chosenProfile < 0) {
                // No cached variant: keep the full probe running until mines appear.
                ProbeResult r = Probe(c, t, false);
                if (r == ProbeResult::Confirmed || r == ProbeResult::Pending) g_board = t;
            } else {
                if (ProbeOne(c, t)) {
                    g_board = t;
                } else {
                    ProbeResult r = Probe(c, t, false);
                    if (r == ProbeResult::Confirmed || r == ProbeResult::Pending) g_board = t;
                }
            }
            // Injected mode: GetCurrentProcess() is always STILL_ACTIVE, and a
            // NULL target would otherwise leave this thread (and the process)
            // alive forever. Re-enumerate the game window every refresh.
            if (c.injected && c.pid) {
                HWND alive = FindMainWindow(c.pid);
                if (alive) { g_ui.target = alive; missed = 0; }
                else if (++missed >= 10) {
                    MM_PRINT(L"Game window gone; exiting the injected viewer");
                    break;
                }
            }
            RecomputeGeometry();
            UpdateWindowTitle();
            SyncOverlay();
            InvalidateRect(g_ui.hwnd, nullptr, TRUE);
        }
        Sleep(20);
    }

EXIT:
    UnregisterHotKeys();
    if (g_ui.hwnd && IsWindow(g_ui.hwnd)) DestroyWindow(g_ui.hwnd);
    g_ui.hwnd = nullptr;
    return 0;
}

} // namespace mm
