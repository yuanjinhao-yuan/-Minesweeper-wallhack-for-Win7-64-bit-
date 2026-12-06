// mm_core.h --- shared core (included by EXE and DLL)
// Target: Windows 7 x64 built-in MineSweeper.exe
// Read-only: no memory writes, no injected clicks, no window messages
//
// NOTE: Win7 MineSweeper.exe and XP winmine.exe are two totally different builds.
//   XP   : no ASLR, minefield at absolute 0x01005340
//   Win7 : ASLR enabled, minefield behind a multi-level pointer chain; x64/x86 offsets differ
// So everything is read as "module base + RVA + pointer chain", with auto-probe.
//
// Module base is taken from the target PEB via NtQueryInformationProcess, NOT from
// CreateToolhelp32Snapshot: on Win7 a 64-bit caller often gets an empty module
// snapshot for a remote / WOW64 process (ERROR_NO_MORE_FILES, code 18).

#pragma once
#include <windows.h>
#include <tlhelp32.h>
#include <cstdint>
#include <vector>
#include <cstdio>
#include <cwchar>

#ifdef _MSC_VER
// OpenProcessToken / AdjustTokenPrivileges / LookupPrivilegeValueW
// live in advapi32.lib. Auto-link so a bare `cl` command works too.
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

namespace mm {

// ---------------------------------------------------------------- privileges
// Elevating SeDebugPrivilege makes OpenProcess and remote module reads reliable.
// Non-fatal if the process is not elevated; we just continue.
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
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        ok = (GetLastError() != ERROR_NOT_ALL_ASSIGNED);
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
    if (ps == 8) { uint64_t x = 0; if (!ReadRaw(p, a, &x, 8)) return false; v = (uintptr_t)x; return true; }
    uint32_t x = 0; if (!ReadRaw(p, a, &x, 4)) return false; v = (uintptr_t)x; return true;
}

// ---------------------------------------------------------------- PE helpers
static bool LooksLikeModule(HANDLE p, uintptr_t base, bool& is64) {
    IMAGE_DOS_HEADER dos = {};
    if (!ReadRaw(p, base, &dos, sizeof(dos))) return false;
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos.e_lfanew < 0 || dos.e_lfanew > 0x1000) return false;
    IMAGE_FILE_HEADER fh = {};
    if (!ReadRaw(p, base + (uintptr_t)dos.e_lfanew + 4, &fh, sizeof(fh))) return false;
    if (fh.Machine != IMAGE_FILE_MACHINE_AMD64 && fh.Machine != IMAGE_FILE_MACHINE_I386) return false;
    is64 = (fh.Machine == IMAGE_FILE_MACHINE_AMD64);
    return true;
}

typedef long NTSTATUS;
typedef NTSTATUS (WINAPI* NtQueryInformationProcess_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
struct PBI {
    uintptr_t ExitStatus;
    void*     PebBaseAddress;
    uintptr_t AffinityMask;
    uintptr_t BasePriority;
    uintptr_t UniqueProcessId;
    uintptr_t InheritedFromUniqueProcessId;
};

typedef BOOL (WINAPI* IsWow64Process_t)(HANDLE, BOOL*);
static bool TargetIsWow64(HANDLE p) {
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) return false;
    IsWow64Process_t fn = reinterpret_cast<IsWow64Process_t>(
        GetProcAddress(k32, "IsWow64Process"));
    if (!fn) return false;
    BOOL w = FALSE;
    return fn(p, &w) && w != FALSE;
}

// PEB64.ImageBaseAddress = +0x10 (8-byte PVOID)
// PEB32.ImageBaseAddress = +0x08 (4-byte PVOID, WOW64 target)
static bool BaseFromPeb(HANDLE p, uintptr_t& base, bool& is64) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return false;
    NtQueryInformationProcess_t fn = reinterpret_cast<NtQueryInformationProcess_t>(
        GetProcAddress(ntdll, "NtQueryInformationProcess"));
    if (!fn) return false;

    PBI pbi = {}; ULONG len = 0;
    if (fn(p, 0 /* ProcessBasicInformation */, &pbi, sizeof(pbi), &len) < 0) return false;
    if (!pbi.PebBaseAddress) return false;
    uintptr_t peb = (uintptr_t)pbi.PebBaseAddress;

    uintptr_t offsets[2]; uint8_t widths[2];
    if (TargetIsWow64(p)) { offsets[0] = 0x08; widths[0] = 4; offsets[1] = 0x10; widths[1] = 8; }
    else                 { offsets[0] = 0x10; widths[0] = 8; offsets[1] = 0x08; widths[1] = 4; }

    for (int i = 0; i < 2; ++i) {
        uintptr_t v = 0;
        if (!ReadPtr(p, peb + offsets[i], widths[i], v) || !v) continue;
        bool b64 = false;
        if (LooksLikeModule(p, v, b64)) { base = v; is64 = b64; return true; }
    }
    return false;
}

static bool IsGameModule(const wchar_t* n) {
    wchar_t low[256]; lstrcpynW(low, n, 256);
    for (int i = 0; low[i]; ++i)
        if (low[i] >= L'A' && low[i] <= L'Z') low[i] = (wchar_t)(low[i] + 32);
    return wcsstr(low, L"minesweeper") != nullptr || wcsstr(low, L"winmine") != nullptr;
}

// Kept as a fallback only; never the primary path.
static bool BaseFromToolHelp(HANDLE p, DWORD pid, uintptr_t& base, bool& is64) {
    const DWORD flags[2] = { TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                             TH32CS_SNAPMODULE32 };
    for (int k = 0; k < 2; ++k) {
        HANDLE snap = CreateToolhelp32Snapshot(flags[k], pid);
        if (snap == INVALID_HANDLE_VALUE) continue;
        MODULEENTRY32W me = {}; me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                if (!IsGameModule(me.szModule)) continue;
                uintptr_t b = (uintptr_t)me.modBaseAddr;
                bool b64 = false;
                if (LooksLikeModule(p, b, b64)) {
                    base = b; is64 = b64; CloseHandle(snap); return true;
                }
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }
    return false;
}

static bool FindModule(HANDLE p, DWORD pid, uintptr_t& base, bool& is64) {
    base = 0; is64 = false;
    if (BaseFromPeb(p, base, is64)) return true;
    if (BaseFromToolHelp(p, pid, base, is64)) return true;
    return false;
}

// ---------------------------------------------------------------- layout table
// Win7 x64 (VollRagm reversing / CE table):
//   a  = [base + 0xAAA38]
//   gm = [a + 0x18]                       // GameManager
//   mines=[gm+8]  X=[gm+C]  Y=[gm+10]
//   c  = [gm + 0x58]
//   d  = [c + 0x10]
//   e  = [d + 8*x]                       // column x entry
//   f  = [e + 0x10]
//   bomb = *(byte*)(f + rowStride*y)     // 1 = mine
// Win7 x86 uses the same shape with different offsets (0x868B4 RVA chain).
struct Profile {
    const wchar_t* name;
    uintptr_t baseRva;      // 0 = classic XP absolute-address build
    uint8_t   ptrSize;
    uintptr_t offMgr;
    uintptr_t offMines, offW, offH;
    uintptr_t offRoot, offCols;
    uintptr_t colStride, offRows, rowStride;
};

static const Profile kProfiles[] = {
    // name                    baseRva  ps offMgr mines W    H    root cols colStride offRows rowStride
    { L"Win7 x64 (4B row)",    0xAAA38, 8, 0x18, 0x08, 0x0C, 0x10, 0x58, 0x10, 8,        0x10,   4 },
    { L"Win7 x64 (1B row)",    0xAAA38, 8, 0x18, 0x08, 0x0C, 0x10, 0x58, 0x10, 8,        0x10,   1 },
    { L"Win7 x64 (W/H swap)",  0xAAA38, 8, 0x18, 0x08, 0x10, 0x0C, 0x58, 0x10, 8,        0x10,   4 },
    { L"Win7 x86 (52hb)",      0x868B4, 4, 0x10, 0x04, 0x0C, 0x08, 0x44, 0x0C, 4,        0x0C,   1 },
    { L"Win7 x86 (W/H swap)",  0x868B4, 4, 0x10, 0x04, 0x08, 0x0C, 0x44, 0x0C, 4,        0x0C,   1 },
    { L"Classic XP winmine",   0,       4, 0,    0,    0,    0,    0,    0,    0,        0,      0 },
};
static const int kProfileCount = (int)(sizeof(kProfiles) / sizeof(kProfiles[0]));

struct Board {
    int w = 0, h = 0, mines = 0;
    std::vector<uint8_t> cell;       // [y*w+x] : 1 = mine
    wchar_t profile[64] = L"";
};

// stage codes (printed on failure so a wrong build can be diagnosed in one round):
//  1 [base+RVA]  2 [a+offMgr]  3 bad W/H/mines  4 [gm+offRoot]  5 [c+offCols]
//  6 [d+colStride*x]  7 [e+offRows]  8 cell value >1  9 found > declared
// 10 classic XP read failed
static const wchar_t* StageText(int s) {
    switch (s) {
    case 1:  return L"base+RVA is null";
    case 2:  return L"a+offMgr is null";
    case 3:  return L"W/H/mines out of range";
    case 4:  return L"gm+offRoot is null";
    case 5:  return L"c+offCols is null";
    case 6:  return L"column pointer is null";
    case 7:  return L"row pointer is null";
    case 8:  return L"cell value not 0/1";
    case 9:  return L"found > declared mines";
    case 10: return L"XP absolute read failed";
    default: return L"unknown";
    }
}

static int CountOnes(const Board& b) {
    int n = 0; for (uint8_t v : b.cell) n += v; return n;
}

// ---------------------------------------------------------------- classic XP
static inline bool IsClassicMine(uint8_t v) {
    return v == 0x8F || v == 0x8E || v == 0x8D || v == 0x8A || v == 0xCC;
}
static bool ResolveClassic(HANDLE p, Board& b, int& stage) {
    uint32_t w = 0, h = 0, m = 0;
    if (!ReadU32(p, 0x01005334, w) || !ReadU32(p, 0x01005338, h) ||
        !ReadU32(p, 0x010056A4, m)) { stage = 10; return false; }
    if (w < 1 || w > 30 || h < 1 || h > 24 || m < 1 || m >= w * h) { stage = 3; return false; }
    uint8_t raw[24][0x20] = {};
    if (!ReadRaw(p, 0x01005340, raw, sizeof(raw))) { stage = 10; return false; }
    b.w = (int)w; b.h = (int)h; b.mines = (int)m;
    b.cell.assign((size_t)w * h, 0);
    for (int r = 0; r < (int)h; ++r)
        for (int c = 0; c < (int)w; ++c)
            b.cell[(size_t)r * w + c] = IsClassicMine(raw[r][c + 1]) ? 1 : 0;
    return true;
}

// ---------------------------------------------------------------- pointer chain
static bool ResolveChain(HANDLE p, uintptr_t base, const Profile& pr, Board& b, int& stage) {
    uintptr_t a = 0, gm = 0;
    if (!ReadPtr(p, base + pr.baseRva, pr.ptrSize, a) || !a) { stage = 1; return false; }
    if (!ReadPtr(p, a + pr.offMgr,    pr.ptrSize, gm) || !gm) { stage = 2; return false; }

    uint32_t m = 0, w = 0, h = 0;
    if (!ReadU32(p, gm + pr.offMines, m) ||
        !ReadU32(p, gm + pr.offW, w) ||
        !ReadU32(p, gm + pr.offH, h)) { stage = 3; return false; }
    if (w < 1 || w > 30 || h < 1 || h > 24 || m < 1 || m >= w * h) { stage = 3; return false; }

    uintptr_t c = 0, d = 0;
    if (!ReadPtr(p, gm + pr.offRoot, pr.ptrSize, c) || !c) { stage = 4; return false; }
    if (!ReadPtr(p, c + pr.offCols,  pr.ptrSize, d) || !d) { stage = 5; return false; }

    std::vector<uint8_t> cells((size_t)w * h, 0);
    int ones = 0;
    for (uint32_t x = 0; x < w; ++x) {
        uintptr_t e = 0, f = 0;
        if (!ReadPtr(p, d + pr.colStride * x, pr.ptrSize, e) || !e) { stage = 6; return false; }
        if (!ReadPtr(p, e + pr.offRows,       pr.ptrSize, f) || !f) { stage = 7; return false; }
        for (uint32_t y = 0; y < h; ++y) {
            uint8_t v = 0;
            if (!ReadRaw(p, f + pr.rowStride * y, &v, 1)) { stage = 8; return false; }
            if (v > 1) { stage = 8; return false; }
            cells[(size_t)y * w + x] = v;
            ones += v;
        }
    }
    if (ones > (int)m) { stage = 9; return false; }
    b.w = (int)w; b.h = (int)h; b.mines = (int)m; b.cell = cells;
    return true;
}

static int g_chosenProfile = -1;

// Re-read only the layout that already matched (cheap enough for a 0.5s refresh)
static bool ProbeOne(HANDLE p, uintptr_t base, Board& out) {
    if (g_chosenProfile < 0 || g_chosenProfile >= kProfileCount) return false;
    const Profile& pr = kProfiles[g_chosenProfile];
    int stage = 0; Board t;
    bool ok = pr.baseRva == 0 ? ResolveClassic(p, t, stage)
                              : ResolveChain(p, base, pr, t, stage);
    if (!ok) return false;
    lstrcpynW(t.profile, pr.name, 64);
    out = t;
    return true;
}

// Try every profile; pick the one whose found-mine count is closest to declared.
static bool Probe(HANDLE p, uintptr_t base, Board& out, bool verbose = true) {
    int best = -100000, bestIdx = -1; Board bestB;
    for (int i = 0; i < kProfileCount; ++i) {
        int stage = 0; Board t;
        bool ok = kProfiles[i].baseRva == 0
                    ? ResolveClassic(p, t, stage)
                    : ResolveChain(p, base, kProfiles[i], t, stage);
        if (verbose) {
            if (ok) {
                wprintf(L"  [OK]   %-22s  %dx%d  mines=%d  found=%d\n",
                        kProfiles[i].name, t.w, t.h, t.mines, CountOnes(t));
            } else {
                wprintf(L"  [skip] %-22s  stage=%d  %s\n",
                        kProfiles[i].name, stage, StageText(stage));
            }
        }
        if (!ok) continue;
        int ones = CountOnes(t);
        int dist = (ones > t.mines) ? ones - t.mines : t.mines - ones;
        int score = 100 - dist * 3 + (ones > 0 ? 20 : 0);
        if (score > best) {
            best = score; bestIdx = i; bestB = t;
            lstrcpynW(bestB.profile, kProfiles[i].name, 64);
        }
    }
    if (bestIdx < 0) return false;
    g_chosenProfile = bestIdx;
    out = bestB;
    return true;
}

// ---------------------------------------------------------------- process / window
static DWORD FindPid() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe = {}; pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (lstrcmpiW(pe.szExeFile, L"MineSweeper.exe") == 0 ||
                lstrcmpiW(pe.szExeFile, L"winmine.exe") == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

struct EnumCtx { DWORD pid; HWND best; int area; };
static BOOL CALLBACK EnumTop(HWND h, LPARAM lp) {
    EnumCtx* ctx = (EnumCtx*)lp;
    DWORD pid = 0; GetWindowThreadProcessId(h, &pid);
    if (pid != ctx->pid || !IsWindowVisible(h) || GetParent(h) != nullptr) return TRUE;
    RECT r = {}; GetClientRect(h, &r);
    int a = (r.right - r.left) * (r.bottom - r.top);
    if (a > ctx->area) { ctx->area = a; ctx->best = h; }
    return TRUE;
}
static HWND FindMainWindow(DWORD pid) {
    EnumCtx c = { pid, nullptr, 0 };
    EnumWindows(EnumTop, (LPARAM)&c);
    return c.best;
}

// ---------------------------------------------------------------- drawing
static Board g_board;
static HINSTANCE g_inst = nullptr;
static const wchar_t* kClass = L"MineMarkerX64";

struct UI {
    HWND hwnd = nullptr;
    HWND target = nullptr;
    bool overlay = false;
    int  cell = 28;
    int  ox = 20, oy = 90;
};
static UI g_ui;

static void DrawBoard(HDC hdc, const RECT& rc) {
    const int pad = 8;
    HBRUSH bg   = CreateSolidBrush(g_ui.overlay ? RGB(0,0,0) : RGB(245,245,245));
    HBRUSH red  = CreateSolidBrush(RGB(225, 35, 35));
    HBRUSH safe = CreateSolidBrush(RGB(238, 238, 238));
    HPEN   grid = CreatePen(PS_SOLID, 1, RGB(190,190,190));
    HPEN   xp   = CreatePen(PS_SOLID, 2, RGB(255,255,255));
    HBRUSH oldB = (HBRUSH)SelectObject(hdc, bg);
    HPEN   oldP = (HPEN)SelectObject(hdc, grid);
    FillRect(hdc, &rc, bg);

    if (!g_ui.overlay) {
        wchar_t title[160];
        swprintf(title, 160, L"%dx%d   mines %d   found %d   [%s]",
                 g_board.w, g_board.h, g_board.mines, CountOnes(g_board), g_board.profile);
        SetBkMode(hdc, TRANSPARENT);
        TextOutW(hdc, pad, pad, title, (int)wcslen(title));
    }

    const int cs = g_ui.cell, ox = g_ui.overlay ? g_ui.ox : pad,
              oy = g_ui.overlay ? g_ui.oy : pad + 20;
    for (int y = 0; y < g_board.h; ++y) {
        for (int x = 0; x < g_board.w; ++x) {
            int l = ox + x * cs, t = oy + y * cs, r = l + cs, b = t + cs;
            bool mine = (y * g_board.w + x < (int)g_board.cell.size()) &&
                        g_board.cell[(size_t)y * g_board.w + x] != 0;
            if (g_ui.overlay) {
                if (!mine) continue;
                SelectObject(hdc, red);
                Rectangle(hdc, l + 1, t + 1, r - 1, b - 1);
                SelectObject(hdc, xp);
                MoveToEx(hdc, l + 4, t + 4, nullptr); LineTo(hdc, r - 4, b - 4);
                MoveToEx(hdc, r - 4, t + 4, nullptr); LineTo(hdc, l + 4, b - 4);
            } else {
                SelectObject(hdc, mine ? red : safe);
                SelectObject(hdc, grid);
                Rectangle(hdc, l, t, r, b);
                if (mine) {
                    SelectObject(hdc, xp);
                    MoveToEx(hdc, l + 6, t + 6, nullptr); LineTo(hdc, r - 6, b - 6);
                    MoveToEx(hdc, r - 6, t + 6, nullptr); LineTo(hdc, l + 6, b - 6);
                }
            }
        }
    }
    SelectObject(hdc, oldB); SelectObject(hdc, oldP);
    DeleteObject(bg); DeleteObject(red); DeleteObject(safe);
    DeleteObject(grid); DeleteObject(xp);
}

static LRESULT CALLBACK WndProc(HWND h, UINT m, WPARAM wp, LPARAM lp) {
    switch (m) {
    case WM_PAINT: {
        PAINTSTRUCT ps; HDC dc = BeginPaint(h, &ps);
        RECT rc; GetClientRect(h, &rc);
        DrawBoard(dc, rc);
        EndPaint(h, &ps);
        return 0;
    }
    case WM_NCHITTEST:
        return g_ui.overlay ? HTTRANSPARENT : DefWindowProcW(h, m, wp, lp);
    case WM_KEYDOWN:
        if (!g_ui.overlay) break;
        switch (wp) {
        case VK_ADD: case VK_OEM_PLUS:  g_ui.cell += 1; break;
        case VK_SUBTRACT: case VK_OEM_MINUS: if (g_ui.cell > 6) g_ui.cell -= 1; break;
        case VK_LEFT:  g_ui.ox -= 1; break;
        case VK_RIGHT: g_ui.ox += 1; break;
        case VK_UP:    g_ui.oy -= 1; break;
        case VK_DOWN:  g_ui.oy += 1; break;
        case '0':      g_ui.cell = 24; g_ui.ox = 20; g_ui.oy = 90; break;
        default: break;
        }
        wprintf(L"  geometry: cell=%d  offset=(%d,%d)   [+/- size, arrows move, 0 reset]\n",
                g_ui.cell, g_ui.ox, g_ui.oy);
        InvalidateRect(h, nullptr, TRUE);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static bool RegisterClass() {
    WNDCLASSEXW wc = {}; wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance   = g_inst;
    wc.lpszClassName = kClass;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    if (RegisterClassExW(&wc)) return true;
    return GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
}

static void SyncOverlay();   // forward decl; CreateUI aligns immediately

static bool CreateUI(HWND target, bool overlay) {
    g_ui.target = target; g_ui.overlay = overlay; g_ui.cell = overlay ? 24 : 28;
    if (!RegisterClass()) return false;
    int w, h;
    if (overlay && target) {
        RECT rc = {}; GetClientRect(target, &rc);
        w = rc.right; h = rc.bottom;
        g_ui.hwnd = CreateWindowExW(
            WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            kClass, L"MineMarker Overlay", WS_POPUP,
            0, 0, w, h, nullptr, nullptr, g_inst, nullptr);
        if (!g_ui.hwnd) return false;
        SetLayeredWindowAttributes(g_ui.hwnd, RGB(0,0,0), 210, LWA_ALPHA | LWA_COLORKEY);
        SyncOverlay();
        ShowWindow(g_ui.hwnd, SW_SHOWNOACTIVATE);
    } else {
        w = g_board.w * g_ui.cell + 16 + 20;
        h = g_board.h * g_ui.cell + 16 + 60;
        g_ui.hwnd = CreateWindowExW(0, kClass, L"MineMarker x64 - Minefield View",
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            CW_USEDEFAULT, CW_USEDEFAULT, w, h,
            nullptr, nullptr, g_inst, nullptr);
        if (!g_ui.hwnd) return false;
    }
    return true;
}

static void SyncOverlay() {
    if (!g_ui.overlay || !g_ui.target || !g_ui.hwnd) return;
    RECT rc = {}; GetClientRect(g_ui.target, &rc);
    POINT pt = { 0, 0 }; ClientToScreen(g_ui.target, &pt);
    SetWindowPos(g_ui.hwnd, HWND_TOPMOST, pt.x, pt.y, rc.right, rc.bottom,
                 SWP_NOACTIVATE | SWP_SHOWWINDOW);
}

static int RunUI(HANDLE p, uintptr_t base) {
    MSG msg = {}; DWORD last = 0;
    for (;;) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_QUIT) return 0;
            TranslateMessage(&msg); DispatchMessageW(&msg);
        }
        if (g_ui.target && !IsWindow(g_ui.target)) {
            wprintf(L"Minesweeper window closed. Exiting.\n");
            return 0;
        }
        DWORD now = GetTickCount();
        if (now - last >= 500) {
            last = now;
            Board t;
            // Before the game lays mines (Win7 lays them on first click), keep
            // running the full probe so a wrong early guess cannot get cached.
            if (CountOnes(g_board) == 0) {
                if (Probe(p, base, t, false)) g_board = t;
            } else if (ProbeOne(p, base, t) || Probe(p, base, t, false)) {
                g_board = t;
            }
            SyncOverlay();
            InvalidateRect(g_ui.hwnd, nullptr, TRUE);
        }
        Sleep(20);
    }
}

} // namespace mm
