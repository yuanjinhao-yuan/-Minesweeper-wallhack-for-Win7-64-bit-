# MineMarker 修复版说明

本包针对原代码做了三轮修改：**高级棋盘不适配**、**DLL 注入失效**、**叠在游戏窗口上显示错乱（改为主动弹独立 GUI 窗口）**。所有源码保持只读（不写游戏内存、不模拟点击）。
⚠️注意:杀软可能会报毒，项目本身无毒，但有DLL注入高危操作，请停止杀软或将DLL和exe文件加入白名单
⚠️ 免责声明：本项目仅供计算机底层原理学习、逆向工程与安全研究使用。请勿将相关技术用于任何商业外挂、黑产或破坏计算机信息系统的非法用途。
<img width="1164" height="674" alt="屏幕截图 2026-12-06 190839" src="https://github.com/user-attachments/assets/c04b0bba-de38-49e9-9b22-e1f2899c73d1" />
<img width="1218" height="658" alt="屏幕截图 2026-12-06 142258" src="https://github.com/user-attachments/assets/f16bfc25-73c2-44e6-a3ec-b2a587bd2725" />
<img width="1272" height="715" alt="屏幕截图 2026-12-06 125557" src="https://github.com/user-attachments/assets/9e32b08d-9d4d-4ef7-a4e6-a5f3f32b7579" />



## 文件清单

| 文件 | 说明 |
| --- | --- |
| `mm_core.h` | 共享核心：布局探测、内存读取、UI |
| `mine_marker_x64.cpp` | 主程序源码，**同时**用于编译 x64 与 x86 两个 EXE |
| `mine_marker_dll.cpp` | 注入 DLL 源码，**同时**用于编译 x64 与 x86 两个 DLL |
| `build_all.bat` | 一键构建全部 4 个产物（推荐） |
| `build_x64.bat` | 单独构建 x64 一对 |
| `build_x86.bat` | 单独构建 x86 一对 |

## 一、高级棋盘（专家 30×16 / 自定义大棋盘）

### 原来的问题

1. **二维棋盘方向写死**：`ResolveChain` 固定按「外层 = 列、内层 = 行」遍历，且外层指针数组步长固定、单元格步长只试 1/4 字节。初级 9×9、中级 16×16 因为 `w == h`，行列互换看不出差别；一到高级 30×16（`w != h`），外层数组就有 30 项而真实只有 16 项，读越界后直接 `stage=6/8/9/11` 全军覆没。
2. **W/H 字段顺序写死**：`gm+0x0C` / `gm+0x10` 谁是宽谁是高只准备了一个互换候选，且尺寸上限 `h <= 24` 会在读反时直接拒掉。
3. **XP 分支难度白名单**：`IsClassicDifficulty` 只认 9×9/16×16/30×16 三种预设，任何自定义棋盘（含自定义雷数的高级局）一律 `stage=3` 拒绝。
4. **UI 固定格子尺寸**（独立面板 28px / 浮层 24px）：30 列需要 840+ 像素，而独立窗口按 `w*cell` 直接当窗口尺寸，客户区还要扣掉标题栏和边框，最右一列和最下一行被裁掉；overlay 模式固定 `ox=20, oy=90, cell=24`，高级棋盘右半边直接画到窗口外。

### 修法

- 把布局拆成 `Layout`（固定偏移）+ `Variant`（**外层是行还是列** × **W/H 是否互换** × **单元格步长 1/4 字节**），`Probe` 自动遍历全部与位宽兼容的变体，用「雷数 = 声明数」或「全 0 未布雷」判定命中，命中后缓存变体名，之后每 0.5s 只重放这一个。日志里会打印 `Win7 x64 WH row s=1` 这样的变体名，便于对照。
- 尺寸校验按 Win7/XP 自定义棋盘的真实上限 30×24（配合 W/H 互换变体，字段读反时不再被一律拒掉），去掉 XP 难度白名单，改用范围校验 + 雷数一致性校验防误命中；XP 棋盘缓冲区改为按高度动态分配。保留这个上限还有一个作用：把 30×16 误读成 16×30 的"转置伪命中"会因为 `h > 24` 被直接淘汰。
- UI 按屏幕工作区 / 目标客户区**自动计算格子大小并居中**，`AdjustWindowRectEx` 计算真实窗口尺寸；棋盘尺寸变化时自动调整窗口。热键 `+/-`、方向键改为在自动基准上做相对微调，`0` 恢复自动。

## 二、DLL 注入（原 `DII` 应为 `DLL`）

### 原来的问题

1. **只产出 x64 DLL，而 Win7 自带 `MineSweeper.exe` 基本都是 32 位 WOW64 进程**：`InjectDll` 里的 `TargetIsWow64` 检查直接拒绝，`-inject` 在真实目标上必定失败。64 位 DLL 无论如何都加载不进 32 位进程。
2. **远程 `LoadLibraryW` 地址算错**：原代码取本地（64 位）`kernel32` 的 RVA 加到目标同名模块基址上；WOW64 进程里 32/64 位模块同名，选错基址就会跳到非法地址，轻则注入失败、重则把游戏搞崩。
3. **导出函数解析不可靠**：`LoadLibraryExW(DONT_RESOLVE_DLL_REFERENCES)` 要求注入器能加载同位 DLL；x86 下 `MineMarkerStart` 带 `__stdcall` 装饰（MSVC 是 `_MineMarkerStart@4`，MinGW 是 `MineMarkerStart@4`），`GetProcAddress("MineMarkerStart")` 拿不到。
4. 窗口类名、日志文件名没有区分位宽，x86/x64 混用时互相覆盖。

### 修法

- 新增 x86 构建产物：`mine_marker_x86.exe` + `mine_marker_x86.dll`。`build_all.bat` 一次产出 4 个文件。
- x64 EXE 检测到目标是 32 位时，**自动启动 `mine_marker_x86.exe -inject`**，由同位的 32 位注入器用经典 `CreateRemoteThread` 加载 32 位 DLL，彻底绕开 64→32 远程线程的兼容性坑；找不到 x86 注入器时明确提示并回退到外部只读模式（仍可用）。
- 远程 `kernel32` 基址按 **PE 机器类型过滤**（`FindRemoteModuleBase(..., want64)`），同名模块不会再选错。
- 注入器**直接解析 DLL 文件的 PE 导出表**取 `MineMarkerStart` 的 RVA，不再 `LoadLibraryExW`；候选名覆盖 `MineMarkerStart` / `_MineMarkerStart@4` / `MineMarkerStart@4`，两种工具链、两种架构都能命中。同时校验 DLL 的 `Machine` 与目标位宽一致，避免拿错文件。
- 窗口类名、日志名带位宽后缀（`MineMarkerX64Dll` / `MineMarkerX86Dll`，`mine_marker_dll_x64.log` / `mine_marker_dll_x86.log`）；注入的 DLL 不再在游戏进程里调用 `LoadLibrary("shcore.dll")`。
- 保留原有安全设计：`DllMain` 不建线程，工作线程在第二个远程线程里启动，退出时用 `FreeLibraryAndExitThread` 原子卸载。

## 三、主动弹出独立 GUI 窗口（本次改动）

### 原来的问题

`-overlay` 会创建一个 `WS_EX_LAYERED | WS_EX_TRANSPARENT` 的透明窗口，`SyncOverlay()` 用 `ClientToScreen` 把它贴到游戏客户区上。Win7 的 Aero 边框、DPI 缩放、客户区原点偏移都会让"我们画的格子"和"游戏真实格子"错开，红 X 压在两格中间；再叠加 `ox=20 / oy=90 / cell=24` 这组固定参数，看起来就是一团乱。而且 9×9 时 `w == h`，行列方向不同的多个变体**雷数完全相同**，程序按表序挑中的可能是转置布局，红 X 的位置整体镜像。

另外程序是 CONSOLE 子系统，运行时先弹一个黑色 cmd 窗口，棋盘反而挤在后面。

### 修法

- **EXE 改为 WINDOWS 子系统（入口 `wWinMain`）**：运行后不创建控制台，直接、主动弹出一个标准窗口，`SetForegroundWindow` 把它带到前台。找不到游戏 / 读不到模块 / 探测失败时会弹 MessageBox 提示，不会"什么都不发生"。
- **窗口完全独立**：删除 `WS_EX_LAYERED / WS_EX_TRANSPARENT / WS_EX_TOOLWINDOW`、`WM_NCHITTEST → HTTRANSPARENT` 和 `SyncOverlay()` 的跟随逻辑。窗口按屏幕工作区计算格子大小、自动居中，用 `AdjustWindowRectEx` 算真实窗口尺寸；棋盘变化时自动调整窗口。它再也不会贴到游戏窗口上，因此不存在对齐问题。
- **窗口里画完整棋盘**：雷 = 红底白 X；安全格 = 灰底并显示周围雷数（经典配色）；未布雷 = 蓝灰底 `?` + `WAITING FOR FIRST CLICK`。顶部两行状态显示尺寸、雷数、变体名、候选数和快捷键，标题栏同步显示。
- **`-overlay` 语义改变**：不再是游戏浮层，而是"同一个独立窗口 + 置顶"（`WS_EX_TOPMOST`）。不加参数就是普通独立窗口。
- **`V` 键切换布局变体**：`Probe` 现在收集**所有**命中的变体（`g_candidates`），默认按 `!swapWH`、宽 ≥ 高打分挑选；9×9/16×16 无法自动区分行列方向时，按 `V`（或窗口聚焦时直接按 `V`）循环切换，立即重读并刷新，标题栏显示 `V 2/4` 这样的进度。
- **诊断不丢**：所有 `MM_PRINT` 同时写入 EXE 同目录的 `mine_marker_x64.log` / `mine_marker_x86.log`（UTF-16LE BOM，记事本可开）。需要实时看 `[OK]/[skip] stage=` 时加 `-console`，会 `AllocConsole()` 挂一个控制台。`stage=8` 还会打印实际读到的 `byte=0xXX`，方便判断格子是不是用了非 0/1 编码。
- 全局热键不再限于 overlay 模式，任何模式下都注册；窗口聚焦时也可直接用键盘 `+/-`、方向键、`0`、`V`、`Q`。

## 编译

```bat
:: 方式 A（推荐，MSVC 2017+，脚本用 vswhere 自动找 vcvarsall）
build_all.bat

:: 方式 B（MSVC 手动）
::   在 "x64 Native Tools Command Prompt" 里运行 build_x64.bat
::   在 "x86 Native Tools Command Prompt" 里运行 build_x86.bat

:: 方式 C（MinGW-w64，需同时安装 x86_64 和 i686 两套 g++）
build_all.bat mingw
```

要求 C++17、`/MT`（或 `-static-libgcc -static-libstdc++`）静态 CRT，裸 Win7 不需要 VC++ 运行库。

EXE 以 **WINDOWS 子系统**链接：MSVC 用 `/link /SUBSYSTEM:WINDOWS`，MinGW 用 `-mwindows`（配合 `-municode` 选择 `wWinMain`）。**DLL 不加这些选项**，否则会破坏导出。构建脚本已经按此配置好。

### 构建脚本排错

- `'""C:\Program' 不是内部或外部命令`：早期 `build_all.bat` 用 `cmd /c "call ""%VCVARS%"" x64 && ..."`，当 `vcvarsall.bat` 位于 `C:\Program Files (x86)\...` 时，cmd 会剥掉最外层引号，把 `""C:\Program` 当成命令名。现已改为 `call :MSVC_PAIR` 子过程，直接 `call "%VCVARS%" x64`，并给每个架构套一层 `setlocal`，第二次 `vcvarsall x86` 从干净环境启动，不会把 x64 工具链残留在 PATH 里。
- `cl.exe not available after "vcvarsall x64/x86"`：在 VS Installer 里勾选「使用 C++ 的桌面开发」以及对应的 x86 / x64 工具集；`build_all.bat` 需要两个工具集都在。
- 兜底：分别在「x64 Native Tools Command Prompt」和「x86 Native Tools Command Prompt」里手动运行 `build_x64.bat`、`build_x86.bat`，效果与一键脚本完全相同。

## 使用

```bat
mine_marker_x64.exe               :: 直接弹出独立 GUI 棋盘窗口（推荐）
mine_marker_x64.exe -overlay      :: 同一个窗口，始终置顶
mine_marker_x64.exe -inject       :: 自动按目标位宽注入对应 DLL
mine_marker_x64.exe -console      :: 额外挂控制台，实时看探测日志
```

**先启动游戏，再运行本工具。** 双击 EXE 或从 cmd 启动都只会弹出那一个棋盘窗口，不再有黑控制台（除非加了 `-console`）。

窗口里怎么看：

| 显示 | 含义 |
| --- | --- |
| 红底白 X | 雷 |
| 灰底数字 1–8 | 安全格，数字 = 周围 8 格的雷数 |
| 蓝灰底 `?` | 还没布雷（Win7 第一次点击后才布雷） |
| 顶部 `CONFIRMED` / `WAITING FOR FIRST CLICK` | 当前读取状态 |

快捷键（`Ctrl+Alt+`，或窗口聚焦时直接按）：

```
+ / -   放大 / 缩小格子        方向键   平移棋盘
V       切换布局变体（雷位置看起来左右/上下颠倒时按它）
0       恢复自动布局           Q       退出
```

- **9×9 / 16×16 棋盘 `w == h`，行列方向和转置后的雷数完全一样，程序无法自动分辨**。日志里会写 `4 layout variant(s) matched`，标题栏显示 `V 1/4`。若红 X 位置和游戏画面镜像，按 `V` 逐个切（一般 1–3 次就对上），每次立即重读。30×16 高级局 `w != h`，不存在这个歧义。
- 注入需要管理员权限（游戏若以更高完整性级别运行，工具也要提权）。注入后的 DLL 同样弹独立窗口，日志写在 DLL 同目录。
- 默认每 0.5s 刷新一次，游戏关闭时窗口自动退出。

## 诊断与已知限制

- **日志位置**：EXE 同目录 `mine_marker_x64.log` / `mine_marker_x86.log`；注入 DLL 同目录 `mine_marker_dll_x64.log` / `mine_marker_dll_x86.log`。UTF-16LE，记事本直接打开。想实时看就加 `-console`。
- 探测失败时日志里会打印每个变体的 `stage=` 编号，含义见 `mm_core.h` 的 `StageText`。把 `Module base` 那行和所有 `[skip]` 行发回来即可定位。
- 若窗口全是 `?` 或弹「No memory layout matched」：看日志里的 `[skip] ... stage=8 ... (byte=0xXX)`。如果字节不是 0/1（例如 `0x8F`），说明这个版本的格子用了状态位编码，需要补一个取值映射——把那个 `0xXX` 发我即可。
- `0xAAA38`（x64）/ `0x868B4`（x86）来自特定 Win7 版本。RTM / SP1 / 语言包 / Winaero 等改版可能偏移不同；此时在 `kLayouts` 里加一行新 `Layout`，变体探测会自动覆盖行列方向、W/H 顺序和步长组合。
- 自定义棋盘依赖「雷数一致性」判定，且尺寸上限 30×24（Win7/XP 自定义上限），这个上限同时用来淘汰 30×16 被误读成 16×30 的转置伪命中。
- 构建脚本里 `MSVC_PAIR` 的 `setlocal` 隔离、GUI 子系统入口等改动都在上一轮排错基础上完成；如果链接报 `unresolved external symbol WinMain`，检查 `/link /SUBSYSTEM:WINDOWS`（MSVC）或 `-mwindows -municode`（MinGW）是否只加在 EXE、没加到 DLL。
- 本工具只做可视化，不替你点格子、不插旗、不发窗口消息。
