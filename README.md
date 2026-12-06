# 适用于win 7 64位的扫雷外挂程序
A pure read-only C++ memory overlay tool for Win7 x64 Minesweeper. Using PEB base address and multi-level pointer chains, no memory modification.
MineMarker x64 🚩
https://img.shields.io/badge/Platform-Windows%207%20x64-blue.svg
https://img.shields.io/badge/Language-C%2B%2B17-orange.svg
https://img.shields.io/badge/License-MIT-green.svg

MineMarker x64 是一款针对 Windows 7 x64 自带扫雷（MineSweeper.exe）的开源辅助工具。
<img width="1272" height="715" alt="屏幕截图 2026-12-06 125557" src="https://github.com/user-attachments/assets/29c39a19-f730-42b7-854d-03e70c16d903" />
<img width="1218" height="658" alt="屏幕截图 2026-12-06 142258" src="https://github.com/user-attachments/assets/2d1e1cf3-5ac0-4996-9ace-55b51cabe234" />
使用方式必须要先打开扫雷，点开一个格子。然后再启动应用，确认 DII 和 C++应用在同目录。最高可支持9×9到20×20的格子。暂不支持最高难度。
与市面上常见的“自动代打”或“内存篡改”外挂不同，本项目秉持纯只读、不破坏游戏平衡的原则。它通过底层的内存读取技术，将隐藏在内存中的雷区数据可视化，让玩家在享受逻辑推理乐趣的同时，免受“二选一”盲猜的折磨。
⚠️注意:杀软可能会报毒，项目本身无毒，但有DLL注入高危操作，请停止杀软或将DLL和exe文件加入白名单
⚠️ 免责声明：本项目仅供计算机底层原理学习、逆向工程与安全研究使用。请勿将相关技术用于任何商业外挂、黑产或破坏计算机信息系统的非法用途。

✨ 核心特性 (Features)
纯只读安全机制：全程仅调用 ReadProcessMemory，绝不修改游戏内存、不篡改棋盘状态、不修改计时器。

零输入干扰：无 SendMessage / PostMessage / mouse_event，不自动点击、不自动插旗。

双重呈现模式：

独立面板（默认）：通过纯 GDI 绘制的独立窗口展示雷区。

透明覆盖层（-overlay）：吸附在扫雷窗口上的鼠标穿透透明层，精准对齐。

动态寻址与多布局自校准：绕过 ASLR，通过 PEB（进程环境块）获取模块基址；内置 6 套 Profile 探测机制，自动适配不同版本的 Win7 x64 扫雷。

EXE / DLL 双形态：提供独立外部读取器（最安全），以及支持 -inject 强制注入的 DLL 模式（用于测试内部读取）。

🛠️ 技术架构 (Technical Architecture)
本项目的核心难点在于脱离符号表，在 64 位系统中精准定位动态内存：

进程附着与提权：通过 CreateToolhelp32Snapshot 查找进程，利用 SeDebugPrivilege 提权以确保跨完整性级别读取。

基址获取：废弃了在 Win7 x64 下容易失效的 ToolHelp 模块快照，改用 NtQueryInformationProcess 读取 PEB 中的 ImageBaseAddress。

多级指针解析：针对 Win7 x64 扫雷的 GameManager 结构，实现多级指针链的偏移解析（详见源码 mm_core.h）。

步长校准：实机调试发现雷标记数组的 rowStride 为 1 而非通常的 4，代码中内置了自动探测逻辑。

DLL 注入：通过 VirtualAllocEx + WriteProcessMemory + CreateRemoteThread 经典链路实现 DLL 注入，并在 DllMain 中使用 DisableThreadLibraryCalls 避免死锁。

🚀 编译与运行 (Build & Usage)
编译环境
Visual Studio 2019/2022 (MSVC x64) 或 MinGW-w64

项目已提供 build_x64.bat，纯 ASCII 编写，可直接双击编译。

运行方式
1. 外部只读模式（推荐）：

cmd
mine_marker_x64.exe
(注：需保证 MineSweeper.exe 已在运行，程序会自动寻找并附着)

2. 透明覆盖层模式：

cmd
mine_marker_x64.exe -overlay
3. DLL 注入模式（慎用，仅限测试）：

cmd
mine_marker_x64.exe -inject

