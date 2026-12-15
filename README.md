# PokeAlliance — Anti-Cheat / Anti-Analysis Audit

Static analysis: `PokeAlliance_gl.exe`, 2026-11-25 (x86-64 PE, 111,984,640 bytes, base `0x7ff66d7a0000`, MSVC C++, Themida-packed). Last updated 2026-12-15.
Everything live in this document is 2026-12-01, build `0x6b0e3a8e` (36,767,792 B), except the GM bot check and the `0x638` cadence in §2.4 and §3, observed 2026-12-14 on build `0x6b179c9d` (12-08, 36,926,512 B).

PokeAlliance is a PokeTibia, an OTCv8-based Pokémon MMO with a large botting scene. It does not stop you from debugging, hooking or tampering in any readable code. What exists instead is reporting: on request the client enumerates running processes, loaded modules and window titles, and at login it uploads a hardware fingerprint. Every punitive decision is made server-side. Two things are local: a scanner that reports the processes holding a handle to the client, including their command lines, and a hypervisor check that nothing calls.

Across seven logged-in sessions (six on 2026-12-01, one on 2026-12-14): the scanner fires, the worker has a caller, the disk serial comes from `\\.\PhysicalDrive0`–`31` at login, the Authenticode/hash step runs, the `0x638` report was read off the wire field by field, and a session that ends before the trigger is never reported. On 2026-12-14 the GM bot check arrived as a `0x639` pinned-text popup answered in normal chat — not as the `0x5EA` visual check (§2.4).

One methodological caveat applies to every absence claim below. The client resolves imports by hash: `GetProcAddress`, `LoadLibraryA` and `VirtualProtect` are not strings anywhere in the image, yet are certainly used. A missing name therefore proves little, and each absence here is stated as *not found*, never as *does not exist*. The only `GetProcAddress` hits in the file are substrings of `glGetProcAddressREGAL` in the REGAL GL extension table. §7 lists the regions where no search can reach at all.

**Contents.** §1 Verdict · §2 Server-controlled inventory · §3 The `0x638` scanner · §4 Fingerprinting · §5 The client's own detectors · §6 What does not exist · §7 Limits · §8 Conclusion · §9 Open items · Address index in `ADDRESSES.md`.

## 1. Verdict

| Technique | How it was searched | Result |
| --- | --- | --- |
| `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `OutputDebugStringA/W` | ASCII + UTF-16 over `.rdata`, `.data`, `.S,s` | Not found. Weak on its own — hash-resolved — but consistent with the absence of any debugger branch |
| `NtSetInformationThread` (ThreadHideFromDebugger) | ASCII + UTF-16 | Not found |
| PEB `BeingDebugged` / `NtGlobalFlag` | `gs:[0x60]` patterns for every register form (`65 48 8B 04/0C/14/1C/24/2C/34/3C 25 60 00 00 00`) over `.text` | Zero matches |
| Timing traps (QPC / RDTSC deltas) | Every `0F 31` in `.text`: 25 sites in 15 functions | No delta check tied to a debugger test |
| `INT3` (0xCC) scan / `.text` CRC | Pattern scan + the only hashing path in the client | Not found. The only file hashing is the Authenticode/SHA-256 path applied to other processes (§3) |
| IAT / inline hook detection | String census + module list | Not found. The import table is a decoy — 35 DLLs, one thunk each |
| VM / sandbox detection | Hypervisor brand strings + every `0F A2` (46 sites) | **Present** — `0x8c7800` (§5) |
| Kernel driver / watchdog | `.sys`, `\Device\`, `NtLoadDriver`, `SeLoadDriverPrivilege` | Not found |
| `ReadProcessMemory`, `WriteProcessMemory`, `CreateRemoteThread`, `SetWindowsHookEx`, `GetAsyncKeyState`, `Thread32First` | ASCII + UTF-16 | Not found as names. No readable path reads or writes another process's memory either |
| `NtQuerySystemInformation`, `NtQueryInformationProcess` | ASCII + UTF-16 | **Present as strings** — `0x208dfe0` and `0x209f380`. Both **observed live** 2026-12-01: class `0x40` twice, class `0x3C` four times, all from the client (§2.3) |
| `OpenProcess` | ASCII + UTF-16 | Not a string. Hash-resolved; **observed live** 2026-12-01 — ten calls in one session: one at `+0.12 s` from a non-client module, nine from the scan worker with `0x1000`, eight of those on other processes (§3) |
| `CreateToolhelp32Snapshot`, `Module32First`, `Module32Next` | ASCII + UTF-16 | **Present as strings** — `0x1eaaba0`, `0x1eaabc0`, `0x1eaabd0`. The `0x50` collector's first call takes `(2, 0)` and walks a 0x130-byte entry, the toolhelp process-snapshot shape. **Never observed from the client** — every live hit was `fromClient: false`, from the GPU driver (§2.3) |
| `VirtualProtect`, `VirtualAlloc`, `AddVectoredExceptionHandler` | ASCII + UTF-16 | Not found as names, yet a guard-page handler exists at `0x8c7720` |
| Screenshot capability | `doScreenshot`, `screenshot` | **Present** — RTTI symbols for `GraphicalApplication::doScreenshot(std::string, std::function<void(bool)>)` at `0x2361cd3`, `0x23ee22a` (§7) |
| `QueryPerformanceCounter` | ASCII | Present at `0x4f97d46`, inside `.S,s`, where no reference can be resolved |
| Process enumeration (`0x50`) | Dispatcher decompilation | **Present**, server-triggered. Not observed live (§2.3) |
| Module enumeration (`0x51`) | Dispatcher decompilation | **Present**, server-triggered. Not observed live (§2.3) |
| Window-title enumeration (`0x52`) | Dispatcher decompilation | **Present**, server-triggered. Not observed live (§2.3) |
| Process handle-table scan (`0x638`) | Dispatcher decompilation | **Present — and it fires.** Handler `0x808370` (§3). Observed 2026-12-01 at `+106.76 s` after process start in a 173 s session, and again at `+27.24 s` in an 86 s session, 5 ms after the inbound trigger packet. **Did not fire in any of the four short sessions** (5.6 s, 5.5 s, 14 s, 14 s), which all ended before a trigger arrived (§3) |
| Command-line capture of other processes | `NtQueryInformationProcess` class `0x3C` | **Present — and it fires.** Reader `0x8c87a0` (§3). Four command lines read in that same burst, one of them the analyst's own runner |
| File hashing + Authenticode verification of other processes | `WinVerifyTrust` string at `0x53691a2` | **Present — and it fires.** `WinVerifyTrust` plus 24 `BCryptHashData` calls, 5 ms after the command-line reads. The 64-hex digest each record carries is the target's on-disk SHA-256, verified against five files (§3) |
| Memory-tamper tripwire (guard page) | Handler `0x8c7720` | **Present but inert** — the flag it sets is never read (§5) |
| Hardware fingerprint | Collector strings + registry anchors | **Present** — CPU, MachineGuid, OS edition, disk serial; uploaded at login (`0x000A`) and re-requestable mid-session (`0x1F`) (§4) |
| Registry persistence | `Software\PokeAlliance`, `InstallId`, `FirstSeen` | **Strings present, behaviour unobserved.** Two 12-01 sessions (boot and login) produced no create, write or read of that key — the only registry write seen was the GPU driver's own profile entry (§4) |
| Startup blacklists (process / file / DLL checksum) | `BAD_FILES`, `BAD_PROCESSES`, `BAD_DLLS`, `DLL_CHECKSUM` | Not found; the client reads no local list (§6) |
| Server-driven visual bot check (`0x5EA`) | Dispatcher decompilation | **Present**, server-triggered (§2.2) |
| Bot-protection gate on protected `g_game` calls | `g_game.checkBotProtection` + Lua VM | Not found. A native equivalent was not investigated (§6) |

## 2. Server-controlled inventory — `0x50` / `0x51` / `0x52`

Three opcodes, all reachable from the game-packet dispatcher `0x7c6520` at any point in a session.

| Opcode | Handler | Collector | Payload |
| --- | --- | --- | --- |
| `0x50` | `0x7c6dff` (inline in the dispatcher) | `0x8dc3e0` (244 B) | every process name |
| `0x51` | `0x7eb290` (355 B) | `0x8dc1a0` (563 B) | every loaded DLL, full absolute path |
| `0x52` | `0x7eb400` (358 B) | `0x8dc770` (140 B) | every top-level window title, 2+ chars |

The two out-of-line handlers share the same tail (`0x5568e0`, `0x54ed70`, `0x8bebe0`, `0x8bedc0`), so all three replies go through one serialiser. Its shape:

```c
collector(0, &vec);                                     // fill the vector
OutputMessage msg;
msg.addU16(opcode);                                     // request opcode echoed
msg.addU32((end - begin) >> 5);                         // count, stride 0x20
for (p = begin; p != end; p += 0x20)
    msg.addString(p);                                   // one entry per string
send(msg);
```

The `0x20` stride is confirmed in the collector itself: `0x8dc770` walks its vector in `lVar2 += 0x20` steps. The send is an indirect call through the Control Flow Guard dispatch stub, so the transmit has no direct call edge (§9).

Both collectors that could be read confirm the shape:

- **`0x8dc770`** (windows): clears the vector, calls `EnumWindows` through a VM stub at `0x3b990bc` with callback `0x8dc5e0`, then copies the vector out.
- **`0x8dc3e0`** (processes): calls a stub with `(2, 0)`, the `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)` shape, then walks a 0x130-byte entry structure through a second stub, then closes the handle. A failed first iteration runs into the VM thunk at `0x197a220` rather than returning a partial list.

So the toolhelp cluster is on the `0x50` path. The three names survive as plaintext (`CreateToolhelp32Snapshot` at `0x1eaaba0`, `Module32First` at `0x1eaabc0`, `Module32Next` at `0x1eaabd0`), referenced from four wrappers at `0x1633890`, `0x1633b40`, `0x163397d` and `0x1633c0f`; the collector itself reaches them through the hash-resolved stubs. The other enumeration APIs do not appear as strings: `EnumProcessModules`, `EnumWindows` and `GetWindowTextA/W` are reached through `.XE@`.

**The module list has no filtering.** No allow-list, no deny-list, no path normalisation, no dedup, no case folding: whatever the loader reports goes on the wire. Two consequences:

- A whitelist is impossible. Most entries are OS DLLs that vary by Windows build; the rest vary by GPU vendor, driver version (a per-machine DriverStore path), install path and Windows username. Only the few game-directory entries are stable.
- `dbghelp.dll` is present in a clean client (string at `0x68b6eb6`, inside `.S,s`), which is consistent with a crash dumper that loads it at startup. `dbgcore.dll` does not appear. Any "debugger DLL present" heuristic that keys on `dbghelp.dll` bans everyone.

So `0x51` cannot be a self-sufficient real-time ban trigger. It is either a substring blacklist (`frida`, `cheat`, `inject`, …) or a store-for-review forensic reporter. What it can and cannot see follows from the loader, not from this binary: anything that arrives through `LoadLibrary`/`LdrLoadDll`, `frida-agent.dll` included, since Frida injects by remote `LoadLibrary`, is in the list; anything that maps itself and unlinks from `InLoadOrderLinks`, or that lives in another process, is not.

### 2.1 Dispatcher

`0x7c6520` is 8,780 bytes, reads the opcode as a `u16` and dispatches through four nested levels, tested at `0x7c66ad`, `0x7c66bd`, `0x7c6fbb` and `0x7c7c31`: an inline case for `0x50` at `0x7c6dff`, a byte map at `0x7c826c` into the dword table `0x7c8208` for `0x0A–0x4B`, the dword table `0x7c82b0` for `0x51–0x11D` (205 entries), and the dword table `0x7c85e4` for `0x5DD–0x63E` (98 entries).

`0x404` and `0x405` are special-cased before the third level (`0x7d64e0`, `0x7d6690`); `0x5DC` has an inline case at `0x7c7bce`. Every case ends by writing the opcode back and jumping to the loop head `0x7c6579`; the default at `0x7c81c2` logs. Of the 98 custom slots, 17 fall to the default and a few point at addresses that are not code: packer padding, not handlers.

Custom opcodes: `0x5EA` is the visual bot check below, `0x638` is the handle scanner (§3), `0x639` is a pinned-text UI display (`0x806ee0`; 12-08: `0x86bcb0`, §2.4).

### 2.2 Visual bot check — `0x5EA`

Case `0x7c7c4f` calls `0x7d6f30` (1,059 bytes), a `ProtocolGame` member that reads two u16 coordinates plus flag bytes, then loops a count byte of effect IDs. Each ID resolves through the thing-type table (category 2 = Effect) and spawns an object at that position with three `rand()%256`-scaled float offsets and highlight fields set. Invalid IDs log `"invalid effect id %d"` (string at `0x2087880`).

This is a server-driven captcha decoy: a client that does not implement the opcode never reacts, and the absence of a reaction is itself the signal.

### 2.3 Observation — the inventory is silent, the scanner is not

The three inventory reporters have still never been observed firing. The handle scanner has, and it cost an account.

2026-12-01, build `0x6b0e3a8e`, six logged-in sessions: two long (170 s / 741 events, 86.2 s / 1,154) and four short (5.6 s, 5.5 s, 14 s, 14 s). Every event is attributed to a module by backtrace:

| Opcode path | Live evidence | Verdict |
| --- | --- | --- |
| `0x50` process inventory | `CreateToolhelp32Snapshot(2)` twice, `OpenProcess` once — all `fromClient: false`, all at `+0.10 s`, all from `atio6axx.dll` / `amdihk64.dll` | **Dormant** in all six |
| `0x51` module inventory | no `CreateToolhelp32Snapshot` from the client | **Dormant** in all six |
| `0x52` window inventory | `EnumWindows` once, `fromClient: false` (`amdihk64.dll+0x5a8d`) | **Dormant** in all six |
| `0x638` handle scan | `NtQuerySystemInformation(0x40)` twice + 9 `OpenProcess(0x1000)` + 4 command lines + ~100 hashes, all `fromClient: true`, all inside 22 ms — at `+106.76 s` and again at `+27.24 s` | **Fired in 2 of 6** — never reached in the four short sessions |

That rules out the short-session artefact: a real logged-in session with the scanner active produced no inventory request at all. It also shows why the `fromClient` flag decides whether the measurement means anything, because the GPU driver reproduces every one of those API calls at startup, and an unattributed hook log then reads as "the collectors are alive" when nothing of the sort happened.

### 2.4 The GM bot check in practice — `0x639`, not `0x5EA` (2026-12-14)

Build 12-08 (`0x6b179c9d`), one 768 s session, 5,744 decoded frames. The character walked 5 tiles north / 5 south with the `END` hotkey saying `EU USO BOT` every 3 s; the check arrived at `t = 619.83 s` and the session logged out at 765.4 s.

**What arrives.** An inbound `0x0639` frame, 58 B on the wire, 32 B message:

```
39 06 | 5b 0f | 17 0f | 07 | 05 00 | 15 00 | "Qual a cor do GENGAR?"
op      u16 A   u16 B   u8 C  u16 D   u16 len  text (21)
```

- `A = 0x0f5b`, `B = 0x0f17`, `C = 0x07`, `D = 5`. A and B are two `u16` that look like RGB565 colours and C a `u8` style/alpha byte — stored at `obj+0x10..0x14` and not read anywhere I could tie back; **meaning not established**.
- Handler on 12-08: `0x86bcb0` (case `0x82b57e`, 381 B, same extent as `0x806ee0` on 11-25). It reads `u16, u16, u8, u16, string`, allocates a `0x118`-byte text object (vtable `0x2086180`), builds it in `0x8761c0` with fonts `poppins` + `semiboldoutline`, sets the string and schedules a timed event through `0x815620` with `D*1000 = 5000 ms`, keyed by `(A,B,C)`.
- **`0x5EA` never appeared** (0 occurrences in the session; 0 in every log on disk). The "visual bot check" handler was not exercised: the GM path uses the pinned-text popup instead.
- **The answers went through normal chat**: `roxo ue` as outbound `0x96` (say) at 626.06 s, 0.66 s after the popup's 5 s timer, and the Earth answer at 662.06 s; the server echoed them in `0xAA` and sent nothing else about them.
- **The client ack is outbound `0x609`**, no arguments, 26-byte frame. Sender on 12-08 is `0x321de0`: checks the client singleton `0x3ad5998` and `isConnected` (`0x926a10`), gates on `[0x3ad5958]+0xb0 > 0` and bytes at `0x3ad5aa8` / `0x3ad5aaa`, writes the opcode with `0x484580` and sends through the client vtable. It fired 6×, all after the popup (timeline below). Across every log on disk it appears only in this session and only after `0x639`; the trigger (timer callback vs. clicking the popup) is not settled — the function has no direct callers in readable code.

**Second by second.** The GM asked two questions, both through the same popup window headed `JOGADOR, PARE IMEDIATAMENTE O QUE ESTÁ FAZENDO E RESPONDA ESSA MENSAGEM`. Only the first is a decoded `0x639` in the frame stream (the only `0x639` in the session and in every log on disk); the second popup does not appear as a `0x639` frame, so its times are approximate (`~`). Times are from process start, Δ from the first question:

| t (s) | Δ (s) | Dir | Op | Event |
| --- | --- | --- | --- | --- |
| ~615.5 | −4.3 | UI | — | **popup opens**: `JOGADOR, PARE IMEDIATAMENTE O QUE ESTÁ FAZENDO E RESPONDA ESSA MENSAGEM` — window header drawn client-side, not a frame |
| 615.90 | −3.93 | out | `0x96` | player says `oi` in chat (echo `0xAA` 0.07 s later) |
| **619.83** | **0.00** | **in** | **`0x639`** | **GM question #1**: `A=0x0f5b B=0x0f17 C=7 D=5`, text `"Qual a cor do GENGAR?"`; handler `0x86bcb0` schedules the `D*1000 = 5,000 ms` event |
| 621.61 | +1.78 | in | `0xAA` | world chat `Charmander: CHARMANDER!` (unrelated) |
| **625.41** | **+5.58** | **out** | **`0x609`** | **ack #1** — 5.58 s after the question, the 5 s timer; no answer typed yet |
| **626.06** | **+6.23** | **out** | **`0x96`** | **the answer**: `roxo ue` in normal chat |
| 626.15 | +6.32 | in | `0xAA` | server echoes `roxo ue` (0.08 s later) |
| ~649.3 | +29.5 | UI | — | **GM question #2** in the same popup: `"Qual o tamanho da Terra?"` |
| 649.33 | +29.50 | out | `0x609` | ack #2 (second popup) |
| 650.37 | +30.54 | out | `0x609` | ack #3 |
| 650.71 | +30.88 | out | `0x609` | ack #4 |
| 651.12 | +31.29 | out | `0x609` | ack #5 — four acks in 1.79 s |
| 651.60 | +31.77 | out | `0x96` | player: `deixo pesquisar no chat gpt` (echo `0xAA` 651.68) |
| 662.06 | +42.23 | out | `0x96` | player: 127 B answer — `"A Terra tem cerca de 12.756 km de diâmetro na linha do Equador e uma superfície total de aproximadamente 510 milhões de km"` (latin-1 on the wire; ends at `km`, the `².` never goes out). **No `0xAA` echo** — the only chat line the server did not echo |
| 662.14 | +42.31 | in | `0x55A` | 162 B frame / 139 B binary message, 0.08 s after the answer — the only `0x55A` in the session, not chat text |
| 679.49–698.89 | +59.66…+79.06 | out | `0x96` | 21× `EU USO BOT` flood (3 s hotkey, bursts) |
| 687.03–698.96 | +67.20…+79.13 | in | `0xB4` | 10× `You are still muted for N seconds.` — chat flood control |
| 695.97 | +76.14 | in | `0x60B2` | 106 B `0x638` trigger → scan #3; report leaves 698.19 (948 B frame) |
| **757.83** | **+138.00** | **out** | **`0x609`** | **ack #6** — 132 s after the answer, the last one |
| 763.86 | +144.03 | out | `0x96` | player: `DONE` (echo `0xAA` 763.93) |
| 765.37 | +145.54 | out | `0x14` | logout |

**The scanner in the same session.** `0x638` fired 3×, at `95.97 / 395.97 / 695.98 s` (exactly 300 s apart), each 5–7 ms after a 106-byte inbound frame (`blen 92`, msg 82 B, opcode `0x4c00` on the first and `0x60b2` on the other two — neither in the static tables; both are taken by the dispatcher's dynamic-handler map, the std::map walk before the opcode switch). The `0x4c00` payload starts `00 b3 ff | 38 06 03 ab ...` and the report's first 44 bytes (`38 06 ...` onward) are a verbatim echo of it. The report frame is 946 B (msg 919 B) and identical each time: own exe sha256 `95680222…` (= build 12-08), signer `H. D. GAMES LTDA`, then 3 records — `lsass.exe`, `svchost.exe -k netsvcs -p -s Themes`, `csrss.exe` — each with `Microsoft Windows Publisher`, on-disk sha256 and command line. **No `python.exe`, no Frida artifact: `deceive` held.** The earlier "triggered by a packet, not a timer" reading stands — the cadence is the server's, and on this session it was a clean 5 minutes.

**Not anti-cheat:** spamming `EU USO BOT` every 3 s produced only `0xB4` server texts, `"You are still muted for N seconds."` — ordinary chat flood control.

## 3. The handle-table scanner — `0x638`

This is the most consequential component in the build, and the reason is step 4 below: the report carries not only *where* a tool lives but *how it was launched*.

Server-driven by opcode `0x638`, and confirmed so on 2026-12-01: the scan begins 5 ms after an inbound 98-byte packet and the report leaves 1.3 s later. The case block is `0x7c803c` and it calls `0x808370`, one caller, the dispatcher. The decrypted `.pdata` copy places a single entry at `0x808370..0x808f98`, 3,112 bytes.

That body cannot be read from this image. The bytes are high-entropy from `0x808370` to `0x808f98` and decode to nonsense: the first "instruction" is `CALL 0x3ba02a1`, then `RETF`, `OUTSB`, `MOV AL,[0x652bf9dc9a0ad0e7]`. Ghidra salvages a 197-byte function out of the first bytes and gives up; normal code resumes only at `0x808fa0` (`48 89 4c 24 08 53 48 83 ec 20`). The neighbours `0x8082f0`, `0x808320` and `0x808ff0` are ordinary functions, so this is not a broken section: the region is encrypted at rest and was not decrypted in the session that produced the dump. The `.pdata` section is in the same state (every entry in it decodes to garbage), which is why the function table used throughout this document comes from the copy at `0x69ee5e0` rather than from the section at `0x3a99000`.

So the payload format, the control bits that select which parts of the scan run, and the reply builder are unknown for this build. What is known is the machinery the parser has to drive, which is readable in a cluster at `0x8c7720`–`0x8cb0a0`:

| Address | Size | Role | Callers |
| --- | --- | --- | --- |
| `0x8c7720` | 66 | guard-page handler: one registered range, sets `[0x3a3b6e9] = 1`, returns `-1` | none |
| `0x8c7770` | 133 | `NtQuerySystemInformation` resolver, cached at `0x3a54058` | worker |
| `0x8c7800` | 697 | anti-VM classifier, returns 0–7 (§5) | none |
| `0x8c8390` | 275 | `SeDebugPrivilege`: `OpenProcessToken` → `LookupPrivilegeValueW` → `AdjustTokenPrivileges` | worker |
| `0x8c8520` | 338 | UTF-16 → UTF-8 | worker, `0x8c87a0` |
| `0x8c87a0` | 786 | command-line reader: `OpenProcess` + `NtQueryInformationProcess(0x3C)` ×2 | worker |
| `0x8c8ac0` | — | not analysed | worker |
| `0x8c9270` | 7,728 | the scan worker | `0x808370`, confirmed live |

What the worker does:

1. Resolve `NtQuerySystemInformation` once (`0x8c7770`) and cache the pointer. The name is a plaintext string at `0x208dfe0`, resolved against `ntdll.dll`, because the import table is a decoy.
2. Enable `SeDebugPrivilege` (`0x8c8390`) so the handle table can be read at all. Nothing branches on the result: the scan runs either way and only the status is recorded. The privilege name is a UTF-16 string at `0x20a0698`.
3. Walk the kernel handle table with class `0x40` (`SystemExtendedHandleInformation`), find the client's own process object, and keep every other entry whose `Object` matches. It opens its own process first (`OpenProcess(0x1000, 0, self)` at `+106.75 s`), so the skip, if any, happens after the open, not before it.
4. For each such PID, open it with `PROCESS_QUERY_LIMITED_INFORMATION` and read its command line (`0x8c87a0`): `NtQueryInformationProcess` with class `0x3C` (`ProcessCommandLineInformation`), called twice (once with a null buffer for the size, once to fill a `VirtualAlloc`'d buffer), then converted from the returned `UNICODE_STRING` to UTF-8 by `0x8c8520`. `--script`, an injector's payload path, a debugger's command line: all of it lands in that string. The API name is a plaintext string at `0x209f380`, next to `ntdll.dll` at `0x209f3a0`. Each target is opened **twice**, and only one of the two comes from the reader, which is the first live support for step 5 having a separate consumer.
5. Hash and verify the file behind it. **Observed 2026-12-01**, 5 ms after the command-line reads: 24 `BCryptHashData` calls over PE headers (`4d 5a 90 00 …`), PKCS#7 `SignedData` blobs (`30 82 … 06 0a 2b 06 01 04 01 84 59 0a 03 01`), certificate DER and 256-byte RSA signature values, interleaved with `RegQueryValueExW` on `HKLM\Software\Microsoft\Cryptography\Providers\Trust\*` and `…\CertDllCreateCertificateChainEngine\Config`. That registry traffic is `WinVerifyTrust`'s own; it survives as a string at `0x53691a2`, and the client reads nothing from those keys. The three strings each record carries (signer organisation, 64-hex file digest, command line) are exactly the three things this step produces. One caveat: those 24 calls total ~5.9 KB, so they are crypt32's, not the file digests. The hook set covers `BCryptHashData` only, and the client's own full-file SHA-256 goes through `BCryptCreateHash`/`BCryptHash` or its statically linked OpenSSL, neither of which is observed.

### It does not enumerate the filesystem

No directory or volume enumeration exists in the component: `FindFirstFileW`, `FindFirstFileA`, `GetLogicalDrives`, `FindFirstVolumeW` and `GetVolumeInformationW` are not strings in the image. It opens specific files by path in order to hash them and does nothing else. Subject to the caveat in §7, an executable sitting idle on disk produces nothing. Only a running process holding a memory-capable handle to the client can appear in a report, and a tool that opens the client, does its work and closes the handle before the scan runs leaves no trace.

The one disk reference in the image, the format string `\\.\PhysicalDrive%d.%02X` at `0x20a211c`, does not belong to this component. It sits in the fingerprint block of §4, and the 12-01 timing confirms the placement (§4).

### The worker has a caller — the unreadable body

Nothing in *readable* code calls `0x8c9270`. Four independent searches agreed on 11-25 (Ghidra's reference manager, an operand scan, an `E8`/`E9` sweep of the whole image, and an absolute-pointer scan), with a control group that resolved every time, so the tooling was sound.

The absence was real and the conclusion drawn from it was wrong. The only function that calls the worker is `0x808370`, the one whose body is encrypted at rest, so "no caller in readable code" meant "the caller is unreadable", not "nothing calls it". On 2026-12-01 the worker ran, and the backtraces name it directly:

| Live event | Backtrace (12-01 RVAs) | Lands in |
| --- | --- | --- |
| `OpenProcess(0x1000, pid)` | `PokeAlliance_gl.exe+0x8ed526` | scan worker `0x8ed490` +0x96 |
| `NtQueryInformationProcess(0x3C)` | `+0x8ecb0f`, caller `+0x8ee232` | command-line reader `0x8ec9c0` +0x14f, called from the worker +0xda2 |

So the chain is the one the disassembly predicted, with the one gap it could not cross, the edge from `0x808370` into `0x8ed490`, now confirmed from the other end. The worker's extent on 12-01 is 7,781 B, byte-identical to 11-25, which is what makes the two backtrace offsets trustworthy.

### When it fires — a packet, not a timer

The scan does not run at startup and does not run on a timer. It is requested by the server, and the 86.2 s session shows the request arriving:

| t | Event |
| --- | --- |
| `+27.239 s` | inbound frame, 98 B |
| `+27.244 s` | `OpenProcess(self, 0x1000)` — worker entry |

Five milliseconds, with nothing else in between. The dispatcher case `0x7c803c` is firing on that packet, exactly as the static reading had it, and the worker's first act is to open its own process.

Because the trigger is a packet and not a schedule, the latency varies: 97 s after the key in the 173.6 s session, 21 s in this one. One sample each, so the cadence is unknown, though the fact that the server chooses it is not. A session that ends before the packet arrives is never scanned, which is what the negative test at the end of this section measures.

**2026-12-14, build 12-08:** the packet is a 106-byte inbound frame (`blen 92`, msg 82 B; opcode `0x4c00` once and `0x60b2` twice — neither in the static tables, both taken by the dispatcher's dynamic-handler map) and it precedes the worker entry by 5–7 ms. Three of them arrived in a 768 s session at `95.97 / 395.97 / 695.98 s`, i.e. **exactly 300 s apart** — on that session the server's cadence was a clean 5 minutes. The report was identical all three times: 946 B frame (919 B message), own exe sha256 `95680222…`, 3 records (`lsass.exe`, `svchost.exe -k netsvcs -p -s Themes`, `csrss.exe`), no `python.exe` (§2.4).

### The scan, second by second — 2026-12-01

170s session, one account, disconnected at `+160s`. Everything below is `fromClient: true` unless said otherwise; the times are from process start.

| t | Event |
| --- | --- |
| `+0.10 s` | `CreateToolhelp32Snapshot(2)` ×2, `EnumWindows` ×1, `OpenProcess(self, 0x410)` ×1 — **all `fromClient: false`**, `atio6axx.dll` / `amdihk64.dll` |
| `+9.50 s` | client singleton appears; key reads zero, mode `01 00 00 00 00` |
| `+9.99 s` | `CreateFileW` on `\\.\PhysicalDrive0` … `PhysicalDrive31` — all 32, in the same instant |
| `+10.00 s` | **key installed**, 16 B, mode `01 00 01 00 00` |
| `+106.75 s` | `OpenProcess(self, 0x1000)` — worker entry |
| `+106.75 s` | `NtQuerySystemInformation(0x40)`, ret `0xC0000004` (`STATUS_INFO_LENGTH_MISMATCH`) — the sizing call |
| `+106.76 s` | `NtQuerySystemInformation(0x40)`, ret `0` — the walk |
| `+106.76 s` | `OpenProcess(0x1000)` ×2 on each of `lsass` (1324), `svchost` (2832), `csrss` (10404), `python` (21184) |
| `+106.76 s` | `NtQueryInformationProcess(0x3C)` on each — four command lines, one of them `python pka-run.py --groups exports,reporters,poll,key …` |
| `+163.66 s` | key reads zero again, mode `01 00 00 00 00` — the session is gone |

Notes on that table:

- **The target set is "whoever holds a handle to me".** `lsass`, `csrss` and one `svchost` are the usual system holders; the fourth was the analyst's Python process.
- **The scanner's own timing is tight.** All 15 calls land inside 10 ms, which is why a 50 ms read-only poller over the handler body saw nothing (§9.2).

### The report on the wire — 2026-12-01

The payload is built inside the image, so it looked uncapturable. Sending it is not: the finished frame is handed to `WSASend`, which lives outside the image, and a `frames` capture read it without a single in-image hook. Same session as the trigger above, second account.

| Field | Value |
| --- | --- |
| Direction | **out** — the client sends this; nothing inbound carries `0x638` |
| t | `+28.56 s`, 1.3 s after the scan began |
| Frame / body / message | 1,188 B / 1,172 B / 1,163 B |
| Header | token `0x…`, type `0x1c`, value `0x5c` |
| Adler-32 | `0xcb4a3269`, valid over the ciphertext |

Trigger to upload is 1.32 s, and it splits unevenly: 17 ms of handle work, 30 ms of hashing and trust verification, then a 1.27 s pause before `WSASend`. The frame is built and queued, not sent from the scan thread.

Layout, from the decrypted message. Offsets are into the message, after the `u16` length.

| Off | Bytes | Reading | Confidence |
| --- | --- | --- | --- |
| `0x000` | 2 | opcode `0x0638`, echoed back | exact |
| `0x002` | 10 | `03 dd 11 00 00 01 00 00 00 dd` — unlabelled | unknown |
| `0x00c` | 32 | binary digest; **not** SHA-256 of the message, the key, the token, or any slice of them | unknown |
| `0x02c` | 26 | `3d 04`, six `u16` flags (`1,1,1,0,0,0`), then `0x1d887` (120,967), `0x230` (560), `4` | inferred |
| `0x046` | 3 + 16 | `01`, `u16` 16, `H. D. GAMES LTDA` — the client's own Authenticode signer | exact |
| `0x059` | 2 + 64 | `u16` 64, 64 hex chars = **the client's own SHA-256** | verified |
| `0x09b` | 1 | record count, `4` | exact |
| `0x09c` | — | records, in scan order, self excluded | exact |
| `0x442` | 41 | `01`, `u32` 4, `u64` 1, `05`, 27 zero bytes | unknown |
| `0x46b` | 32 | trailer; not a SHA-256 of anything above, not an HMAC under the session key | unknown |

Each record, byte for byte:

| Field | Encoding | lsass |
| --- | --- | --- |
| image name | `u16` len + ASCII | `lsass.exe` |
| signer organisation | `u16` len + ASCII | `Microsoft Windows Publisher` |
| file digest | `u16` len + 64 hex chars | `8094b5c6…e874cd` |
| numeric list | `01` + `u32`, or `02` + 8 B; `00` terminates | `01 78 14 00 00`, `01 78 14 00 00`, `00` |
| — | a single `01`, constant in all four records, meaning not established | `01` |
| command line | `u16` len + ASCII | `C:\WINDOWS\system32\lsass.exe` |

The 64-hex field is the **on-disk SHA-256 of the target's image**, and every one of them checks out against the files on this machine:

| Record | Hash in the report | SHA-256 of the real file |
| --- | --- | --- |
| client (own) | `c101b032…08b24e3b` | `builds/gl-2026-12-01.exe` — **exact** |
| `lsass.exe` | `8094b5c6…40e874cd` | `C:\Windows\System32\lsass.exe` — **exact** |
| `svchost.exe` | `1222a44a…31d922e2` | `C:\Windows\System32\svchost.exe` — **exact** |
| `csrss.exe` | `a958083f…7fdce3ba` | `C:\Windows\System32\csrss.exe` — **exact** |
| `python.exe` | `46701461…4a685aec` | `…\Programs\Python\Python314\python.exe` — **exact** |

Five for five. The report is a whitelist in one packet: signer, digest, and how the process was launched, for every process holding a handle to the client.

What the capture establishes:

- **The client does not read the targets with `CreateFileW`.** No `file` event fires for any of the four paths during the scan, yet all four files are hashed. The read goes through a directly resolved ntdll call, consistent with the decoy import table.
- **The client does not report itself.** It opens its own process first (`+27.244 s`) and then leaves itself out of the list; four targets, four records.
- **The ban is not a hook, an opcode, or Frida's presence.** Three of the four records are Microsoft-signed system processes that routinely hold handles to other processes. The fourth was `python.exe`, correctly signed by the Python Software Foundation, with a command line that spelled out `pka-run.py --groups exports,reporters,poll,key,frames --out pka-log-1202-frames.jsonl`. That record is the ban. The previous account died the same way, with `--groups exports,reporters,poll,key` in the same field.
- **The session does not need to be long.** In the 86.2 s session the key installed at `+6.4 s` and the trigger arrived at `+27.2 s`; in the 173.6 s session, `+10.0 s` and `+106.8 s`. A session that ends before the trigger is never reported.

### Four sessions where it never fired — 2026-12-01

The prediction above was tested four times on purpose, and every time the account survived. Two sessions ran 5.6 s and 5.5 s, detaching under a second after the key installed. Two ran 14 s and detached about 8 s after the world loaded, long enough to be doing real work and still under the 21 s floor at which the trigger has been seen. None of the four produced `NtQuerySystemInformation(0x40)`, an `OpenProcess` from the client, a `0x638` frame, or a ban.

The 5.6 s session is the more informative of them: it carried the **same `exports` group as the two that were banned** (every hook that was live when the report was built and sent), and nothing happened. The scan is not a reaction to being instrumented: it is a question the server asks, and it was never asked.

**The mechanism.** The report is a snapshot of *which processes hold a memory-capable handle to the client at the moment the packet arrives*. The client cannot report a tool that has already detached and exited, because by then there is nothing to enumerate: the handle is closed, the PID is gone, and the only records left are the system processes that hold handles to everything.

Limits on that conclusion:

- **It says nothing about server-side retention.** The session still happened, the login still carried the fingerprint, and the server can keep whatever it likes about all six. Clean sessions are evidence about the *client's* reporting mechanism, not a guarantee about the account.
- **The trigger cadence is unknown.** Two samples, one per long session. That a long session is eventually scanned is certain; when, is not.

The operational corollary: **the anti-cheat has no memory of its own.** Everything it knows, it asks for and ships in the same second, so a session that ends before the request leaves the server looking at four system processes.

## 4. Hardware fingerprinting

The collectors sit in one block around `0x20a15d0`–`0x20a2130`, together with the strings that name their inputs:

| Function | Anchor | Output |
| --- | --- | --- |
| `0x8d9a50` (321 B) | `ProcessorNameString` (`0x20a1660`) → `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0` | CPU model |
| `0x8d9fd0` (321 B) | `MachineGuid` (`0x20a15d0`) → `HKLM\SOFTWARE\Microsoft\Cryptography` | MachineGuid |
| `0x8d9ba0` (893 B) | `GetProductInfo` (`0x20a1640`) + `kernel32.dll`, with `ARM`, `ARM64`, `Unknown Architecture` and the edition strings `Enterprise`, `Standard`, `Server 2…` | OS edition and architecture |

`0x8d9ba0` is named `calls_GetProductInfo` in the project. Its caller is `0x8e2830`, the same function that drives `0x8d9a50`; `0x8d9fd0` is driven by `0x8db560` instead, which has no callers of its own.

The disk and install-identity strings sit together at `0x20a20d0`–`0x20a2130`:

```
u:                         0x20a20d8
FirstSeen                  0x20a20e0
InstallId                  0x20a20f0
Software\PokeAlliance      0x20a2100
\\.\PhysicalDrive%d.%02X   0x20a211c
```

The `u:` prefix matches the `u:;s:;b:;d:;g:` pre-image the fingerprint is built from. `Software\PokeAlliance` with `InstallId` and `FirstSeen` reads as a registry-backed install identifier: a per-installation value plus the timestamp of first run. The strings are there; the behaviour is not. Neither 12-01 session created, wrote or queried that key, and the only registry write in either was the GPU driver's own profile entry, so treat the install identifier as designed-but-unobserved.

The `PhysicalDrive` consumer sits in the login path, not in `0x638`. All 32 device handles open at `+9.99 s`, one millisecond before the session key installs and 97 s before the handle scan.

Two hooks that never fired bound the fingerprint further. `GetVolumeInformationW`, `GetComputerNameW` and `GetUserNameW` were hooked in the logged session and **never called**, so the disk value comes from the device handle, and the machine and user names, if collected at all, come from somewhere else. And of 102 `BCryptHashData` calls, none carried the `u:;s:;b:;d:;g:` string, which is consistent with the SHA-1 being OpenSSL's, statically linked and unreachable (§7), not CNG's. The pre-image was never seen in the clear.

The fingerprint is assembled into the pre-image, hashed with SHA-1 and sent as 40 hex characters at offset `0x52` of the hello payload. That wire format is confirmed against packet captures, not against this binary.

The sender is client→server opcode `0x000A`. It fires on every game connection and again whenever the server sends `0x1F`, a mid-session re-request.

## 5. The client's own detectors

### Anti-VM — `0x8c7800`

697 bytes, narrower than a full sandbox detector, and a **classifier** rather than a kill switch. The sequence:

1. `cpuid` leaf `1`, test `ECX` bit 31, the hypervisor-present bit. Clear, and it returns 0.
2. `cpuid` leaf `0x40000000`, copy the 12-byte vendor brand out of `EBX`/`ECX`/`EDX` and NUL-terminate it.
3. Measure the brand through the thunk at `0x197a220`, then compare it against the table and return a code: 1 `Microsoft Hv`, 2 `VMwareVMware`, 3 `VBoxVBoxVBox`, 4 `prl hyperv` or ` lrpepyh vr ` (both Parallels forms), 5 a `KVMKVMKVM` substring, 6 `XenVMMXenVMM`, 7 unknown. Zero means no hypervisor.

Codes 1–4 come from exact 12-byte comparisons, 5 from a substring search, 6 from a final comparison. The two Parallels spellings share code 4.

`0x197a220` is a 7-byte thunk: a `call` into `.XE@` followed by `int 3`. Ghidra marks it *noreturn*, but the caller here consumes its return value as a string length, so the `int 3` is the packer's fall-through guard and the thunk returns normally.

Nothing references `0x8c7800`, so the classifier is dead code in this build: the code is computed and discarded. With a caller, it would be a ready-made field for the server to read. The 12-01 build keeps the same 697-byte extent and the same reference count, zero.

The brand table sits in a mixed string block from `0x209f370` to past `0x20a0708`, alongside `hypervisor`, `proxmox`, `nutanix`, `amazon ec2` and `google compute`, none of which the classifier compares against.

The lowercase `virtualbox` and `vmware` are not CPUID brands and are not in the classifier's table, so they are matched against something else: registry or firmware strings.

### Guard-page tripwire — `0x8c7720`

66 bytes that test `EXCEPTION_GUARD_PAGE` (`0x80000001`), check `NumberParameters > 1`, read `ExceptionInformation[1]`, set `[0x3a3b6e9] = 1` and return `EXCEPTION_CONTINUE_EXECUTION` (`-1`). It also requires the faulting address to fall inside a `[base, base+size)` pair stored in `0x…1eb518` / `0x…1eb510`, so it is scoped to one registered region rather than to any guard page.

That flag byte has exactly one reference in the whole image: the store inside the handler itself. Nothing reads it, so on the evidence available the tripwire latches a state that is never shipped. There is also no readable code that arms a guard page or sets the range pair, and no 8-byte ASCII canary survives anywhere in the image, ASCII or UTF-16.

## 6. What does not exist locally

**Blacklists.** None. The client reads no local list: no process check, no file check, no DLL checksum. The four globals such a list would need (`BAD_FILES`, `BAD_PROCESSES`, `BAD_DLLS`, `DLL_CHECKSUM`), the scanner's `not clean` evaluator string and the Lua bindings that would feed them (`g_resources.selfChecksum`, `g_resources.filesChecksums`) all return zero hits, ASCII and UTF-16 alike. The `0x638` scanner is not a substitute: it matches nothing against a list, it reports raw evidence and lets the server decide.

**Bot-protection gate.** Not found. The gate would live on the Lua binding `g_game.checkBotProtection`, and this build has no Lua VM: the binding, its `caught a lua call to a bot protected game function, the call was cancelled` string and the interpreter itself are all absent, with no `lua_pcall`, no `luaL_newstate`, no `lua_newstate` and no `LUA_VERSION`. The UI is data-driven and the game logic is native throughout. Whether a native equivalent guards the same `g_game` functions is an open question; it was not investigated.

## 7. Limits of this analysis

No xref tool reaches into these three regions:

- `.XE@` (`0x3b81000`–`0x48fe613`) and `.S,s` (`0x4900000`–`0x6ac47c7`) are VM bytecode, not x86. Strings inside them can be found, but the code that reads them cannot be followed. `WinVerifyTrust`, `QueryPerformanceCounter` and `dbghelp.dll` all sit there with zero resolvable references.
- `0x808370` and the encrypted `.pdata` section (§3).
- Anything resolved by hash. A hash constant is indistinguishable from a random 8-byte immediate without the hash function and the name list, and neither is available.

One search is narrower than its conclusion: `dbghelp.dll` in a clean client (§2) is asserted from the string alone, without a call site behind it. The `gs:[0x60]` question is settled: all eight register encodings return zero.

A screenshot capability exists (§1, `GraphicalApplication::doScreenshot`), but whether the server can reach it is not established: the RTTI symbols prove the method exists, not that any opcode calls it.

## 8. Conclusion

The client does not stop you in readable code, and it does report on you. That asymmetry is the design: every defensive technique in §1 is absent or inert, nothing local enforces anything, and every decision that matters is server-side. What it ships is in two halves: a hardware fingerprint at login that pins the machine (§4), and on request evidence about what is running, in the form of inventories that have never been observed firing and a handle-table scan that has. For every process holding a memory-capable handle to the client, that scan carries the image name, signer, on-disk SHA-256 and command line, plus the client's own hash (§3).

A patched build declares itself in the first record, so modifying this binary is not an option. A tool that is gone before the packet arrives is not in the report at all, which is why four sessions on this build produced no scan, no report and no ban while the two long ones produced all three. The inventories stay dormant regardless of what is running: six sessions, the longest nearly three minutes, not one request.

What remains unread is the front of the chain: the parser behind `0x638`, its 68 unlabelled bytes, the 32-byte trailer and the control bits. The worker it drives is mapped, the call into it was observed from the worker's side, and the payload it builds was captured off the wire.

## 9. Open items

1. **The function-table numbers do not reconcile.**
2. **The handler body still defeats the poller.**

## Appendix — Addresses

Indexed in **`ADDRESSES.md`**
