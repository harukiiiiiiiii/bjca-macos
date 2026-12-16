# 海泰 HaiKey HID 探针（haitai_probe）

用于验证 macOS 移植里假设的「海泰 HaiKey (VID 5448) 的 HID 传输帧」是否与真机一致。

## 跑法

1. 插上海泰 UKey（`USB\VID_5448&PID_0003`，设备名 `HaiKey`）。
2. 用**管理员 PowerShell**（64 位）执行：

```powershell
powershell -ExecutionPolicy Bypass -File .\probe.ps1
```

3. 脚本会把日志同时打印到屏幕并写到 `%USERPROFILE%\Desktop\probe_log.txt`。
4. 把 `probe_log.txt` 的内容发回即可。

## 脚本做的事

1. 通过 SetupAPI 枚举 HID 设备，挑出 `VID_5448` 的。
2. 打印 HID 属性（VID/PID/version）、`HidP_GetCaps`（Input/Output/Feature 报告长度）和 HID 报告描述符。
3. 用候选帧发 3 条**只读** APDU，并打印每一次的 `SetFeature/GetFeature` 结果和响应 hex：

| 候选帧 | 说明 |
|---|---|
| `[0]=reportId`（0/1/2） | HID report id |
| `[1]=0xA1` | 命令头（来自 GEC20066 静态分析） |
| `[2..3]=BE16(APDU 长度)` | 长度字段 |
| `[4..]=APDU` | 00 84 00 00 / 00 84 01 00 / 80 CA 00 00 |

同时用 `WriteFile/ReadFile` 也试一次。

## 只读保证

探针**只**发只读命令：

- `00 84 00 00` / `00 84 01 00` —— GET CHALLENGE（取随机数）
- `80 CA 00 00` —— GET DATA

**不会**验证 PIN、不会写任何数据、不会改设备状态。

## 期望看到的结果

- 任一组合 `SetFeature=OK` 且 `GetFeature=OK`、响应 hex 末尾是 `9000` → 帧格式成立。
- 若全部失败，看日志里 `caps` 的 report 长度和 Win32 错误码（例如 87 = 参数错误 → 长度不对）再调。
- 若日志里出现 `NO HaiTai device` → 设备没插上/被其它软件独占（先关掉证书助手/浏览器）。

---

## probe1 结果（2026-12-16，真机 HaiKey：VID 5448 PID 0003 ver 0310）

- HID caps：`usage=0001 usagePage=ff00 in=65 out=65 feat=0` → **没有 Feature report**，
  `HidD_SetFeature/GetFeature` 全部失败（err=1），真正的通道是 **WriteFile/ReadFile，65 字节**。
- 发 `00 A1 00 04 <apdu>` 得到响应：
  - `00 84 00 00` → `00 00 00 03 67 00 64 ... 62 4e`
  - `00 84 01 00` → `00 00 00 03 90 00 93 ... 62 4e`
- 对照装机的 32 位 `GEC20066.dll`（`HKTransmit` → `0x1000e606` 的 HID 路径）反推：
  - 请求帧其实是 `[0]=00 | [1]=0xA1 | [2..3]=BE16(len(APDU)+1) | [4..]=APDU | [4+len]=XOR(APDU)`，
    probe1 少了那个 XOR 字节、且长度字段少 +1（应该是 len+1）。
  - 响应帧：`[1]=00 | [2..3]=BE16(len+1) | [4..]=data(SW1 SW2) | 末字节=XOR`。
    用该规则验证 probe1 的两个响应都通过（0x93 / 0x64 正是校验字节）。
- 结论：**WriteFile/ReadFile + 0xA1 帧成立**；probe1 的 APDU 长度字段写小了 1，所以设备只看到了
  `00 84 01` / `00 84 00` 三个字节，返回了 9000 / 6700。

## probe2.ps1（修正版）

用修正后的帧（`len+1` + XOR 校验字节）重发 4 条只读 APDU：

| APDU | 说明 |
|---|---|
| `00 84 01 00 14` | GET CHALLENGE 20 字节（对应 GEC00001 的 HYC_GenRandom 模板） |
| `00 84 00 00 08` | GET CHALLENGE 8 字节 |
| `00 84 00 00` | 裸 4 字节（对照组） |
| `80 CA 00 00 01` | GET DATA（1 字节） |

日志里会多一行 `parse: len=... sw=... checksum OK/BAD ...`。
跑法与 probe1 相同：管理员 PowerShell，`powershell -ExecutionPolicy Bypass -File .\probe2.ps1`。

## probe2 结果（2026-12-16）

- 对方跑的是改写过的脚本（日志里 `frame=`/`WriteFile timeout (2s)` 不在原探针里）。
- 第一发 `frame=00 a1 00 06 00 84 01 00 14 91 ...` 后 **WriteFile 3s 内未完成（err=995 ERROR_IO_PENDING）**，之后没有再试其它 APDU。
- 关键疑点：probe1 用 `field=4 + APDU 4 字节（无校验）` 时设备立刻回了 9000；改成 `field=6（len+1）+XOR` 反而写不动。
  → 设备端可能根本不要求“长度=len+1/带 XOR”，或该 APDU（GET CHALLENGE 20）触发了某种阻塞。

## probe3.ps1

- 两种模式都测，每种都用同步 WriteFile/ReadFile（probe1 验证过能通）包在 3s 超时里：
  - `mode len`：`[2..3]=BE16(APDU 长度)`，无校验字节
  - `mode len+1+chk`：`[2..3]=BE16(APDU 长度+1)`，末尾 XOR(APDU)
- APDU 顺序：`00 84 01 00 14` → `00 84 00 00 08` → `00 84 01 00` → `80 CA 00 00 01`
- 先跑 mode len，全失败才跑 len+1+chk；日志打印完整 frame hex + 响应。
