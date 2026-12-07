---
title: 一块"老掉牙"的 OLED 里扒 flag —— legacyOLED 复盘
date: 2026-12-07 11:20:00
tags:
  - CTF
  - MISC
  - 逻辑分析仪
  - I2C
categories:
  - CTF
---

题目描述就一句话：**"这么古老的玩意，怎么还有这么多人用？"**，附件 `LegacyOLED.sr`，18 KB，提示 `qwb{}`。

这题我一开始也想歪了——`.sr` 后缀，第一反应是"某家厂商的私有屏参文件"。结果 `file` 一下：

```
PK..version2PK....metadata...logic-1-1
```

ZIP 头。这就是 **sigrok / PulseView 的会话包**，抓逻辑分析仪波形存下来的那份 `.sr`。

## 0. 先看清这个包（也可以从在线网站：https://filext.com/zh/online-file-viewer.html；直接解析sr文件查看，也可以看到三个字文件）

```python
import zipfile
z = zipfile.ZipFile('LegacyOLED.sr')
for e in z.infolist():
    print(e.filename, e.file_size, e.compress_size)
```

```
version        1        1
metadata       140      119
logic-1-1      3244774  17591
```

`metadata` 才是重点：

```ini
[global]
sigrok version=0.5.2

[device 1]
capturefile=logic-1
total probes=8
samplerate=4 MHz
total analog=0
probe1=D0
probe2=D1
unitsize=1
```

信息量够了：**8 路探针，4 MHz 采样，每采样 1 字节（8 位并排塞一个字节）**。3 244 774 字节 ÷ 4 MHz ≈ 811 ms 的抓取窗口。

> 小坑先记一个：libsigrok 的会话 v2 规范里说 `logic-1-1` 是按块（chunk）存的、每块带 16 字节头。这个文件里根本没有——开头就是一片 `FF`。我照着规范找了半天“块头”都没找到，最后干脆当裸样本处理，直到第 452789 个样本才出现第一个非 `FF`，时间上正好对得上"上电前总线空闲"。抓包时 PulseView 存的是未压缩原始块，别被文档带偏。

## 1. 谁在说话：8 路探针里只有 2 路在动

统计一下字节取值分布：

```python
import collections
print(collections.Counter(raw))
# 0xFC 630665  0xFD 230540  0xFE 646468  0xFF 1737101
```

只出现 `0xFC ~ 0xFF` 四种值，也就是**只有 bit0（D0）和 bit1（D1）在翻，D2~D7 一直是高电平**。另外 6 根线是摆着好看的，纯凑数。

再把两条线的波形画出来（每隔 4 个采样打一个字符，`-` 是 1、`_` 是 0）：

```
D1:  -----------------------------------------------------------_____-----_____-----_____-----_____
D1:  -_____-----_____-----_____-----_____-----_____-----________-----_____-----_____-----_____----
```

D1 是**非常干净的 100 kHz 方波**（20 个采样 = 5 µs 半周期），全程几乎不停；D0 则是不规则的翻，翻的时候基本都落在 D1 为低的区间里（`D0chg, D1=0` 14022 次 vs `D0chg, D1=1` 2194 次）。

结论直接出来：**D1 = SCL，D0 = SDA**，两线 I2C。那 2194 次"时钟高电平期间数据变化"也不是脏数据，就是 START / STOP 条件。

顺便说下为什么"古老"：I2C 是 1982 年的东西，OLED 小屏到现在还满大街都是。题目那句话其实已经把答案的方向点给你了。

## 2. 按 9 位一组切，先把 I2C 啃下来

I2C 一个字节是 **8 位数据 + 1 位 ACK**。切帧按 START（SCL 高电平期间 SDA 1→0）、STOP（SCL 高电平期间 SDA 0→1）来划，帧内取 SCL 上升沿采到的 SDA 值：

```python
import numpy as np
a   = np.frombuffer(raw, dtype=np.uint8)
sda = (a & 1).astype(np.int8)          # D0
scl = ((a >> 1) & 1).astype(np.int8)   # D1

rise  = np.where((scl[1:] == 1) & (scl[:-1] == 0))[0] + 1
start = np.where((sda[:-1] == 1) & (sda[1:] == 0) & (scl[:-1] == 1) & (scl[1:] == 1))[0]
stop  = np.where((sda[:-1] == 0) & (sda[1:] == 1) & (scl[:-1] == 1) & (scl[1:] == 1))[0]
```

得到的帧数：**1097 帧**，每帧都是 3 字节左右，形如：

```
78 00 AF
78 00 A1
78 00 C8
78 00 8D 14
78 00 B0
78 00 00
78 00 10
78 40 00
78 40 00
...
```

- `0x78` 是从机地址（写方向），也就是 SSD1306 的 7 位地址 `0x3C` 左移一位
- 第二字节 `0x00` = 后面跟的是**命令**，`0x40` = 后面跟的是**显存数据**
- 每个字节后面的 ACK 全是 `0`，说明一帧 9 位对齐是对的——这一步很重要，I2C 解码最容易在这翻车，ACK 全对不上就说明采样沿选错了（比如该取上升沿取了下降沿）

## 3. 命令流一看就认出来了：SSD1306 128×64

把 `0x00` 帧里的命令连起来：

```
AF A1 C8 8D 14                       # 开显示 / 段重映射 / 扫描方向 / 电荷泵
B0 00 10  B1 00 10 ... B7 00 10      # 逐页（8 页）回到列 0
20 01  22 03 05  21 22 3B            # 寻址模式=vertical，页 3~5，列 34~59
20 00  22 06 06  21 2E 53            # 寻址模式=horizontal，页 6，列 46~83
...
```

- `0x8D 0x14` 开电荷泵、`0xA1` 段重映射、`0xC8` 扫描方向反着来 —— 这三件套一出，就是 **SSD1306 系**（0.96 寸那块最常见的屏）
- `0xB0~0xB7` 是"页模式"选页，后面紧跟着每页 128 个 `0x00` 数据 → **先用 1024 字节把整屏刷黑**。注意它是**一个字节一帧**慢慢刷的，1024 帧占了 330 ms，这也是为什么整个抓包前半段全是极规律的 325 µs 间隔
- 真正的画面是用 `0x20/0x21/0x22` 开窗口刷的：`0x21` 设列范围，`0x22` 设页范围，`0x20` 选自动增量方向（0=水平、1=垂直、2=页模式）

窗口一共 9 个，大小跟实际收到的数据字节数逐一核对过，**78/38/102/117/152/117/245/54/127 全部对得上**（这一步是验证自己解析没错的最好办法，对不上就说明命令参数被读串了）。

## 4. 模拟显存：把数据写回 128×64

按 SSD1306 的寻址规则写一个极简模拟器，三种模式都要实现，否则位置全歪：

```python
W, H = 128, 64
fb = np.zeros((H, W), dtype=np.uint8)
mode, p1, p2, c1, c2, page, col = 2, 0, 7, 0, W - 1, 0, 0

def nxt():                      # 写完一个字节，指针怎么走
    global page, col
    if mode == 2:               # 页模式：列 +1，到列尾回列首
        col += 1
        if col > c2: col = c1
    elif mode == 0:             # 水平：列 +1，列尾换页
        col += 1
        if col > c2:
            col, page = c1, page + 1
            if page > p2: page = p1
    else:                       # 垂直：页 +1，页尾换列
        page += 1
        if page > p2:
            page, col = p1, col + 1
            if col > c2: col = c1

for by in txs:
    if len(by) < 2 or by[0] != 0x78: continue
    if by[1] == 0x00:           # 命令
        i = 2
        while i < len(by):
            c = by[i]
            if   c == 0x20: mode = by[i+1]; i += 2
            elif c == 0x21: c1, c2, col = by[i+1], by[i+2], by[i+1]; i += 3
            elif c == 0x22: p1, p2, page = by[i+1], by[i+2], by[i+1]; i += 3
            elif 0xB0 <= c <= 0xB7: page = c & 7; i += 1
            elif 0x00 <= c <= 0x0F: col = (col & 0xF0) | c; i += 1
            elif 0x10 <= c <= 0x1F: col = (col & 0x0F) | ((c & 0x0F) << 4); i += 1
            else: i += 1
    elif by[1] == 0x40:         # 数据：一个字节 = 一列 8 个竖排像素
        for val in by[2:]:
            if 0 <= page < 8 and 0 <= col < W:
                for b in range(8):
                    fb[page*8 + b, col] = (val >> b) & 1
            nxt()
```

画出来是个"宝石 / 立方体"的图形，还在慢慢变大、位置也在挪 —— 看着像个 loading 动画。

**这个时候按"常规剧本"就该在屏幕上看到明文了，结果屏幕上什么都没有。** 这是这道题第一个真正的坑。

## 5. 坑一：最后那一发清屏，把 flag 抹了

回看命令流尾巴：

```
20 01  22 00 00  21 00 7F
```

页 0~0、列 0~127，也就是**整个第 0 页（屏幕最上面 8 行）被清了一遍**，之后抓包就结束了。所以如果你只取"最终显存"，顶部就是一片空白；我把每个窗口前的显存都存了快照（`snaps.append(fb.copy())`），取最后一张"第 0 页还有内容"的，那一行字才露出来。

> 经验：这种"抓到一半就结束"的包，别急着看最终状态，**把过程存成帧序列再说**。很多题的答案在中间某一帧里。

顺带把坑说全：**这次清屏还顺带清了列0~127 全宽**，所以不光第 0 页，整个顶部一行的信息都没了。好在 SSD1306 的清屏是“写 0x00”，不是“屏保切换”，它只抹掉了自己的那 128 个字节，下面的画面还在。

## 6. 坑二：那排"雪花噪点"其实不是噪点

清屏前屏幕最上面 8 行长这样：

```
.#....##.##.####.##.###..##..###.###..#..##....#.###.#...###.#.#.##.##...##....#.###.#...##.#..#.##.####.##.###..###..##..#.....
.##.####.##.###...#......####..#.##.####.###.#.#.###..#...#......##.#..#.##.###..##...##.###..#..##..#.#.##..#...##.#..#.##...#.
.##.##...##..#.#..#......###..##.###.#.#.##...##.##...##.##..#.#.###..##.###..##..#....#..#.......#.....#.#.#...##.#....##..#.#.
```

密度 50% 左右、列方向没有字符间距——这就是一眼"噪点"。我一开始真当它是屏保雪花，差点就去翻"是不是还有别的探针"。

直到我数了一下：一行 128 像素、8 行，**128 × 8 = 1024 位 = 128 字节**。而这段文字实际只占了前 7 行（112 字节），第 8 行是下面那个图形的顶——但 1024 位这个“整数”已经足够可疑了。

于是按行取位、每 8 个像素当一个字节（MSB 在左）直接转字符：

```python
src = snaps[-2]            # 清屏前那张快照，别用最终 fb
txt = ''
for r in range(7):                                  # 只要前 7 行，第 8 行是下面那个图形的顶
    bits = ''.join('1' if src[r, c] else '0' for c in range(W))
    for i in range(0, W, 8):
        v = int(bits[i:i+8], 2)
        if v == 0: break
        txt += chr(v) if 32 <= v < 127 else '?'
    txt += '\n'
print(txt)
```

出来就是明文：

```
Congratulations on your incredible success!  ??? flag is qwb{*********************}!  You bre really smart"
```

- 中间那三个 `?` 是 `A8 D0 CA`，原作者本来想塞个中文，被截成半个 GBK，无伤大雅
- `You bre` 是作者手滑，不是解码错
- 换行是"每行 16 字节"卡出来的，不是真的换行，拼起来才是完整一句

所以这题的"老掉牙"梗其实埋了两层：一是 **I2C 这种 1982 年的老总线**，二是**连字都不是用字库画的，而是把 ASCII 的二进制直接按位怼进显存**——按今天的排版习惯，那就是一片雪花。

## 7. 完整复现

一个文件搞定（numpy + Pillow，不联网、不上传）：

```bash
python sr_oled_decode.py LegacyOLED.sr screen.png
```

脚本落在桌面 `legacyOLED\sr_oled_decode.py`，跑完会打印 1097 帧、顶部明文，并输出 6 倍放大的 `screen.png`。

关键步骤串起来其实就五步：

1. `.sr` = ZIP → `metadata`（采样率、探针）→ `logic-1-1`（裸电平）
2. 谁在方波谁就是 SCL，另一根是 SDA
3. START/STOP 切帧，8+1 取字节，ACK 全 0 才算对齐
4. `0x78` + `AF A1 C8 8D 14` + `0x21/0x22` → SSD1306，按页/列寻址重建显存
5. 显存里"看着像噪点"的带状区域，按 8 像素一个字节读 → ASCII

## 8. 事后总结

- **格式别只看后缀**。`.sr` 是信号，不是屏参；`PK\x03\x04` 才是最硬的证据。
- **I2C 解码的自我校验**：ACK 位必须全 0（或全符合预期），否则一定是采样沿/位对齐错了。别急着往下走，先把这步抠对。
- **命令流里的 `0x21/0x22/0x20` 是白送的元数据**，窗口尺寸和后续数据字节数能对上，就等于给解析打了个勾。
- **别只看最终状态**。这题的最后一次清屏就是专门用来骗"我只还原最后一帧"的人的。
- **"噪点"要先算信息量**。128×8 正好 128 字节、还是 50% 密度、还全在页 0——几个特征叠一块，就该想到"这是裸位图不是画面"。
- 顺带一句：屏幕上那个"宝石/立方体"动画是纯干扰项，我在这上面浪费了不少时间，回头想想它连个文字都没有，早就该放弃。

flag 就按老规矩打码了，本地笔记里留着原串。

## 附录：完整脚本（实测可跑）

上面正文里贴的是关键片段，整份脚本长这样，`python sr_oled_decode.py LegacyOLED.sr out.png` 直接出结果：

```python
# -*- coding: utf-8 -*-
"""
legacyOLED.sr 一键还原（纯本地，只依赖 numpy + Pillow）
.sr 其实是 sigrok/PulseView 会话包(ZIP) -> logic-1-1 是 8bit/采样的原始电平
D0=SDA, D1=SCL，I2C 从机 0x78（SSD1306 128x64）
按 START/STOP 切帧，8+1 位取一字节，0x00=命令 0x40=数据
按页/列寻址写进显存，再把 page0 当位图读 -> 一段 ASCII
"""
import sys, zipfile
import numpy as np
from PIL import Image

SR  = sys.argv[1] if len(sys.argv) > 1 else 'LegacyOLED.sr'
OUT = sys.argv[2] if len(sys.argv) > 2 else 'screen.png'

raw = zipfile.ZipFile(SR).read('logic-1-1')
a   = np.frombuffer(raw, dtype=np.uint8)
sda = (a & 1).astype(np.int8)          # D0
scl = ((a >> 1) & 1).astype(np.int8)   # D1

rise  = np.where((scl[1:] == 1) & (scl[:-1] == 0))[0] + 1
start = np.where((sda[:-1] == 1) & (sda[1:] == 0) & (scl[:-1] == 1) & (scl[1:] == 1))[0]
stop  = np.where((sda[:-1] == 0) & (sda[1:] == 1) & (scl[:-1] == 1) & (scl[1:] == 1))[0]

pos = np.concatenate([start, stop]).astype(np.int64)
tag = np.array(['S'] * len(start) + ['P'] * len(stop))
o = np.argsort(pos, kind='stable')
pos, tag = pos[o], tag[o]

segs, cur = [], None
for i in range(len(pos)):
    if tag[i] == 'S':
        cur = int(pos[i])
    elif cur is not None:
        segs.append((cur, int(pos[i])))
        cur = None

txs = []                                # 每帧：8 位数据 + 1 位 ACK
for s, e in segs:
    idx  = rise[(rise > s) & (rise < e)]
    bits = sda[idx]
    by = []
    for k in range(0, len(bits) - 8, 9):
        v = 0
        for j in range(8):
            v = (v << 1) | int(bits[k + j])
        by.append(v)
    txs.append(by)

W, H = 128, 64
fb = np.zeros((H, W), dtype=np.uint8)
mode, p1, p2, c1, c2, page, col = 2, 0, 7, 0, W - 1, 0, 0

def nxt():
    """写完一字节指针怎么走（horizontal / vertical / page）"""
    global page, col
    if mode == 2:
        col += 1
        if col > c2: col = c1
    elif mode == 0:
        col += 1
        if col > c2:
            col, page = c1, page + 1
            if page > p2: page = p1
    else:
        page += 1
        if page > p2:
            page, col = p1, col + 1
            if col > c2: col = c1

snaps = []
for by in txs:
    if len(by) < 2 or by[0] != 0x78:
        continue
    if by[1] == 0x00:
        i = 2
        while i < len(by):
            c = by[i]
            if   c == 0x20: mode = by[i+1]; i += 2
            elif c == 0x21: c1, c2, col = by[i+1], by[i+2], by[i+1]; i += 3
            elif c == 0x22:
                snaps.append(fb.copy())     # 开新窗口前留快照，结尾会清 page0
                p1, p2, page = by[i+1], by[i+2], by[i+1]; i += 3
            elif 0xB0 <= c <= 0xB7: page = c & 7; i += 1
            elif 0x00 <= c <= 0x0F: col = (col & 0xF0) | c; i += 1
            elif 0x10 <= c <= 0x1F: col = (col & 0x0F) | ((c & 0x0F) << 4); i += 1
            else: i += 1
    elif by[1] == 0x40:
        for val in by[2:]:
            if 0 <= page < 8 and 0 <= col < W:
                for b in range(8):
                    fb[page*8 + b, col] = (val >> b) & 1
            nxt()

src = fb
for s in snaps:                 # 取最后一张 page0 还有内容的
    if s[:8].any():
        src = s

Image.fromarray(np.where(src > 0, 0, 255).astype(np.uint8)).convert('L') \
     .resize((W * 6, H * 6), Image.NEAREST).save(OUT)

txt = ''
for r in range(7):              # 顶部 7 行 = ASCII 裸位图，第 8 行是下面图形的顶
    bits = ''.join('1' if src[r, c] else '0' for c in range(W))
    for i in range(0, W, 8):
        v = int(bits[i:i+8], 2)
        if v == 0: break
        txt += chr(v) if 32 <= v < 127 else '?'
    txt += '\n'

print('txs =', len(txs))
print(txt)
print('png ->', OUT)
```

