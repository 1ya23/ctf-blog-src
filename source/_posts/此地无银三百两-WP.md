---
title: 【题目名】｜加密 Word + DTMF 音频的套娃隐写
date: 2026-12-02 11:40:00
updated: 2026-12-02 11:40:00
categories:
  - CTF
tags:
  - CTF
  - MISC
  - 隐写
  - DTMF
  - Word隐写
description: 一份加密 Word 文档，密码藏在自身尾部拼接的 WAV 里；DTMF 解出密码，WPS 显示隐藏文字拿到 Base64。
---

> 题目：【题目名】（Bugku MISC，20 分）
> 附件：一个加密的 Word 文档
> 最终 flag：`bugku{根据实际结果填写}`

这题的套路不复杂，但坑不少：文件是加密的 Office 复合文档，不能当 zip 直接解；密码不在文档里，而在文档屁股后面拼的一段电话按键音里；好不容易进了文档，flag 又被设成“隐藏文字 + 白色字体”，只勾一个选项还看不见。

下面按我实际做题的顺序复盘一遍。

## 0x00 拿到附件，先别急着双击

附件名是 `此地无银三百两.docx`，大小 **342,454 字节**。

先看文件头：

```text
D0 CF 11 E0 A1 B1 1A E1 00 00 00 00 00 00 00 00
```

这是 OLE 复合文档（CFB）的标志，不是 docx 正常的 `PK\x03\x04`。也就是说，这个 `.docx` 已经被 Office 加密成了复合文档容器，外面套了一层“保险箱”。

这一步很容易踩坑：很多人看到 `.docx` 就直接改后缀为 `.zip` 解压，结果必然报错。**加密后的 Office 文档不是 zip，先解密才能拆 XML。**

从文档属性/加密信息看，用的是 ECMA-376 Agile 加密，AES-256-CBC + SHA-512。这个信息对解题不是必须的，知道“要密码”就行了。

## 0x01 体积对不上，尾部有东西

正常的这一页文档不可能有 342 KB。更关键的是：**加密容器本身只有 20,480 字节**，剩下的 321,974 字节全是额外拼上去的。

用 binwalk 看一眼：

```bash
binwalk 此地无银三百两.docx
```

能明显看到前面是 OLE 复合文档，后面跟着一段 WAV。

再用 foremost 分离：

```bash
foremost -i 此地无银三百两.docx -o out
```

分离结果在 `out/wav/` 下，文件名是 `00000040.wav`，大小约 314 KB。

foremost 是按文件头签名 carve 的，文件名只是流水号，没有任何含义，别被 `00000040` 迷惑。

顺手做个加法验证：

```text
20,480 + 321,974 = 342,454
```

和原文件大小一字节不差，说明后面就是一整段完整的 WAV，没有别的夹层。

### 评论区那个 0x20480 是个坑

网上有评论说“文件末尾 0x20480 处拼接了 WAV”。这里其实是把**十进制 20480** 和**十六进制 0x20480** 写混了：

- 十进制 `20480` = 十六进制 `0x5000`
- 十六进制 `0x20480` = 十进制 `132224`

真正的 WAV 起点是 **0x5000**。如果你按 `0x20480` 去切，人已经站在 WAV 数据区中间了，切出来的只会是半截杂音。

在 010 Editor 里跳到 `0x5000`，能看到标准的：

```text
52 49 46 46 AE E9 04 00 57 41 56 45
R  I  F  F  ...       W  A  V  E
```

手工分离也可以，一行 Python：

```bash
python -c "b=open('此地无银三百两.docx','rb').read(); i=b.find(b'RIFF'); open('00000040.wav','wb').write(b[i:]); print(hex(i), len(b)-i)"
```

输出：

```text
0x5000 321974
```

## 0x02 听一下这段 WAV

先看参数：

```bash
soxi out/wav/00000040.wav
```

结果大致是：

- 采样率：44,100 Hz
- 声道：单声道
- 位深：16 bit
- 时长：约 3.65 秒
- 数据区：321,930 字节

用 Audacity 打开看波形，是 14 段等长的小方波，每段约 120 ms，中间停顿约 130 ms。直接听就是电话拨号按键音，很典型的 **DTMF（双音多频）**。

DTMF 的规则是“一个低频 + 一个高频”组成一个按键：

|      | 1209 Hz | 1336 Hz | 1477 Hz | 1633 Hz |
| ---- | ------- | ------- | ------- | ------- |
| 697 Hz  | 1 | 2 | 3 | A |
| 770 Hz  | 4 | 5 | 6 | B |
| 852 Hz  | 7 | 8 | 9 | C |
| 941 Hz  | * | 0 | # | D |

本题只用到数字，没有 A-D、*、#。

## 0x03 DTMF 解出 Word 密码

我这次图省事，用的是在线工具：

```text
https://elysiatools.com/zh/tools/audio-dtmf-decoder
```

上传 `00000040.wav`，把“最短音长”设成 **40 ms**，解码结果：

```text
91368429015974
```

结果里每个按键还带了频率、时长和置信度，比如第一个 `9` 是 852 Hz + 1477 Hz，置信度 0.989，说明识别是靠谱的。

这个 14 位数字就是 Word 的打开密码。

离线也可以解，常见的是 `dtmf2num.exe`：

```bash
dtmf2num.exe 00000040.wav
```

或者在 Kali/WSL 里用 `sox` 先转成单声道 8k，再喂给 `dtmf2num`。不想装工具的话，本文最后附了一个零依赖的 Python 脚本，直接 `python dtmf.py 00000040.wav` 就能出结果。

## 0x04 打开 Word，把隐藏文字揪出来

用 WPS 打开文档，输入密码：

```text
91368429015974
```

打开后正文是一串递减的“此地无银三百两”，从“此地无银三百两”一路减到“此”，看起来像在凑行数，实际就是干扰项。

真正的 flag 在隐藏文字里。WPS 的显示路径：

1. 左上角 **「文件」 → 「选项」**
2. 左侧选 **「视图」**
3. 右侧「显示」区域勾选 **「隐藏文字」** → 确定

勾完之后，隐藏文字一般会以虚线下划线形式出现。但本题还额外把字体设成了**白色**，所以只勾“隐藏文字”仍然是一片空白。

再补一步：

```text
Ctrl+A 全选 → 「开始」→ 字体颜色改成「自动」或黑色
```

这时就能看到一段 Base64：

```text
YnVna3V7YzBOR3I0dHVsNHRpMG41X0ZyMG1fZDBjeF9zdDM5fQ==
```

如果用 Microsoft Word，路径是：

```text
文件 → 选项 → 显示 → 始终在屏幕上显示这些格式标记 → 勾选「隐藏文字」
```

同样需要把白色字体改回黑色。

### 为什么是“隐藏 + 白色”双重藏

解密后把文档另存为不加密的 `.docx`，再改后缀为 `.zip` 解压，看 `word/document.xml`，能看到那个 run 同时带了两个属性：

```xml
<w:vanish/>
<w:color w:val="FFFFFF" w:themeColor="background1"/>
```

- `w:vanish`：隐藏文字，不勾选就不显示、不打印
- `w:color=FFFFFF`：白色字体，显示出来也看不见

出题人把两个“隐身开关”都打开了，只开一个都看不到，这点设计得挺阴。

## 0x05 Base64 解码，收 flag

把上面那段丢进 CyberChef 或任意 Base64 解码：

```text
YnVna3V7YzBOR3I0dHVsNHRpMG41X0ZyMG1fZDBjeF9zdDM5fQ==
```

得到：

```text
bugku{根据实际结果填写}
```

提交即可。

## 踩坑合集

1. **把加密 docx 当 zip 解压**：文件头是 `D0 CF 11 E0`，这是 CFB 复合文档，必须先解密。改后缀解压只会得到“不是压缩文件”。
2. **信了评论区的 0x20480**：十进制 20480 是 `0x5000`，`0x20480` 是 132224。按后者切会切进 WAV 数据区中间，听到的是半截杂音。
3. **foremost 的文件名没有意义**：`00000040.wav` 只是 carve 出来的流水号，确认文件要看大小、文件头和听声音，不要靠文件名猜。
4. **WPS 勾了“隐藏文字”还是空白**：因为字体是白色。必须全选后把字体颜色改回自动/黑色。
5. **在线 Base64 解码失败**：从 Word 复制时容易带换行、空格或全角字符。粘贴前先去掉首尾空白，或者用 `base64 -d` 本地解。
6. **上来就跑 Word 密码字典**：密码就在附件尾部，跑字典纯属浪费时间。先看文件结构，再决定要不要爆破。
7. **只找一处隐藏文字**：如果文档里隐藏内容多，建议直接搜 `w:vanish` 和 `FFFFFF`，别靠肉眼翻页。
8. **在线工具的使用边界**：CTF 附件传在线 DTMF/Base64 网站问题不大；但工作文档、内部文件不要随手传到在线解密站，本地 CyberChef、msoffcrypto 更稳。

## 工具与命令速查

```bash
# 看文件类型和文件头
file 此地无银三百两.docx
xxd -l 16 此地无银三百两.docx

# 看尾部有没有拼接
binwalk 此地无银三百两.docx

# 分离 WAV
foremost -i 此地无银三百两.docx -o out
ls -l out/wav

# 看音频参数
soxi out/wav/00000040.wav

# DTMF 解码
dtmf2num.exe out/wav/00000040.wav
```

Windows 下没有 foremost 的话，用 010 Editor 打开原文件，跳到 `0x5000`，从那里选中到文件末尾，另存为 `00000040.wav` 即可；或者用上面的 Python 一行命令。

## 附：零依赖 DTMF 解码脚本

保存为 `dtmf.py`，用法：

```bash
python dtmf.py 00000040.wav
```

代码只用了标准库，Python 3.6+ 可跑：

```python
import sys, struct, math

def load_wav(path):
    b = open(path, 'rb').read()
    if b[:4] != b'RIFF':
        raise SystemExit('not a RIFF file')
    pos, fmt, data = 12, None, None
    while pos + 8 <= len(b):
        cid = b[pos:pos+4]
        size = struct.unpack('<I', b[pos+4:pos+8])[0]
        body = b[pos+8:pos+8+size]
        if cid == b'fmt ':
            fmt = struct.unpack('<HHIIHH', body[:16])
        elif cid == b'data':
            data = body
        pos += 8 + size + (size & 1)
    if not fmt or data is None:
        raise SystemExit('missing fmt/data chunk')
    return fmt[2], fmt[1], data

def goertzel(x, freq, sr):
    k = 2 * math.pi * freq / sr
    c = 2 * math.cos(k)
    s1 = s2 = 0.0
    for v in x:
        s0 = v + c * s1 - s2
        s2, s1 = s1, s0
    return s1 * s1 + s2 * s2 - c * s1 * s2

def decode(path):
    sr, ch, data = load_wav(path)
    n = len(data) // 2
    s = struct.unpack('<%dh' % n, data[:n*2])
    if ch > 1:
        s = s[::ch]

    rows = [('1','2','3','A'), ('4','5','6','B'),
            ('7','8','9','C'), ('*','0','#','D')]
    lo = [697, 770, 852, 941]
    hi = [1209, 1336, 1477, 1633]

    fl, hop = int(sr * 0.02), int(sr * 0.01)
    segs, cur = [], None
    for st in range(0, max(0, n - fl), hop):
        x = s[st:st+fl]
        if sum(v * v for v in x) < 1e6:
            if cur:
                segs.append(cur)
                cur = None
            continue
        p = [goertzel(x, f, sr) for f in lo + hi]
        r = max(range(4), key=lambda i: p[i])
        c = max(range(4, 8), key=lambda i: p[i])
        digit = rows[r][c-4]
        if cur is None:
            cur = [st, st+fl, digit]
        else:
            cur[1], cur[2] = st+fl, digit
    if cur:
        segs.append(cur)
    return ''.join(d for _, _, d in segs), len(segs)

if __name__ == '__main__':
    code, cnt = decode(sys.argv[1] if len(sys.argv) > 1 else '00000040.wav')
    print('segments:', cnt)
    print('code:', code)
```

本题实测输出：

```text
segments: 14
code: 91368429015974
```

如果音频底噪比较大，脚本里的能量阈值 `1e6` 可以适当调大或调小；采样率不是 44.1k 也能用，脚本会从 `fmt` 块里读。

## 最后

整条链路其实就是：

```text
加密 docx
  → 尾部拼 WAV
  → DTMF 解出 Word 密码
  → WPS 显示隐藏文字 + 改白色字体
  → Base64 解码
  → flag
```

题目叫“此地无银三百两”，挺贴切：文档里看着只有一串递减的废话，实际上 flag 就藏在“没有”的地方。

> 提醒：以上操作仅用于 CTF 授权题目和自有文件；在线工具不要上传工作文档、内部资料或含个人信息的文件。
