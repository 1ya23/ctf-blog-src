---
title: Bugku MISC 虎符 —— 从 wim 套娃到 Fireworks 隐藏图层
date: 2026-11-30 16:20:00
categories:
  - CTF
tags:
  - MISC
  - 文件隐写
  - wim
  - Fireworks
  - 当铺密码
  - 关键字密码
---

这题挺典型：壳套了三层（zip → wim → 图里塞 rar），密码给了两层（当铺密码 + 图片隐藏图层），最后还考了个关键字密码。网上不少题解只写到「左半部分」就没了，这篇从下载附件开始，一步不跳，把每一步为什么这么做也讲清楚。

<!-- more -->

## 0. 题目信息

- 平台：Bugku
- 分类：MISC
- 分值：30
- 提示：注意关键字，flag 格式为 bugku{}
- 描述：虎符是古代皇帝调兵遣将用的兵符，用青铜或者黄金做成伏虎形状的令牌，劈为两半，其中左半（left）交给将帅，右半（right）由皇帝保存。只有两个虎符同时合并使用，持符者即获得调兵遣将权。

题干其实已经把解法写脸上了：**两个半截，最后要合并**。所以这题一定有「左支线」和「右支线」，各出一段 flag，拼起来完事。

---

## 1. 先看壳：zip 里装的不是图

下载下来是 `虎符.zip`，1.4 MB 左右。别急着双击解压，先看清里面是什么：

```powershell
# 用 Python 列条目（Windows 自带解压也行，但脚本更直观）
python -c "import zipfile;z=zipfile.ZipFile('虎符.zip');[print(i.filename,i.file_size) for i in z.infolist()]"
```

输出：

```
附件/                 0
附件/虎符.wim     1451125
```

关键点来了：里面是 **`.wim`**，不是图片、不是压缩包。但是也可以直接解压工具，我就解压出来了左、右两个文件夹。是**得用能认 WIM 格式的工具**。

顺便说一句文件名编码：这题的 zip 用的是标准 UTF-8，中文名不乱码。要是遇到 GBK 编码的老包，Python 读出来是乱码，得把原始字节按 `cp437 → gbk` 重新解一次，这里不需要。

---

## 2. 打开 wim：三种姿势，以及那个 `Error 740`

WIM 全称 Windows Imaging Format，是微软做系统部署用的镜像格式（装系统时的 `install.wim` 就是它）。它本身是「单文件多映像 + 压缩 + 单实例存储」，所以普通压缩软件不一定认。

三种打开方式，按省事程度排：

**① 7-Zip（推荐，最省事）**

7-Zip 21.07 之后支持 WIM。右键 `虎符.wim` → 7-Zip → 打开压缩包，里面直接能看到条目，全选提取。

**② 好压 / 2345 好压**

评论区用的就是这个，行为一样：右键 → 用好压打开 → 提取。

**③ DISM（系统自带，但要管理员）**

```cmd
mkdir D:\hufu
dism /Apply-Image /ImageFile:"C:\Users\<你的用户名>\Desktop\虎符\附件\虎符.wim" /Index:1 /ApplyDir:D:\hufu\
```

两个坑：

- 必须**以管理员身份**开 CMD，否则直接报 `Error: 740`（`Elevated permissions are required to run DISM.`）；
- `/ApplyDir` 目录**必须已经存在**，而且末尾要带反斜杠 `\`，不然会报路径错误。

**④ wimlib-imagex（命令行党）**

```
wimlib-imagex apply 虎符.wim 1 D:\hufu
```

不需要管理员，也不需要预先建目录，我个人更喜欢这条。

打开后是结构是这样的：

```
附件/虎符/
├─ 左/
│   ├─ hint.txt
│   └─ hufu_left.jpg
└─ 右/
    ├─ flag_right.rar
    └─ hufu_right.png
```

到这里题目的意图就很清楚了：左右各一套材料，左图 + 提示，右图 + 加密包。

---

## 3. 左支线 A：图片尾部追加了一个 RAR

先看 `hint.txt`，内容就两行：

```
hint: password并不单一
password: 王大 王井 王井
```

这一看就是密码题，但 `王大 王井 王井` 不是直接能输的东西——它是**当铺密码**。这个下面单独讲，先看图片。

`hufu_left.jpg` 打开是张虎符照片，很正常。但 MISC 的规矩是「正常就说明有问题」，于是查尾部：

```bash
# kali
binwalk hufu_left.jpg
# 或者
foremost hufu_left.jpg
```

binwalk 会告诉你尾部有 RAR。原理很简单：**JPEG 的结束标志是 `FF D9`，后面还有数据就是追加的**，而 RAR 的文件头固定是 4 个字节 `RAR!`（十六进制 `52 61 52 21`）。

Windows 上不装 kali 也能切，用 PowerShell 按字节切就行：

```powershell
$b = [IO.File]::ReadAllBytes("hufu_left.jpg")
$s = [Text.Encoding]::ASCII.GetString($b)
$i = $s.IndexOf("RAR!")
"RAR 起点: $i / 总长: $($b.Length)"
[IO.File]::WriteAllBytes("1.rar", $b[$i..($b.Length - 1)])
```

`IndexOf` 找的是字符位置，对纯 ASCII 的 `RAR!` 来说和字节偏移一致，够用。

懒人做法也行：010 Editor 里 `Ctrl+F` 搜 `RAR!`，从那个位置选中到文件尾，另存为 `1.rar`。别用记事本，会把二进制改坏。

切出来的 `1.rar` 有密码。

---

## 4. 左支线 B：当铺密码，`王大 王井 王井` → `65 68 68`

**当铺密码**是老一辈当铺写在当票上的数字暗记：不写阿拉伯数字，用汉字代替，靠的是数**笔画数 + 出头端数**。所谓「出头」，就是笔画伸出字的主体轮廓外面的端点数。

拿题里的三个字现场数一遍，不用背表：

| 字 | 笔画 | 出头端 | 合计 |
|---|---|---|---|
| 王 | 4（三横一竖） | 2（竖的上下各出一头） | **6** |
| 大 | 3（一横一撇一捺） | 2（撇、捺各出一头） | **5** |
| 井 | 4（两横两竖） | 4（四条线上下各出两头） | **8** |

所以：

```
王大 → 6 5
王井 → 6 8
王井 → 6 8
```

得到三组两位数：`65` `68` `68`。

到这儿很多人会直接把 `656868` 丢进去解压，结果打不开——这就是 hint 里那句 **「password 并不单一」** 的意思：**数字和字母都得用**。

把三组数按 ASCII 转字符：`65 → A`、`68 → D`、`68 → D`，得到 `ADD`；再跟三组数字连成的 `656868` 拼一起：

```
RAR 密码：ADD656868
```

一次过。这题在密码设计上确实有点阴：光有数字串不够，得把「数字解释成 ASCII 再拼回去」。

解压得到一个 txt，里面两行：

```
\u63\u74\u66\u2e\u73\u73\u6c\u65\u79\u65
flag_left: DUBU_JABS&
```

---

## 5. 左支线 C：Unicode → ssleye → 关键字密码

第一行是 Unicode 转义（`\uXXXX`），解出来是：

```
ctf.ssleye
```

一个在线工具站。题面「注意关键字」到这里就落地了——指站里的**关键字密码（Keyword Cipher）**。

第二行 `flag_left: DUBU_JABS&` 是**密文**，不是明文。这一步很容易搞反方向：看到 `flag_left:` 就以为答案已经有了，其实后面那串还得解密。

关键字密码的构造规则：

1. 把密钥去重，放到字母表最前面；
2. 剩下的字母按 a→z 顺序接在后面，跳过已经用过的。

密钥 `left`：

```
left + abcdghijkmnopqrsuvwxyz
= leftabcdghijkmnopqrsuvwxyz
```

然后这张表就是「明文位置 → 密文字母」的映射。逐位对一下：

| 密文 | D | U | B | U | J | A | B | S |
|---|---|---|---|---|---|---|---|---|
| 明文 | H | U | F | U | L | E | F | T |

得到：

```
HUFU_LEFT&
```

想自己验算或者批量处理，三行 Python：

```python
import string

def table(key):
    seen = ''
    for ch in key.lower():
        if ch.isalpha() and ch not in seen:
            seen += ch
    return seen + ''.join(c for c in string.ascii_lowercase if c not in seen)

enc = str.maketrans(string.ascii_lowercase, table('left'))
dec = str.maketrans(table('left'), string.ascii_lowercase)
print('HUFU_LEFT&'.lower().translate(enc).upper())   # DUBU_JABS&
print('DUBU_JABS&'.lower().translate(dec).upper())   # HUFU_LEFT&
```

左半 flag 到手：**`HUFU_LEFT&`**，末尾那个 `&` 是留给右半的接缝。

---

## 6. 右支线 A：先排除，别一头扎进 StegSolve

`右/` 里是 `flag_right.rar`（有密码）和 `hufu_right.png`。按常规套路先做排除：

**① strings**

```bash
strings -n 6 hufu_right.png
```

吐出来几千行，全是 `mkBT`、`~{YZ` 这种碎片。**别被误导**——这是压缩流的字节被当文本读了，不是密码。里面真正有意义的只有：

```
tEXt: Creation Time  05/21/21
tEXt: Software       Macromedia Fireworks 8
```

**② LSB 位平面**

StegSolve 打开，挨个翻 `Red/Green/Blue plane 0~2`，再用 `Analyse → Data Extract` 勾三个通道的 0 位。结果：

- R/G/B 的 0~2 位全是随机噪点，没有任何可读串；
- Alpha 通道完全空。

注意 StegSolve 默认那个 **`Random colour map`** 视图是随机调色，纯干扰，看不出任何东西——很多人卡在这一步，以为图坏了。

**结论**：这张图不是 LSB 隐写。`tEXt` 里那句 `Macromedia Fireworks 8` 才是线索：**它是 Fireworks 存的多图层文件，密码画在图层里**。

---

## 7. 右支线 B：拆开 Fireworks 分层 PNG

### 7.1 块结构

PNG 是「块」结构：`长度(4) + 类型(4) + 数据 + CRC(4)`。这张图里出现的块：

| 块名 | 说明 |
|---|---|
| `IHDR` | 908×519，8 bit，颜色类型 6（RGBA） |
| `sBIT` / `pHYs` | 有效位、物理分辨率 |
| `tEXt` ×2 | Creation Time、Software（Fireworks 8） |
| `prVW` | Fireworks 私有块：预览图 |
| `mkBF` / `mkTS` / `mkBS` | Fireworks 私有块：文档结构/元信息 |
| `mkBT` ×78 | Fireworks 私有块：**位图数据块** |
| `IDAT` | 最终合成图（就是你在看图软件里看到的照片） |
| `IEND` | 结束，后面没有追加数据 |

也就是说：**你在看图软件里看到的只是 IDAT 合成结果**，隐藏图层不在里面，所以怎么翻位平面都没用。

### 7.2 mkBT 到底是什么

每个 `mkBT` 长这样：

```
facecafe 007ea3c8 0000...0000  ← 76 字节头（魔数 + 偏移 + 补零）
78 9c ...                      ← zlib 流
```

把 76 字节头跳掉，剩下的 zlib 解压，**每个块都正好是 65536 字节**。

65536 = 128 × 128 × 4，也就是一块 **128×128 的 RGBA 图块**。整张图 908×519，按列数切格子：

```
cols = ceil(908 / 128) = 8
rows = ceil(519 / 128) = 5
```

8×5 = 40 块一层。文件里一共 78 块，说明是两层（40 + 38）图块，拼回去就能看到被拆散的文字。

### 7.3 拼图脚本

```python
import struct, zlib
from PIL import Image

def chunks(path):
    d = open(path, 'rb').read()
    p = 8
    while p + 8 <= len(d):
        ln = struct.unpack('>I', d[p:p+4])[0]
        typ = d[p+4:p+8].decode('latin1')
        yield typ, d[p+8:p+8+ln]
        p += 12 + ln
        if typ == 'IEND':
            break

tiles = [zlib.decompress(data[76:]) for typ, data in chunks('hufu_right.png') if typ == 'mkBT']
print('块数', len(tiles))

T, COLS, ROWS = 128, 8, 5

def build(part, out):
    img = Image.new('RGBA', (COLS*T, ROWS*T), (0, 0, 0, 0))
    for i, t in enumerate(part):
        r, c = divmod(i, COLS)
        img.paste(Image.frombytes('RGBA', (T, T), t), (c*T, r*T))
    img.save(out)

build(tiles[:40], 'layerA.png')
build(tiles[40:], 'layerB.png')
```

拼出来两张图，文字是散在格子里的，但眼睛能认：

- 一张左上角写着 `Password: y0`
- 另一张左下角写着 `u_f1nd_me`

拼起来就是 `flag_right.rar` 的密码：

```
y0u_f1nd_me
```

注意：`y0` 是数字 0 不是字母 o，`f1nd` 里是数字 1 不是字母 i。CTF 里这种混淆很常见，输错一个字符就解不开。

> 补一句：拼图时如果发现图块错位、文字不连续，别怀疑脚本，先把每一块单独存出来看。真正的顺序信息在 `mkTS` 的 `TILv{TIDi{偏移}}` 里，懒人做法是「按文件顺序 8 列铺」，多数 Fireworks 图够用。

---

## 8. 右支线 C：解压出来的是一串 Base64

用 `y0u_f1nd_me` 解压，得到一个 txt，内容一行：

```
dGhpc19pc19yaWdodF9mbGFnOiZyZ2JfcmlnaHRfaHVmdQ==
```

结尾 `==` 加字符集，标准 Base64。解码：

```powershell
[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('dGhpc19pc19yaWdodF9mbGFnOiZyZ2JfcmlnaHRfaHVmdQ=='))
```

```
this_is_right_flag:&rgb_right_hufu
```

这里有个**极易看错的地方**：原串里 `dGhpc19pc19...` 那个位置的字符是**数字 1**，不是大写 `I`，也不是小写 `l`。字体一糊，`1 / I / l` 三个字符傻傻分不清，抄错一个就解出一堆乱码（我第一次就抄成了 `cI9p`，解出 `thip\x8fip...`）。

右半 flag 就是 `rgb_right_hufu`。这一段**不需要再跑关键字密码**，我拿密钥 `right` 正向、反向都试过，出来是 `acg_abcde_duku` 这种规律性乱码，说明它就是明文。

---

## 9. 拼 flag

左半 `HUFU_LEFT&`，右半 `rgb_right_hufu`，右半前面那个 `&` 是接缝标记，不要重复：

```
bugku{HUFU_LEFT&rgb_right_hufu}
```

> 上面这行是占位示意，实际提交以平台校验为准；如果大小写或 `&` 个数不对，先试 `bugku{HUFU_LEFT&&rgb_right_hufu}`。

---

## 10. 踩坑清单

按我实际卡住的顺序记：

1. **zip 里是 wim，不是图**。第一反应以为是图片隐写，方向就偏了。
2. **DISM 报 `Error 740`**：没开管理员。而且 `/ApplyDir` 目录必须已存在、末尾带 `\`。
3. **`656868` 解不开 rar**：hint 的「并不单一」= 数字串 + ASCII 字母都要，密码 `ADD656868`。
4. **`DUBU_JABS&` 当成答案**：它是密文，方向搞反了。关键字密码要**解密**才得到 `HUFU_LEFT&`。
5. **strings 结果当密码**：全是压缩流噪点，只有 `tEXt` 那两行有用。
6. **StegSolve 停在 `Random colour map`**：随机调色视图，不是位平面，看不出任何东西。
7. **LSB 死磕**：0~2 位全噪点、Alpha 全空，说明方向错了，该转图层分解。
8. **Base64 抄错 `1 / I / l`**：解出乱码先怀疑这个，别怀疑工具。
9. **`&` 重复**：左半结尾有 `&`、右半明文也带 `&`，拼的时候只留一个。

---

## 11. 知识点小结

**WIM**：Windows 镜像格式，单文件可含多个映像，支持压缩和单实例存储。`DISM` 和 `wimlib` 是标准操作工具，7-Zip 21.07+ 只读支持。

**当铺密码**：用汉字笔画 + 出头端数表示数字，本质是「数形」。遇到一串汉字且提示是密码，先按笔画/出头/封闭区域数一数，八成能对上。

**关键字密码**：密钥去重放表头，剩余字母顺序补齐，得到置换表；加密是「明文→表内同位置字母」，解密反过来。这题的关键是**方向**和**密钥取 left/right**。

**Fireworks 私有 PNG 块**：`prVW` 预览、`mkTS` 文档结构（能读出图层名，这题是 `背景`/`层 1`/`网页层`）、`mkBT` 位图块。`mkBT` = 76 字节头 + zlib，解压固定 128×128 RGBA，按 `ceil(宽/128)` 列拼回即可还原隐藏图层。看图软件只渲染 IDAT，所以隐藏图层在合成图里根本不存在。

**Base64**：`=` 补位、字符集 A-Za-z0-9+/，解码前先确认没有形近字混入（`1/I/l`、`0/O`）。

---

## 12. 复现清单

```text
1. 解 zip → 附件/虎符.wim
2. 7-Zip / 好压 / wimlib 打开 wim → 左、右 两个文件夹
3. 左：hint.txt 当铺密码 → 65 68 68 → ADD + 656868 = ADD656868
4. 左：hufu_left.jpg 尾部切 RAR（52 61 52 21）→ 用 ADD656868 解压
5. 左：txt 首行 Unicode → ctf.ssleye → 关键字密码 key=left → HUFU_LEFT&
6. 右：hufu_right.png 查 tEXt → Fireworks 分层；LSB 排除
7. 右：mkBT 跳 76 字节 → zlib → 128×128 RGBA 拼图 → Password: y0 + u_f1nd_me
8. 右：y0u_f1nd_me 解压 flag_right.rar → Base64 → this_is_right_flag:&rgb_right_hufu
9. 拼：HUFU_LEFT& + rgb_right_hufu → 套 bugku{}
```

核心思路一句话：**这题不是「找隐写算法」，是「找数据藏哪儿」**——壳一层层剥，密码一层层解，最后按题面把两半合起来。

---

*本文仅用于 CTF 学习与授权靶场复盘，涉及的工具与脚本只对题目附件做本地只读分析。*
