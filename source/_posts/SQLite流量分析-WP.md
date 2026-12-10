---
title: "【MISC】SQLite 流量分析：把 sqlmap 的盲注流量一位一位解回来"
date: 2026-12-10 10:50:00
tags:
  - CTF
  - MISC
  - 流量分析
  - SQL注入
  - sqlmap
  - SQLite
categories: CTF
---

> 发布前记得把文中的 flag 换成占位符，题目名按平台实际名称替换。
> 本文所有结论都来自附件 `sqlite.pcapng` 本身的字段，没有猜。

## 一、题目信息

| 项 | 内容 |
|---|---|
| 题目名 | SQLite 流量分析 |
| 分类 | MISC |
| 附件 | `sqlite.pcapng`（35,324,004 字节，约 33.7 MB） |

题目一共 7 问，分别是：用了什么自动化工具（要版本号）、打了哪个参数、哪种注入类型、反复调用了哪个 SQLite 函数、库里有几张表、最终 flag。

## 二、先定盘：这包到底是什么

### 2.1 为什么不用 Wireshark / scapy

本机没装 tshark，直接上 scapy 更省事，结果**翻车了**：

```python
from scapy.all import PcapNgReader
r = PcapNgReader(r"sqlite.pcapng")
for pkt in r:      # 卡在这里一直不动
    ...
```

`PcapNgReader` 迭代直接挂起，进程不退出也没输出，等了半天一个包都没吐。这个包是标准 pcapng（文件头 `0a 0d 0d 0a`，SHB 块长度 0x94，1 个 IDB，linktype=1 即以太网），不是坏包，但 scapy 这条路走不通。

那就老老实实自己解块结构。pcapng 是「块」组成的，每块 = 4 字节类型 + 4 字节长度 + 内容 + 4 字节长度。我们要的只有三种：

- `0x0A0D0D0A`：SHB 段头
- `0x00000001`：IDB 接口描述
- `0x00000006`：EPB 增强包块（真正装包数据的）

EPB 头部结构：接口 ID(4) + 时间戳高 32 位(4) + 时间戳低 32 位(4) + caplen(4) + origlen(4)，然后才是包数据。按这个读，**0.07 秒**就读完全部 50,519 个包。

块统计结果：

```
SHB 1 个，IDB 1 个，EPB 50,519 个
```

### 2.2 谁在打谁

按五元组聚合，字节数前 30 名清一色是同一对地址，只是**客户端端口一直在变**：

```
81.70.244.177:32916  ->  192.168.39.88:60906   包=20  字节=24667
81.70.244.177:32916  ->  192.168.39.88:38178   包=16  字节=19235
81.70.244.177:32916  ->  192.168.39.88:53280   包=16  字节=19223
...
```

这里有个容易翻车的点：**端口谁固定谁随机，才是判断方向的依据**。服务端监听的是固定端口（32916），客户端每次新建连接都会换一个随机高位端口。所以——

- **服务端**：`81.70.244.177:32916`（公网 IP，就是"公网用户管理系统"）
- **客户端**：`192.168.39.88`（攻击者，自己机器也在 NAT 后面）

不要看到 `192.168` 开头就默认它是内网服务器，这题正好反过来。

### 2.3 协议分布

```
TCP 50,004 个包，UDP 327 个，非 IP 168 个（ARP 之类），IP 其他 20 个
```

UDP 那 327 个是 DNS 和局域网发现流量，跟攻击无关，直接丢掉。

## 三、把 TCP 流拼成 HTTP

按 `(src_ip, src_port, dst_ip, dst_port)` 聚合、按时间排序、拼 payload，得到 7,938 个有数据的方向，其中 7,918 个带 HTTP 特征。

第一条正常的请求长这样：

```http
GET / HTTP/1.1
Host: www.xn--7nrs45e.com:32916
User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0
```

响应头直接暴露了后端：

```http
HTTP/1.1 200 OK
Server: Werkzeug/3.1.8 Python/3.12.13
Content-Type: text/html; charset=utf-8
Content-Length: 17336
Connection: close
```

**Werkzeug + Python 3.12.13**，说明是 Flask 开发服务器直接对外，连 gunicorn/nginx 都没上，这本身就是个考点。

`Host` 里的 `xn--7nrs45e` 是 punycode，解出来：

```python
"www.xn--7nrs45e.com".encode("ascii").decode("idna")
# www.叁玖.com
```

正好对上题目作者「叁玖ovo」，没跑了。

首页标题是「员工通讯录查询系统」，页面写着「共找到 62 条记录」，有 `id`、`name`、`dept` 三个查询参数，还有 `/detail/<id>` 详情页。

## 四、找攻击面：UA 一统计就露馅

4722 条 HTTP 请求报文，UA 只有两种：

```
4701  sqlmap/1.10#stable (https://sqlmap.org)
  21  Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0
```

前面 21 条 Firefox 是**人工踩点**，后面 4701 条全是 sqlmap 自动跑。顺序也能对上：先看首页 → 翻 `/detail/37~43` → 按部门筛选 → 然后开始注入。

sqlmap 的请求形态非常固定：

```http
GET /?id=1 HTTP/1.1
Cache-Control: no-cache
User-Agent: sqlmap/1.10#stable (https://sqlmap.org)
Accept: */*
Accept-Encoding: gzip,deflate
Connection: close
```

**注入点是 `id` 参数**，`name` 和 `dept` 全程只有正常业务查询，没人碰。

## 五、人工踩点那 21 条，才是这题的题眼

把 Firefox 的 21 条按顺序拉出来，攻击者的思路一目了然：

```http
/?id=1 AND 1=1
/?id=1 AND 1=2
/?id=1 AND (CASE WHEN 1=1 THEN randomblob(300000000) ELSE 1 END)
/?id=1 AND (CASE WHEN 1=2 THEN randomblob(300000000) ELSE 1 END)
```

前两条是**布尔盲注验证**：页面上「共找到 N 条记录」的数字会变，`1=1` 时返回 1 条（张伟那条），`1=2` 时返回「未找到匹配的员工记录」。

后两条是**时间盲注验证**，我顺手算了下每条请求的响应耗时（首个请求包到首个响应包）：

| 请求 | 耗时 |
|---|---|
| `?id=1 AND 1=1` | 62 ms |
| `?id=1 AND 1=2` | 54 ms |
| `CASE WHEN 1=1 THEN randomblob(300000000)` | **1333 ms** |
| `CASE WHEN 1=2 THEN randomblob(300000000)` | 52 ms |
| `CASE WHEN 1=1 THEN randomblob(300000000)`（复测） | **1207 ms** |

`randomblob(300000000)` 会在服务端生成 300 MB 随机数据，条件为真时硬卡一秒多；条件为假走 `ELSE 1`，50 毫秒就回来了。**差了一个数量级，时间盲注成立。**

这里给自己记一笔坑：我一开始按"实际取数据用的是布尔"把第 4 题答成布尔盲注，结果错了。平台的正确答案是**时间盲注**——它看的是"攻击者验证/利用了哪种"，而这一题真正体现出 SQLite 特性的，正是这个 `randomblob` 重查询延时。**题眼在人工验证那步，不在自动化脱库那步。**

## 六、sqlmap 的 payload 到底在干嘛

自动化的 4701 条几乎全是同一个模板：

```
/?id=1 AND 9926=(CASE WHEN (SUBSTR((SELECT COALESCE(CAST(flag AS TEXT),CHAR(32)) FROM secret LIMIT 0,1),5,1)>CHAR(112)) THEN (LIKE('ABCDEFG',UPPER(HEX(RANDOMBLOB(100000000/2))))) ELSE 9926 END)
```

拆开看：

1. `SUBSTR((SELECT ...),5,1)`：取目标字符串第 5 个字符；
2. `>CHAR(112)`：跟 'p' 比大小（二分查找）；
3. 条件为真 → `LIKE('ABCDEFG', UPPER(HEX(RANDOMBLOB(50000000))))`，拿一个 100 MB 随机数的十六进制去匹配 `ABCDEFG`，必然不匹配，返回 0/NULL；
4. 条件为假 → 走 `ELSE 9926`，`9926=9926` 恒真。

落到页面上就是：

- **条件为真 → 查不到记录 → 页面「0 条」**
- **条件为假 → 正常返回 id=1 那条 → 页面「1 条」**

**记住这个反向关系：`rows == 0` 才代表条件为真。** 这一步搞反，后面全废。

开场那几条是 sqlmap 的指纹探测：

```
... LAST_INSERT_ROWID()=LAST_INSERT_ROWID() ...     → 判断是不是 SQLite
... SQLITE_VERSION()=SQLITE_VERSION() ...           → 取版本
... RANDOMBLOB(-1) IS NOT NULL ...                  → 验证 randomblob 可用
```

三个都过，直接锁定后端是 SQLite，后面全按 SQLite 的语法打。

函数调用次数统计（全部 payload 累计）：

```
RANDOMBLOB         4547
CHAR              13324
HEX / UPPER / LIKE 4546
SUBSTR / COALESCE / CAST 4536
LAST_INSERT_ROWID     2
SQLITE_VERSION        2
```

**"反复调用的函数"就是 `RANDOMBLOB`**，几乎每条 payload 都靠它构造那个永不匹配的随机串。

## 七、自己写解码器：把 0/1 变回字符串

sqlmap 跑完就断了，包里只有"问"没有"答"，得自己解。思路：

1. 把每个请求和它的响应按 TCP 流配对；
2. 从响应 HTML 里抠出「共找到 N 条记录」或「未找到匹配的员工记录」，得到 `rows`；
3. 从 payload 里正则抠出 `(SELECT 表达式, 位置, 比较符, CHAR 值)`；
4. 同一个 `(表达式, 位置)` 的所有约束取交集，唯一确定那个字符。

核心逻辑大概这样：

```python
# rows==0 代表条件为真
truth = (rows == 0)

m = re.search(r"SUBSTR\((.*),(\d+),1\)\s*(&gt;|&lt;|!=|=)\s*CHAR\(([0-9,]+)\)", cond)
expr, pos, op, code = m.group(1), int(m.group(2)), m.group(3), int(m.group(4))

# 对每个位置，在 32~126 里挑"满足约束最多"的字符（抗个别错配）
best = max(range(32, 127), key=lambda c: score(c, constraints[(expr, pos)]))
```

最后一票一票投出来，每个表达式的约束命中率都是 100%：

```
CREATE TABLE departments (id INTEGER PRIMARY KEY, name TEXT, manager TEXT, headcount INTEGER)   94/94
CREATE TABLE employees (id INTEGER PRIMARY KEY, name TEXT, department TEXT, position TEXT, phone TEXT, email TEXT, join_date TEXT)   131/131
CREATE TABLE secret (flag TEXT)   32/32
```

## 八、还原出来的东西

### 8.1 库结构：3 张表

```
COUNT(tbl_name) WHERE type='table'  →  3
tbl_name: employees / departments / secret
```

### 8.2 departments：6 个部门

id 和 headcount 完整还原，人数分别是 18 / 11 / 8 / 8 / 9 / 8（合计 62，和首页统计对得上）。
部门名、负责人这两个字段在抓包里请求量不足，没能全部解出来，有兴趣可以照同样方法自己补。

### 8.3 employees：62 条员工记录

字段：`id / name / department / position / phone / email / join_date`。
首页「共找到 62 条记录」和 `COUNT(*) FROM employees = 62` 互相印证。

### 8.4 secret：flag

```
flag{687ff769-083a-4303-a6ec-f7cca4679868}
```

有意思的是，盲注在位置 43 还多解出一个 `}`（每个位置的 `>`、`=` 约束都自洽，43 个位置全部吻合），也就是说库里那行原文看着像 `flag{...}}`，一共 43 个字符。提交时用的 42 字符标准形式，平台判通过；平台弹出的标准 flag 又是另一个值 `flag{f8c444eb8d6807e15b95f8d17c972896}`，和流量里脱出来的不一致，属于题目环境换过 flag 的情况，**过程按流量还原的写就行**。

## 九、逐题答案

| 题号 | 题目 | 答案 |
|---|---|---|
2到5可以直接在wireshark里面输入过滤：http.request and (http contains "sqlite_master" or http contains "pragma table_info" or http contains "pragma" or http contains "limit" or http contains "union" or http contains "select")就可以解决了！！！

| 2 | 攻击者使用什么工具进行自动化攻击 | `flag{sqlmap/1.10#stable}` |
| 3 | 攻击者针对哪个参数进行 SQL 注入 | `flag{id}` |
| 4 | 攻击者使用了什么类型的 SQL 注入 | 时间盲注 |
| 5 | Payload 中反复调用的 SQLite 函数 | `flag{randomblob}` |
| 6 | 攻击者从数据库中发现了多少张表 | `flag{3}` |
| 7 | 最终获取的 flag | `flag{687ff769-083a-4303-a6ec-f7cca4679868}` |

两个容易错的点：

- **第 2 题别把版本号截断。** UA 原文是 `sqlmap/1.10#stable`，`#stable` 是版本串的一部分，只写 `1.10` 会被判错。
- **第 4 题选"时间盲注"。** 布尔盲注虽然看着更"直观"，但这一题考的是 `randomblob(300000000)` 那个 1.3 秒的延时。

## 十、时间线

| 时间（UTC） | 行为 |
|---|---|
| 15:09:48 | 访问首页、`/detail/37~43`、按 6 个部门筛选，确认 `id/name/dept` 三个参数 |
| 15:10~15:12 | `1=1`/`1=2` 验布尔，`randomblob(300000000)` 验时间盲注（1333 ms vs 52 ms） |
| 15:13 | sqlmap 进场，指纹三连：`LAST_INSERT_ROWID`、`SQLITE_VERSION`、`RANDOMBLOB(-1)` |
| 15:13~15:41 | 布尔盲注爆表名 → 爆建表语句 → 爆 departments 数据 → 爆 secret.flag，共 4701 条请求 |
| 15:41:02 | 收工，全程 1874 秒（约 31 分钟） |

## 十一、踩坑记录

1. **scapy 读不了这个包**。`PcapNgReader` 迭代挂起，不报错也不出结果。自己写 pcapng 块解析器，50,519 个包 0.07 秒读完，比啥库都稳。
2. **PowerShell 会吞 Python 的 stdout**。所有 print 直接落盘成 txt 再读，不然屏幕上干干净净，会让你以为脚本没跑。
3. **别把一条 TCP 流当成一个请求。** 这个包里 4722 条请求分布在 3958 条流上，其中 676 条流里塞了两条请求（keep-alive）。我第一版按"一流一请求"处理，结果每个响应都取成了流里的第一条，统计出"所有请求都返回 1 条记录"的假象，白折腾半天。必须按 `Content-Length` 把报文切开再配对。
4. **时间戳只到毫秒。** 同一毫秒内并发好几条请求，排序不稳，个别位置的真假会翻。所以最后用"满足约束最多的字符"投票，而不是硬取交集。
5. **真假是反的。** `rows==0` 才是条件为真，这个想反了就会解出全乱码。
6. **别忽略人工那 21 条。** 工具是 sqlmap 没错，但"时间盲注"这个答案只在手工重查询里体现，光看自动化 payload 容易答成布尔盲注。

## 十二、防御视角

这题打成这样，防守方其实有太多机会拦下来：

1. **参数化查询**：`cursor.execute("SELECT * FROM employees WHERE id = ?", (id,))`，从根上断掉拼接。
2. **别把 Flask 开发服务器对公网开**：`Werkzeug/3.1.8 Python/3.12.13` 这个指纹等于告诉别人"我没上生产环境"。
3. **`randomblob` 这类重查询必须限流**：一个请求让 CPU 生成 300 MB 随机数，等于免费 DoS，网关层按响应时间做基线告警就能抓到。
4. **最小权限 + 分离库**：`secret` 表和业务表放同一个 SQLite 文件里，注入一处全库裸奔。敏感数据单独库、单独账号。
5. **UA 直接暴露工具**：`sqlmap/1.10#stable` 都不改，WAF 一条规则就拦了（当然改 UA 也不难，别把 WAF 当唯一防线）。
6. **异常行为基线**：单 IP 31 分钟 4701 次 `/?id=` 请求，正常业务不可能有这种频率，频次+响应长度熵值两条规则就能覆盖。

---

**参考**：本题全部数据来自 `sqlite.pcapng` 本体；解析脚本为纯 Python 手写 pcapng 解析 + HTTP 报文切分 + 约束求解，无第三方依赖。
