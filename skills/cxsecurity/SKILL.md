---
name: cxsecurity
description: 查询 cxsecurity.com 漏洞库（漏洞列表、CVE/CWE、搜索、作者、排行、CVEMAP、RSS、产品/厂商字典）。当用户需要检索安全漏洞、CVE 详情、研究员排行或厂商产品信息时使用。
---

# cxsecurity Skills

封装 cxsecurity.com 全部接口的工具，提供三种使用方式。按需求选择入口：

## 何时使用

- 检索漏洞列表（按分类：bugs/tricks/exploit/dorks/cvelist/cwelist/bogus）
- 查询 CVE 详情、CVE 受影响产品/厂商字典
- 按 CWE 编号检索漏洞
- 关键词搜索漏洞、查询作者档案、研究员排行
- 获取 CVEMAP、RSS 订阅

## 三个入口（按场景选择）

### 1. 命令行（最快验证）
本仓库编译出 `cxcrawler` 二进制，开箱即用：
```bash
go run . category -t exploit -p 1
go run . cve -i CVE-2024-3094
go run . cveproducts -l A
```
完整子命令清单见 `reference/cli-reference.md`。

### 2. Go SDK（程序集成）
```go
import "github.com/scagogogo/cxsecurity-skills/pkg/crawler"
c := crawler.NewCrawler()
list, _ := c.CrawlCategory(crawler.CategoryExploit, 1, "")
```
全部 API 见 `reference/sdk-reference.md`。

### 3. 快速验证脚本
```bash
bash skills/cxsecurity/scripts/cxsec-quickstart.sh
```

## 接口总览（14 个）

| 接口 | SDK 方法 | CLI 子命令 |
|------|---------|-----------|
| 分类漏洞列表 | CrawlCategory | category / exploit / bogus |
| 漏洞详情 | CrawlVulnerabilityDetail | exploit (show) |
| CVE 详情 | CrawlCveDetail | cve |
| 关键词搜索 | SearchVulnerabilities | search |
| CVE 内容搜索 | SearchByCve | search-cve |
| 作者档案 | CrawlAuthor | author |
| CWE 列表 | CrawlCweList | cwe |
| 研究员排行 | CrawlRanking | ranking |
| RSS 订阅 | CrawlRss | rss |
| CVEMAP | CrawlCveMap | cvemap |
| CWE 字典 | CrawlCweDict | cwe-dict |
| Bogus 假漏洞 | CrawlCategory(bogus) | bogus |
| CVE 产品字典 | CrawlCveProducts | cveproducts |
| CVE 厂商字典 | CrawlCveVendors | cvevendors |

所有接口均真实抓取 cxsecurity.com（非 mock）。详细用法进入对应 reference 文档。

## 隐蔽性配置（反爬规避）

HTTP 客户端默认启用隐蔽性，降低被 cxsecurity.com IDS 反爬虫识别的概率：

| 特性 | 默认值 | 说明 |
|------|--------|------|
| 浏览器 UA 轮换 | 启用 | 每个 Client 实例从 7 个真实浏览器指纹（Chrome/Firefox/Edge/Safari 现行版）随机选定一个，生命周期内固定 |
| 完整浏览器请求头 | 启用 | Accept/Accept-Language/Sec-Ch-Ua/Sec-Ch-Ua-Full-Version-List/Sec-Fetch-*/Upgrade-Insecure-Requests/Priority，Accept-Encoding 交由 Transport 自动协商 |
| Accept-Language 多样化 | 启用 | 7 个 profile 覆盖 en-US/en-GB/de/fr/zh-CN/ja 等真实语言分布，降低语言指纹集中度 |
| 初始 Cookie 注入 | 启用 | 首请求注入模拟 PHPSESSID，使请求不像"无 cookie 全新爬虫"；后续请求由 Cookie Jar 接管真实 Set-Cookie 回写 |
| Sec-Fetch-Site 同源判定 | 启用 | 有 Referer 时设 same-origin（站内导航），无 Referer 时设 none（直接访问），贴近 Chrome 真实行为 |
| 请求抖动 | 2-5s（仅 NewCrawler） | 每次请求前随机延迟，模拟人类节奏，规避频率型 IDS；NewClient 默认关闭 |
| Cookie Jar | 启用 | 内存会话保持，多次请求像同一浏览器会话 |
| Referer | baseURL | 模拟站内导航 |
| 自定义头覆盖 | WithHeader | 优先级最高，可覆盖任意指纹头 |
| TLS/JA3 指纹 | 部分 | 每个 profile 绑定 utls ClientHelloID（Chrome/Firefox/Safari），与 UA 自洽；utls 与 HTTP/2 存在兼容限制（cxsecurity 强制 h2，utls UConn 不被标准库 http2 识别），当前 Transport 暂用标准库 crypto/tls 保证 h2 可用，utls 指纹映射保留待启用 |
| Header 顺序 | 启用 | headerOrderTripper 按 Chrome 真实顺序序列化请求头，规避 map 无序指纹 |
| Cookie 预热 | 启用 | 首请求前真实访问首页拿 Set-Cookie，取代硬编码 PHPSESSID 种子 |
| 指数退避重试 | 启用 | 5xx/网络错误指数退避+抖动重试；IDS 拦截页不进入退避 |
| IDS 自适应冷却 | 启用 | IDS 命中后按 30s/60s/120s 升级冷却重试（非直接报错），连续命中达阈值（3 次）触发熔断（5 分钟冷却内拒绝请求），成功后计数重置 |
| IDS 拦截识别 | 启用 | 识别 302→/ids/block/ 与 Security check 拦截页，命中即进入冷却重试路径 |

`NewCrawler()` 默认使用 `StealthClient`（全部隐蔽层启用）；如需退回轻量实现可用 `WithClientOptions(WithJitter(0,0))` 指定旧 `Client`。

调整方式（函数式选项）:
```go
// 默认（推荐）：NewCrawler 自带 2-5s 抖动
c := crawler.NewCrawler()

// 关闭抖动（高速场景/测试）
c := crawler.NewCrawler(crawler.WithClientOptions(crawler.WithJitter(0, 0)))

// 自定义抖动范围
c := crawler.NewCrawler(crawler.WithClientOptions(crawler.WithJitter(10*time.Second, 20*time.Second)))

// 自定义 UA（覆盖指纹）
c := crawler.NewCrawler(crawler.WithClientOptions(crawler.WithHeader("User-Agent", "MyAgent/1.0")))
```

## 接口覆盖审计（2026-07-18）

经 robots.txt + 首页导航 + 站点地图全量探查，cxsecurity.com 的结构化数据接口已 100% 覆盖。
robots.txt 中的 `*pl` 路径（/bugspl/、/trickspl/ 等）为波兰语本地化镜像，数据与英文版完全相同，不重复封装；
`/cverss/fullmap/` 已废弃（返回 DEPRECATED）；`/search/author/` 作者搜索不稳定（IDS 拦截），但 `/author/{id}/` 作者档案接口本身可用且已封装。
审计明细见 `docs/superpowers/plans/2026-07-18-interface-audit.md`。
