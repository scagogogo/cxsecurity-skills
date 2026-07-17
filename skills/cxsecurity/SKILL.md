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

## 接口覆盖审计（2026-07-18）

经 robots.txt + 首页导航 + 站点地图全量探查，cxsecurity.com 的结构化数据接口已 100% 覆盖。
robots.txt 中的 `*pl` 路径（/bugspl/、/trickspl/ 等）为波兰语本地化镜像，数据与英文版完全相同，不重复封装；
`/cverss/fullmap/` 已废弃（返回 DEPRECATED）；`/search/author/` 作者搜索不稳定（IDS 拦截），但 `/author/{id}/` 作者档案接口本身可用且已封装。
审计明细见 `docs/superpowers/plans/2026-07-18-interface-audit.md`。

## 反爬虫隐蔽性

HTTP 客户端默认启用隐蔽性设计，避免被 cxsecurity.com IDS 识别为 bot：
- **浏览器指纹池**：7 个真实浏览器 profile（Chrome/Firefox/Edge/Safari，2024-2025 版本），每个 Client 实例固定一条，含匹配的 Sec-Ch-Ua/Platform
- **完整指纹头**：UA + Accept + Accept-Language + Sec-Fetch-* + Upgrade-Insecure-Requests + Referer
- **Cookie Jar**：内存会话保持，多次请求像同一浏览器会话
- **请求抖动**：`WithJitter(min,max)` 显式开启随机延迟模拟人类节奏（NewCrawler 默认 2-5s）

Accept-Encoding 交由 Go net/http Transport 自动协商 gzip 并透明解压（不手动设置，否则 Transport 不解压导致拿到压缩乱码）。
