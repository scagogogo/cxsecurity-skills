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
