# cxsecurity Go SDK 参考

包路径：`github.com/scagogogo/cxsecurity-skills/pkg/crawler`

## 初始化
```go
import "github.com/scagogogo/cxsecurity-skills/pkg/crawler"
c := crawler.NewCrawler()
```

## API 清单（13 个，均真实抓取）

### CrawlCategory
按分类爬取漏洞列表。
```go
list, err := c.CrawlCategory(crawler.CategoryExploit, 1, "out.json")
```
分类常量：`CategoryFull(/wlb/)`、`CategoryBugs`、`CategoryTricks`、`CategoryExploit`、`CategoryDorks`、`CategoryCveList`、`CategoryCweList`、`CategoryBogus`。
返回 `*model.VulnerabilityList`，含 `Items []Vulnerability`、`CurrentPage`、`TotalPages`。
`outputPath` 非空则保存 JSON。

### CrawlVulnerabilityDetail
```go
v, err := c.CrawlVulnerabilityDetail("/issue/WLB-2026070004", "out.json")
```
返回 `*model.Vulnerability`。

### CrawlCveDetail
```go
v, err := c.CrawlCveDetail("CVE-2024-3094", "out.json")
```
返回 `*model.CveDetail`。

### SearchVulnerabilities / SearchVulnerabilitiesAdvanced
```go
r, err := c.SearchVulnerabilities("XSS", 1, "out.json")
r, err := c.SearchVulnerabilitiesAdvanced("XSS", 1, 10, "DESC", "out.json")
```
`perPage` 仅支持 10 或 30；`sortOrder` 仅 ASC/DESC。返回 `*SearchResult`，含 `Vulnerabilities`。

### SearchByCve
```go
r, err := c.SearchByCve("CVE-2024", 0, 10, "DESC", "out.json")
```
按 CVE 内容搜索（`/search/cve/...` 端点），与 `SearchVulnerabilities`（按漏洞标题 `/search/wlb/...` 返回 WLB 链接）不同，本方法返回去重后的 cveshow CVE 详情链接列表。`page` 从 0 开始；`perPage` 仅 10 或 30；`sortOrder` 仅 ASC/DESC。返回 `*model.CveSearchResult`，含 `Items`（`CveID`/`URL`/`Title`）。

### CrawlAuthor
```go
a, err := c.CrawlAuthor("KingSkrupellos", "out.json")
```
返回 `*AuthorProfile`。

### CrawlCweList
```go
list, err := c.CrawlCweList("CWE-79", "out.json") // 也接受 "79"
```
返回 `*model.VulnerabilityList`。

### CrawlRanking
```go
r, err := c.CrawlRanking(1, "out.json")
```
返回 `*model.Ranking`，含 `Researchers`。

### CrawlRss
```go
f, err := c.CrawlRss(crawler.RssAll, "out.json")
```
常量：`RssAll`、`RssVulnerabilities`、`RssExploit`、`RssDorks`。返回 `*model.RssFeed`，含 `Items`。

### CrawlCveMap
```go
m, err := c.CrawlCveMap(1, "out.json")
```
返回 `*model.CveMapList`，含 `Items`。

### CrawlCweDict
```go
d, err := c.CrawlCweDict("out.json")
```
返回 `*model.CweDict`，含 `Entries`。

### CrawlCveProducts
```go
page, err := c.CrawlCveProducts("A", "out.json")
```
返回 `*model.DictPage`，含 `Entries []DictEntry`（Name/URL/Type）、`Letter`、`Type`。

### CrawlCveVendors
```go
page, err := c.CrawlCveVendors("A", "out.json")
```
返回 `*model.DictPage`。

## 模型位置
所有模型在 `pkg/model/`：`vulnerability.go`、`cve_detail.go`、`author.go`、`ranking.go`、`rss.go`、`cvemap.go`、`dict.go`。
