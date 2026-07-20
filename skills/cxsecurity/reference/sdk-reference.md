# cxsecurity Go SDK 参考

包路径：`github.com/scagogogo/cxsecurity-skills/pkg/crawler`

## 初始化
```go
import "github.com/scagogogo/cxsecurity-skills/pkg/crawler"
c := crawler.NewCrawler()
```

## API 清单（14 个，均真实抓取）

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

## 隐蔽性与反爬选项

`NewCrawler()` 默认启用隐蔽性：UA 轮换（7 个真实浏览器现行版指纹，含完整 Client Hints 与多语言 Accept-Language）、完整浏览器请求头（含 Sec-Ch-Ua-Full-Version-List、Priority、Sec-Fetch-Site 同源判定）、初始 Cookie 注入（首请求模拟 PHPSESSID，后续由 Cookie Jar 接管）、内存 Cookie Jar、2-5s 请求抖动。`NewClient()` 默认关闭抖动（仅启用头部隐蔽性），适合测试与高速场景。

```go
// 默认（推荐）：NewCrawler 自带 2-5s 抖动 + 全部隐蔽头
c := crawler.NewCrawler()

// 关闭抖动（测试/高速场景）
c := crawler.NewCrawler(crawler.WithClientOptions(crawler.WithJitter(0, 0)))

// 自定义抖动范围
c := crawler.NewCrawler(crawler.WithClientOptions(crawler.WithJitter(10*time.Second, 20*time.Second)))

// 覆盖单个头（优先级高于指纹）
c := crawler.NewCrawler(crawler.WithClientOptions(crawler.WithHeader("User-Agent", "Custom/1.0")))
```

`WithJitter(min, max time.Duration)`：设置请求前随机延迟范围，`0,0` 关闭。`WithHeader(key, value)`：覆盖任意请求头（含 User-Agent）。

### StealthClient（专门隐蔽客户端，NewCrawler 默认）

`NewCrawler()` 默认构造 `StealthClient` 作为请求层，整合以下隐蔽维度：

- **TLS/JA3 指纹（受限）**：每个 profile 绑定 utls ClientHelloID（Chrome_120 / Firefox_120 / IOS_14）。因 cxsecurity.com 强制 HTTP/2 而 utls 的 `*UConn` 不被标准库 http2 升级识别，当前 Transport 暂用标准库 `crypto/tls`（保留 h2 兼容），utls 指纹映射已就绪但未在请求路径启用，待引入 http2 transport 后激活
- **Header 顺序**：headerOrderTripper 按真实浏览器顺序重建请求头 map（注：标准库序列化按 canonical key 排序，map 内顺序对中间件/httptrace 可见）
- **Cookie 预热**：首请求前访问首页拿真实 Set-Cookie
- **指数退避**：5xx 与网络错误退避重试，IDS 拦截页不进入退避
- **IDS 自适应冷却**：命中后按 30s/60s/120s 升级冷却重试，连续 3 次命中触发熔断（5 分钟冷却内拒绝请求），成功后重置计数
- **IDS 识别**：命中 `/ids/block/` 或 Security check 拦截页即进入冷却重试路径

选项：`WithStealthJitter(min, max)` 调抖动，`WithStealthHeader(key, value)` 覆盖单头。
退回轻量实现：`crawler.NewCrawler(crawler.WithClientOptions(crawler.WithJitter(0,0)))` 使用旧 `Client`。

## 隐蔽性审计

`Client.DumpHeaders()` 返回当前实例浏览器指纹会注入到导航请求的完整头 map（不发网络请求），用于核对 Client Hints / Priority / Sec-Fetch-Site / 初始 Cookie 是否符合预期：

```go
c := crawler.NewClient()
for k, v := range c.DumpHeaders() {
    fmt.Printf("%s: %s\n", k, v)
}
```

完整审计示例见 `examples/19-fingerprint-dump/`，对照 Chrome 120+ 真实导航请求逐项核对。

## 模型位置
所有模型在 `pkg/model/`：`vulnerability.go`、`cve_detail.go`、`author.go`、`ranking.go`、`rss.go`、`cvemap.go`、`dict.go`。
