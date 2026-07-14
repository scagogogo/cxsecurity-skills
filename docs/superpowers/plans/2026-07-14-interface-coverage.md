# 接口补齐 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:subagent-driven-development`
> Steps use checkbox (`- [ ]`) syntax.

**Goal:** 检查并补齐 cxsecurity.com 目标网站中尚未封装到 Go SDK 的接口：分类列表（bugs/tricks/dorks/cvelist/cwelist/best）、CWE 详情列表、研究员排行（TOP1000）、RSS 订阅，使 SDK 覆盖目标网站全部主要功能路径。

**Architecture:** 目标网站的 HTML 列表页（/wlb/、/bugs/、/tricks/、/dorks/、/cvelist/、/cwelist/）共用 `table-striped` 表格结构，复用现有 `ParseListPage` 解析器；CWE 详情页（/cwe/CWE-xxx）使用 `<TR><TD><h6><A href>` 结构，扩展 `ParseListPage` 增加独立分支兼容；TOP1000 排行页（/best/N）返回研究员排名表，新增 `RankingParser` + `model.Ranking`；RSS（/wlb/rss/*）是 XML，新增 `RssParser`（`encoding/xml`）+ `model.RssFeed`。所有新能力在 `Crawler` 上暴露方法，CLI 新增 4 个子命令，HTTP API 新增 4 个端点。

**Tech Stack:** Go 1.24.2, goquery v1.x, gorilla/mux v1.x, spf13/cobra v1.x, encoding/xml (标准库), encoding/json (标准库), testify（若已用）

**Risks:**
- Task 2 修改共享 `list_parser.go` 可能影响现有列表解析 → 缓解：新增独立解析分支，不改动现有标准列表/搜索分支逻辑，Task 2 完成后跑全量测试 `go test ./...`
- best 页、CWE 页无 Angular 分页脚本，`TotalPages` 恒为 1 → 缓解：解析器只填 `CurrentPage`，`TotalPages` 留默认 1 并在注释说明
- RSS 是 XML 而非 HTML，goquery 无法解析 → 缓解：用 `encoding/xml` 标准库 + 新增 `RssParser`，与 HTML 解析器分离
- 列表页 issue 链接用绝对 URL `https://cxsecurity.com/issue/...`，现有 `ParseListPage` 已用 `strings.HasPrefix(url, "http")` 兼容，无需改动

---

### Task 1: 分类列表爬取能力

**Depends on:** None
**Files:**
- Modify: `pkg/crawler/crawler.go:88-109`（`CrawlPage` 方法）
- Create: `pkg/crawler/crawler_category_test.go`

- [ ] **Step 1: 修改 CrawlPage 以支持分类参数 — 爬取 /bugs/、/tricks/、/dorks/、/cvelist/、/cwelist/、/wlb/ 等分类列表**

复用现有 `ParseListPage`（已能解析 `table-striped` 表格 + 绝对URL issue 链接）。新增 `CrawlCategory` 方法，将分类枚举映射到路径，调用 `CrawlPage`。

文件: `pkg/crawler/crawler.go`（在 `CrawlPage` 方法之后，约第 110 行处新增方法）

```go
// Category 表示 cxsecurity.com 的漏洞分类
type Category string

const (
	CategoryFull     Category = "/wlb/"      // 全部漏洞列表
	CategoryBugs     Category = "/bugs/"     // 仅 Bugs
	CategoryTricks  Category = "/tricks/"    // 仅 Tricks
	CategoryExploit  Category = "/exploit/"  // 仅 Exploits（需带页码）
	CategoryDorks    Category = "/dorks/"    // 仅 Dorks
	CategoryCveList  Category = "/cvelist/"  // 仅含 CVE
	CategoryCweList  Category = "/cwelist/"  // 仅含 CWE
)

// CrawlCategory 爬取指定分类的漏洞列表
// 复用 ParseListPage 解析器，支持 /wlb/、/bugs/、/tricks/、/dorks/、/cvelist/、/cwelist/ 等分类。
// 对于 /exploit/ 等带页码的分类，page 参数生效；无分页的分类（如 /bugs/）page 被忽略。
//
// 参数:
//   - category: 分类，取 CategoryXxx 常量
//   - page: 页码（从 1 开始），对带页码的分类生效
//   - outputPath: 结果保存路径，为空则不保存
//
// 返回值:
//   - *model.VulnerabilityList: 解析后的漏洞列表
//   - error: 爬取或解析错误
func (c *Crawler) CrawlCategory(category Category, page int, outputPath string) (*model.VulnerabilityList, error) {
	if page < 1 {
		page = 1
	}
	path := string(category)
	// /exploit/ 等带页码的分类拼接页码
	if category == CategoryExploit {
		path = fmt.Sprintf("/exploit/%d", page)
	}
	return c.CrawlPage(path, outputPath)
}
```

- [ ] **Step 2: 创建分类爬取测试 — 覆盖各分类路径映射与空内容容错**

```go
package crawler

import (
	"strings"
	"testing"
)

// MockCategoryClient 用于测试 CrawlCategory，返回预设的 HTML
type MockCategoryClient struct {
	HTML     string
	BaseURL  string
	LastPath string
}

func (m *MockCategoryClient) GetPage(path string) (string, error) {
	m.LastPath = path
	return m.HTML, nil
}

func (m *MockCategoryClient) GetBaseURL() string {
	if m.BaseURL == "" {
		return "https://cxsecurity.com"
	}
	return m.BaseURL
}

func TestCrawlCategory_BugsPath(t *testing.T) {
	mock := &MockCategoryClient{
		HTML: bugListHTMLFixture,
	}
	c := &Crawler{client: mock, parser: NewParser()}

	list, err := c.CrawlCategory(CategoryBugs, 1, "")
	if err != nil {
		t.Fatalf("期望无错误，实际: %v", err)
	}
	// 验证请求路径为 /bugs/
	if mock.LastPath != "/bugs/" {
		t.Errorf("期望路径 /bugs/，实际 %s", mock.LastPath)
	}
	if len(list.Items) == 0 {
		t.Error("期望解析到至少一条漏洞，实际为空")
	}
}

func TestCrawlCategory_ExploitWithPage(t *testing.T) {
	mock := &MockCategoryClient{HTML: bugListHTMLFixture}
	c := &Crawler{client: mock, parser: NewParser()}

	_, _ = c.CrawlCategory(CategoryExploit, 3, "")
	if mock.LastPath != "/exploit/3" {
		t.Errorf("期望路径 /exploit/3，实际 %s", mock.LastPath)
	}
}

func TestCrawlCategory_EmptyHTML(t *testing.T) {
	mock := &MockCategoryClient{HTML: strings.Repeat(" ", 10)}
	c := &Crawler{client: mock, parser: NewParser()}

	_, err := c.CrawlCategory(CategoryDorks, 1, "")
	if err == nil {
		t.Error("空 HTML 期望返回错误")
	}
}
```

- [ ] **Step 3: 在测试文件末尾添加 fixture HTML — 模拟 bugs 列表页结构**

```go
// bugListHTMLFixture 是 /bugs/ 列表页的最小 HTML 片段，结构与真实页面一致：
// table-striped 表格，绝对URL的 issue 链接
var bugListHTMLFixture = `<html><body>
<table class="table-striped">
<thead><tr><th><font>2026-07-03</font></th></tr></thead>
<tbody>
<tr>
<td><center><h6><span class="label label-success">Low</span></h6></center></td>
<td><div class="row">
<div class="col-md-7"><h6><A href="https://cxsecurity.com/issue/WLB-2026070004" title="XenForo XSS CVE Scanner">XenForo XSS CVE Scanner</A></h6></div>
<div class="col-md-5">
<span class="label label-info">CVE</span>
<a href="/author/Xasthur/1/">Xasthur</a>
</div>
</div></td>
</tr>
</tbody>
</table>
</body></html>`
```

- [ ] **Step 4: 验证分类爬取**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go test ./pkg/crawler/ -run TestCrawlCategory -v`
Expected:
  - Exit code: 0
  - Output contains: "PASS" 或 "ok"
  - Output contains: "3" 个测试通过（BugsPath / ExploitWithPage / EmptyHTML）

- [ ] **Step 5: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add pkg/crawler/crawler.go pkg/crawler/crawler_category_test.go && git commit -m "feat(crawler): add category crawl API for /bugs/ /tricks/ /dorks/ /cvelist/ /cwelist/ /wlb/"`

---

### Task 2: CWE 详情列表爬取能力

**Depends on:** Task 1
**Files:**
- Modify: `pkg/crawler/list_parser.go:88-97`（在表格查找逻辑后新增分支）
- Modify: `pkg/crawler/list_parser_test.go`（新增测试用例）
- Modify: `pkg/crawler/crawler.go`（新增 `CrawlCweList` 方法）
- Create: `pkg/crawler/cwe_list_test.go`

- [ ] **Step 1: 扩展 ParseListPage 兼容 CWE 详情页结构 — 新增 cwe 分支解析**

CWE 详情页（/cwe/CWE-79）的 issue 链接在 `<TD><h6><A href="https://cxsecurity.com/issue/WLB-xxx">标题</A></h6></TD>`，无 `table-striped` 也无 `col-md-7`。在现有表格查找失败后，新增兜底分支。

文件: `pkg/crawler/list_parser.go:94-97`（在 `if table.Length() == 0 { return result, nil }` 之前插入兜底查找）

```go
	// 如果既没有标准表格也没有搜索结果表格，尝试查找 CWE 详情页表格
	// CWE 详情页结构：<TR><TD><span class="label">Low</span></TD><TD><h6><A href=".../issue/WLB-xxx">标题</A></h6></TD>...</TR>
	if table.Length() == 0 {
		table = doc.Find("table tr").First().Closest("table")
		if table.Length() == 0 {
			// 返回空结果而不是错误，因为可能是合法的空结果页
			return result, nil
		}
	}
```

- [ ] **Step 2: 在 ParseListPage 标准分支前新增 CWE 页面识别与解析 — 用 isCwePage 标志**

文件: `pkg/crawler/list_parser.go:99-103`（在 `isSearchPage` 判断之后新增）

```go
	// 检查是否是 CWE 详情页（issue 链接直接在 <td><h6><A href=...> 中，无 col-md-7 包裹）
	isCwePage := doc.Find("td h6 a[href*='/issue/WLB-']").Length() > 0 && !isSearchPage

	if isCwePage {
		// 解析 CWE 详情页：每个 <tr> 含一行漏洞
		table.Find("tr").Each(func(i int, row *goquery.Selection) {
			cells := row.Find("td")
			if cells.Length() < 2 {
				return
			}
			// 风险级别（第一列）
			riskLevel := strings.TrimSpace(cells.Eq(0).Find("span.label").Text())
			// 标题和URL（第二列的 h6 a）
			titleCell := cells.Eq(1).Find("h6 a")
			title := strings.TrimSpace(titleCell.Text())
			url, _ := titleCell.Attr("href")
			if url != "" && !strings.HasPrefix(url, "http") {
				url = "https://cxsecurity.com" + url
			}
			// 提取 CVE/CWE
			var cve, cwe string
			if cveMatches := cvePattern.FindStringSubmatch(title); len(cveMatches) > 0 {
				cve = cveMatches[0]
			}
			if cweMatches := cwePattern.FindStringSubmatch(title); len(cweMatches) > 0 {
				cwe = cweMatches[0]
			}
			// 日期（如有第三列）
			var date time.Time
			if cells.Length() >= 3 {
				dateStr := strings.TrimSpace(cells.Eq(2).Find("font").Text())
				for _, format := range []string{"02.01.2006", "2006-01-02"} {
					if parsed, err := time.Parse(format, dateStr); err == nil {
						date = parsed
						break
					}
				}
			}
			vulnerability := model.Vulnerability{
				Date:      date,
				Title:     title,
				URL:       url,
				RiskLevel: riskLevel,
				CVE:       cve,
				CWE:       cwe,
				Tags:      []string{},
			}
			if vulnerability.Title != "" {
				result.Items = append(result.Items, vulnerability)
			}
		})
		result.CurrentPage = 1
		result.TotalPages = 1
		return result, nil
	}
```

- [ ] **Step 3: 在 Crawler 新增 CrawlCweList 方法 — 爬取 /cwe/CWE-xxx 下的漏洞列表**

文件: `pkg/crawler/crawler.go`（在 Task 1 新增的 `CrawlCategory` 方法之后）

```go
// CrawlCweList 爬取指定 CWE 编号下的漏洞列表
// 例如 CrawlCweList("CWE-79", "") 爬取 https://cxsecurity.com/cwe/CWE-79
//
// 参数:
//   - cweID: CWE 编号，如 "CWE-79"（也可传 "79"，会自动补前缀）
//   - outputPath: 结果保存路径，为空则不保存
//
// 返回值:
//   - *model.VulnerabilityList: 该 CWE 下的漏洞列表
//   - error: 爬取或解析错误
func (c *Crawler) CrawlCweList(cweID string, outputPath string) (*model.VulnerabilityList, error) {
	// 规范化 CWE 编号
	id := strings.TrimSpace(cweID)
	if !strings.HasPrefix(strings.ToUpper(id), "CWE-") {
		id = "CWE-" + id
	}
	path := "/cwe/" + id
	htmlContent, err := c.client.GetPage(path)
	if err != nil {
		return nil, fmt.Errorf("获取 CWE 列表页面内容失败: %w", err)
	}
	result, err := c.parser.ParseListPage(htmlContent)
	if err != nil {
		return nil, fmt.Errorf("解析 CWE 列表页面内容失败: %w", err)
	}
	if outputPath != "" {
		if err := c.saveResult(result, outputPath); err != nil {
			return nil, fmt.Errorf("保存 CWE 列表结果失败: %w", err)
		}
	}
	return result, nil
}
```

- [ ] **Step 4: 创建 CWE 列表解析测试 — 覆盖 CWE 详情页结构解析**

```go
package crawler

import "testing"

// cweListHTMLFixture 模拟 /cwe/CWE-79 页面结构
var cweListHTMLFixture = `<html><body>
<table border="0">
<tr>
<td width="17"><center><span class="label label-success">Low</span></center></td>
<td width="550"><h6><A href="https://cxsecurity.com/issue/WLB-2026070004" title="XenForo XSS CVE Scanner">XenForo XSS CVE Scanner</A></h6></td>
<td><font>03.07.2026</font></td>
<td><a href="/author/Xasthur/1/">Xasthur</a></td>
</tr>
<tr>
<td><center><span class="label label-warning">Med.</span></center></td>
<td><h6><A href="https://cxsecurity.com/issue/WLB-2026060009" title="Test CWE-79 item">Test CWE-79 item</A></h6></td>
<td><font>09.04.2026</font></td>
<td><a href="/author/CodeSecLab/1/">CodeSecLab</a></td>
</tr>
</table>
</body></html>`

func TestParseListPage_CweDetailPage(t *testing.T) {
	p := NewParser()
	list, err := p.ParseListPage(cweListHTMLFixture)
	if err != nil {
		t.Fatalf("期望无错误，实际: %v", err)
	}
	if len(list.Items) != 2 {
		t.Fatalf("期望解析 2 条漏洞，实际 %d", len(list.Items))
	}
	first := list.Items[0]
	if first.Title != "XenForo XSS CVE Scanner" {
		t.Errorf("期望标题 'XenForo XSS CVE Scanner'，实际 '%s'", first.Title)
	}
	if first.URL != "https://cxsecurity.com/issue/WLB-2026070004" {
		t.Errorf("URL 不匹配: %s", first.URL)
	}
	if first.RiskLevel != "Low" {
		t.Errorf("期望风险 Low，实际 %s", first.RiskLevel)
	}
	if !first.Date.IsZero() && first.Date.Format("2006-01-02") != "2026-07-03" {
		t.Errorf("日期不匹配: %s", first.Date.Format("2006-01-02"))
	}
}

func TestCrawlCweList_NormalizeId(t *testing.T) {
	mock := &MockCategoryClient{HTML: cweListHTMLFixture}
	c := &Crawler{client: mock, parser: NewParser()}
	// 传 "79" 应被规范化为 "CWE-79"
	_, err := c.CrawlCweList("79", "")
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if mock.LastPath != "/cwe/CWE-79" {
		t.Errorf("期望路径 /cwe/CWE-79，实际 %s", mock.LastPath)
	}
}
```

- [ ] **Step 5: 在 list_parser_test.go 增加回归测试 — 确认标准列表解析未受影响**

文件: `pkg/crawler/list_parser_test.go`（在文件末尾追加）

```go
// TestParseListPage_StandardListRegression 确认扩展后标准列表页解析回归正常
func TestParseListPage_StandardListRegression(t *testing.T) {
	// 复用已有的标准列表 fixture（若 test 文件中已存在则跳过定义）
	p := NewParser()
	// 使用 Task1 中的 bugListHTMLFixture（同包可见）
	list, err := p.ParseListPage(bugListHTMLFixture)
	if err != nil {
		t.Fatalf("标准列表解析失败: %v", err)
	}
	if len(list.Items) != 1 {
		t.Errorf("期望 1 条，实际 %d", len(list.Items))
	}
}
```

- [ ] **Step 6: 验证 CWE 列表解析与回归**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go test ./pkg/crawler/ -run "TestParseListPage|TestCrawlCweList|TestParseListPage_StandardListRegression" -v`
Expected:
  - Exit code: 0
  - Output contains: "PASS" 或 "ok"
  - 无 FAIL

- [ ] **Step 7: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add pkg/crawler/list_parser.go pkg/crawler/crawler.go pkg/crawler/cwe_list_test.go pkg/crawler/list_parser_test.go && git commit -m "feat(crawler): add CWE detail list crawl (/cwe/CWE-xxx) with parser extension"`

---

### Task 3: 研究员 TOP1000 排行爬取能力

**Depends on:** Task 1
**Files:**
- Create: `pkg/model/ranking.go`
- Create: `pkg/crawler/ranking_parser.go`
- Create: `pkg/crawler/ranking_parser_test.go`
- Modify: `pkg/crawler/parser.go:19-34`（`HTMLParser` 接口新增方法）
- Modify: `pkg/crawler/crawler.go`（新增 `CrawlRanking` 方法）

- [ ] **Step 1: 创建研究员排行数据模型 — 定义 Ranking 与 Researcher 结构**

```go
package model

// Researcher 表示排行榜中的一名研究员
type Researcher struct {
	Rank      int    `json:"rank"`              // 排名
	Name      string `json:"name"`              // 研究员名称
	Country   string `json:"country,omitempty"` // 国家代码（小写，如 gb, dz, us, de）
	AuthorURL string `json:"author_url,omitempty"` // 作者主页URL
	Count     int    `json:"count"`             // 已报告漏洞数量
}

// Ranking 表示一个排行榜页面
type Ranking struct {
	CurrentPage  int          `json:"current_page"` // 当前页码
	TotalPages   int          `json:"total_pages"`   // 总页数（best 页无分页脚本，恒为1）
	Researchers []Researcher `json:"researchers"`   // 研究员列表
}
```

- [ ] **Step 2: 在 HTMLParser 接口新增 ParseRankingPage 方法**

文件: `pkg/crawler/parser.go:19-34`（在 `ParseCveDetailPage` 方法之后追加）

```go
	// ParseRankingPage 解析 TOP1000 研究员排行榜页面（/best/N/）
	// 参数 htmlContent 是页面 HTML 内容。
	// 返回解析后的排行榜对象，如果解析失败则返回错误。
	ParseRankingPage(htmlContent string) (*model.Ranking, error)
```

- [ ] **Step 3: 创建 RankingParser — 解析 /best/N 排行榜表格**

```go
package crawler

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/PuerkitoBio/goquery"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
)

// ParseRankingPage 解析 TOP1000 研究员排行榜页面
// best 页结构：<tr><td>1</td><td>KingSkrupellos (gb) 968</td>...</tr>
// 或带 author 链接：<td><a href="/author/xxx/1/">Name</a> (gb) 968</td>
func (p *Parser) ParseRankingPage(htmlContent string) (*model.Ranking, error) {
	if strings.TrimSpace(htmlContent) == "" {
		return nil, fmt.Errorf("HTML content is empty")
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(htmlContent))
	if err != nil {
		return nil, fmt.Errorf("failed to parse HTML: %w", err)
	}
	result := &model.Ranking{
		CurrentPage: 1,
		TotalPages:  1,
		Researchers: []model.Researcher{},
	}

	// 排行榜行：序号 + 研究员（带国家代码括号）+ 数量
	countryRe := regexp.MustCompile(`\(([a-z]{2})\)\s*(\d+)`)
	doc.Find("table tr").Each(func(i int, row *goquery.Selection) {
		cells := row.Find("td")
		if cells.Length() < 2 {
			return
		}
		// 第一列是排名数字
		rankStr := strings.TrimSpace(cells.Eq(0).Text())
		rank, err := strconv.Atoi(rankStr)
		if err != nil || rank < 1 {
			return // 跳过表头或非数据行
		}
		// 第二列含名称、国家代码、数量
		nameCell := cells.Eq(1)
		// 优先取 author 链接的文本
		nameLink := nameCell.Find("a[href*='/author/']")
		name := strings.TrimSpace(nameLink.Text())
		authorURL, _ := nameLink.Attr("href")
		if name == "" {
			// 无链接时取整段文本（去掉尾部数量部分）
			name = strings.TrimSpace(nameCell.Text())
		}
		// 从文本中提取国家代码和数量，如 "KingSkrupellos (gb) 968"
		matches := countryRe.FindStringSubmatch(nameCell.Text())
		var country string
		count := 0
		if len(matches) >= 3 {
			country = matches[1]
			count, _ = strconv.Atoi(matches[2])
		}
		// 修正 authorURL
		if authorURL != "" && !strings.HasPrefix(authorURL, "http") {
			authorURL = "https://cxsecurity.com" + authorURL
		}
		// 去掉名称尾部的 " (xx) 数字" 部分
		if idx := strings.Index(name, " ("); idx > 0 {
			name = strings.TrimSpace(name[:idx])
		}
		if name != "" {
			result.Researchers = append(result.Researchers, model.Researcher{
				Rank:      rank,
				Name:      name,
				Country:   country,
				AuthorURL: authorURL,
				Count:     count,
			})
		}
	})
	return result, nil
}
```

- [ ] **Step 4: 在 Crawler 新增 CrawlRanking 方法 — 爬取 /best/N 排行榜**

文件: `pkg/crawler/crawler.go`（在 `CrawlCweList` 方法之后）

```go
// CrawlRanking 爬取 TOP1000 研究员排行榜
// 例如 CrawlRanking(1, "") 爬取 https://cxsecurity.com/best/1/
//
// 参数:
//   - page: 页码（从 1 开始），每页约 100 名研究员
//   - outputPath: 结果保存路径，为空则不保存
//
// 返回值:
//   - *model.Ranking: 排行榜对象
//   - error: 爬取或解析错误
func (c *Crawler) CrawlRanking(page int, outputPath string) (*model.Ranking, error) {
	if page < 1 {
		page = 1
	}
	path := fmt.Sprintf("/best/%d/", page)
	htmlContent, err := c.client.GetPage(path)
	if err != nil {
		return nil, fmt.Errorf("获取排行榜页面内容失败: %w", err)
	}
	result, err := c.parser.ParseRankingPage(htmlContent)
	if err != nil {
		return nil, fmt.Errorf("解析排行榜页面内容失败: %w", err)
	}
	if outputPath != "" {
		if err := c.saveRankingResult(result, outputPath); err != nil {
			return nil, fmt.Errorf("保存排行榜结果失败: %w", err)
		}
	}
	return result, nil
}

// saveRankingResult 将排行榜保存到 JSON 文件
func (c *Crawler) saveRankingResult(result *model.Ranking, outputPath string) error {
	dir := filepath.Dir(outputPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outputPath, data, 0644)
}
```

- [ ] **Step 5: 创建排行榜解析测试 — 覆盖排名、国家代码、数量提取**

```go
package crawler

import "testing"

// rankingHTMLFixture 模拟 /best/1/ 页面结构
var rankingHTMLFixture = `<html><body>
<table>
<tr><td>Place</td><td>Name &amp; Reported bugs</td></tr>
<tr>
<td>1</td>
<td><a href="/author/KingSkrupellos/1/">KingSkrupellos</a> (gb) 968</td>
</tr>
<tr>
<td>2</td>
<td><a href="/author/indoushka/1/">indoushka</a> (dz) 946</td>
</tr>
<tr>
<td>3</td>
<td>malvuln (us) 687</td>
</tr>
</table>
</body></html>`

func TestParseRankingPage(t *testing.T) {
	p := NewParser()
	ranking, err := p.ParseRankingPage(rankingHTMLFixture)
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if len(ranking.Researchers) != 3 {
		t.Fatalf("期望 3 名研究员，实际 %d", len(ranking.Researchers))
	}
	first := ranking.Researchers[0]
	if first.Rank != 1 {
		t.Errorf("期望排名 1，实际 %d", first.Rank)
	}
	if first.Name != "KingSkrupellos" {
		t.Errorf("期望名称 KingSkrupellos，实际 '%s'", first.Name)
	}
	if first.Country != "gb" {
		t.Errorf("期望国家 gb，实际 '%s'", first.Country)
	}
	if first.Count != 968 {
		t.Errorf("期望数量 968，实际 %d", first.Count)
	}
	if first.AuthorURL != "https://cxsecurity.com/author/KingSkrupellos/1/" {
		t.Errorf("AuthorURL 不匹配: %s", first.AuthorURL)
	}
	// 第三条无链接，验证 fallback
	third := ranking.Researchers[2]
	if third.Name != "malvuln" || third.Country != "us" || third.Count != 687 {
		t.Errorf("第三条解析异常: %+v", third)
	}
}

func TestParseRankingPage_Empty(t *testing.T) {
	p := NewParser()
	_, err := p.ParseRankingPage("")
	if err == nil {
		t.Error("空内容期望返回错误")
	}
}

func TestCrawlRanking_PageMapping(t *testing.T) {
	mock := &MockCategoryClient{HTML: rankingHTMLFixture}
	c := &Crawler{client: mock, parser: NewParser()}
	_, err := c.CrawlRanking(5, "")
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if mock.LastPath != "/best/5/" {
		t.Errorf("期望路径 /best/5/，实际 %s", mock.LastPath)
	}
}
```

- [ ] **Step 6: 验证排行榜解析**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go test ./pkg/crawler/ -run "TestParseRankingPage|TestCrawlRanking" -v`
Expected:
  - Exit code: 0
  - Output contains: "PASS" 或 "ok"
  - 3 个测试通过

- [ ] **Step 7: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add pkg/model/ranking.go pkg/crawler/parser.go pkg/crawler/ranking_parser.go pkg/crawler/ranking_parser_test.go pkg/crawler/crawler.go && git commit -m "feat(crawler): add TOP1000 researcher ranking crawl (/best/N/)"`

---

### Task 4: RSS 订阅爬取能力

**Depends on:** None
**Files:**
- Create: `pkg/model/rss.go`
- Create: `pkg/crawler/rss_parser.go`
- Create: `pkg/crawler/rss_parser_test.go`
- Modify: `pkg/crawler/parser.go`（接口新增 RSS 方法）
- Modify: `pkg/crawler/crawler.go`（新增 `CrawlRss` 方法）

- [ ] **Step 1: 创建 RSS 数据模型 — 定义 RssFeed 与 RssItem**

```go
package model

import "time"

// RssItem 表示 RSS 订阅源中的一条漏洞条目
type RssItem struct {
	Title       string    `json:"title,omitempty"`        // 漏洞标题
	Link        string    `json:"link,omitempty"`         // 漏洞详情页URL
	GUID        string    `json:"guid,omitempty"`         // 漏洞ID（如 WLB-2026070004）
	PubDate     time.Time `json:"pub_date,omitempty"`     // 发布日期
	Creator     string    `json:"creator,omitempty"`      // 作者（dc:creator）
	Description string    `json:"description,omitempty"` // 漏洞描述摘要
}

// RssFeed 表示一个 RSS 订阅源
type RssFeed struct {
	Title       string    `json:"title,omitempty"`        // 订阅源标题
	Link        string    `json:"link,omitempty"`         // 订阅源链接
	Description string    `json:"description,omitempty"`  // 订阅源描述
	LastBuild   time.Time `json:"last_build,omitempty"`   // 最后更新时间
	Items       []RssItem `json:"items"`                 // 条目列表
}
```

- [ ] **Step 2: 创建 RssParser — 用 encoding/xml 解析 RSS XML**

```go
package crawler

import (
	"encoding/xml"
	"fmt"
	"strings"
	"time"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
)

// rssXML 是 RSS XML 的内部反序列化结构
type rssXML struct {
	XMLName xml.Name      `xml:"rss"`
	Channel rssChannelXML `xml:"channel"`
}

type rssChannelXML struct {
	Title       string      `xml:"title"`
	Link        string      `xml:"link"`
	Description string      `xml:"description"`
	LastBuild   string      `xml:"lastBuildDate"`
	Items       []rssItemXML `xml:"item"`
}

type rssItemXML struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	GUID        string `xml:"guid"`
	PubDate     string `xml:"pubDate"`
	Creator     string `xml:"creator"`
	Description string `xml:"description"`
}

// RssParser 解析 cxsecurity.com 的 RSS XML 订阅源
type RssParser struct{}

// NewRssParser 创建一个新的 RssParser 实例
func NewRssParser() *RssParser {
	return &RssParser{}
}

// Parse 解析 RSS XML 内容
// 参数: xmlContent RSS XML 字符串
// 返回: 解析后的 RssFeed 对象
func (p *RssParser) Parse(xmlContent string) (*model.RssFeed, error) {
	if strings.TrimSpace(xmlContent) == "" {
		return nil, fmt.Errorf("RSS content is empty")
	}
	var raw rssXML
	if err := xml.Unmarshal([]byte(xmlContent), &raw); err != nil {
		return nil, fmt.Errorf("failed to parse RSS XML: %w", err)
	}
	feed := &model.RssFeed{
		Title:       raw.Channel.Title,
		Link:        raw.Channel.Link,
		Description: raw.Channel.Description,
		Items:       make([]model.RssItem, 0, len(raw.Channel.Items)),
	}
	feed.LastBuild = parseRssDate(raw.Channel.LastBuild)
	for _, it := range raw.Channel.Items {
		item := model.RssItem{
			Title:       it.Title,
			Link:        it.Link,
			GUID:        it.GUID,
			Creator:     it.Creator,
			Description: it.Description,
			PubDate:     parseRssDate(it.PubDate),
		}
		feed.Items = append(feed.Items, item)
	}
	return feed, nil
}

// parseRssDate 解析 RSS 日期格式，如 "Fri, 03 Jul 2026 15:40:56 +0000"
func parseRssDate(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	layouts := []string{
		time.RFC1123Z,
		time.RFC1123,
		time.RFC3339,
		"2006-01-02 15:04:05 MST",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}
```

- [ ] **Step 3: 在 HTMLParser 接口新增 ParseRssFeed 方法（或单独接口）**

文件: `pkg/crawler/parser.go`（在接口末尾新增；RSS 用独立 RssParser，但为统一注入也加到主接口）

```go
	// ParseRssFeed 解析 cxsecurity.com 的 RSS XML 订阅源
	// 参数 xmlContent 是 RSS XML 字符串。
	// 返回解析后的订阅源对象，如果解析失败则返回错误。
	ParseRssFeed(xmlContent string) (*model.RssFeed, error)
```

并在 `Parser` 结构上实现该方法：

文件: `pkg/crawler/parser.go`（在 `NewParser` 函数之后新增）

```go
// ParseRssFeed 实现 HTMLParser 接口，委托给 RssParser
func (p *Parser) ParseRssFeed(xmlContent string) (*model.RssFeed, error) {
	return NewRssParser().Parse(xmlContent)
}
```

- [ ] **Step 4: 在 Crawler 新增 CrawlRss 方法 — 爬取 /wlb/rss/* 订阅源**

文件: `pkg/crawler/crawler.go`（在 `CrawlRanking` 方法之后）

```go
// RssCategory 表示 cxsecurity.com 的 RSS 订阅源分类
type RssCategory string

const (
	RssAll            RssCategory = "/wlb/rss/all/"             // 全部
	RssExploit        RssCategory = "/wlb/rss/exploit/"        // 仅 Exploits
	RssDorks          RssCategory = "/wlb/rss/dorks/"          // 仅 Dorks
	RssVulnerabilities RssCategory = "/wlb/rss/vulnerabilities/" // 漏洞
)

// CrawlRss 爬取 RSS 订阅源
// 例如 CrawlRss(RssAll, "") 爬取 https://cxsecurity.com/wlb/rss/all/
//
// 参数:
//   - category: RSS 分类，取 RssXxx 常量
//   - outputPath: 结果保存路径，为空则不保存
//
// 返回值:
//   - *model.RssFeed: RSS 订阅源对象
//   - error: 爬取或解析错误
func (c *Crawler) CrawlRss(category RssCategory, outputPath string) (*model.RssFeed, error) {
	path := string(category)
	xmlContent, err := c.client.GetPage(path)
	if err != nil {
		return nil, fmt.Errorf("获取 RSS 页面内容失败: %w", err)
	}
	result, err := c.parser.ParseRssFeed(xmlContent)
	if err != nil {
		return nil, fmt.Errorf("解析 RSS 内容失败: %w", err)
	}
	if outputPath != "" {
		if err := c.saveRssResult(result, outputPath); err != nil {
			return nil, fmt.Errorf("保存 RSS 结果失败: %w", err)
		}
	}
	return result, nil
}

// saveRssResult 将 RSS 结果保存到 JSON 文件
func (c *Crawler) saveRssResult(result *model.RssFeed, outputPath string) error {
	dir := filepath.Dir(outputPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outputPath, data, 0644)
}
```

- [ ] **Step 5: 创建 RSS 解析测试 — 覆盖 XML 解析、日期、作者提取**

```go
package crawler

import (
	"testing"
)

// rssXMLFixture 模拟 /wlb/rss/all/ 的 XML 内容
var rssXMLFixture = `<?xml version="1.0" encoding="UTF-8" ?>
<rss version="2.0" encoding="UTF-8" xmlns:dc="http://purl.org/dc/elements/1.1/">
<channel>
<title>CXSECURITY Database RSS Feed - CXSecurity.com</title>
<link>https://cxsecurity.com/wlb/</link>
<description>CXSECURITY Database RSS Feed</description>
<lastBuildDate>Tue, 14 Jul 2026 14:50:52 +0000</lastBuildDate>
<item>
<title>XenForo XSS CVE Scanner</title>
<link>https://cxsecurity.com/issue/WLB-2026070004</link>
<guid>WLB-2026070004</guid>
<dc:creator>Xasthur</dc:creator>
<description>Topic: XenForo XSS CVE Scanner Risk: Low</description>
<pubDate>Fri, 03 Jul 2026 15:40:56 +0000</pubDate>
</item>
<item>
<title>KNX visualisering - Broken Access Control</title>
<link>https://cxsecurity.com/issue/WLB-2026070003</link>
<guid>WLB-2026070003</guid>
<dc:creator>Anonymous</dc:creator>
<description>Topic: KNX visualisering Risk: Med.</description>
<pubDate>Thu, 02 Jul 2026 10:00:00 +0000</pubDate>
</item>
</channel>
</rss>`

func TestRssParser_Parse(t *testing.T) {
	p := NewRssParser()
	feed, err := p.Parse(rssXMLFixture)
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if feed.Title != "CXSECURITY Database RSS Feed - CXSecurity.com" {
		t.Errorf("标题不匹配: %s", feed.Title)
	}
	if len(feed.Items) != 2 {
		t.Fatalf("期望 2 条，实际 %d", len(feed.Items))
	}
	first := feed.Items[0]
	if first.Title != "XenForo XSS CVE Scanner" {
		t.Errorf("标题不匹配: %s", first.Title)
	}
	if first.GUID != "WLB-2026070004" {
		t.Errorf("GUID 不匹配: %s", first.GUID)
	}
	if first.Creator != "Xasthur" {
		t.Errorf("作者不匹配: %s", first.Creator)
	}
	if first.PubDate.IsZero() {
		t.Error("发布日期不应为零值")
	}
	if first.PubDate.Year() != 2026 {
		t.Errorf("期望 2026 年，实际 %d", first.PubDate.Year())
	}
}

func TestRssParser_ParseEmpty(t *testing.T) {
	p := NewRssParser()
	_, err := p.Parse("")
	if err == nil {
		t.Error("空内容期望返回错误")
	}
}

func TestRssParser_ParseInvalidXML(t *testing.T) {
	p := NewRssParser()
	_, err := p.Parse("<<<not xml>>>")
	if err == nil {
		t.Error("非法 XML 期望返回错误")
	}
}

func TestCrawlRss_AllCategory(t *testing.T) {
	mock := &MockCategoryClient{HTML: rssXMLFixture}
	c := &Crawler{client: mock, parser: NewParser()}
	feed, err := c.CrawlRss(RssAll, "")
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if mock.LastPath != "/wlb/rss/all/" {
		t.Errorf("期望路径 /wlb/rss/all/，实际 %s", mock.LastPath)
	}
	if len(feed.Items) != 2 {
		t.Errorf("期望 2 条，实际 %d", len(feed.Items))
	}
}
```

- [ ] **Step 6: 验证 RSS 解析**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go test ./pkg/crawler/ -run "TestRssParser|TestCrawlRss" -v`
Expected:
  - Exit code: 0
  - Output contains: "PASS" 或 "ok"
  - 4 个测试通过

- [ ] **Step 7: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add pkg/model/rss.go pkg/crawler/rss_parser.go pkg/crawler/rss_parser_test.go pkg/crawler/parser.go pkg/crawler/crawler.go && git commit -m "feat(crawler): add RSS feed crawl (/wlb/rss/*) with XML parser"`

---

### Task 5: CLI 子命令与 HTTP API 端点

**Depends on:** Task 1, Task 2, Task 3, Task 4
**Files:**
- Create: `cmd/category.go`
- Create: `cmd/cwe.go`
- Create: `cmd/ranking.go`
- Create: `cmd/rss.go`
- Modify: `cmd/root.go`（注册子命令）
- Modify: `cmd/api.go:693-707`（新增路由端点）

- [ ] **Step 1: 创建 category 子命令 — 爬取分类漏洞列表**

```go
package cmd

import (
	"fmt"
	"os"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/spf13/cobra"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

var (
	categoryType   string
	categoryPage   int
	categoryOutput string
)

var categoryCmd = &cobra.Command{
	Use:   "category",
	Short: "按分类爬取漏洞列表",
	Long:  `爬取 cxsecurity.com 的分类漏洞列表，支持: wlb(全部) / bugs(仅Bugs) / tricks(仅Tricks) / dorks(仅Dorks) / cvelist(仅CVE) / cwelist(仅CWE) / exploit(仅Exploits)`,
	Run: func(cmd *cobra.Command, args []string) {
		c := crawler.NewCrawler()
		var cat crawler.Category
		switch categoryType {
		case "wlb":
			cat = crawler.CategoryFull
		case "bugs":
			cat = crawler.CategoryBugs
		case "tricks":
			cat = crawler.CategoryTricks
		case "dorks":
			cat = crawler.CategoryDorks
		case "cvelist":
			cat = crawler.CategoryCveList
		case "cwelist":
			cat = crawler.CategoryCweList
		case "exploit":
			cat = crawler.CategoryExploit
		default:
			fmt.Println("错误: 不支持的分类，可选: wlb/bugs/tricks/dorks/cvelist/cwelist/exploit")
			os.Exit(1)
		}
		list, err := c.CrawlCategory(cat, categoryPage, categoryOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			os.Exit(1)
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("分类 %s 第 %d 页（共 %d 条）", categoryType, list.CurrentPage, len(list.Items)))
		t.AppendHeader(table.Row{"风险", "标题", "作者", "日期"})
		for _, item := range list.Items {
			date := ""
			if !item.Date.IsZero() {
				date = item.Date.Format("2006-01-02")
			}
			t.AppendRow(table.Row{item.RiskLevel, item.Title, item.Author, date})
		}
		t.SetStyle(table.StyleLight)
		t.Style().Color.Header = text.Colors{text.FgCyan}
		fmt.Println(t.Render())
		if categoryOutput != "" {
			fmt.Printf("\n结果已保存到: %s\n", categoryOutput)
		}
	},
}

func init() {
	categoryCmd.Flags().StringVarP(&categoryType, "type", "t", "wlb", "分类: wlb/bugs/tricks/dorks/cvelist/cwelist/exploit")
	categoryCmd.Flags().IntVarP(&categoryPage, "page", "p", 1, "页码（仅 exploit 生效）")
	categoryCmd.Flags().StringVarP(&categoryOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(categoryCmd)
}
```

- [ ] **Step 2: 创建 cwe 子命令 — 爬取指定 CWE 下的漏洞列表**

```go
package cmd

import (
	"fmt"
	"os"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/spf13/cobra"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

var (
	cweID     string
	cweOutput string
)

var cweCmd = &cobra.Command{
	Use:   "cwe",
	Short: "爬取指定 CWE 下的漏洞列表",
	Long:  `爬取 cxsecurity.com/cwe/CWE-xxx 下属于该 CWE 分类的漏洞列表，例如 --id CWE-79`,
	Run: func(cmd *cobra.Command, args []string) {
		if cweID == "" {
			fmt.Println("错误: 必须指定 --id，例如 --id CWE-79")
			os.Exit(1)
		}
		c := crawler.NewCrawler()
		list, err := c.CrawlCweList(cweID, cweOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			os.Exit(1)
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("CWE %s 下的漏洞（共 %d 条）", cweID, len(list.Items)))
		t.AppendHeader(table.Row{"风险", "标题", "CVE", "日期"})
		for _, item := range list.Items {
			date := ""
			if !item.Date.IsZero() {
				date = item.Date.Format("2006-01-02")
			}
			t.AppendRow(table.Row{item.RiskLevel, item.Title, item.CVE, date})
		}
		t.SetStyle(table.StyleLight)
		t.Style().Color.Header = text.Colors{text.FgCyan}
		fmt.Println(t.Render())
		if cweOutput != "" {
			fmt.Printf("\n结果已保存到: %s\n", cweOutput)
		}
	},
}

func init() {
	cweCmd.Flags().StringVarP(&cweID, "id", "i", "", "CWE 编号，如 CWE-79 或 79（必填）")
	cweCmd.Flags().StringVarP(&cweOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(cweCmd)
}
```

- [ ] **Step 3: 创建 ranking 子命令 — 爬取研究员 TOP1000 排行榜**

```go
package cmd

import (
	"fmt"
	"os"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/spf13/cobra"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

var (
	rankingPage   int
	rankingOutput string
)

var rankingCmd = &cobra.Command{
	Use:   "ranking",
	Short: "爬取研究员 TOP1000 排行榜",
	Long:  `爬取 cxsecurity.com/best/N/ 的研究员排行榜，按已报告漏洞数量降序排列`,
	Run: func(cmd *cobra.Command, args []string) {
		c := crawler.NewCrawler()
		ranking, err := c.CrawlRanking(rankingPage, rankingOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			os.Exit(1)
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("研究员排行榜 第 %d 页（共 %d 名）", rankingPage, len(ranking.Researchers)))
		t.AppendHeader(table.Row{"排名", "研究员", "国家", "报告数"})
		for _, r := range ranking.Researchers {
			t.AppendRow(table.Row{r.Rank, r.Name, r.Country, r.Count})
		}
		t.SetStyle(table.StyleLight)
		t.Style().Color.Header = text.Colors{text.FgCyan}
		fmt.Println(t.Render())
		if rankingOutput != "" {
			fmt.Printf("\n结果已保存到: %s\n", rankingOutput)
		}
	},
}

func init() {
	rankingCmd.Flags().IntVarP(&rankingPage, "page", "p", 1, "页码（每页约100名）")
	rankingCmd.Flags().StringVarP(&rankingOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(rankingCmd)
}
```

- [ ] **Step 4: 创建 rss 子命令 — 爬取 RSS 订阅源**

```go
package cmd

import (
	"fmt"
	"os"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/spf13/cobra"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

var (
	rssType   string
	rssOutput string
)

var rssCmd = &cobra.Command{
	Use:   "rss",
	Short: "爬取 RSS 订阅源",
	Long:  `爬取 cxsecurity.com 的 RSS 订阅源，支持: all(全部) / exploit(仅Exploits) / dorks(仅Dorks) / vulnerabilities(漏洞)`,
	Run: func(cmd *cobra.Command, args []string) {
		c := crawler.NewCrawler()
		var cat crawler.RssCategory
		switch rssType {
		case "all":
			cat = crawler.RssAll
		case "exploit":
			cat = crawler.RssExploit
		case "dorks":
			cat = crawler.RssDorks
		case "vulnerabilities":
			cat = crawler.RssVulnerabilities
		default:
			fmt.Println("错误: 不支持的分类，可选: all/exploit/dorks/vulnerabilities")
			os.Exit(1)
		}
		feed, err := c.CrawlRss(cat, rssOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			os.Exit(1)
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("RSS %s（共 %d 条）", rssType, len(feed.Items)))
		t.AppendHeader(table.Row{"标题", "作者", "ID", "发布日期"})
		for _, item := range feed.Items {
			date := ""
			if !item.PubDate.IsZero() {
				date = item.PubDate.Format("2006-01-02 15:04")
			}
			t.AppendRow(table.Row{item.Title, item.Creator, item.GUID, date})
		}
		t.SetStyle(table.StyleLight)
		t.Style().Color.Header = text.Colors{text.FgCyan}
		fmt.Println(t.Render())
		if rssOutput != "" {
			fmt.Printf("\n结果已保存到: %s\n", rssOutput)
		}
	},
}

func init() {
	rssCmd.Flags().StringVarP(&rssType, "type", "t", "all", "分类: all/exploit/dorks/vulnerabilities")
	rssCmd.Flags().StringVarP(&rssOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(rssCmd)
}
```

- [ ] **Step 5: 在 api.go 注册 4 个新 HTTP 路由端点 — 暴露 category/cwe/ranking/rss**

文件: `cmd/api.go:693-707`（在现有 `/api/search` 路由之后、`/` 根路由之前新增 4 条路由，并更新根路由的端点列表）

```go
	r.HandleFunc("/api/category", corsMiddleware(authMiddleware(handleCategory(c)))).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/cwe", corsMiddleware(authMiddleware(handleCweList(c)))).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/ranking", corsMiddleware(authMiddleware(handleRanking(c)))).Methods("GET", "OPTIONS")
	r.HandleFunc("/api/rss", corsMiddleware(authMiddleware(handleRss(c)))).Methods("GET", "OPTIONS")
```

并更新根路由端点列表（在 `fmt.Fprintf(w, "GET /api/search - 搜索漏洞\n")` 之后）：

```go
		fmt.Fprintf(w, "GET /api/category - 按分类获取漏洞列表\n")
		fmt.Fprintf(w, "GET /api/cwe - 获取指定CWE下的漏洞列表\n")
		fmt.Fprintf(w, "GET /api/ranking - 获取研究员排行榜\n")
		fmt.Fprintf(w, "GET /api/rss - 获取RSS订阅源\n")
```

在 `cmd/api.go` 文件末尾（最后一个 handler 函数之后）新增 4 个 handler 函数：

```go
// handleCategory 处理 GET /api/category?type=bugs&page=1
func handleCategory(c *crawler.Crawler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		categoryType := r.URL.Query().Get("type")
		if categoryType == "" {
			categoryType = "wlb"
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		var cat crawler.Category
		switch categoryType {
		case "wlb":
			cat = crawler.CategoryFull
		case "bugs":
			cat = crawler.CategoryBugs
		case "tricks":
			cat = crawler.CategoryTricks
		case "dorks":
			cat = crawler.CategoryDorks
		case "cvelist":
			cat = crawler.CategoryCveList
		case "cwelist":
			cat = crawler.CategoryCweList
		case "exploit":
			cat = crawler.CategoryExploit
		default:
			writeAPIError(w, http.StatusBadRequest, "unsupported category type")
			return
		}
		list, err := c.CrawlCategory(cat, page, "")
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeAPISuccess(w, list)
	}
}

// handleCweList 处理 GET /api/cwe?id=CWE-79
func handleCweList(c *crawler.Crawler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cweID := r.URL.Query().Get("id")
		if cweID == "" {
			writeAPIError(w, http.StatusBadRequest, "cwe id is required")
			return
		}
		list, err := c.CrawlCweList(cweID, "")
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeAPISuccess(w, list)
	}
}

// handleRanking 处理 GET /api/ranking?page=1
func handleRanking(c *crawler.Crawler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		ranking, err := c.CrawlRanking(page, "")
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeAPISuccess(w, ranking)
	}
}

// handleRss 处理 GET /api/rss?type=all
func handleRss(c *crawler.Crawler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rssType := r.URL.Query().Get("type")
		if rssType == "" {
			rssType = "all"
		}
		var cat crawler.RssCategory
		switch rssType {
		case "all":
			cat = crawler.RssAll
		case "exploit":
			cat = crawler.RssExploit
		case "dorks":
			cat = crawler.RssDorks
		case "vulnerabilities":
			cat = crawler.RssVulnerabilities
		default:
			writeAPIError(w, http.StatusBadRequest, "unsupported rss type")
			return
		}
		feed, err := c.CrawlRss(cat, "")
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeAPISuccess(w, feed)
	}
}

// writeAPISuccess 写入成功响应
func writeAPISuccess(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(APIResponse{Success: true, Data: data})
}

// writeAPIError 写入错误响应
func writeAPIError(w http.ResponseWriter, status int, msg string) {
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(APIResponse{Success: false, Error: msg})
}
```

- [ ] **Step 6: 验证编译与命令注册**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go build ./... && ./cxcrawler --help`
Expected:
  - Exit code: 0
  - go build 无错误输出
  - `--help` 输出包含: "category"、"cwe"、"ranking"、"rss" 四个子命令

- [ ] **Step 7: 验证 API 路由注册**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go vet ./cmd/ && go test ./... 2>&1 | tail -20`
Expected:
  - Exit code: 0
  - go vet 无错误
  - 现有测试全部通过（无 FAIL）

- [ ] **Step 8: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add cmd/category.go cmd/cwe.go cmd/ranking.go cmd/rss.go cmd/root.go cmd/api.go && git commit -m "feat(cli): add category/cwe/ranking/rss subcommands and HTTP API endpoints"`

---

### Task 6: 示例代码与文档

**Depends on:** Task 5
**Files:**
- Create: `examples/07-category-list/main.go`
- Create: `examples/08-cwe-list/main.go`
- Create: `examples/09-rss-feed/main.go`
- Create: `examples/10-ranking/main.go`
- Modify: `README.md`（补充新接口文档）

- [ ] **Step 1: 创建分类列表示例 — 演示 CrawlCategory 各分类用法**

```go
package main

import (
	"fmt"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// 分类列表示例
// 演示如何爬取 cxsecurity.com 的各类漏洞列表：
// /wlb/(全部) /bugs/(仅Bugs) /tricks/(仅Tricks) /dorks/(仅Dorks) /cvelist/(仅CVE) /cwelist/(仅CWE)
//
// 输出样例：
// [bugs] 解析到 60 条漏洞
//   #1 [Low] XenForo XSS CVE Scanner — Xasthur — 2026-07-03
//   ...
func main() {
	c := crawler.NewCrawler()
	// 爬取 "仅 Bugs" 分类
	list, err := c.CrawlCategory(crawler.CategoryBugs, 1, "")
	if err != nil {
		fmt.Printf("爬取失败: %v\n", err)
		return
	}
	fmt.Printf("[bugs] 解析到 %d 条漏洞\n", len(list.Items))
	// 只打印前 5 条
	for i, item := range list.Items {
		if i >= 5 {
			break
		}
		date := ""
		if !item.Date.IsZero() {
			date = item.Date.Format("2006-01-02")
		}
		fmt.Printf("  #%d [%s] %s — %s — %s\n", i+1, item.RiskLevel, item.Title, item.Author, date)
	}
}
```

- [ ] **Step 2: 创建 CWE 列表示例 — 演示 CrawlCweList 用法**

```go
package main

import (
	"fmt"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// CWE 列表示例
// 演示如何爬取某个 CWE 分类下的所有漏洞，例如 CWE-79（跨站脚本）
//
// 输出样例：
// [CWE-79] 解析到 20 条漏洞
//   #1 [Low] XenForo XSS CVE Scanner — CVE-2026-35055 — 2026-07-03
//   ...
func main() {
	c := crawler.NewCrawler()
	// 爬取 CWE-79（跨站脚本）下的漏洞列表，传入 "79" 会自动规范化为 "CWE-79"
	list, err := c.CrawlCweList("79", "")
	if err != nil {
		fmt.Printf("爬取失败: %v\n", err)
		return
	}
	fmt.Printf("[CWE-79] 解析到 %d 条漏洞\n", len(list.Items))
	for i, item := range list.Items {
		if i >= 5 {
			break
		}
		date := ""
		if !item.Date.IsZero() {
			date = item.Date.Format("2006-01-02")
		}
		fmt.Printf("  #%d [%s] %s — %s — %s\n", i+1, item.RiskLevel, item.Title, item.CVE, date)
	}
}
```

- [ ] **Step 3: 创建 RSS 订阅示例 — 演示 CrawlRss 用法**

```go
package main

import (
	"fmt"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// RSS 订阅示例
// 演示如何获取 cxsecurity.com 的 RSS 订阅源
//
// 输出样例：
// [RSS all] 共 20 条订阅
//   #1 WLB-2026070004 — XenForo XSS CVE Scanner — Xasthur — 2026-07-03 15:40
//   ...
func main() {
	c := crawler.NewCrawler()
	// 爬取 "全部" RSS 订阅源
	feed, err := c.CrawlRss(crawler.RssAll, "")
	if err != nil {
		fmt.Printf("爬取失败: %v\n", err)
		return
	}
	fmt.Printf("[RSS %s] %s\n", feed.Title, feed.Link)
	fmt.Printf("共 %d 条订阅\n", len(feed.Items))
	for i, item := range feed.Items {
		if i >= 5 {
			break
		}
		date := ""
		if !item.PubDate.IsZero() {
			date = item.PubDate.Format("2006-01-02 15:04")
		}
		fmt.Printf("  #%d %s — %s — %s — %s\n", i+1, item.GUID, item.Title, item.Creator, date)
	}
}
```

- [ ] **Step 4: 创建研究员排行示例 — 演示 CrawlRanking 用法**

```go
package main

import (
	"fmt"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// 研究员 TOP1000 排行表示例
// 演示如何获取 cxsecurity.com 的研究员排行榜
//
// 输出样例：
// [TOP1000 第1页] 共 100 名研究员
//   #1 KingSkrupellos (gb) — 968 个漏洞
//   #2 indoushka (dz) — 946 个漏洞
//   ...
func main() {
	c := crawler.NewCrawler()
	// 爬取排行榜第 1 页
	ranking, err := c.CrawlRanking(1, "")
	if err != nil {
		fmt.Printf("爬取失败: %v\n", err)
		return
	}
	fmt.Printf("[TOP1000 第1页] 共 %d 名研究员\n", len(ranking.Researchers))
	for _, r := range ranking.Researchers {
		if r.Rank > 10 {
			break
		}
		fmt.Printf("  #%d %s (%s) — %d 个漏洞\n", r.Rank, r.Name, r.Country, r.Count)
	}
}
```

- [ ] **Step 5: 在 README.md 补充新接口文档 — 命令行、Go API、HTTP API 三部分**

文件: `README.md`（在现有 Go API 文档章节末尾追加新方法说明，并在命令行章节追加子命令）

在命令行使用文档章节追加：

```markdown
### 分类列表爬取

```bash
# 爬取全部漏洞列表
./cxcrawler category --type wlb

# 爬取仅 Bugs 分类
./cxcrawler category --type bugs --output bugs.json

# 爬取仅含 CVE 的列表
./cxcrawler category --type cvelist
```

### CWE 列表爬取

```bash
# 爬取 CWE-79（跨站脚本）下的漏洞
./cxcrawler cwe --id CWE-79

# 也支持简写
./cxcrawler cwe --id 79 --output cwe79.json
```

### 研究员排行榜爬取

```bash
# 爬取 TOP1000 排行榜第 1 页
./cxcrawler ranking --page 1

# 保存结果
./cxcrawler ranking --page 1 --output ranking.json
```

### RSS 订阅爬取

```bash
# 爬取全部 RSS 订阅
./cxcrawler rss --type all

# 爬取仅 Exploits 的 RSS
./cxcrawler rss --type exploit --output exploit.xml.json
```
```

在 Go API 文档章节追加：

```markdown
### 分类列表爬取 API

```go
c := crawler.NewCrawler()
// 爬取 /bugs/ 分类
list, err := c.CrawlCategory(crawler.CategoryBugs, 1, "")
// 爬取 /cvelist/ 分类
list, err = c.CrawlCategory(crawler.CategoryCveList, 1, "cve_list.json")
```

### CWE 列表爬取 API

```go
c := crawler.NewCrawler()
// 爬取 CWE-79 下的漏洞列表
list, err := c.CrawlCweList("CWE-79", "cwe79.json")
```

### 研究员排行榜 API

```go
c := crawler.NewCrawler()
// 爬取 TOP1000 排行榜第 1 页
ranking, err := c.CrawlRanking(1, "ranking.json")
fmt.Printf("第1名: %s (%s) %d个\n", ranking.Researchers[0].Name, ranking.Researchers[0].Country, ranking.Researchers[0].Count)
```

### RSS 订阅 API

```go
c := crawler.NewCrawler()
// 爬取全部 RSS 订阅
feed, err := c.CrawlRss(crawler.RssAll, "rss.json")
for _, item := range feed.Items {
    fmt.Printf("%s — %s\n", item.GUID, item.Title)
}
```

### HTTP API 新增端点

| 方法 | 路径 | 参数 | 说明 |
|------|------|------|------|
| GET | `/api/category?type=bugs&page=1` | type, page | 按分类获取漏洞列表 |
| GET | `/api/cwe?id=CWE-79` | id | 获取指定CWE下的漏洞列表 |
| GET | `/api/ranking?page=1` | page | 获取研究员排行榜 |
| GET | `/api/rss?type=all` | type | 获取RSS订阅源 |
```

- [ ] **Step 6: 验证示例编译**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go build ./examples/...`
Expected:
  - Exit code: 0
  - 4 个示例均编译通过，无错误输出

- [ ] **Step 7: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add examples/ README.md && git commit -m "docs: add examples and README for category/cwe/ranking/rss APIs"`

---

## 接口覆盖情况总结

| 目标网站路径 | 功能 | 封装状态 | 对应 SDK 方法 |
|-------------|------|---------|--------------|
| `/issue/WLB-xxx` | 漏洞详情 | ✅ 已有 | `CrawlVulnerabilityDetail` / `CrawlExploit` |
| `/exploit/N` | Exploits 列表 | ✅ 已有 | `CrawlPage` / `CrawlExploit("")` |
| `/search/wlb/...` | 关键词搜索 | ✅ 已有 | `SearchVulnerabilities` / `SearchVulnerabilitiesAdvanced` |
| `/cveshow/CVE-xxx/` | CVE 详情 | ✅ 已有 | `CrawlCveDetail` |
| `/author/xxx/N/` | 作者信息 | ✅ 已有 | `CrawlAuthor` |
| `/wlb/` `/bugs/` `/tricks/` `/dorks/` `/cvelist/` `/cwelist/` | 分类列表 | 🆕 Task 1 | `CrawlCategory` |
| `/cwe/CWE-xxx` | CWE 下漏洞列表 | 🆕 Task 2 | `CrawlCweList` |
| `/best/N/` | 研究员排行 | 🆕 Task 3 | `CrawlRanking` |
| `/wlb/rss/{all,exploit,dorks,vulnerabilities}/` | RSS 订阅 | 🆕 Task 4 | `CrawlRss` |
| `/cvemap/` `/cvevendors/` `/cveproducts/` `/allcwe/` | CVE/CWE 索引地图 | ⏳ 暂不补齐（导航类索引页，信息价值低，后续按需扩展） |

本计划完成后，cxsecurity.com 的核心数据接口（漏洞列表、详情、搜索、CVE、作者、CWE、排行、RSS）将全部封装到 Go SDK。
