# 三层架构完善：补齐剩余接口 + Cobra CLI + Skills 文档层 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:subagent-driven-development`
> Steps use checkbox (`- [ ]`) syntax.

**Goal:** 补齐 cxsecurity.com 剩余 3 个真实接口（`/bogus/`、`/cveproducts/`、`/cvevendors/`）的 SDK 封装，为它们新增 Cobra CLI 子命令与 examples，并新增第三层 Skills 渐进式披露文档，使项目形成完整的「Go SDK API + 命令行客户端 + AI Agent Skills」三层架构。

**Architecture:** 数据流分三层。第一层 SDK：`Crawler` 通过 `HTTPClient` 抓取真实 HTML → `HTMLParser` 解析为 model → 返回结构体/保存 JSON。bogus 复用现有 `ParseListPage`（同标准列表结构，已用真实页面验证 col-md-7 布局走标准分支）；cveproducts/cvevendors 新增 `ParseDictPage` 解析多列字典表格。第二层 CLI：Cobra 子命令调用 `Crawler` 方法，go-pretty 表格输出 + JSON 落盘。第三层 Skills：`skills/cxsecurity/SKILL.md` 作为渐进式披露入口（精简），reference/ 下放详细 CLI 与 SDK 参考，scripts/ 放可执行验证脚本。复用现有 `CrawlCategory`/`CrawlPage`/`saveResult` 机制，避免重写抓取与存储逻辑。

**Tech Stack:** Go 1.24.2, goquery v1.10.3, cobra v1.9.1, go-pretty/v6 v6.6.7, regexp, encoding/json

**Risks:**
- bogus 页 HTML 含大量内联 ads 脚本干扰表格行（探测时首行 td=133 是脚本注入），但 issue 链接仍在 `col-md-7` 内 → 缓解：bogus 复用 `ParseListPage` 标准分支（col-md-7 判定已验证），Task 2 Step 4 用真实 `/bogus/` 数据验证条数 > 0；若 0 条则改走 CWE 分支或单独处理
- 字典页 table[2] 为多列布局（9 列仅 4 列填数据），不能按列索引取值 → 缓解：`ParseDictPage` 遍历 `table tr td a[href*='/cveproduct/']`（或 cvevendor）提取全部条目，不依赖列位置
- HTMLParser 接口新增 `ParseDictPage` 会破坏现有 `mockParser`（crawler_test.go）导致编译失败 → 缓解：Task 1 同步给 mockParser 补 `ParseDictPage` stub 方法
- Skills 文档需符合渐进式披露（主文档精简、细节下沉）→ 缓解：SKILL.md 控制在 500 字内只讲「何时用 + 三个入口」，详细用法放 reference/

---

### Task 1: 字典解析器与模型 — 解析 cveproducts/cvevendors 字典页

**Depends on:** None
**Files:**
- Create: `pkg/model/dict.go`
- Create: `pkg/crawler/dict_parser.go`
- Create: `pkg/crawler/dict_parser_test.go`
- Modify: `pkg/crawler/parser.go:19-44`（HTMLParser 接口新增 ParseDictPage）
- Modify: `pkg/crawler/crawler_test.go`（mockParser 补 ParseDictPage stub）

- [ ] **Step 1: 创建字典模型 DictEntry/DictPage — 表示产品/厂商字典条目**

```go
// pkg/model/dict.go
package model

// DictEntry 表示 cxsecurity.com 字典页（cveproducts/cvevendors）中的一个条目
// 字典页按字母 A-Z 分页，每页含若干产品或厂商条目，点击进入其 CVE 列表
type DictEntry struct {
	// Name 条目名称，如 "Apache HTTP Server"
	Name string `json:"name"`
	// URL 条目详情链接，如 https://cxsecurity.com/cveproduct/15048/...
	URL string `json:"url"`
	// Type 条目类型："product" 或 "vendor"
	Type string `json:"type"`
}

// DictPage 表示一个字母分页的字典结果
type DictPage struct {
	// Letter 当前字母分页，如 "A"
	Letter string `json:"letter"`
	// Type 字典类型："product" 或 "vendor"
	Type string `json:"type"`
	// Entries 当前页所有条目
	Entries []DictEntry `json:"entries"`
}
```

- [ ] **Step 2: 扩展 HTMLParser 接口 — 新增 ParseDictPage 方法**
文件: `pkg/crawler/parser.go:19-44`（HTMLParser 接口定义块）

```go
// 文件: pkg/crawler/parser.go
// 在 HTMLParser 接口内（ParseCweDictPage 方法之后）追加 ParseDictPage 方法
// 替换整个 HTMLParser 接口定义块为下方内容

// HTMLParser 定义HTML解析器的接口
type HTMLParser interface {
	// ParseListPage 解析漏洞列表页面
	ParseListPage(htmlContent string) (*model.VulnerabilityList, error)
	// ParseVulnerabilityDetailPage 解析漏洞详情页面
	ParseVulnerabilityDetailPage(htmlContent string) (*model.Vulnerability, error)
	// ParseCveDetailPage 解析CVE详情页面
	ParseCveDetailPage(htmlContent string) (*model.CveDetail, error)
	// ParseRankingPage 解析研究员排行页面
	ParseRankingPage(htmlContent string) (*model.Ranking, error)
	// ParseRssFeed 解析RSS订阅
	ParseRssFeed(htmlContent string) (*model.RssFeed, error)
	// ParseCveMapPage 解析CVEMAP页面
	ParseCveMapPage(htmlContent string) (*model.CveMap, error)
	// ParseCweDictPage 解析CWE字典页面
	ParseCweDictPage(htmlContent string) (*model.CweDict, error)
	// ParseDictPage 解析 CVE 产品/厂商字典页面（/cveproducts/X/、/cvevendors/X/）
	// dictType 为 "product" 或 "vendor"，letter 为当前字母分页
	ParseDictPage(htmlContent string, dictType string, letter string) (*model.DictPage, error)
}
```

- [ ] **Step 3: 给 mockParser 补 ParseDictPage stub — 保持接口实现完整**
文件: `pkg/crawler/crawler_test.go`（在 mockParser 的现有 stub 方法之后追加）

```go
// 文件: pkg/crawler/crawler_test.go
// 在 mockParser 结构体的某个现有 stub 方法（如 ParseCweDictPage）之后追加

// ParseDictPage mock 实现，返回空字典页（测试中如需具体数据再覆盖）
func (m *mockParser) ParseDictPage(htmlContent string, dictType string, letter string) (*model.DictPage, error) {
	return &model.DictPage{
		Letter:  letter,
		Type:    dictType,
		Entries: []model.DictEntry{},
	}, nil
}
```

- [ ] **Step 4: 创建 ParseDictPage 解析器 — 遍历字典表格所有条目链接**
文件: `pkg/crawler/dict_parser.go`（新建）

```go
// 文件: pkg/crawler/dict_parser.go
package crawler

import (
	"fmt"
	"strings"

	"github.com/PuerkitoBio/goquery"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
)

// ParseDictPage 解析 cxsecurity.com 的 CVE 产品/厂商字典页面
// 字典页 URL 形如 /cveproducts/A/ 或 /cvevendors/A/，按字母 A-Z 分页
// 页面主体是一个多列表格（9 列，仅 4 列填数据），每个含数据的 td 内有一个 a 链接
// 指向 /cveproduct/{id}/{slug}/ 或 /cvevendor/{id}/{slug}/
//
// 解析策略：不按列索引取值（列位置不稳定），而是遍历整个表格内所有匹配类型的 a 链接
//
// 参数:
//   - htmlContent: 字典页 HTML
//   - dictType: "product" 或 "vendor"
//   - letter: 当前字母分页，如 "A"
func (p *Parser) ParseDictPage(htmlContent string, dictType string, letter string) (*model.DictPage, error) {
	if strings.TrimSpace(htmlContent) == "" {
		return nil, fmt.Errorf("HTML content is empty")
	}

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(htmlContent))
	if err != nil {
		return nil, fmt.Errorf("failed to parse HTML: %w", err)
	}

	result := &model.DictPage{
		Letter:  letter,
		Type:    dictType,
		Entries: []model.DictEntry{},
	}

	// 根据字典类型确定链接前缀
	linkPrefix := "/cveproduct/"
	if dictType == "vendor" {
		linkPrefix = "/cvevendor/"
	}

	// 遍历页面所有匹配的 a 链接，提取名称与 URL
	doc.Find(fmt.Sprintf("a[href*='%s']", linkPrefix)).Each(func(i int, s *goquery.Selection) {
		name := strings.TrimSpace(s.Text())
		href, exists := s.Attr("href")
		if !exists || name == "" {
			return
		}
		// 规范化为完整 URL
		url := href
		if !strings.HasPrefix(url, "http") {
			if strings.HasPrefix(url, "/") {
				url = "https://cxsecurity.com" + url
			} else {
				url = "https://cxsecurity.com/" + url
			}
		}
		result.Entries = append(result.Entries, model.DictEntry{
			Name: name,
			URL:  url,
			Type: dictType,
		})
	})

	return result, nil
}
```

- [ ] **Step 5: 创建字典解析器测试 — 覆盖产品/厂商两种类型**
文件: `pkg/crawler/dict_parser_test.go`（新建）

```go
// 文件: pkg/crawler/dict_parser_test.go
package crawler

import "testing"

// dictProductHTMLFixture 模拟 /cveproducts/A/ 字典页结构：
// 多列表格，部分 td 含 /cveproduct/ 链接，部分为空
var dictProductHTMLFixture = `<html><body>
<table border="0">
<tr><th>Products</th><th></th><th>Products</th></tr>
<tr>
<td><a href="https://cxsecurity.com/cveproduct/15048/a_2b__php_scripts/">A+ php scripts news management system</a></td>
<td></td>
<td><a href="https://cxsecurity.com/cveproduct/8832/a_2b__store/">A+ store e-commerce</a></td>
<td></td>
<td><a href="/cveproduct/4186/a_2d_a_2d_s/">A-a-s application access server</a></td>
</tr>
</table>
</body></html>`

func TestParseDictPage_Product(t *testing.T) {
	p := NewParser()
	page, err := p.ParseDictPage(dictProductHTMLFixture, "product", "A")
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if page.Letter != "A" {
		t.Errorf("期望字母 A，实际 %s", page.Letter)
	}
	if page.Type != "product" {
		t.Errorf("期望类型 product，实际 %s", page.Type)
	}
	if len(page.Entries) != 3 {
		t.Fatalf("期望 3 个产品条目，实际 %d", len(page.Entries))
	}
	// 第三个是相对 URL，应被规范化为完整 URL
	if !startsWith(page.Entries[2].URL, "https://cxsecurity.com/cveproduct/4186") {
		t.Errorf("相对 URL 未规范化: %s", page.Entries[2].URL)
	}
	if page.Entries[0].Name != "A+ php scripts news management system" {
		t.Errorf("名称不匹配: %s", page.Entries[0].Name)
	}
}

// 辅助：strings.HasPrefix 的简写，避免引入额外 import
func startsWith(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

// dictVendorHTMLFixture 模拟 /cvevendors/A/ 字典页
var dictVendorHTMLFixture = `<html><body>
<table border="0">
<tr>
<td><a href="https://cxsecurity.com/cvevendor/2502/a_2d_a_2d_s/">A-a-s application access server</a></td>
<td></td>
<td><a href="https://cxsecurity.com/cvevendor/5131/a_2d_blog/">A-blog</a></td>
</tr>
</table>
</body></html>`

func TestParseDictPage_Vendor(t *testing.T) {
	p := NewParser()
	page, err := p.ParseDictPage(dictVendorHTMLFixture, "vendor", "A")
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if len(page.Entries) != 2 {
		t.Fatalf("期望 2 个厂商条目，实际 %d", len(page.Entries))
	}
	// vendor 类型不应误匹配 product 链接
	for _, e := range page.Entries {
		if e.Type != "vendor" {
			t.Errorf("期望类型 vendor，实际 %s", e.Type)
		}
	}
}

func TestParseDictPage_EmptyHTML(t *testing.T) {
	p := NewParser()
	_, err := p.ParseDictPage("   ", "product", "A")
	if err == nil {
		t.Error("空 HTML 期望返回错误")
	}
}
```

- [ ] **Step 6: 验证字典解析器**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go test ./pkg/crawler/ -run "TestParseDictPage" -v`
Expected:
  - Exit code: 0
  - Output contains: "PASS"
  - 3 个测试通过（Product/Vendor/EmptyHTML），无 FAIL

- [ ] **Step 7: 全量编译验证接口扩展无破坏**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go build ./...`
Expected:
  - Exit code: 0
  - 无编译错误（mockParser stub 已补全，接口实现完整）

- [ ] **Step 8: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add pkg/model/dict.go pkg/crawler/dict_parser.go pkg/crawler/dict_parser_test.go pkg/crawler/parser.go pkg/crawler/crawler_test.go && git commit -m "feat(crawler): add ParseDictPage parser for cveproducts/cvevendors dictionary pages"`

---

### Task 2: Crawler 字典方法与 bogus 分类 — SDK 层补齐 3 个接口

**Depends on:** Task 1
**Files:**
- Modify: `pkg/crawler/crawler.go:114-146`（新增 CategoryBogus 常量 + bogus 路由）
- Modify: `pkg/crawler/crawler.go`（新增 CrawlCveProducts/CrawlCveVendors 方法 + saveDictResult）

- [ ] **Step 1: 新增 CategoryBogus 常量与 bogus 路由 — bogus 走标准列表分支**
文件: `pkg/crawler/crawler.go:114-146`（Category 常量块与 CrawlCategory 方法）

```go
// 文件: pkg/crawler/crawler.go
// 替换 Category 常量块（原 114-122 行）为下方内容，新增 CategoryBogus

const (
	CategoryFull    Category = "/wlb/"     // 全部漏洞列表
	CategoryBugs    Category = "/bugs/"    // 仅 Bugs
	CategoryTricks  Category = "/tricks/"  // 仅 Tricks
	CategoryExploit Category = "/exploit/" // 仅 Exploits（需带页码）
	CategoryDorks   Category = "/dorks/"   // 仅 Dorks
	CategoryCveList Category = "/cvelist/" // 仅含 CVE
	CategoryCweList Category = "/cwelist/" // 仅含 CWE
	CategoryBogus   Category = "/bogus/"   // Fake Notes 假漏洞列表（需带页码）
)
```

```go
// 文件: pkg/crawler/crawler.go
// 替换 CrawlCategory 方法中页码拼接逻辑（原 136-146 行）为下方内容
// bogus 与 exploit 一样需要拼接页码

func (c *Crawler) CrawlCategory(category Category, page int, outputPath string) (*model.VulnerabilityList, error) {
	if page < 1 {
		page = 1
	}
	path := string(category)
	// /exploit/、/bogus/ 等带页码的分类拼接页码
	if category == CategoryExploit || category == CategoryBogus {
		path = fmt.Sprintf("%s%d", string(category), page)
	}
	return c.CrawlPage(path, outputPath)
}
```

- [ ] **Step 2: 新增 CrawlCveProducts 方法 — 爬取 CVE 产品字典某字母分页**
文件: `pkg/crawler/crawler.go`（在 CrawlCweDict 方法之后追加）

```go
// 文件: pkg/crawler/crawler.go
// 在 CrawlCweDict 方法之后追加

// CrawlCveProducts 爬取 CVE 受影响产品字典的指定字母分页
// 例如 CrawlCveProducts("A", "") 爬取 https://cxsecurity.com/cveproducts/A/
// 字母参数支持 A-Z；传入空字符串默认 "A"
//
// 参数:
//   - letter: 字母分页，如 "A"（不区分大小写，内部转大写）
//   - outputPath: 结果保存路径，为空则不保存
//
// 返回值:
//   - *model.DictPage: 产品字典页
//   - error: 爬取或解析错误
func (c *Crawler) CrawlCveProducts(letter string, outputPath string) (*model.DictPage, error) {
	return c.crawlDict("product", letter, outputPath)
}

// CrawlCveVendors 爬取 CVE 厂商字典的指定字母分页
// 例如 CrawlCveVendors("A", "") 爬取 https://cxsecurity.com/cvevendors/A/
func (c *Crawler) CrawlCveVendors(letter string, outputPath string) (*model.DictPage, error) {
	return c.crawlDict("vendor", letter, outputPath)
}

// crawlDict 字典爬取的内部实现，产品与厂商共用
func (c *Crawler) crawlDict(dictType string, letter string, outputPath string) (*model.DictPage, error) {
	l := strings.ToUpper(strings.TrimSpace(letter))
	if l == "" {
		l = "A"
	}
	var path string
	if dictType == "vendor" {
		path = "/cvevendors/" + l + "/"
	} else {
		path = "/cveproducts/" + l + "/"
	}
	htmlContent, err := c.client.GetPage(path)
	if err != nil {
		return nil, fmt.Errorf("获取字典页面内容失败: %w", err)
	}
	result, err := c.parser.ParseDictPage(htmlContent, dictType, l)
	if err != nil {
		return nil, fmt.Errorf("解析字典页面失败: %w", err)
	}
	if outputPath != "" {
		if err := saveDictResult(result, outputPath); err != nil {
			return nil, err
		}
	}
	return result, nil
}
```

- [ ] **Step 3: 新增 saveDictResult 辅助函数 — 字典结果落盘**
文件: `pkg/crawler/crawler.go`（在 crawlDict 方法之后追加）

```go
// 文件: pkg/crawler/crawler.go
// 在 crawlDict 方法之后追加

// saveDictResult 将字典结果保存为 JSON 文件
func saveDictResult(result *model.DictPage, outputPath string) error {
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化字典结果失败: %w", err)
	}
	if err := os.WriteFile(outputPath, data, 0644); err != nil {
		return fmt.Errorf("写入字典结果文件失败: %w", err)
	}
	return nil
}
```

- [ ] **Step 4: 真实数据验证 3 个新接口 — 确认从 cxsecurity.com 拿到数据**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && cat > /tmp/verify_new_api.go <<'GOEOF'
package main

import (
	"fmt"
	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

func main() {
	c := crawler.NewCrawler()

	// bogus 列表（带页码）
	bogus, err := c.CrawlCategory(crawler.CategoryBogus, 1, "")
	if err != nil {
		fmt.Printf("❌ bogus 错误: %v\n", err)
	} else {
		fmt.Printf("✅ bogus 第1页: %d 条\n", len(bogus.Items))
	}

	// cveproducts 字典
	prods, err := c.CrawlCveProducts("A", "")
	if err != nil {
		fmt.Printf("❌ cveproducts 错误: %v\n", err)
	} else {
		fmt.Printf("✅ cveproducts/A: %d 条\n", len(prods.Entries))
	}

	// cvevendors 字典
	vends, err := c.CrawlCveVendors("A", "")
	if err != nil {
		fmt.Printf("❌ cvevendors 错误: %v\n", err)
	} else {
		fmt.Printf("✅ cvevendors/A: %d 条\n", len(vends.Entries))
	}
}
GOEOF
go run /tmp/verify_new_api.go`
Expected:
  - Exit code: 0
  - Output contains: "✅ bogus 第1页:" 且条数 > 0
  - Output contains: "✅ cveproducts/A:" 且条数 > 0（预计数百）
  - Output contains: "✅ cvevendors/A:" 且条数 > 0（预计数百）

- [ ] **Step 5: 全量测试无回归**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go build ./... && go test ./...`
Expected:
  - Exit code: 0
  - go build 无错误
  - go test 全部 ok，无 FAIL

- [ ] **Step 6: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add pkg/crawler/crawler.go && git commit -m "feat(crawler): add bogus category and cveproducts/cvevendors dict crawl methods"`

---

### Task 3: Cobra CLI 子命令 — bogus/cveproducts/cvevendors

**Depends on:** Task 2
**Files:**
- Create: `cmd/bogus.go`
- Create: `cmd/cveproducts.go`
- Create: `cmd/cvevendors.go`
- Modify: `cmd/category.go:27-45`（bogus 分类选项）

- [ ] **Step 1: 创建 bogus 子命令 — 爬取 Fake Notes 假漏洞列表**
文件: `cmd/bogus.go`（新建）

```go
// 文件: cmd/bogus.go
package cmd

import (
	"fmt"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/spf13/cobra"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

var bogusPage int

var bogusCmd = &cobra.Command{
	Use:   "bogus",
	Short: "爬取 Fake Notes 假漏洞列表",
	Long:  `爬取 cxsecurity.com/bogus/ 的假漏洞（Fake Notes）列表，按页码翻页。`,
	Run: func(cmd *cobra.Command, args []string) {
		c := crawler.NewCrawler()
		list, err := c.CrawlCategory(crawler.CategoryBogus, bogusPage, categoryOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			return
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("Bogus Fake Notes 第 %d 页（共 %d 条）", list.CurrentPage, len(list.Items)))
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
	bogusCmd.Flags().IntVarP(&bogusPage, "page", "p", 1, "页码（从 1 开始）")
	bogusCmd.Flags().StringVarP(&categoryOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(bogusCmd)
}
```

- [ ] **Step 2: 创建 cveproducts 子命令 — 爬取 CVE 产品字典**
文件: `cmd/cveproducts.go`（新建）

```go
// 文件: cmd/cveproducts.go
package cmd

import (
	"fmt"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/spf13/cobra"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

var productLetter string

var cveproductsCmd = &cobra.Command{
	Use:   "cveproducts",
	Short: "爬取 CVE 受影响产品字典",
	Long:  `爬取 cxsecurity.com/cveproducts/{字母}/ 的产品字典，按字母 A-Z 分页。`,
	Run: func(cmd *cobra.Command, args []string) {
		c := crawler.NewCrawler()
		page, err := c.CrawlCveProducts(productLetter, categoryOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			return
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("CVE Products 字母 %s（共 %d 条）", page.Letter, len(page.Entries)))
		t.AppendHeader(table.Row{"序号", "产品名称", "详情链接"})
		for i, e := range page.Entries {
			t.AppendRow(table.Row{i + 1, e.Name, e.URL})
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
	cveproductsCmd.Flags().StringVarP(&productLetter, "letter", "l", "A", "字母分页（A-Z）")
	cveproductsCmd.Flags().StringVarP(&categoryOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(cveproductsCmd)
}
```

- [ ] **Step 3: 创建 cvevendors 子命令 — 爬取 CVE 厂商字典**
文件: `cmd/cvevendors.go`（新建）

```go
// 文件: cmd/cvevendors.go
package cmd

import (
	"fmt"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/spf13/cobra"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

var vendorLetter string

var cvevendorsCmd = &cobra.Command{
	Use:   "cvevendors",
	Short: "爬取 CVE 厂商字典",
	Long:  `爬取 cxsecurity.com/cvevendors/{字母}/ 的厂商字典，按字母 A-Z 分页。`,
	Run: func(cmd *cobra.Command, args []string) {
		c := crawler.NewCrawler()
		page, err := c.CrawlCveVendors(vendorLetter, categoryOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			return
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("CVE Vendors 字母 %s（共 %d 条）", page.Letter, len(page.Entries)))
		t.AppendHeader(table.Row{"序号", "厂商名称", "详情链接"})
		for i, e := range page.Entries {
			t.AppendRow(table.Row{i + 1, e.Name, e.URL})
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
	cvevendorsCmd.Flags().StringVarP(&vendorLetter, "letter", "l", "A", "字母分页（A-Z）")
	cvevendorsCmd.Flags().StringVarP(&categoryOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(cvevendorsCmd)
}
```

- [ ] **Step 4: category 子命令补 bogus 选项 — 统一分类入口支持 bogus**
文件: `cmd/category.go:27-45`（switch categoryType 块）

```go
// 文件: cmd/category.go
// 替换 switch categoryType 块（原 27-45 行）为下方内容，新增 bogus 分支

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
		case "bogus":
			cat = crawler.CategoryBogus
		default:
			fmt.Println("错误: 不支持的分类，可选: wlb/bugs/tricks/dorks/cvelist/cwelist/exploit/bogus")
			os.Exit(1)
		}
```

同步修改 category 子命令 Long 描述与 flags 帮助（原 23 行 Long 与 72 行 page flag 说明），将 bogus 加入可选列表。

- [ ] **Step 5: 验证 3 个新子命令 — 编译并真实运行**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go build -o /tmp/cxcrawler . && /tmp/cxcrawler bogus -p 1 | head -5 && /tmp/cxcrawler cveproducts -l A | head -5 && /tmp/cxcrawler cvevendors -l A | head -5`
Expected:
  - Exit code: 0
  - 三个命令均输出表格标题行（含 "Bogus Fake Notes"、"CVE Products"、"CVE Vendors"），无报错

- [ ] **Step 6: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add cmd/bogus.go cmd/cveproducts.go cmd/cvevendors.go cmd/category.go && git commit -m "feat(cli): add bogus, cveproducts, cvevendors subcommands"`

---

### Task 4: examples 与端到端验证扩展 — 覆盖全部 13 个接口

**Depends on:** Task 3
**Files:**
- Create: `examples/14-bogus-list/main.go`
- Create: `examples/15-cve-products/main.go`
- Create: `examples/16-cve-vendors/main.go`
- Modify: `examples/13-e2e-verify/main.go`（补 bogus/cveproducts/cvevendors 3 个接口验证）

- [ ] **Step 1: 创建 bogus 列表示例**
文件: `examples/14-bogus-list/main.go`（新建）

```go
// 文件: examples/14-bogus-list/main.go
package main

import (
	"fmt"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// 爬取 cxsecurity.com/bogus/ Fake Notes 假漏洞列表
// 运行: go run examples/14-bogus-list/main.go
func main() {
	c := crawler.NewCrawler()
	list, err := c.CrawlCategory(crawler.CategoryBogus, 1, "bogus.json")
	if err != nil {
		fmt.Printf("爬取失败: %v\n", err)
		return
	}
	fmt.Printf("Bogus Fake Notes 第 1 页，共 %d 条：\n\n", len(list.Items))
	for i, item := range list.Items {
		if i >= 10 {
			fmt.Println("...(仅显示前 10 条)")
			break
		}
		date := ""
		if !item.Date.IsZero() {
			date = item.Date.Format("2006-01-02")
		}
		fmt.Printf("[%s] %s  作者:%s  日期:%s\n", item.RiskLevel, item.Title, item.Author, date)
	}
	fmt.Println("\n完整结果已保存到 bogus.json")
}
```

- [ ] **Step 2: 创建 cveproducts 字典示例**
文件: `examples/15-cve-products/main.go`（新建）

```go
// 文件: examples/15-cve-products/main.go
package main

import (
	"fmt"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// 爬取 cxsecurity.com/cveproducts/A/ CVE 受影响产品字典
// 运行: go run examples/15-cve-products/main.go
func main() {
	c := crawler.NewCrawler()
	page, err := c.CrawlCveProducts("A", "cveproducts_A.json")
	if err != nil {
		fmt.Printf("爬取失败: %v\n", err)
		return
	}
	fmt.Printf("CVE Products 字母 %s，共 %d 条：\n\n", page.Letter, len(page.Entries))
	for i, e := range page.Entries {
		if i >= 10 {
			fmt.Println("...(仅显示前 10 条)")
			break
		}
		fmt.Printf("%d. %s\n   %s\n", i+1, e.Name, e.URL)
	}
	fmt.Println("\n完整结果已保存到 cveproducts_A.json")
}
```

- [ ] **Step 3: 创建 cvevendors 字典示例**
文件: `examples/16-cve-vendors/main.go`（新建）

```go
// 文件: examples/16-cve-vendors/main.go
package main

import (
	"fmt"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// 爬取 cxsecurity.com/cvevendors/A/ CVE 厂商字典
// 运行: go run examples/16-cve-vendors/main.go
func main() {
	c := crawler.NewCrawler()
	page, err := c.CrawlCveVendors("A", "cvevendors_A.json")
	if err != nil {
		fmt.Printf("爬取失败: %v\n", err)
		return
	}
	fmt.Printf("CVE Vendors 字母 %s，共 %d 条：\n\n", page.Letter, len(page.Entries))
	for i, e := range page.Entries {
		if i >= 10 {
			fmt.Println("...(仅显示前 10 条)")
			break
		}
		fmt.Printf("%d. %s\n   %s\n", i+1, e.Name, e.URL)
	}
	fmt.Println("\n完整结果已保存到 cvevendors_A.json")
}
```

- [ ] **Step 4: 扩展端到端验证 — 新增 bogus/cveproducts/cvevendors 三个接口检查**
文件: `examples/13-e2e-verify/main.go`（在 CrawlCweDict 检查之后、汇总之前追加 3 个检查块）

```go
// 文件: examples/13-e2e-verify/main.go
// 在 "// 10. CWE 字典" 检查块之后、fmt.Printf("\n========== 汇总 ==========\n" 之前插入

	// 11. Bogus 假漏洞列表
	if bl, err := c.CrawlCategory(crawler.CategoryBogus, 1, ""); err == nil {
		check("CrawlCategory(bogus)", len(bl.Items), err)
	} else {
		check("CrawlCategory(bogus)", 0, err)
	}

	// 12. CVE 产品字典
	if cp, err := c.CrawlCveProducts("A", ""); err == nil {
		check("CrawlCveProducts(A)", len(cp.Entries), err)
	} else {
		check("CrawlCveProducts(A)", 0, err)
	}

	// 13. CVE 厂商字典
	if cv, err := c.CrawlCveVendors("A", ""); err == nil {
		check("CrawlCveVendors(A)", len(cv.Entries), err)
	} else {
		check("CrawlCveVendors(A)", 0, err)
	}
```

- [ ] **Step 5: 运行扩展后的端到端验证 — 确认全部 13 个接口真实可用**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go run examples/13-e2e-verify/main.go`
Expected:
  - Exit code: 0
  - Output contains: "通过 13 / 失败 0 / 共 13"
  - 全部 13 行为 ✅，含 bogus/cveproducts/cvevendors 三行

- [ ] **Step 6: 编译全部 examples**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go build ./examples/...`
Expected:
  - Exit code: 0
  - 无错误输出

- [ ] **Step 7: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add examples/14-bogus-list examples/15-cve-products examples/16-cve-vendors examples/13-e2e-verify/main.go && git commit -m "test: extend e2e verification to all 13 interfaces with bogus/products/vendors examples"`

---

### Task 5: Skills 渐进式披露文档层 — 第三层 AI Agent 接口

**Depends on:** Task 4
**Files:**
- Create: `skills/cxsecurity/SKILL.md`
- Create: `skills/cxsecurity/reference/cli-reference.md`
- Create: `skills/cxsecurity/reference/sdk-reference.md`
- Create: `skills/cxsecurity/scripts/cxsec-quickstart.sh`

- [ ] **Step 1: 创建 SKILL.md 入口 — 渐进式披露主文档（精简）**
文件: `skills/cxsecurity/SKILL.md`（新建）

```markdown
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

## 接口总览（13 个）

| 接口 | SDK 方法 | CLI 子命令 |
|------|---------|-----------|
| 分类漏洞列表 | CrawlCategory | category |
| 漏洞详情 | CrawlVulnerabilityDetail | exploit/show |
| CVE 详情 | CrawlCveDetail | cve |
| 关键词搜索 | SearchVulnerabilities | search |
| 作者档案 | CrawlAuthor | author |
| CWE 列表 | CrawlCweList | cwe |
| 研究员排行 | CrawlRanking | ranking |
| RSS 订阅 | CrawlRss | rss |
| CVEMAP | CrawlCveMap | cvemap |
| CWE 字典 | CrawlCweDict | cwedict |
| Bogus 假漏洞 | CrawlCategory(bogus) | bogus |
| CVE 产品字典 | CrawlCveProducts | cveproducts |
| CVE 厂商字典 | CrawlCveVendors | cvevendors |

所有接口均真实抓取 cxsecurity.com（非 mock）。详细用法进入对应 reference 文档。
```

- [ ] **Step 2: 创建 CLI 完整参考文档**
文件: `skills/cxsecurity/reference/cli-reference.md`（新建）

```markdown
# cxsecurity CLI 参考

`cxcrawler` 基于 Cobra 封装，所有子命令支持 `-o` 保存 JSON、表格化终端输出。

## 全局说明
- 编译：`go build -o cxcrawler .`
- 帮助：`cxcrawler --help` 或 `cxcrawler <子命令> --help`
- 通用 flag：`-o, --output` 结果保存为 JSON

## 子命令清单

### category — 按分类爬取漏洞列表
```bash
cxcrawler category -t <type> -p <page> -o out.json
```
`-t` 可选：wlb/bugs/tricks/dorks/cvelist/cwelist/exploit/bogus；`-p` 页码（exploit/bogus 生效）。

### exploit — 爬取 exploit 漏洞列表
```bash
cxcrawler exploit -p 1
```

### bogus — 爬取 Fake Notes 假漏洞列表
```bash
cxcrawler bogus -p 1
```

### cve — 查询 CVE 详情
```bash
cxcrawler cve -i CVE-2024-3094
```

### search — 关键词搜索漏洞
```bash
cxcrawler search -k "sql injection" -p 1
```

### author — 查询作者档案
```bash
cxcrawler author -i KingSkrupellos
```

### cwe — 按 CWE 检索漏洞列表
```bash
cxcrawler cwe -i CWE-79
```

### cwelist — CWE 分类列表
```bash
cxcrawler cwelist
```

### ranking — 研究员排行
```bash
cxcrawler ranking -p 1
```

### rss — RSS 订阅
```bash
cxcrawler rss -t all
```
`-t` 可选：all/vulnerabilities/exploit/dorks。

### cvemap — CVEMAP 列表
```bash
cxcrawler cvemap -p 1
```

### cwedict — CWE 字典
```bash
cxcrawler cwedict
```

### cveproducts — CVE 受影响产品字典
```bash
cxcrawler cveproducts -l A
```
`-l` 字母分页 A-Z。

### cvevendors — CVE 厂商字典
```bash
cxcrawler cvevendors -l A
```

### api — 启动 HTTP API 服务
```bash
cxcrawler api
```

### test_parser — 解析器测试
```bash
cxcrawler test_parser
```
```

- [ ] **Step 3: 创建 SDK 完整参考文档**
文件: `skills/cxsecurity/reference/sdk-reference.md`（新建）

```markdown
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
返回 `*model.CveMap`，含 `Items`。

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
```

- [ ] **Step 4: 创建快速验证脚本 — 一键测试全部接口**
文件: `skills/cxsecurity/scripts/cxsec-quickstart.sh`（新建）

```bash
#!/usr/bin/env bash
# cxsecurity 快速验证脚本：编译并运行端到端验证，确认全部 13 个接口真实可用
# 用法: bash skills/cxsecurity/scripts/cxsec-quickstart.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$REPO_ROOT"

echo "=== 1. 编译项目 ==="
go build -o /tmp/cxcrawler . && echo "✅ 编译成功"

echo ""
echo "=== 2. 运行端到端验证（13 个接口）==="
go run examples/13-e2e-verify/main.go

echo ""
echo "=== 3. CLI 冒烟测试 ==="
echo "-- category(exploit) --"
/tmp/cxcrawler category -t exploit -p 1 | head -3
echo "-- cveproducts(A) --"
/tmp/cxcrawler cveproducts -l A | head -3
echo "-- cvevendors(A) --"
/tmp/cxcrawler cvevendors -l A | head -3

echo ""
echo "=== 完成 ==="
```

- [ ] **Step 5: 验证 skills 文档与脚本可用**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && bash skills/cxsecurity/scripts/cxsec-quickstart.sh 2>&1 | tail -20`
Expected:
  - Exit code: 0
  - Output contains: "编译成功"
  - Output contains: "通过 13 / 失败 0 / 共 13"
  - 三个 CLI 冒烟测试各输出表格标题行

- [ ] **Step 6: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add skills/cxsecurity && git commit -m "docs: add skills progressive disclosure layer for AI agent usage"`

---

### Task 6: README 更新与全量回归验证 — 收尾三层架构

**Depends on:** Task 5
**Files:**
- Modify: `README.md`（接口覆盖表、三层架构说明、skills 指引）
- Modify: `docs/TODO.md`（标记新接口已完成）

- [ ] **Step 1: 更新 README 接口覆盖表 — 补 bogus/cveproducts/cvevendors**
文件: `README.md`（接口覆盖/功能列表区块）

在 README 的接口或功能列表表格中，补三行：

```markdown
| CrawlCategory(bogus) | /bogus/N/ | Fake Notes 假漏洞列表 | ✅ |
| CrawlCveProducts | /cveproducts/X/ | CVE 受影响产品字典 | ✅ |
| CrawlCveVendors | /cvevendors/X/ | CVE 厂商字典 | ✅ |
```

- [ ] **Step 2: 更新 README 三层架构说明 — 新增 skills 层介绍**
文件: `README.md`（架构介绍区块）

```markdown
## 三层架构

本项目提供三种使用方式，覆盖不同场景：

1. **Go SDK API**（`pkg/crawler`）：程序化集成，13 个接口均真实抓取 cxsecurity.com。
2. **命令行客户端**（`cmd/`，基于 Cobra）：`cxcrawler` 二进制，开箱即用，表格输出 + JSON 落盘。
3. **AI Agent Skills**（`skills/cxsecurity/`）：渐进式披露的 Markdown 文档，供 AI Agent 调用。
   - 入口：`skills/cxsecurity/SKILL.md`
   - CLI 参考：`skills/cxsecurity/reference/cli-reference.md`
   - SDK 参考：`skills/cxsecurity/reference/sdk-reference.md`
   - 快速验证：`skills/cxsecurity/scripts/cxsec-quickstart.sh`
```

- [ ] **Step 3: 更新 docs/TODO.md — 标记 bogus/products/vendors 已完成**
文件: `docs/TODO.md`

将 bogus/cveproducts/cvevendors 相关待办项标记为已完成（如存在），或追加一行说明三层架构已完成。

- [ ] **Step 4: 全量编译与测试 — 最终回归验证**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go build ./... && go test ./...`
Expected:
  - Exit code: 0
  - go build 无错误
  - go test 全部 ok，无 FAIL

- [ ] **Step 5: 最终端到端验证 — 确认全部 13 接口真实可用**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go run examples/13-e2e-verify/main.go`
Expected:
  - Exit code: 0
  - Output contains: "通过 13 / 失败 0 / 共 13"

- [ ] **Step 6: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add README.md docs/TODO.md && git commit -m "docs: update README with full 13-interface coverage and three-layer architecture"`

---

## 修复后接口覆盖状态

补齐后全部 13 个接口均能从 cxsecurity.com 拿到真实数据：

| 接口 | 端点 | 修复前 | 修复后 |
|------|------|--------|--------|
| CrawlCategory(7分类+bogus) | /wlb//bugs//tricks//exploit//dorks//cvelist//cwelist//bogus/ | 7/8 | ✅ 8 全部 |
| CrawlVulnerabilityDetail | /issue/WLB-xxx | ✅ | ✅ |
| CrawlCveDetail | /cveshow/CVE-xxx/ | ✅ | ✅ |
| SearchVulnerabilities | /search/wlb/... | ✅ | ✅ |
| CrawlAuthor | /author/xxx/ | ✅ | ✅ |
| CrawlCweList | /cwe/CWE-xxx | ✅ | ✅ |
| CrawlRanking | /best/N/ | ✅ | ✅ |
| CrawlRss | /wlb/rss/* | ✅ | ✅ |
| CrawlCveMap | /cvemap/N/ | ✅ | ✅ |
| CrawlCweDict | /allcwe/ | ✅ | ✅ |
| CrawlCveProducts | /cveproducts/X/ | ❌ | ✅ 新增 |
| CrawlCveVendors | /cvevendors/X/ | ❌ | ✅ 新增 |

三层架构完整性：

| 层 | 位置 | 状态 |
|----|------|------|
| Go SDK API | pkg/crawler | ✅ 13 接口 |
| 命令行客户端 | cmd/ (Cobra) | ✅ 15 子命令 |
| AI Agent Skills | skills/cxsecurity/ | ✅ 新增 |
