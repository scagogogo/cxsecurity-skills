# CVEMAP 与 CWE 字典接口补齐 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:subagent-driven-development`
> Steps use checkbox (`- [ ]`) syntax.

**Goal:** 补齐 cxsecurity.com 目标网站第二轮核查发现的 2 类剩余索引接口：CVEMAP 全站 CVE 列表（`/cvemap/N/`，25条/页，共3000项）与 CWE 字典（`/allcwe`，60 个 CWE 条目含编号+标题），使 SDK 覆盖目标网站全部有静态数据的接口。

**Architecture:** `/cvemap/N/` 页面用 `<table>` 内 `<A href=".../cveshow/CVE-xxx/">CVE-xxx</A>` 列出当页 25 个 CVE，分页参数在 Angular `$scope.totalItems/perPage/currentPage` 脚本中。新增 `CveMapParser` 提取 CVE 列表 + 分页；`/allcwe` 页面用 `<TR><TD>CWE-编号</TD><TD>标题描述</TD>` 结构，新增 `CweDictParser` 提取 CWE 编号+标题。两个解析器作为 `Parser` 方法挂到 `HTMLParser` 接口，由 `Crawler.CrawlCveMap` / `Crawler.CrawlCweDict` 暴露，复用现有 `Client` 与保存工具函数。设计理由：cvemap/allcwe 是独立数据结构（非 Vulnerability 列表），不复用 `ParseListPage`，避免污染现有列表解析分支。

**Tech Stack:** Go 1.24.2, goquery v1.x, gorilla/mux v1.x, spf13/cobra v1.x, encoding/json 标准库

**Risks:**
- Task 1 扩展共享 `HTMLParser` 接口新增 2 方法，现有 `mockParser`（crawler_test.go）未实现会编译失败 → 缓解：同步为 mockParser 补 2 个桩方法
- CVEMAP 分页脚本 `$scope.totalItems` 在首页用 `$scope.` 前缀（非 `$parent.`），正则需兼容两种 → 缓解：复用 list_parser 的 `\$scope\.totalItems` 正则，已验证能匹配
- `/cvemap/N/` 第 N 页 URL 格式为 `/cvemap/N/`（带尾斜杠），分页由调用方循环 → 缓解：`CrawlCveMap(page)` 直接拼 `/cvemap/{page}/`

---

### Task 1: CVEMAP 与 CWE 字典解析器及 Crawler 方法

**Depends on:** None
**Files:**
- Create: `pkg/model/cvemap.go`
- Create: `pkg/crawler/cvemap_parser.go`
- Create: `pkg/crawler/cvemap_parser_test.go`
- Modify: `pkg/crawler/parser.go:43`（在第 43 行 `ParseRssFeed` 方法声明之后、第 44 行接口闭合 `}` 之前新增 2 方法声明）
- Modify: `pkg/crawler/crawler.go`（在第 247 行 `CrawlRss` 方法之后插入 `CrawlCveMap`/`CrawlCweDict`；在第 266 行 `saveRssResult` 方法之后追加 `saveCveMapResult`/`saveCweDictResult`）
- Modify: `pkg/crawler/crawler_test.go:56`（在第 56 行 `mockParser.ParseRssFeed` 桩方法之后追加 2 个桩方法）

- [ ] **Step 1: 创建 CVEMAP 与 CWE 字典数据模型 — 定义 CveMapEntry/CveMapList/CweDictEntry/CweDict**

```go
package model

// CveMapEntry 表示 CVEMAP 列表中的一个 CVE 条目
type CveMapEntry struct {
	CveID string `json:"cve_id,omitempty"` // CVE 编号，如 CVE-2024-50066
	URL   string `json:"url,omitempty"`   // CVE 详情页URL
}

// CveMapList 表示 CVEMAP 一个分页的解析结果
type CveMapList struct {
	Items       []CveMapEntry `json:"items"`        // 当页 CVE 条目
	CurrentPage int          `json:"current_page"` // 当前页码
	TotalPages  int          `json:"total_pages"`  // 总页数
	TotalItems  int          `json:"total_items"`  // 总条目数
	PerPage     int          `json:"per_page"`     // 每页条目数
}

// CweDictEntry 表示 CWE 字典中的一个条目
type CweDictEntry struct {
	CweID string `json:"cwe_id,omitempty"` // CWE 编号，如 CWE-79
	Title string `json:"title,omitempty"`  // CWE 标题描述
	URL   string `json:"url,omitempty"`    // CWE 详情页URL
}

// CweDict 表示 CWE 字典的解析结果
type CweDict struct {
	Entries []CweDictEntry `json:"entries"` // CWE 条目列表
}
```

- [ ] **Step 2: 创建 cvemap_parser.go — 实现 ParseCveMapPage 与 ParseCweDictPage**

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

// ParseCveMapPage 解析 CVEMAP 列表页面（/cvemap/N/）
// 页面结构：<A href="https://cxsecurity.com/cveshow/CVE-xxx/" title="CVE-xxx">CVE-xxx</A>
// 分页：Angular $scope.totalItems / perPage / currentPage 脚本
//
// 参数:
//   - htmlContent: CVEMAP 页面 HTML
//
// 返回值:
//   - *model.CveMapList: 当页 CVE 列表与分页信息
//   - error: 解析错误
func (p *Parser) ParseCveMapPage(htmlContent string) (*model.CveMapList, error) {
	if strings.TrimSpace(htmlContent) == "" {
		return nil, fmt.Errorf("HTML content is empty")
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(htmlContent))
	if err != nil {
		return nil, fmt.Errorf("failed to parse HTML: %w", err)
	}
	result := &model.CveMapList{
		Items: []model.CveMapEntry{},
	}
	// 提取所有 cveshow CVE 链接
	cveRe := regexp.MustCompile(`CVE-\d{4}-\d+`)
	seen := make(map[string]bool)
	doc.Find("a[href*='/cveshow/CVE-']").Each(func(i int, s *goquery.Selection) {
		href, _ := s.Attr("href")
		matches := cveRe.FindString(href)
		if matches == "" || seen[matches] {
			return
		}
		seen[matches] = true
		url := href
		if !strings.HasPrefix(url, "http") {
			url = "https://cxsecurity.com" + url
		}
		result.Items = append(result.Items, model.CveMapEntry{
			CveID: matches,
			URL:   url,
		})
	})

	// 提取分页信息（Angular 脚本）
	var totalItems, currentPage, perPage int
	doc.Find("script").Each(func(i int, s *goquery.Selection) {
		scriptContent := s.Text()
		if !strings.Contains(scriptContent, "totalItems") {
			return
		}
		reTotal := regexp.MustCompile(`\$scope\.totalItems\s*=\s*(\d+)`)
		reCurrent := regexp.MustCompile(`\$scope\.currentPage\s*=\s*(\d+)`)
		rePerPage := regexp.MustCompile(`\$scope\.perPage\s*=\s*(\d+)`)
		if m := reTotal.FindStringSubmatch(scriptContent); len(m) > 1 {
			totalItems, _ = strconv.Atoi(m[1])
		}
		if m := reCurrent.FindStringSubmatch(scriptContent); len(m) > 1 {
			currentPage, _ = strconv.Atoi(m[1])
		}
		if m := rePerPage.FindStringSubmatch(scriptContent); len(m) > 1 {
			perPage, _ = strconv.Atoi(m[1])
		}
	})
	result.TotalItems = totalItems
	result.PerPage = perPage
	if currentPage < 1 {
		currentPage = 1
	}
	result.CurrentPage = currentPage
	// 计算总页数
	totalPages := 1
	if perPage > 0 && totalItems > 0 {
		totalPages = (totalItems + perPage - 1) / perPage
	}
	result.TotalPages = totalPages
	return result, nil
}

// ParseCweDictPage 解析 CWE 字典页面（/allcwe）
// 页面结构：<TR><TD><A href=".../cwe/CWE-89" title="...">CWE-89</A></TD><TD><A href="..." title="...">标题描述</A></TD></TR>
//
// 参数:
//   - htmlContent: CWE 字典页面 HTML
//
// 返回值:
//   - *model.CweDict: CWE 条目列表
//   - error: 解析错误
func (p *Parser) ParseCweDictPage(htmlContent string) (*model.CweDict, error) {
	if strings.TrimSpace(htmlContent) == "" {
		return nil, fmt.Errorf("HTML content is empty")
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(htmlContent))
	if err != nil {
		return nil, fmt.Errorf("failed to parse HTML: %w", err)
	}
	result := &model.CweDict{Entries: []model.CweDictEntry{}}
	cweRe := regexp.MustCompile(`CWE-\d+`)
	seen := make(map[string]bool)
	doc.Find("a[href*='/cwe/CWE-']").Each(func(i int, s *goquery.Selection) {
		href, _ := s.Attr("href")
		title, _ := s.Attr("title")
		matches := cweRe.FindString(href)
		if matches == "" || seen[matches] {
			return
		}
		// 同一 CWE 出现多次（编号列+标题列），只取第一次，优先取有 title 的
		seen[matches] = true
		url := href
		if !strings.HasPrefix(url, "http") {
			url = "https://cxsecurity.com" + url
		}
		// title 可能是 HTML 实体编码，goquery.Text() 会解码，这里用直接文本
		if title == "" {
			title = strings.TrimSpace(s.Text())
		}
		result.Entries = append(result.Entries, model.CweDictEntry{
			CweID: matches,
			Title: title,
			URL:   url,
		})
	})
	return result, nil
}
```

- [ ] **Step 3: 扩展 HTMLParser 接口新增两个解析方法**

文件: `pkg/crawler/parser.go:43`（在第 43 行 `ParseRssFeed` 方法声明之后、第 44 行接口闭合 `}` 之前插入以下两个声明）

```go
	// ParseCveMapPage 解析 CVEMAP 全站 CVE 列表页面（/cvemap/N/）
	// 参数 htmlContent 是页面 HTML 内容。
	// 返回当页 CVE 列表与分页信息，解析失败则返回错误。
	ParseCveMapPage(htmlContent string) (*model.CveMapList, error)

	// ParseCweDictPage 解析 CWE 字典页面（/allcwe）
	// 参数 htmlContent 是页面 HTML 内容。
	// 返回 CWE 条目列表，解析失败则返回错误。
	ParseCweDictPage(htmlContent string) (*model.CweDict, error)
```

注：`Parser` 的方法实现已在 Step 2 的 cvemap_parser.go 中定义（`func (p *Parser) ParseCveMapPage` / `func (p *Parser) ParseCweDictPage`），无需再在 parser.go 中重复。

- [ ] **Step 4: 为 mockParser 补充桩方法 — 满足扩展后的接口**

文件: `pkg/crawler/crawler_test.go:56`（在第 56 行 `mockParser.ParseRssFeed` 桩方法闭合 `}` 之后追加。注意：现有 `ParseRankingPage`/`ParseRssFeed` 桩是硬编码返回空对象、不读结构体字段，新桩保持同一风格）

注：现有 `mockParser` 结构体（第 30-34 行）只有 3 个 `Func` 字段（parseListPageFunc/parseCveDetailPageFunc/parseVulnerabilityDetailPageFunc），`ParseRankingPage`/`ParseRssFeed` 是不依赖字段的桩方法，故新桩也无需在结构体加字段。

```go
// ParseCveMapPage 桩实现，满足扩展后的 HTMLParser 接口
func (m *mockParser) ParseCveMapPage(htmlContent string) (*model.CveMapList, error) {
	return &model.CveMapList{}, nil
}

// ParseCweDictPage 桩实现，满足扩展后的 HTMLParser 接口
func (m *mockParser) ParseCweDictPage(htmlContent string) (*model.CweDict, error) {
	return &model.CweDict{}, nil
}
```

- [ ] **Step 5: 在 Crawler 新增 CrawlCveMap 与 CrawlCweDict 方法 — 爬取 /cvemap/N/ 与 /allcwe**

文件: `pkg/crawler/crawler.go`（在第 247 行 `CrawlRss` 方法闭合 `}` 之后插入。`fmt` 已在该文件第 5 行 import，无需新增 import）

```go
// CrawlCveMap 爬取 CVEMAP 全站 CVE 列表
// 例如 CrawlCveMap(1, "") 爬取 https://cxsecurity.com/cvemap/1/（每页25条，共3000项）
//
// 参数:
//   - page: 页码（从 1 开始），每页 25 个 CVE
//   - outputPath: 结果保存路径，为空则不保存
//
// 返回值:
//   - *model.CveMapList: 当页 CVE 列表与分页信息
//   - error: 爬取或解析错误
func (c *Crawler) CrawlCveMap(page int, outputPath string) (*model.CveMapList, error) {
	if page < 1 {
		page = 1
	}
	path := fmt.Sprintf("/cvemap/%d/", page)
	htmlContent, err := c.client.GetPage(path)
	if err != nil {
		return nil, fmt.Errorf("获取 CVEMAP 页面内容失败: %w", err)
	}
	result, err := c.parser.ParseCveMapPage(htmlContent)
	if err != nil {
		return nil, fmt.Errorf("解析 CVEMAP 页面内容失败: %w", err)
	}
	// 若页面未返回 currentPage，用输入页码补全
	if result.CurrentPage < 1 {
		result.CurrentPage = page
	}
	if outputPath != "" {
		if err := c.saveCveMapResult(result, outputPath); err != nil {
			return nil, fmt.Errorf("保存 CVEMAP 结果失败: %w", err)
		}
	}
	return result, nil
}

// CrawlCweDict 爬取 CWE 字典
// 例如 CrawlCweDict("") 爬取 https://cxsecurity.com/allcwe/（约60个CWE条目）
//
// 参数:
//   - outputPath: 结果保存路径，为空则不保存
//
// 返回值:
//   - *model.CweDict: CWE 条目列表
//   - error: 爬取或解析错误
func (c *Crawler) CrawlCweDict(outputPath string) (*model.CweDict, error) {
	path := "/allcwe/"
	htmlContent, err := c.client.GetPage(path)
	if err != nil {
		return nil, fmt.Errorf("获取 CWE 字典页面内容失败: %w", err)
	}
	result, err := c.parser.ParseCweDictPage(htmlContent)
	if err != nil {
		return nil, fmt.Errorf("解析 CWE 字典页面内容失败: %w", err)
	}
	if outputPath != "" {
		if err := c.saveCweDictResult(result, outputPath); err != nil {
			return nil, fmt.Errorf("保存 CWE 字典结果失败: %w", err)
		}
	}
	return result, nil
}
```

- [ ] **Step 6: 在 crawler.go 新增 saveCveMapResult 与 saveCweDictResult 保存方法**

文件: `pkg/crawler/crawler.go`（在第 266 行 `saveRssResult` 方法闭合 `}` 之后追加。`os`/`path/filepath`/`encoding/json` 已在该文件第 4-8 行 import，无需新增 import）

```go
// saveCveMapResult 将 CVEMAP 结果保存到 JSON 文件
func (c *Crawler) saveCveMapResult(result *model.CveMapList, outputPath string) error {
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

// saveCweDictResult 将 CWE 字典结果保存到 JSON 文件
func (c *Crawler) saveCweDictResult(result *model.CweDict, outputPath string) error {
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

- [ ] **Step 7: 创建 cvemap_parser_test.go — 覆盖 CVEMAP 解析、分页、CWE 字典解析、空内容**

```go
package crawler

import "testing"

// cvemapHTMLFixture 模拟 /cvemap/1/ 页面结构
var cvemapHTMLFixture = `<html><body>
<table><tr><td>
<A href="https://cxsecurity.com/cveshow/CVE-2024-50066/" title="CVE-2024-50066">CVE-2024-50066</A>
<A href="https://cxsecurity.com/cveshow/CVE-2024-10045/" title="CVE-2024-10045">CVE-2024-10045</A>
<A href="https://cxsecurity.com/cveshow/CVE-2022-23861/" title="CVE-2022-23861">CVE-2022-23861</A>
</td></tr></table>
<script>
app.controller('PagIt', function($scope) {
  $scope.totalItems = 3000;
  $scope.currentPage = 1;
  $scope.perPage = 25;
});
</script>
</body></html>`

func TestParseCveMapPage(t *testing.T) {
	p := NewParser()
	list, err := p.ParseCveMapPage(cvemapHTMLFixture)
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if len(list.Items) != 3 {
		t.Fatalf("期望 3 个 CVE，实际 %d", len(list.Items))
	}
	if list.Items[0].CveID != "CVE-2024-50066" {
		t.Errorf("期望 CVE-2024-50066，实际 %s", list.Items[0].CveID)
	}
	if list.Items[0].URL != "https://cxsecurity.com/cveshow/CVE-2024-50066/" {
		t.Errorf("URL 不匹配: %s", list.Items[0].URL)
	}
	if list.TotalItems != 3000 {
		t.Errorf("期望 totalItems 3000，实际 %d", list.TotalItems)
	}
	if list.PerPage != 25 {
		t.Errorf("期望 perPage 25，实际 %d", list.PerPage)
	}
	if list.TotalPages != 120 {
		t.Errorf("期望总页数 120，实际 %d", list.TotalPages)
	}
	if list.CurrentPage != 1 {
		t.Errorf("期望 currentPage 1，实际 %d", list.CurrentPage)
	}
}

func TestParseCveMapPage_Empty(t *testing.T) {
	p := NewParser()
	_, err := p.ParseCveMapPage("")
	if err == nil {
		t.Error("空内容期望返回错误")
	}
}

func TestParseCveMapPage_NoPaging(t *testing.T) {
	p := NewParser()
	// 无分页脚本，应返回默认 totalPages=1
	list, err := p.ParseCveMapPage(`<html><A href="https://cxsecurity.com/cveshow/CVE-2024-1/">CVE-2024-1</A></html>`)
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if len(list.Items) != 1 {
		t.Fatalf("期望 1 个 CVE，实际 %d", len(list.Items))
	}
	if list.TotalPages != 1 {
		t.Errorf("无分页脚本时期望 totalPages=1，实际 %d", list.TotalPages)
	}
}

// cweDictHTMLFixture 模拟 /allcwe/ 页面结构
var cweDictHTMLFixture = `<html><body>
<table>
<TR>
<TD width="140"><CENTER><h5><A href="https://cxsecurity.com/cwe/CWE-89" title="Improper Neutralization of Special Elements (SQL Injection)">CWE-89</A></h5></CENTER></TD>
<TD width="485"><h6><A href="https://cxsecurity.com/cwe/CWE-89" title="Improper Neutralization of Special Elements (SQL Injection)">Improper Neutralization of Special Elements (SQL Injection)</A></h6></TD>
</TR>
<TR>
<TD><A href="https://cxsecurity.com/cwe/CWE-79" title="Cross-site Scripting">CWE-79</A></TD>
<TD><A href="https://cxsecurity.com/cwe/CWE-79" title="Cross-site Scripting">Cross-site Scripting</A></TD>
</TR>
</table>
</body></html>`

func TestParseCweDictPage(t *testing.T) {
	p := NewParser()
	dict, err := p.ParseCweDictPage(cweDictHTMLFixture)
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if len(dict.Entries) != 2 {
		t.Fatalf("期望 2 个 CWE，实际 %d", len(dict.Entries))
	}
	first := dict.Entries[0]
	if first.CweID != "CWE-89" {
		t.Errorf("期望 CWE-89，实际 %s", first.CweID)
	}
	if first.Title != "Improper Neutralization of Special Elements (SQL Injection)" {
		t.Errorf("标题不匹配: %s", first.Title)
	}
}

func TestParseCweDictPage_Empty(t *testing.T) {
	p := NewParser()
	_, err := p.ParseCweDictPage("")
	if err == nil {
		t.Error("空内容期望返回错误")
	}
}

func TestCrawlCveMap_PageMapping(t *testing.T) {
	mock := &MockCategoryClient{HTML: cvemapHTMLFixture}
	c := &Crawler{client: mock, parser: NewParser()}
	_, err := c.CrawlCveMap(5, "")
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if mock.LastPath != "/cvemap/5/" {
		t.Errorf("期望路径 /cvemap/5/，实际 %s", mock.LastPath)
	}
}

func TestCrawlCweDict_PathMapping(t *testing.T) {
	mock := &MockCategoryClient{HTML: cweDictHTMLFixture}
	c := &Crawler{client: mock, parser: NewParser()}
	_, err := c.CrawlCweDict("")
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if mock.LastPath != "/allcwe/" {
		t.Errorf("期望路径 /allcwe/，实际 %s", mock.LastPath)
	}
}
```

- [ ] **Step 8: 验证 CVEMAP 与 CWE 字典解析**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go test ./pkg/crawler/ -run "TestParseCveMapPage|TestParseCweDictPage|TestCrawlCveMap|TestCrawlCweDict" -v`
Expected:
  - Exit code: 0
  - Output contains: "PASS" 或 "ok"
  - 7 个测试通过

- [ ] **Step 9: 验证全量编译与测试无回归**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go build ./... && go test ./...`
Expected:
  - Exit code: 0
  - go build 无错误输出
  - go test 全部 ok，无 FAIL

- [ ] **Step 10: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add pkg/model/cvemap.go pkg/crawler/cvemap_parser.go pkg/crawler/cvemap_parser_test.go pkg/crawler/parser.go pkg/crawler/crawler.go pkg/crawler/crawler_test.go && git commit -m "feat(crawler): add CVEMAP (/cvemap/N/) and CWE dictionary (/allcwe/) parsers"`

---

### Task 2: CLI 子命令与 HTTP API 端点

**Depends on:** Task 1
**Files:**
- Create: `cmd/cvemap.go`
- Create: `cmd/cwedict.go`
- Modify: `cmd/api.go`（新增 `/api/cvemap` `/api/cwe-dict` 路由 + 2 handler + 根路由端点列表）

- [ ] **Step 1: 创建 cvemap 子命令 — 爬取 CVEMAP 全站 CVE 列表**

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
	cvemapPage   int
	cvemapOutput string
)

var cvemapCmd = &cobra.Command{
	Use:   "cvemap",
	Short: "爬取 CVEMAP 全站 CVE 列表",
	Long:  `爬取 cxsecurity.com/cvemap/N/ 的全站 CVE 列表，每页25条，共约3000项，可作为遍历全站CVE的入口`,
	Run: func(cmd *cobra.Command, args []string) {
		c := crawler.NewCrawler()
		list, err := c.CrawlCveMap(cvemapPage, cvemapOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			os.Exit(1)
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("CVEMAP 第 %d 页（共 %d 条，总 %d 页/%d 项）", list.CurrentPage, len(list.Items), list.TotalPages, list.TotalItems))
		t.AppendHeader(table.Row{"序号", "CVE 编号", "详情URL"})
		for i, item := range list.Items {
			t.AppendRow(table.Row{i + 1, item.CveID, item.URL})
		}
		t.SetStyle(table.StyleLight)
		t.Style().Color.Header = text.Colors{text.FgCyan}
		fmt.Println(t.Render())
		if cvemapOutput != "" {
			fmt.Printf("\n结果已保存到: %s\n", cvemapOutput)
		}
	},
}

func init() {
	cvemapCmd.Flags().IntVarP(&cvemapPage, "page", "p", 1, "页码（每页25条）")
	cvemapCmd.Flags().StringVarP(&cvemapOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(cvemapCmd)
}
```

- [ ] **Step 2: 创建 cwedict 子命令 — 爬取 CWE 字典**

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

var cweDictOutput string

var cweDictCmd = &cobra.Command{
	Use:   "cwe-dict",
	Short: "爬取 CWE 字典",
	Long:  `爬取 cxsecurity.com/allcwe/ 的 CWE 字典，约60个CWE条目含编号与标题描述`,
	Run: func(cmd *cobra.Command, args []string) {
		c := crawler.NewCrawler()
		dict, err := c.CrawlCweDict(cweDictOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			os.Exit(1)
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("CWE 字典（共 %d 条）", len(dict.Entries)))
		t.AppendHeader(table.Row{"CWE 编号", "标题描述"})
		for _, e := range dict.Entries {
			t.AppendRow(table.Row{e.CweID, e.Title})
		}
		t.SetStyle(table.StyleLight)
		t.Style().Color.Header = text.Colors{text.FgCyan}
		fmt.Println(t.Render())
		if cweDictOutput != "" {
			fmt.Printf("\n结果已保存到: %s\n", cweDictOutput)
		}
	},
}

func init() {
	cweDictCmd.Flags().StringVarP(&cweDictOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(cweDictCmd)
}
```

- [ ] **Step 3: 在 api.go 注册 2 个新 HTTP 路由端点并更新根路由端点列表**

文件: `cmd/api.go`（在第 701 行 `/api/rss` 路由注册之后新增 2 条路由；在第 720 行根端点列表的 RSS 行之后追加 2 行说明）

在现有 `r.HandleFunc("/api/rss", ...)`（第 701 行）之后追加：

```go
		r.HandleFunc("/api/cvemap", corsMiddleware(authMiddleware(handleCveMap(c)))).Methods("GET", "OPTIONS")
		r.HandleFunc("/api/cwe-dict", corsMiddleware(authMiddleware(handleCweDict(c)))).Methods("GET", "OPTIONS")
```

在根路由端点列表（`fmt.Fprintf(w, "GET /api/rss?type=all - 获取RSS订阅源\n")` 之后）追加：

```go
		fmt.Fprintf(w, "GET /api/cvemap?page=1 - 获取CVEMAP全站CVE列表\n")
		fmt.Fprintf(w, "GET /api/cwe-dict - 获取CWE字典\n")
```

- [ ] **Step 4: 在 api.go 末尾新增 handleCveMap 与 handleCweDict handler — 用现有内联风格**

文件: `cmd/api.go`（在文件末尾，即第 836 行 `handleRss` 函数闭合 `}` 之后追加。`strconv`/`net/http`/`encoding/json` 已在该文件第 6/9/10 行 import，无需新增 import）

```go
// handleCveMap 处理 GET /api/cvemap?page=1
// 获取 CVEMAP 全站 CVE 列表
func handleCveMap(c *crawler.Crawler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		list, err := c.CrawlCveMap(page, "")
		if err != nil {
			json.NewEncoder(w).Encode(APIResponse{
				Success: false,
				Error:   err.Error(),
			})
			return
		}
		json.NewEncoder(w).Encode(APIResponse{
			Success: true,
			Data:    list,
		})
	}
}

// handleCweDict 处理 GET /api/cwe-dict
// 获取 CWE 字典
func handleCweDict(c *crawler.Crawler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		dict, err := c.CrawlCweDict("")
		if err != nil {
			json.NewEncoder(w).Encode(APIResponse{
				Success: false,
				Error:   err.Error(),
			})
			return
		}
		json.NewEncoder(w).Encode(APIResponse{
			Success: true,
			Data:    dict,
		})
	}
}
```

- [ ] **Step 5: 验证编译、命令注册与全量测试**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go build -o /tmp/cxcrawler . && go vet ./cmd/ && /tmp/cxcrawler --help | grep -iE "cvemap|cwe-dict" && go test ./...`
Expected:
  - Exit code: 0
  - go build / vet 无错误
  - `--help` 输出包含 "cvemap" 和 "cwe-dict"
  - go test 全部 ok，无 FAIL

- [ ] **Step 6: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add cmd/cvemap.go cmd/cwedict.go cmd/api.go && git commit -m "feat(cli): add cvemap and cwe-dict subcommands and HTTP API endpoints"`

---

### Task 3: 示例代码与文档

**Depends on:** Task 2
**Files:**
- Create: `examples/11-cvemap/main.go`
- Create: `examples/12-cwe-dictionary/main.go`
- Modify: `README.md`（命令行、Go API、HTTP API 三部分补文档）

- [ ] **Step 1: 创建 CVEMAP 示例 — 演示 CrawlCveMap 用法**

```go
package main

import (
	"fmt"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// CVEMAP 全站 CVE 列表示例
// 演示如何获取 cxsecurity.com/cvemap/N/ 的全站 CVE 列表，可作为遍历全站CVE的入口
//
// 输出样例：
// [CVEMAP 第1页] 共 25 个 CVE，总 3000 项 / 120 页
//   #1 CVE-2024-50066
//   #2 CVE-2024-10045
//   ...
func main() {
	c := crawler.NewCrawler()
	// 爬取 CVEMAP 第 1 页
	list, err := c.CrawlCveMap(1, "")
	if err != nil {
		fmt.Printf("爬取失败: %v\n", err)
		return
	}
	fmt.Printf("[CVEMAP 第%d页] 共 %d 个 CVE，总 %d 项 / %d 页\n",
		list.CurrentPage, len(list.Items), list.TotalItems, list.TotalPages)
	for i, item := range list.Items {
		if i >= 5 {
			break
		}
		fmt.Printf("  #%d %s\n", i+1, item.CveID)
	}
}
```

- [ ] **Step 2: 创建 CWE 字典示例 — 演示 CrawlCweDict 用法**

```go
package main

import (
	"fmt"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// CWE 字典示例
// 演示如何获取 cxsecurity.com/allcwe/ 的 CWE 字典，含编号与标题描述
//
// 输出样例：
// [CWE 字典] 共 60 条
//   CWE-89 — Improper Neutralization of Special Elements (SQL Injection)
//   CWE-79 — Cross-site Scripting
//   ...
func main() {
	c := crawler.NewCrawler()
	dict, err := c.CrawlCweDict("")
	if err != nil {
		fmt.Printf("爬取失败: %v\n", err)
		return
	}
	fmt.Printf("[CWE 字典] 共 %d 条\n", len(dict.Entries))
	for i, e := range dict.Entries {
		if i >= 5 {
			break
		}
		fmt.Printf("  %s — %s\n", e.CweID, e.Title)
	}
}
```

- [ ] **Step 3: 在 README.md 命令行章节追加 cvemap 与 cwe-dict 命令文档**

文件: `README.md`（在 RSS订阅命令章节之后、`## Golang API` 之前插入）

```markdown
### CVEMAP命令

爬取 CVEMAP 全站 CVE 列表，每页25条，共约3000项，可作为遍历全站CVE的入口。

```bash
# 爬取 CVEMAP 第 1 页
./cxcrawler cvemap --page 1

# 爬取第 2 页并保存
./cxcrawler cvemap --page 2 --output cvemap2.json
```

参数说明：
- `-p, --page`: 页码（每页25条），默认 1
- `-o, --output`: 结果保存路径（JSON格式）

### CWE字典命令

爬取 CWE 字典，约60个CWE条目含编号与标题描述。

```bash
# 爬取 CWE 字典
./cxcrawler cwe-dict

# 保存结果
./cxcrawler cwe-dict --output cwe_dict.json
```

参数说明：
- `-o, --output`: 结果保存路径（JSON格式）
```

- [ ] **Step 4: 在 README.md Golang API 章节追加 CVEMAP 与 CWE 字典 API 文档**

文件: `README.md`（在 RSS订阅API 章节 `可选 RSS 分类常量` 段落之后插入）

```markdown
### CVEMAP API

爬取 CVEMAP 全站 CVE 列表，可作为遍历全站 CVE 的入口。

```go
c := crawler.NewCrawler()
// 爬取 CVEMAP 第 1 页（每页25条，共3000项）
list, err := c.CrawlCveMap(1, "cvemap.json")
fmt.Printf("总 %d 项 / %d 页，当页 %d 个\n", list.TotalItems, list.TotalPages, len(list.Items))
for _, item := range list.Items {
    fmt.Println(item.CveID) // 如 CVE-2024-50066
}
```

### CWE 字典 API

爬取 CWE 字典，含编号与标题描述。

```go
c := crawler.NewCrawler()
dict, err := c.CrawlCweDict("cwe_dict.json")
for _, e := range dict.Entries {
    fmt.Printf("%s — %s\n", e.CweID, e.Title) // 如 CWE-79 — Cross-site Scripting
}
```
```

- [ ] **Step 5: 在 README.md HTTP API 接口列表追加 2 个端点文档**

文件: `README.md`（在 RSS订阅接口章节 `## 示例代码` 之前插入）

```markdown
#### 9. CVEMAP接口

```http
GET /api/cvemap?page=1
```

请求参数：
- `page`: 页码（每页25条），默认 1

响应示例：
```json
{
  "success": true,
  "data": {
    "items": [
      {"cve_id": "CVE-2024-50066", "url": "https://cxsecurity.com/cveshow/CVE-2024-50066/"}
    ],
    "current_page": 1,
    "total_pages": 120,
    "total_items": 3000,
    "per_page": 25
  }
}
```

#### 10. CWE字典接口

```http
GET /api/cwe-dict
```

无请求参数。

响应示例：
```json
{
  "success": true,
  "data": {
    "entries": [
      {"cwe_id": "CWE-89", "title": "Improper Neutralization of Special Elements (SQL Injection)"}
    ]
  }
}
```
```

- [ ] **Step 6: 在 README.md 示例代码列表追加 2 个示例链接**

文件: `README.md`（在 `[研究员排行示例](examples/10-ranking)` 之后追加）

```markdown
- [CVEMAP示例](examples/11-cvemap)
- [CWE字典示例](examples/12-cwe-dictionary)
```

- [ ] **Step 7: 验证示例编译**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go build ./examples/...`
Expected:
  - Exit code: 0
  - 2 个示例均编译通过，无错误输出

- [ ] **Step 8: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add examples/11-cvemap examples/12-cwe-dictionary README.md && git commit -m "docs: add examples and README for cvemap and cwe-dictionary APIs"`

---

## 第二轮接口核查总结

本轮在上一轮基础上，对目标网站 cxsecurity.com 做了**全量功能路径核查**，结果如下：

### 已封装（上一轮 + 本轮补齐后）

| 目标网站路径 | 功能 | 对应 SDK 方法 |
|-------------|------|--------------|
| `/issue/WLB-xxx` | 漏洞详情 | `CrawlVulnerabilityDetail` / `CrawlExploit` |
| `/exploit/N` | Exploits 列表 | `CrawlCategory(Exploit)` |
| `/search/wlb/...` | 关键词搜索 | `SearchVulnerabilities` / `SearchVulnerabilitiesAdvanced` |
| `/cveshow/CVE-xxx/` | CVE 详情 | `CrawlCveDetail` |
| `/author/xxx/N/` | 作者信息 | `CrawlAuthor` |
| `/wlb/` `/bugs/` `/tricks/` `/dorks/` `/cvelist/` `/cwelist/` | 分类列表 | `CrawlCategory` |
| `/cwe/CWE-xxx` | CWE 下漏洞列表 | `CrawlCweList` |
| `/best/N/` | 研究员排行 | `CrawlRanking` |
| `/wlb/rss/{all,exploit,dorks,vulnerabilities}/` | RSS 订阅 | `CrawlRss` |
| **`/cvemap/N/`** | **CVEMAP 全站 CVE 列表** | **`CrawlCveMap`（本轮新增）** |
| **`/allcwe/`** | **CWE 字典** | **`CrawlCweDict`（本轮新增）** |

### 确认无需封装的路径

| 路径 | 原因 |
|------|------|
| `/cvevendors` `/cvevendors/A/` `/cveproducts` `/cveproducts/A/` | 字母子页内容为空，仅字母索引导航，无可静态解析的列表数据 |
| `/cverss/fullmap/` | 返回 `DEPRECATED`，接口已废弃 |
| `/wlb/about/` `/wlb/add/` `/donate/` `/bogus/` | 静态介绍页/提交表单，非数据接口 |
| `/search/author` `/search/cve` | 搜索入口页（实际搜索由 `/search/wlb/...` 完成，已封装） |
| `/cve` | 等同于 cvelist 分类，已由 `CrawlCategory(CveList)` 覆盖 |

本计划完成后，cxsecurity.com **全部有静态数据可解析的接口**均封装到 Go SDK。
