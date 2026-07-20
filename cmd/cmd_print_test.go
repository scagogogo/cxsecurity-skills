package cmd

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
	"github.com/scagogogo/cxsecurity-skills/pkg/model"
)

// 直接调用 print*Result 函数，覆盖表格渲染路径（含 outputPath 保存）。
// 这些函数用 term.GetSize 获取终端宽度，测试环境 err → 默认 80，不 panic 即覆盖。

func TestPrintAuthorResult(t *testing.T) {
	r := &model.AuthorProfile{
		Name:         "tester",
		Country:      "US",
		CountryCode:  "US",
		ReportedCount: 5,
		Twitter:      "@tw",
		Website:      "https://example.com",
		ZoneH:        "https://zone-h.org",
		Description:  "desc",
	}
	out := filepath.Join(t.TempDir(), "author.json")
	// printAuthorResult 仅渲染表格+打印保存提示（实际保存由 CrawlAuthor 完成）
	assertNotPanics(t, func() { printAuthorResult(r, out) })
	// outputPath 为空 → 不打印保存提示分支
	assertNotPanics(t, func() { printAuthorResult(r, "") })
}

func TestPrintCveResult(t *testing.T) {
	r := &model.CveDetail{
		CveID:     "CVE-2024-1",
		Published: time.Now(),
		Modified:  time.Now(),
	}
	out := filepath.Join(t.TempDir(), "cve.json")
	assertNotPanics(t, func() { printCveResult(r, out) })
	assertNotPanics(t, func() { printCveResult(r, "") })
}

func TestPrintExploitResult_List(t *testing.T) {
	// CrawlExploit 列表页返回 *model.VulnerabilityList
	list := &model.VulnerabilityList{
		Items: []model.Vulnerability{{Title: "x", RiskLevel: "High"}},
	}
	out := filepath.Join(t.TempDir(), "exploit_list.json")
	assertNotPanics(t, func() { printExploitResult(list, out) })
}

func TestPrintExploitResult_Detail(t *testing.T) {
	// 详情页返回 *model.Vulnerability
	v := &model.Vulnerability{Title: "detail", RiskLevel: "High"}
	out := filepath.Join(t.TempDir(), "exploit_detail.json")
	assertNotPanics(t, func() { printExploitResult(v, out) })
}

func TestPrintExploitResult_Unknown(t *testing.T) {
	// 未知类型 → 不 panic
	assertNotPanics(t, func() { printExploitResult("unknown type", "") })
}

func TestPrintSearchResult(t *testing.T) {
	r := &crawler.SearchResult{
		Keyword:         "x",
		CurrentPage:     1,
		TotalPages:      5,
		SortOrder:       "DESC",
		PerPage:         10,
		Vulnerabilities: []crawler.SearchVulnerability{{Title: "found", RiskLevel: "Medium"}},
	}
	out := filepath.Join(t.TempDir(), "search.json")
	assertNotPanics(t, func() { printSearchResult(r, out) })
	assertNotPanics(t, func() { printSearchResult(r, "") })
}

func TestGetSortOrderText(t *testing.T) {
	if getSortOrderText("ASC") == "" {
		t.Error("ASC 应返回非空文本")
	}
	if getSortOrderText("DESC") == "" {
		t.Error("DESC 应返回非空文本")
	}
	if getSortOrderText("unknown") == "" {
		t.Error("unknown 应有兜底文本")
	}
}

func TestCalculateDisplayWidth(t *testing.T) {
	// ASCII 宽度等于长度
	if w := calculateDisplayWidth("hello"); w != 5 {
		t.Errorf("ASCII 宽度应为 5，实际 %d", w)
	}
	// 中文字符宽度 2
	if w := calculateDisplayWidth("中文"); w != 4 {
		t.Errorf("中文宽度应为 4，实际 %d", w)
	}
}

func TestMax(t *testing.T) {
	if max(1, 2) != 2 {
		t.Error("max(1,2) 应为 2")
	}
	if max(5, 3) != 5 {
		t.Error("max(5,3) 应为 5")
	}
}

func TestStringDisplayWidth(t *testing.T) {
	if w := stringDisplayWidth("hello"); w != 5 {
		t.Errorf("ASCII 宽度应为 5，实际 %d", w)
	}
	// 中文字符宽度 2
	if w := stringDisplayWidth("中文"); w != 4 {
		t.Errorf("中文宽度应为 4，实际 %d", w)
	}
}

func TestAskForNextPage(t *testing.T) {
	// 注入 "y\n" 到 stdin
	orig := os.Stdin
	r, w, _ := os.Pipe()
	_, _ = w.WriteString("y\n")
	w.Close()
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = orig })
	if !askForNextPage(1, 5) {
		t.Error("输入 y 应返回 true")
	}
}

func TestAskForNextPage_No(t *testing.T) {
	orig := os.Stdin
	r, w, _ := os.Pipe()
	_, _ = w.WriteString("n\n")
	w.Close()
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = orig })
	if askForNextPage(1, 5) {
		t.Error("输入 n 应返回 false")
	}
}
