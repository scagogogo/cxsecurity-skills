package crawler

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
	"github.com/stretchr/testify/assert"
)

// =============================================================================
// SearchVulnerabilities / SearchVulnerabilitiesAdvanced —— 当前 0%，用 mockPageClient 前缀匹配覆盖
// path 含 time.Now() 动态当天日期，用前缀 /search/wlb/ 匹配
// =============================================================================

func TestSearchVulnerabilities_Success(t *testing.T) {
	html := `<html><body>
	<table class="table table-hover"><tr><td><a href="/issue/WLB-2024-0001/">title1 CVE-2024-1 CWE-79</a></td></tr></table>
	<div ng-controller='PagIt'></div>
	</body></html>`
	mc := &mockPageClient{pages: map[string]string{"/search/wlb/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	r, err := c.SearchVulnerabilities("XSS", 1, "")
	if err != nil {
		t.Fatalf("SearchVulnerabilities 失败: %v", err)
	}
	if r == nil {
		t.Fatal("返回 nil")
	}
	if r.Keyword != "XSS" {
		t.Errorf("Keyword 不匹配: %s", r.Keyword)
	}
	if r.SortOrder != "DESC" {
		t.Errorf("SortOrder 应为 DESC: %s", r.SortOrder)
	}
	if r.PerPage != 10 {
		t.Errorf("PerPage 应为 10: %d", r.PerPage)
	}
}

func TestSearchVulnerabilities_Save(t *testing.T) {
	html := `<html><body>
	<table class="table table-hover"><tr><td><a href="/issue/WLB-2024-0001/">title1</a></td></tr></table>
	<div ng-controller='PagIt'></div>
	</body></html>`
	mc := &mockPageClient{pages: map[string]string{"/search/wlb/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	out := "/tmp/cxskill_search_save_test.json"
	defer removeIfExist(out)
	if _, err := c.SearchVulnerabilities("XSS", 1, out); err != nil {
		t.Fatalf("保存失败: %v", err)
	}
	if !fileExists(out) {
		t.Error("产物未生成")
	}
}

func TestSearchVulnerabilities_GetPageError(t *testing.T) {
	mc := &mockPageClient{errs: map[string]error{"/search/wlb/": errors.New("net down")}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.SearchVulnerabilities("XSS", 1, ""); err == nil {
		t.Error("GetPage 错误应上抛")
	}
}

func TestSearchVulnerabilities_ParseError(t *testing.T) {
	// 空内容触发 ParseListPage "HTML content is empty" 错误，覆盖 SearchVulnerabilitiesAdvanced 的 parse error 上抛分支
	mc := &mockPageClient{pages: map[string]string{"/search/wlb/": ""}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.SearchVulnerabilities("XSS", 1, ""); err == nil {
		t.Error("Parse error 应上抛")
	}
}

func TestSearchVulnerabilitiesAdvanced_DefaultPerPage(t *testing.T) {
	// perPage 非 10/30 → 默认 10
	html := `<html><body>
	<table class="table table-hover"><tr><td><a href="/issue/WLB-2024-0001/">t</a></td></tr></table>
	<div ng-controller='PagIt'></div>
	</body></html>`
	mc := &mockPageClient{pages: map[string]string{"/search/wlb/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	r, err := c.SearchVulnerabilitiesAdvanced("k", 1, 50, "WEIRD", "")
	if err != nil {
		t.Fatalf("失败: %v", err)
	}
	if r.PerPage != 10 {
		t.Errorf("非法 perPage 应回退 10: %d", r.PerPage)
	}
	if r.SortOrder != "DESC" {
		t.Errorf("非法 sortOrder 应回退 DESC: %s", r.SortOrder)
	}
}

func TestSearchVulnerabilitiesAdvanced_ASCSort(t *testing.T) {
	// 覆盖 sortOrder=ASC 分支
	html := `<html><body>
	<table class="table table-hover"><tr><td><a href="/issue/WLB-2024-0001/">t</a></td></tr></table>
	<div ng-controller='PagIt'></div>
	</body></html>`
	mc := &mockPageClient{pages: map[string]string{"/search/wlb/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	r, err := c.SearchVulnerabilitiesAdvanced("k", 1, 30, "ASC", "")
	if err != nil {
		t.Fatalf("失败: %v", err)
	}
	if r.SortOrder != "ASC" {
		t.Errorf("SortOrder 应为 ASC: %s", r.SortOrder)
	}
	if r.PerPage != 30 {
		t.Errorf("PerPage 应为 30: %d", r.PerPage)
	}
}

func TestSearchVulnerabilitiesAdvanced_SaveError(t *testing.T) {
	// 不可写 outputPath 触发 saveSearchResult 报错（MkdirAll 失败）
	html := `<html><body>
	<table class="table table-hover"><tr><td><a href="/issue/WLB-2024-0001/">t</a></td></tr></table>
	<div ng-controller='PagIt'></div>
	</body></html>`
	mc := &mockPageClient{pages: map[string]string{"/search/wlb/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.SearchVulnerabilitiesAdvanced("k", 1, 10, "DESC", "/nonexistent_root_cannot_create/x/y/s.json"); err == nil {
		t.Error("save error 应上抛")
	}
}

// =============================================================================
// CrawlExploit —— 三分支：列表(id="") / 完整 id / 短 id
// =============================================================================

func TestCrawlExploit_ListBranch(t *testing.T) {
	// id="" → /exploit/1 列表分支
	html := `<html><body>
	<table class="table table-hover"><tbody><tr><td><a href="/issue/WLB-2024-0001/">item CVE-2024-1</a></td></tr></tbody></table>
	<div ng-controller='PagIt'></div>
	</body></html>`
	mc := &mockPageClient{pages: map[string]string{"/exploit/1": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	r, err := c.CrawlExploit("", "", "")
	if err != nil {
		t.Fatalf("CrawlExploit list 失败: %v", err)
	}
	lst, ok := r.(*model.VulnerabilityList)
	if !ok {
		t.Fatalf("列表分支应返回 *VulnerabilityList，实际 %T", r)
	}
	if len(lst.Items) == 0 {
		t.Error("列表分支应解析出条目")
	}
	// 验证 ID 提取逻辑
	if len(lst.Items) > 0 && lst.Items[0].ID == "" {
		t.Error("应从 URL 提取 WLB- ID")
	}
}

func TestCrawlExploit_DetailBranchFullID(t *testing.T) {
	// id="WLB-2024-0001" → /issue/WLB-2024-0001 详情分支
	html := `<html><body><div class="container"><h2>detail</h2><h1>title</h1></div></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/issue/WLB-2024-0001": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	r, err := c.CrawlExploit("WLB-2024-0001", "", "")
	if err != nil {
		t.Fatalf("CrawlExploit detail 失败: %v", err)
	}
	v, ok := r.(*model.Vulnerability)
	if !ok {
		t.Fatalf("详情分支应返回 *Vulnerability，实际 %T", r)
	}
	if v.ID != "WLB-2024-0001" {
		t.Errorf("应提取 ID=WLB-2024-0001，实际 %s", v.ID)
	}
}

func TestCrawlExploit_DetailBranchShortID(t *testing.T) {
	// id="2024-0001" → path="/issue/WLB-2024-0001"（短 id 补 WLB- 前缀）
	html := `<html><body><div class="container"><h2>detail</h2><h1>title</h1></div></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/issue/WLB-2024-0001": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	r, err := c.CrawlExploit("2024-0001", "", "")
	if err != nil {
		t.Fatalf("CrawlExploit short id 失败: %v", err)
	}
	v, ok := r.(*model.Vulnerability)
	if !ok {
		t.Fatalf("详情分支应返回 *Vulnerability，实际 %T", r)
	}
	if v.ID != "WLB-2024-0001" {
		t.Errorf("短 id 补全后应提取 ID=WLB-2024-0001，实际 %s", v.ID)
	}
}

func TestCrawlExploit_DetailSaveError(t *testing.T) {
	html := `<html><body><div class="container"><h2>detail</h2><h1>title</h1></div></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/issue/WLB-2024-0001": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlExploit("WLB-2024-0001", "/nonexistent_root_cannot_create/x/d.json", ""); err == nil {
		t.Error("save error 应上抛")
	}
}

// =============================================================================
// Crawl 系列未覆盖 error 上抛分支（GetPage error / Parse error / Save error）
// =============================================================================

// CrawlPage 的 GetPage error 与 Parse error 分支
func TestCrawlPage_GetPageError(t *testing.T) {
	mc := &mockPageClient{errs: map[string]error{"/exploit/1": errors.New("net")}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlPage("/exploit/1", ""); err == nil {
		t.Error("GetPage 错误应上抛")
	}
}

func TestCrawlPage_ParseError(t *testing.T) {
	// 空内容触发 ParseListPage error
	mc := &mockPageClient{pages: map[string]string{"/exploit/1": ""}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlPage("/exploit/1", ""); err == nil {
		t.Error("Parse 错误应上抛")
	}
}

func TestCrawlPage_SaveError(t *testing.T) {
	html := `<html><body><table class="table table-hover"><tr><td>x</td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/exploit/1": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlPage("/exploit/1", "/nonexistent_root_cannot_create/x/y.json"); err == nil {
		t.Error("save 错误应上抛")
	}
}

func TestCrawlCategory_PageNormalization(t *testing.T) {
	// page<1 归 1，page=1 走原分类路径（不拼页码后缀）
	html := `<html><body><table class="table table-hover"><tr><td>x</td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/wlb/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCategory(CategoryFull, 0, ""); err != nil {
		t.Fatalf("page=0 归 1 失败: %v", err)
	}
}

func TestCrawlCategory_PagePaged(t *testing.T) {
	// page>1 拼页码后缀
	html := `<html><body><table class="table table-hover"><tr><td>x</td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/wlb/2": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCategory(CategoryFull, 2, ""); err != nil {
		t.Fatalf("page=2 失败: %v", err)
	}
}

func TestCrawlCategory_GetPageError(t *testing.T) {
	mc := &mockPageClient{errs: map[string]error{"/wlb/": errors.New("net")}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCategory(CategoryFull, 1, ""); err == nil {
		t.Error("GetPage 错误应上抛")
	}
}

func TestCrawlCweList_NormalizeAndSuccess(t *testing.T) {
	// cweID="79"（无 CWE- 前缀）→ /cwe/CWE-79
	html := `<html><body><table class="table table-hover"><tr><td>x</td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/cwe/CWE-79": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCweList("79", ""); err != nil {
		t.Fatalf("CrawlCweList 失败: %v", err)
	}
}

func TestCrawlCweList_GetPageError(t *testing.T) {
	mc := &mockPageClient{errs: map[string]error{"/cwe/CWE-79": errors.New("net")}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCweList("CWE-79", ""); err == nil {
		t.Error("GetPage 错误应上抛")
	}
}

func TestCrawlCweList_ParseError(t *testing.T) {
	mc := &mockPageClient{pages: map[string]string{"/cwe/CWE-79": ""}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCweList("CWE-79", ""); err == nil {
		t.Error("Parse 错误应上抛")
	}
}

func TestCrawlRanking_GetPageError(t *testing.T) {
	mc := &mockPageClient{errs: map[string]error{"/best/1/": errors.New("net")}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlRanking(1, ""); err == nil {
		t.Error("GetPage 错误应上抛")
	}
}

func TestCrawlRanking_ParseError(t *testing.T) {
	mc := &mockPageClient{pages: map[string]string{"/best/1/": ""}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlRanking(1, ""); err == nil {
		t.Error("Parse 错误应上抛")
	}
}

func TestCrawlRanking_SaveError(t *testing.T) {
	html := `<html><body><table><tr><td>1</td><td>r</td><td>10</td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/best/1/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlRanking(1, "/nonexistent_root_cannot_create/x/r.json"); err == nil {
		t.Error("save 错误应上抛")
	}
}

func TestCrawlRss_GetPageError(t *testing.T) {
	mc := &mockPageClient{errs: map[string]error{"/wlb/rss/all/": errors.New("net")}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlRss(RssAll, ""); err == nil {
		t.Error("GetPage 错误应上抛")
	}
}

func TestCrawlRss_ParseError(t *testing.T) {
	// 畸形 XML 触发 ParseRssFeed error
	mc := &mockPageClient{pages: map[string]string{"/wlb/rss/all/": "not xml at all"}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlRss(RssAll, ""); err == nil {
		t.Error("Parse 错误应上抛")
	}
}

func TestCrawlRss_SaveError(t *testing.T) {
	xml := `<?xml version="1.0"?><rss><channel><title>x</title></channel></rss>`
	mc := &mockPageClient{pages: map[string]string{"/wlb/rss/all/": xml}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlRss(RssAll, "/nonexistent_root_cannot_create/x/rss.json"); err == nil {
		t.Error("save 错误应上抛")
	}
}

func TestCrawlCveMap_GetPageError(t *testing.T) {
	mc := &mockPageClient{errs: map[string]error{"/cvemap/1/": errors.New("net")}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCveMap(1, ""); err == nil {
		t.Error("GetPage 错误应上抛")
	}
}

func TestCrawlCveMap_ParseError(t *testing.T) {
	mc := &mockPageClient{pages: map[string]string{"/cvemap/1/": ""}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCveMap(1, ""); err == nil {
		t.Error("Parse 错误应上抛")
	}
}

func TestCrawlCveMap_SaveError(t *testing.T) {
	html := `<html><body><table><tr><td>CVE-2024-1</td><td>x</td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/cvemap/1/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCveMap(1, "/nonexistent_root_cannot_create/x/m.json"); err == nil {
		t.Error("save 错误应上抛")
	}
}

func TestCrawlCweDict_GetPageError(t *testing.T) {
	mc := &mockPageClient{errs: map[string]error{"/allcwe/": errors.New("net")}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCweDict(""); err == nil {
		t.Error("GetPage 错误应上抛")
	}
}

func TestCrawlCweDict_ParseError(t *testing.T) {
	mc := &mockPageClient{pages: map[string]string{"/allcwe/": ""}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCweDict(""); err == nil {
		t.Error("Parse 错误应上抛")
	}
}

func TestCrawlCweDict_SaveError(t *testing.T) {
	html := `<html><body><table><tr><td>CWE-1</td><td>desc</td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/allcwe/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCweDict("/nonexistent_root_cannot_create/x/d.json"); err == nil {
		t.Error("save 错误应上抛")
	}
}

func TestCrawlCveDetail_GetPageError(t *testing.T) {
	mc := &mockPageClient{errs: map[string]error{"/cveshow/CVE-2024-1/": errors.New("net")}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCveDetail("CVE-2024-1", ""); err == nil {
		t.Error("GetPage 错误应上抛")
	}
}

func TestCrawlCveDetail_ParseError(t *testing.T) {
	mc := &mockPageClient{pages: map[string]string{"/cveshow/CVE-2024-1/": ""}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCveDetail("CVE-2024-1", ""); err == nil {
		t.Error("Parse 错误应上抛")
	}
}

func TestCrawlCveDetail_SaveError(t *testing.T) {
	html := `<html><body><div class="container"><h2>CVE-2024-1</h2></div></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/cveshow/CVE-2024-1/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCveDetail("CVE-2024-1", "/nonexistent_root_cannot_create/x/c.json"); err == nil {
		t.Error("save 错误应上抛")
	}
}

func TestCrawlVulnerabilityDetail_GetPageError(t *testing.T) {
	mc := &mockPageClient{errs: map[string]error{"/issue/WLB-2024-0001": errors.New("net")}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlVulnerabilityDetail("issue/WLB-2024-0001", ""); err == nil {
		t.Error("GetPage 错误应上抛")
	}
}

func TestCrawlVulnerabilityDetail_ParseError(t *testing.T) {
	mc := &mockPageClient{pages: map[string]string{"/issue/WLB-2024-0001": ""}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlVulnerabilityDetail("issue/WLB-2024-0001", ""); err == nil {
		t.Error("Parse 错误应上抛")
	}
}

func TestCrawlVulnerabilityDetail_SaveError(t *testing.T) {
	html := `<html><body><div class="container"><h2>detail</h2></div></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/issue/WLB-2024-0001": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlVulnerabilityDetail("issue/WLB-2024-0001", "/nonexistent_root_cannot_create/x/v.json"); err == nil {
		t.Error("save 错误应上抛")
	}
}

func TestCrawlVulnerabilityDetail_RelativePath(t *testing.T) {
	// path 不以 / 开头 → 补 / 前缀
	html := `<html><body><div class="container"><h2>detail</h2></div></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/issue/WLB-2024-0001": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	v, err := c.CrawlVulnerabilityDetail("issue/WLB-2024-0001", "")
	if err != nil {
		t.Fatalf("相对 path 失败: %v", err)
	}
	if v.URL == "" {
		t.Error("应设置 URL")
	}
}

func TestCrawlDict_VendorsGetPageError(t *testing.T) {
	mc := &mockPageClient{errs: map[string]error{"/cvevendors/A/": errors.New("net")}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCveVendors("A", ""); err == nil {
		t.Error("GetPage 错误应上抛")
	}
}

func TestCrawlDict_VendorsSaveError(t *testing.T) {
	html := `<html><body><table><tr><td><a href="/wlb/1">V</a></td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/cvevendors/A/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCveVendors("A", "/nonexistent_root_cannot_create/x/d.json"); err == nil {
		t.Error("save 错误应上抛")
	}
}

func TestCrawlDict_ParseError(t *testing.T) {
	mc := &mockPageClient{pages: map[string]string{"/cveproducts/A/": ""}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCveProducts("A", ""); err == nil {
		t.Error("Parse 错误应上抛")
	}
}

// CrawlAuthor 的 save error 分支
func TestCrawlAuthor_SaveError(t *testing.T) {
	html := `<html><body><div class="container"><h2>tester</h2></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/author/tester/1/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlAuthor("tester", "/nonexistent_root_cannot_create/x/a.json"); err == nil {
		t.Error("save 错误应上抛")
	}
}

// SearchByCve 残余分支
func TestSearchByCve_ParseError(t *testing.T) {
	mc := &mockPageClient{pages: map[string]string{"/search/cve/": ""}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.SearchByCve("CVE-2024", 0, 10, "DESC", ""); err == nil {
		t.Error("Parse 错误应上抛")
	}
}

func TestSearchByCve_SaveError(t *testing.T) {
	html := `<html><body><table class="table table-hover"><tr><td><a href="/cveshow/CVE-2024-1/">CVE-2024-1</a></td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/search/cve/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.SearchByCve("CVE-2024", 0, 10, "DESC", "/nonexistent_root_cannot_create/x/c.json"); err == nil {
		t.Error("save 错误应上抛")
	}
}

func TestSearchByCve_DefaultsNormalization(t *testing.T) {
	// perPage 非法、sortOrder 非法、page<0 → 归默认
	html := `<html><body><table class="table table-hover"><tr><td><a href="/cveshow/CVE-2024-1/">CVE-2024-1</a></td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/search/cve/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	r, err := c.SearchByCve("CVE-2024", -5, 99, "WEIRD", "")
	if err != nil {
		t.Fatalf("失败: %v", err)
	}
	if r.PerPage != 10 {
		t.Errorf("PerPage 应归 10: %d", r.PerPage)
	}
	if r.SortOrder != "DESC" {
		t.Errorf("SortOrder 应归 DESC: %s", r.SortOrder)
	}
	if r.CurrentPage != 0 {
		t.Errorf("CurrentPage 应为 0: %d", r.CurrentPage)
	}
}

// =============================================================================
// cooldown —— 覆盖 RecordHit 的 idx>=len(cooldowns) 末位兜底分支
// =============================================================================

func TestCooldownPolicy_RecordHit_IndexExceedsLen(t *testing.T) {
	// cooldowns 长度=1，threshold=5：连续命中 2 次（未达阈值），idx=1 >= len(1) → 取末位
	r := newSeededRand()
	p := newCooldownPolicy(5, time.Minute, []time.Duration{10 * time.Millisecond}, r)
	d1, err1 := p.RecordHit() // hits=1, idx=0 < 1 → cooldowns[0]
	d2, err2 := p.RecordHit() // hits=2, idx=1 >= 1 → 末位 cooldowns[0]
	if err1 != nil || err2 != nil {
		t.Fatalf("未达阈值不应返回 error: %v %v", err1, err2)
	}
	if d1 <= 0 || d2 <= 0 {
		t.Errorf("应返回冷却时长 > 0: d1=%v d2=%v", d1, d2)
	}
}

// =============================================================================
// cookie_warmup —— nil doer fallback 真实执行路径（baseURL 指向 httptest，DefaultClient.Do 走本地）
// =============================================================================

func TestNewCookieWarmer_NilDoerFallbackRealExec(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "sid=test; Path=/")
		w.WriteHeader(200)
	}))
	defer srv.Close()

	jar := ensureJarCreated(nil)
	w := newCookieWarmer(jar, srv.URL, nil) // doer=nil → fallback 走 http.DefaultClient.Do
	if err := w.warmupOnce("UA-test"); err != nil {
		t.Fatalf("nil doer fallback warmupOnce 失败: %v", err)
	}
	if !w.warmed {
		t.Error("应标记 warmed=true")
	}
	// 验证 cookie 写入 jar
	u, _ := parseURL(srv.URL)
	if len(jar.Cookies(u)) == 0 {
		t.Error("jar 应通过 DefaultClient 写入 Set-Cookie")
	}
}

func TestNewCookieWarmer_NilDoerFallbackRequestError(t *testing.T) {
	// 指向一个非法 URL，触发 http.DefaultClient.Do 报错，覆盖 fallback doer 内部 NewRequest/Do error 路径
	jar := ensureJarCreated(nil)
	w := newCookieWarmer(jar, "http://0.0.0.0:0", nil)
	if err := w.warmupOnce("UA"); err == nil {
		t.Error("非法 URL 应触发 doer 报错")
	}
}

// =============================================================================
// stealth GetPage —— IDS 拦截冷却重试 + 达阈值熔断 + 5xx 重试 + 熔断拒绝
// =============================================================================

// 构造一个最小可用的 StealthClient：注入一个可控的 transport（用 fakeTransport）
type fakeTransport struct {
	mu      sync.Mutex
	resps   []*http.Response
	errs    []error
	callCnt int
}

func (f *fakeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	idx := f.callCnt
	f.callCnt++
	if idx < len(f.resps) {
		return f.resps[idx], nil
	}
	if idx < len(f.errs) {
		return nil, f.errs[idx]
	}
	// 兜底：返回 200 空体
	return &http.Response{StatusCode: 200, Body: http.NoBody, Header: http.Header{}, Request: req}, nil
}

// makeStealthWithTransport 构造一个注入 fake transport 的 StealthClient，跳过 TLS/header-order 复杂构造
func makeStealthWithTransport(baseURL string, transport http.RoundTripper, circuitThreshold int) *StealthClient {
	jar, _ := cookiejar.New(nil)
	r := newSeededRand()
	s := &StealthClient{
		baseURL:   baseURL,
		rand:      r,
		cookieJar: jar,
		jitterMin: 0,
		jitterMax: 1 * time.Millisecond,
		backoff:   newBackoffPolicy(3, 1*time.Millisecond, 10*time.Millisecond, r),
		cooldown:  newCooldownPolicy(circuitThreshold, 5*time.Minute, []time.Duration{1 * time.Millisecond, 2 * time.Millisecond, 3 * time.Millisecond}, r),
		warmed:    true, // 跳过 warmer，避免真实网络
	}
	s.httpClient = &http.Client{
		Timeout:   5 * time.Second,
		Jar:       jar,
		Transport: transport,
	}
	return s
}

func TestStealthClient_GetPage_IDSBlockThenSuccess(t *testing.T) {
	// 第一次返回 IDS 拦截页（小响应体含 "Security check"），第二次返回正常页
	idsBody := "Security check recaptcha"
	normalBody := "<html>ok</html>"
	ft := &fakeTransport{
		resps: []*http.Response{
			idsResp(idsBody),
			normalResp(normalBody),
		},
	}
	s := makeStealthWithTransport("https://cxsecurity.com", ft, 5)
	body, err := s.GetPage("/wlb/")
	if err != nil {
		t.Fatalf("IDS 冷却重试后应成功: %v", err)
	}
	if body != normalBody {
		t.Errorf("应返回正常页内容，实际 %q", body)
	}
}

func TestStealthClient_GetPage_IDSCircuitOpen(t *testing.T) {
	// 连续 IDS 命中达阈值 → 熔断，返回 IDS 拦截且熔断错误
	idsBody := "Security check recaptcha"
	ft := &fakeTransport{
		resps: []*http.Response{
			idsResp(idsBody),
			idsResp(idsBody),
			idsResp(idsBody),
		},
	}
	s := makeStealthWithTransport("https://cxsecurity.com", ft, 3)
	_, err := s.GetPage("/wlb/")
	if err == nil {
		t.Fatal("达阈值应返回熔断错误")
	}
	if !strings.Contains(err.Error(), "IDS") && !strings.Contains(err.Error(), "熔断") {
		t.Errorf("错误应含 IDS/熔断 信息: %v", err)
	}
}

func TestStealthClient_GetPage_5xxRetryThenSuccess(t *testing.T) {
	// 第一次返回 503，第二次返回 200
	normalBody := "<html>ok</html>"
	ft := &fakeTransport{
		resps: []*http.Response{
			statusResp(503, "Service Unavailable"),
			normalResp(normalBody),
		},
	}
	s := makeStealthWithTransport("https://cxsecurity.com", ft, 5)
	body, err := s.GetPage("/wlb/")
	if err != nil {
		t.Fatalf("5xx 重试后应成功: %v", err)
	}
	if body != normalBody {
		t.Errorf("应返回正常页内容，实际 %q", body)
	}
}

func TestStealthClient_GetPage_CircuitOpenReject(t *testing.T) {
	// 手动把 cooldown 设为已熔断状态，覆盖 !s.cooldown.Allow() 返回 ErrCooldownCircuitOpen
	s := makeStealthWithTransport("https://cxsecurity.com", &fakeTransport{}, 3)
	// 连续命中达阈值
	for i := 0; i < 3; i++ {
		_, _ = s.cooldown.RecordHit()
	}
	if !s.cooldown.circuitUntil.IsZero() {
		// 已熔断
	}
	_, err := s.GetPage("/wlb/")
	if err != ErrCooldownCircuitOpen {
		t.Errorf("熔断期间应返回 ErrCooldownCircuitOpen，实际 %v", err)
	}
}

func TestStealthClient_GetPage_EmptyBaseURL(t *testing.T) {
	s := makeStealthWithTransport("", &fakeTransport{}, 3)
	_, err := s.GetPage("/wlb/")
	if err == nil {
		t.Error("空 baseURL 应报错")
	}
}

func TestStealthClient_GetPage_NetErrorExhaustedRetry(t *testing.T) {
	// 全程网络错误，耗尽 backoff 后返回 lastErr
	ft := &fakeTransport{
		errs: []error{
			errors.New("net err 1"),
			errors.New("net err 2"),
			errors.New("net err 3"),
		},
	}
	s := makeStealthWithTransport("https://cxsecurity.com", ft, 5)
	_, err := s.GetPage("/wlb/")
	if err == nil {
		t.Error("网络错误耗尽应返回错误")
	}
}

// =============================================================================
// stealth NewStealthClient —— 默认构造路径
// =============================================================================

func TestNewStealthClient_DefaultsApplied(t *testing.T) {
	s := NewStealthClient()
	if s == nil {
		t.Fatal("NewStealthClient 不应返回 nil")
	}
	if s.baseURL != "https://cxsecurity.com" {
		t.Errorf("默认 baseURL 应为 https://cxsecurity.com: %s", s.baseURL)
	}
	if s.httpClient == nil {
		t.Error("httpClient 不应为 nil")
	}
	if s.cooldown.circuitThreshold != 3 {
		t.Errorf("默认 circuitThreshold 应为 3: %d", s.cooldown.circuitThreshold)
	}
	if s.backoff.maxAttempts != 3 {
		t.Errorf("默认 maxAttempts 应为 3: %d", s.backoff.maxAttempts)
	}
	if s.cookieJar == nil {
		t.Error("cookieJar 不应为 nil")
	}
}

func TestNewStealthClient_WithJitterOption(t *testing.T) {
	s := NewStealthClient(WithStealthJitter(100*time.Millisecond, 200*time.Millisecond))
	if s.jitterMin != 100*time.Millisecond || s.jitterMax != 200*time.Millisecond {
		t.Errorf("WithStealthJitter 未生效: min=%v max=%v", s.jitterMin, s.jitterMax)
	}
}

func TestNewStealthClient_WithHeaderOption(t *testing.T) {
	s := NewStealthClient(WithStealthHeader("X-Test", "val"))
	if s.customHeaders["X-Test"] != "val" {
		t.Error("WithStealthHeader 未生效")
	}
}

// =============================================================================
// 辅助函数
// =============================================================================

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func removeIfExist(p string) {
	_ = os.Remove(p)
}

// idsResp 构造一个 IDS 拦截响应（200 + 小响应体含 Security check / recaptcha）
func idsResp(body string) *http.Response {
	r := &http.Response{
		StatusCode: 200,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     http.Header{},
	}
	return r
}

// normalResp 构造一个正常 200 响应
func normalResp(body string) *http.Response {
	return &http.Response{
		StatusCode: 200,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     http.Header{},
	}
}

// statusResp 构造指定状态码的响应
func statusResp(code int, body string) *http.Response {
	return &http.Response{
		StatusCode: code,
		Status:     http.StatusText(code),
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     http.Header{},
	}
}

// parseURL 包装 url.Parse，忽略 error（测试用）
func parseURL(rawURL string) *url.URL {
	u, _ := url.Parse(rawURL)
	return u
}

// cookiejarNew 包装 cookiejar.New，忽略 error（测试用）
func cookiejarNew() (http.CookieJar, error) {
	return newCookieJar()
}

// newCookieJar 创建 cookiejar（测试辅助）
func newCookieJar() (http.CookieJar, error) {
	return cookiejarNewReal()
}

func cookiejarNewReal() (http.CookieJar, error) {
	return netCookiejarNew()
}

