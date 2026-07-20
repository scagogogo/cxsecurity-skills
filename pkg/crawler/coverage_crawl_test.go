package crawler

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mockPageClient 按 path 返回预设页面；精确匹配优先，未命中则前缀匹配（覆盖 SearchByCve 动态日期 path）
type mockPageClient struct {
	pages map[string]string
	errs  map[string]error
}

func (m *mockPageClient) GetPage(path string) (string, error) {
	if e, ok := m.errs[path]; ok {
		return "", e
	}
	if p, ok := m.pages[path]; ok {
		return p, nil
	}
	for prefix, p := range m.pages {
		if strings.HasPrefix(path, prefix) {
			return p, nil
		}
	}
	for prefix, e := range m.errs {
		if strings.HasPrefix(path, prefix) {
			return "", e
		}
	}
	return "", nil
}

func (m *mockPageClient) GetBaseURL() string { return "https://cxsecurity.com" }

// CrawlAuthor: path=/author/tester/1/，用 goquery+AuthorParser.Parse 解析
func TestCrawlAuthor_Success(t *testing.T) {
	html := `<html><body><div class="container"><h2>tester</h2><table><tr><td>x</td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/author/tester/1/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	a, err := c.CrawlAuthor("tester", "")
	if err != nil {
		t.Fatalf("CrawlAuthor 失败: %v", err)
	}
	if a == nil {
		t.Fatal("返回 nil")
	}
}

func TestCrawlAuthor_GetPageError(t *testing.T) {
	mc := &mockPageClient{errs: map[string]error{"/author/tester/1/": errors.New("net")}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlAuthor("tester", ""); err == nil {
		t.Error("GetPage 错误应上抛")
	}
}

func TestCrawlAuthor_Save(t *testing.T) {
	html := `<html><body><div class="container"><h2>tester</h2></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/author/tester/1/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	out := filepath.Join(t.TempDir(), "a.json")
	if _, err := c.CrawlAuthor("tester", out); err != nil {
		t.Fatalf("保存失败: %v", err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Errorf("产物未生成: %v", err)
	}
}

func TestCrawlDict_ProductsSuccess(t *testing.T) {
	html := `<html><body><table><tr><td><a href="/wlb/1">A</a></td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/cveproducts/A/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	d, err := c.CrawlCveProducts("a", "")
	if err != nil {
		t.Fatalf("CrawlCveProducts 失败: %v", err)
	}
	if d == nil {
		t.Fatal("返回 nil")
	}
}

func TestCrawlDict_VendorsSuccess(t *testing.T) {
	html := `<html><body><table><tr><td><a href="/wlb/1">V</a></td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/cvevendors/A/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCveVendors("A", ""); err != nil {
		t.Fatalf("CrawlCveVendors 失败: %v", err)
	}
}

func TestCrawlDict_GetPageError(t *testing.T) {
	mc := &mockPageClient{errs: map[string]error{"/cveproducts/A/": errors.New("net")}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCveProducts("A", ""); err == nil {
		t.Error("GetPage 错误应上抛")
	}
}

func TestCrawlCveMap_Success(t *testing.T) {
	html := `<html><body><table><tr><td>CVE-2024-1</td><td>x</td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/cvemap/1/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	m, err := c.CrawlCveMap(1, "")
	if err != nil {
		t.Fatalf("CrawlCveMap 失败: %v", err)
	}
	if m == nil {
		t.Fatal("返回 nil")
	}
}

func TestCrawlCveMap_Save(t *testing.T) {
	html := `<html><body><table><tr><td>CVE-2024-1</td><td>x</td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/cvemap/1/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	out := filepath.Join(t.TempDir(), "m.json")
	if _, err := c.CrawlCveMap(1, out); err != nil {
		t.Fatalf("保存失败: %v", err)
	}
}

func TestCrawlCweDict_Success(t *testing.T) {
	html := `<html><body><table><tr><td>CWE-1</td><td>desc</td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/allcwe/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	d, err := c.CrawlCweDict("")
	if err != nil {
		t.Fatalf("CrawlCweDict 失败: %v", err)
	}
	if d == nil {
		t.Fatal("返回 nil")
	}
}

func TestCrawlRanking_Success(t *testing.T) {
	html := `<html><body><table><tr><td>1</td><td>researcher</td><td>10</td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/best/1/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	r, err := c.CrawlRanking(1, "")
	if err != nil {
		t.Fatalf("CrawlRanking 失败: %v", err)
	}
	if r == nil {
		t.Fatal("返回 nil")
	}
}

func TestCrawlRanking_Save(t *testing.T) {
	html := `<html><body><table><tr><td>1</td><td>researcher</td><td>10</td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/best/1/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	out := filepath.Join(t.TempDir(), "r.json")
	if _, err := c.CrawlRanking(1, out); err != nil {
		t.Fatalf("保存失败: %v", err)
	}
}

func TestCrawlRss_Success(t *testing.T) {
	xml := `<?xml version="1.0"?><rss><channel><title>x</title><item><title>i</title><link>l</link><pubDate>Mon, 02 Jan 2006 15:04:05 MST</pubDate></item></channel></rss>`
	mc := &mockPageClient{pages: map[string]string{"/wlb/rss/all/": xml}}
	c := &Crawler{client: mc, parser: NewParser()}
	f, err := c.CrawlRss(RssAll, "")
	if err != nil {
		t.Fatalf("CrawlRss 失败: %v", err)
	}
	if f == nil {
		t.Fatal("返回 nil")
	}
}

func TestCrawlRss_Save(t *testing.T) {
	xml := `<?xml version="1.0"?><rss><channel><title>x</title></channel></rss>`
	mc := &mockPageClient{pages: map[string]string{"/wlb/rss/all/": xml}}
	c := &Crawler{client: mc, parser: NewParser()}
	out := filepath.Join(t.TempDir(), "rss.json")
	if _, err := c.CrawlRss(RssAll, out); err != nil {
		t.Fatalf("保存失败: %v", err)
	}
}

func TestCrawlCveDetail_Success(t *testing.T) {
	html := `<html><body><div class="container"><h2>CVE-2024-1</h2></div></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/cveshow/CVE-2024-1/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	d, err := c.CrawlCveDetail("CVE-2024-1", "")
	if err != nil {
		t.Fatalf("CrawlCveDetail 失败: %v", err)
	}
	if d == nil {
		t.Fatal("返回 nil")
	}
}

func TestCrawlVulnerabilityDetail_Success(t *testing.T) {
	html := `<html><body><div class="container"><h2>detail</h2></div></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/issue/WLB-2024-0001": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	v, err := c.CrawlVulnerabilityDetail("issue/WLB-2024-0001", "")
	if err != nil {
		t.Fatalf("CrawlVulnerabilityDetail 失败: %v", err)
	}
	if v == nil {
		t.Fatal("返回 nil")
	}
}

// SearchByCve: path 含 time.Now() 动态当天日期，用前缀 /search/cve/ 匹配
func TestSearchByCve_Success(t *testing.T) {
	html := `<html><body><table class="table table-hover"><tr><td><a href="/cveshow/CVE-2024-1/">CVE-2024-1</a></td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/search/cve/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	r, err := c.SearchByCve("CVE-2024", 0, 10, "DESC", "")
	if err != nil {
		t.Fatalf("SearchByCve 失败: %v", err)
	}
	if r == nil {
		t.Fatal("返回 nil")
	}
}

func TestSearchByCve_Save(t *testing.T) {
	html := `<html><body><table class="table table-hover"><tr><td><a href="/cveshow/CVE-2024-1/">CVE-2024-1</a></td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/search/cve/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	out := filepath.Join(t.TempDir(), "cvesearch.json")
	if _, err := c.SearchByCve("CVE-2024", 0, 10, "DESC", out); err != nil {
		t.Fatalf("保存失败: %v", err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Errorf("产物未生成: %v", err)
	}
}

func TestSearchByCve_GetPageError(t *testing.T) {
	mc := &mockPageClient{errs: map[string]error{"/search/cve/": errors.New("net")}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.SearchByCve("CVE-2024", 0, 10, "DESC", ""); err == nil {
		t.Error("GetPage 错误应上抛")
	}
}
