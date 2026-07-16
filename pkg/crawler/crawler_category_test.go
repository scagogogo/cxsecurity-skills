package crawler

import (
	"strings"
	"testing"
)

// MockCategoryClient 用于测试 CrawlCategory/CrawlCweList/CrawlRanking/CrawlRss，返回预设的 HTML/XML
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
	// ParseListPage 对空内容返回错误，CrawlPage 会包装该错误
	if err == nil {
		t.Error("空 HTML 期望返回错误")
	}
}

// TestCrawlCategory_PageGtOneAppendsPage 验证 page>1 时所有分类都拼接页码（修复翻页遗漏）
func TestCrawlCategory_PageGtOneAppendsPage(t *testing.T) {
	cases := []struct {
		cat  Category
		page int
		want string
	}{
		{CategoryBugs, 2, "/bugs/2"},
		{CategoryTricks, 3, "/tricks/3"},
		{CategoryDorks, 2, "/dorks/2"},
		{CategoryExploit, 2, "/exploit/2"},
		{CategoryBogus, 2, "/bogus/2"},
	}
	for _, tc := range cases {
		mock := &MockCategoryClient{HTML: bugListHTMLFixture}
		c := &Crawler{client: mock, parser: NewParser()}
		_, _ = c.CrawlCategory(tc.cat, tc.page, "")
		if mock.LastPath != tc.want {
			t.Errorf("分类 %s page=%d：期望路径 %s，实际 %s", tc.cat, tc.page, tc.want, mock.LastPath)
		}
	}
}

// TestCrawlCategory_PageOneNoSuffix 验证 page=1 保持原路径（不拼接 /1 触发 302）
func TestCrawlCategory_PageOneNoSuffix(t *testing.T) {
	cases := []Category{
		CategoryBugs, CategoryTricks, CategoryDorks, CategoryCveList, CategoryCweList,
	}
	for _, cat := range cases {
		mock := &MockCategoryClient{HTML: bugListHTMLFixture}
		c := &Crawler{client: mock, parser: NewParser()}
		_, _ = c.CrawlCategory(cat, 1, "")
		if mock.LastPath != string(cat) {
			t.Errorf("分类 %s page=1：期望路径 %s，实际 %s", cat, string(cat), mock.LastPath)
		}
	}
}
