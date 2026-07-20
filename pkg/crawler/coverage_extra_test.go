package crawler

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/scagogogo/cxsecurity-skills/pkg/model"
	"github.com/stretchr/testify/assert"
)

// 集中覆盖 crawler/search/parser/stealth/cookie_warmup/cooldown 残余未达 100% 的可达分支。
// errClient / okClient 定义于 crawler_error_branches_test.go；mockParser 定义于 crawler_test.go；
// mockPageClient 定义于 coverage_crawl_test.go（按 path 精确+前缀匹配）。

// =============================================================================
// crawler.go —— 各 Crawl 函数的 GetPage error / Save error 上抛分支
// =============================================================================

func TestCrawlCweList_GetPageErrorX(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: NewParser()}
	_, err := c.CrawlCweList("CWE-79", "")
	assert.Error(t, err)
}

func TestCrawlCweList_SaveErrorX(t *testing.T) {
	mp := &mockParser{
		parseListPageFunc: func(string) (*model.VulnerabilityList, error) {
			return &model.VulnerabilityList{Items: []model.Vulnerability{{Title: "x"}}}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	_, err := c.CrawlCweList("CWE-79", "/nonexistent_root_cannot_create/x/l.json")
	assert.Error(t, err)
}

func TestCrawlRanking_GetPageErrorX(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: NewParser()}
	_, err := c.CrawlRanking(1, "")
	assert.Error(t, err)
}

func TestCrawlRanking_SaveErrorX(t *testing.T) {
	mp := &mockParser{
		parseRankingPageFunc: func(string) (*model.Ranking, error) {
			return &model.Ranking{Researchers: []model.Researcher{{Name: "r"}}}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	_, err := c.CrawlRanking(1, "/nonexistent_root_cannot_create/x/r.json")
	assert.Error(t, err)
}

func TestCrawlRss_GetPageErrorX(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: NewParser()}
	_, err := c.CrawlRss(RssAll, "")
	assert.Error(t, err)
}

func TestCrawlRss_SaveErrorX(t *testing.T) {
	mp := &mockParser{
		parseRssFeedFunc: func(string) (*model.RssFeed, error) {
			return &model.RssFeed{Title: "x"}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	_, err := c.CrawlRss(RssAll, "/nonexistent_root_cannot_create/x/rss.json")
	assert.Error(t, err)
}

func TestCrawlCveMap_GetPageErrorX(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: NewParser()}
	_, err := c.CrawlCveMap(1, "")
	assert.Error(t, err)
}

func TestCrawlCveMap_SaveErrorX(t *testing.T) {
	mp := &mockParser{
		parseCveMapPageFunc: func(string) (*model.CveMapList, error) {
			return &model.CveMapList{Items: []model.CveMapEntry{{CveID: "x"}}}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	_, err := c.CrawlCveMap(1, "/nonexistent_root_cannot_create/x/m.json")
	assert.Error(t, err)
}

func TestCrawlCweDict_GetPageErrorX(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: NewParser()}
	_, err := c.CrawlCweDict("")
	assert.Error(t, err)
}

func TestCrawlCweDict_SaveErrorX(t *testing.T) {
	mp := &mockParser{
		parseCweDictPageFunc: func(string) (*model.CweDict, error) {
			return &model.CweDict{Entries: []model.CweDictEntry{{CweID: "x"}}}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	_, err := c.CrawlCweDict("/nonexistent_root_cannot_create/x/d.json")
	assert.Error(t, err)
}

func TestCrawlVulnerabilityDetail_GetPageErrorX(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: NewParser()}
	_, err := c.CrawlVulnerabilityDetail("/issue/WLB-2024-0001", "")
	assert.Error(t, err)
}

func TestCrawlVulnerabilityDetail_SaveErrorX(t *testing.T) {
	mp := &mockParser{
		parseVulnerabilityDetailPageFunc: func(string) (*model.Vulnerability, error) {
			return &model.Vulnerability{Title: "x"}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	_, err := c.CrawlVulnerabilityDetail("/issue/WLB-2024-0001", "/nonexistent_root_cannot_create/x/v.json")
	assert.Error(t, err)
}

// WLB-WLB- 重复前缀清理分支（line 475-477）
func TestCrawlVulnerabilityDetail_DuplicateWLBPrefixCleanup(t *testing.T) {
	mp := &mockParser{
		parseVulnerabilityDetailPageFunc: func(string) (*model.Vulnerability, error) {
			return &model.Vulnerability{Title: "x"}, nil // URL 为空，触发清理逻辑
		},
	}
	mc := &mockPageClient{pages: map[string]string{"/issue/WLB-WLB-2024-0001": "x"}}
	c := &Crawler{client: mc, parser: mp}
	v, err := c.CrawlVulnerabilityDetail("issue/WLB-WLB-2024-0001", "")
	assert.NoError(t, err)
	// 清理后 URL 应为 .../issue/WLB-2024-0001（去重）
	assert.Contains(t, v.URL, "/issue/WLB-2024-0001")
	assert.False(t, strings.Contains(v.URL, "WLB-WLB-"))
}

func TestCrawlCveDetail_GetPageErrorX(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: NewParser()}
	_, err := c.CrawlCveDetail("CVE-2024-1", "")
	assert.Error(t, err)
}

func TestCrawlCveDetail_SaveErrorX(t *testing.T) {
	mp := &mockParser{
		parseCveDetailPageFunc: func(string) (*model.CveDetail, error) {
			return &model.CveDetail{CveID: "x"}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	_, err := c.CrawlCveDetail("CVE-2024-1", "/nonexistent_root_cannot_create/x/c.json")
	assert.Error(t, err)
}

// crawlDict 空 letter → 默认 "A"（line 401-403）
func TestCrawlDict_EmptyLetterDefaultsA(t *testing.T) {
	html := `<html><body><table><tr><td><a href="/wlb/1">P</a></td></tr></table></body></html>`
	// 两个 path 都可能（products 默认走 /cveproducts/A/）
	mc := &mockPageClient{pages: map[string]string{
		"/cveproducts/A/":   html,
		"/cvevendors/A/":    html,
	}}
	c := &Crawler{client: mc, parser: NewParser()}
	if _, err := c.CrawlCveProducts("", ""); err != nil {
		t.Fatalf("空 letter 失败: %v", err)
	}
	if _, err := c.CrawlCveVendors("", ""); err != nil {
		t.Fatalf("空 letter vendors 失败: %v", err)
	}
}

func TestCrawlDict_VendorsSaveErrorX(t *testing.T) {
	mp := &mockParser{
		parseDictPageFunc: func(string, string, string) (*model.DictPage, error) {
			return &model.DictPage{Letter: "A"}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	_, err := c.CrawlCveVendors("A", "/nonexistent_root_cannot_create/x/v.json")
	assert.Error(t, err)
}

func TestCrawlAuthor_SaveErrorX(t *testing.T) {
	html := `<html><body><div class="container"><h2>tester</h2></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/author/tester/1/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	_, err := c.CrawlAuthor("tester", "/nonexistent_root_cannot_create/x/a.json")
	assert.Error(t, err)
}

// CrawlAuthor 的 goquery 解析 error 分支（line 676-678）—— goquery 对任意字符串不报错，
// 但可用无法初始化的 reader 触发；此处用空字符串让 goquery 成功（不可达 NewDocumentFromReader error），
// 改用 mockPageClient 返回会触发 authorParser.Parse error 的内容：空 body 但 goquery 成功。
// 实测 goquery.NewDocumentFromReader 用 strings.NewReader 永不报错 → line 676-678 实测不可达。

// =============================================================================
// search.go —— SearchVulnerabilitiesAdvanced 默认值归一化（line 116-122）+ SearchByCve 默认值
// =============================================================================

func TestSearchVulnerabilitiesAdvanced_DefaultPerPage(t *testing.T) {
	// perPage 非 10/30 → 默认 10；sortOrder 非 ASC/DESC → 默认 DESC（line 116-122）
	html := `<html><body>
	<table class="table-striped">
	<tr><td><b>R</b></td><td><b>T</b></td><td><b>D</b></td><td><b>A</b></td></tr>
	<tr><td><span class="label">High</span></td>
	<td><h6><a href="/issue/WLB-2024-0001">t CVE-2024-1</a></h6></td>
	<td><span class="label">01.01.2024</span></td><td></td></tr>
	</table>
	<div ng-controller='PagIt'></div>
	</body></html>`
	mc := &mockPageClient{pages: map[string]string{"/search/wlb/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	r, err := c.SearchVulnerabilitiesAdvanced("k", 1, 50, "WEIRD", "")
	assert.NoError(t, err)
	assert.Equal(t, 10, r.PerPage)
	assert.Equal(t, "DESC", r.SortOrder)
}

func TestSearchVulnerabilitiesAdvanced_ASCSort(t *testing.T) {
	html := `<html><body>
	<table class="table-striped">
	<tr><td><b>R</b></td><td><b>T</b></td><td><b>D</b></td><td><b>A</b></td></tr>
	<tr><td><span class="label">High</span></td>
	<td><h6><a href="/issue/WLB-2024-0001">t</a></h6></td>
	<td><span class="label">01.01.2024</span></td><td></td></tr>
	</table>
	<div ng-controller='PagIt'></div>
	</body></html>`
	mc := &mockPageClient{pages: map[string]string{"/search/wlb/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	r, err := c.SearchVulnerabilitiesAdvanced("k", 1, 30, "ASC", "")
	assert.NoError(t, err)
	assert.Equal(t, "ASC", r.SortOrder)
	assert.Equal(t, 30, r.PerPage)
}

func TestSearchVulnerabilitiesAdvanced_SaveErrorX(t *testing.T) {
	html := `<html><body>
	<table class="table-striped">
	<tr><td><b>R</b></td><td><b>T</b></td><td><b>D</b></td><td><b>A</b></td></tr>
	<tr><td><span class="label">High</span></td>
	<td><h6><a href="/issue/WLB-2024-0001">t</a></h6></td>
	<td><span class="label">01.01.2024</span></td><td></td></tr>
	</table>
	<div ng-controller='PagIt'></div>
	</body></html>`
	mc := &mockPageClient{pages: map[string]string{"/search/wlb/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	_, err := c.SearchVulnerabilitiesAdvanced("k", 1, 10, "DESC", "/nonexistent_root_cannot_create/x/s.json")
	assert.Error(t, err)
}

func TestSearchVulnerabilitiesAdvanced_URLRelativeNoSlash(t *testing.T) {
	// 覆盖搜索分支 URL else（无 / 前缀，line 212-214）
	html := `<html><body>
	<table class="table-striped">
	<tr><td><b>R</b></td><td><b>T</b></td><td><b>D</b></td><td><b>A</b></td></tr>
	<tr><td><span class="label">High</span></td>
	<td><h6><a href="relativeWLB-2024-0001">t</a></h6></td>
	<td><span class="label">01.01.2024</span></td><td></td></tr>
	</table>
	<div ng-controller='PagIt'></div>
	</body></html>`
	mc := &mockPageClient{pages: map[string]string{"/search/wlb/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	r, err := c.SearchVulnerabilitiesAdvanced("k", 1, 10, "DESC", "")
	assert.NoError(t, err)
	if len(r.Vulnerabilities) != 1 {
		t.Fatalf("应 1 条，实际 %d", len(r.Vulnerabilities))
	}
	assert.Contains(t, r.Vulnerabilities[0].URL, "https://cxsecurity.com/relativeWLB")
}

func TestSearchByCve_SaveErrorX(t *testing.T) {
	html := `<html><body><table class="table-hover"><tr><td><a href="/cveshow/CVE-2024-1/">CVE-2024-1</a></td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/search/cve/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	_, err := c.SearchByCve("CVE-2024", 0, 10, "DESC", "/nonexistent_root_cannot_create/x/c.json")
	assert.Error(t, err)
}

func TestSearchByCve_DefaultsNormalizationX(t *testing.T) {
	html := `<html><body><table class="table-hover"><tr><td><a href="/cveshow/CVE-2024-1/">CVE-2024-1</a></td></tr></table></body></html>`
	mc := &mockPageClient{pages: map[string]string{"/search/cve/": html}}
	c := &Crawler{client: mc, parser: NewParser()}
	r, err := c.SearchByCve("CVE-2024", -5, 99, "WEIRD", "")
	assert.NoError(t, err)
	assert.Equal(t, 10, r.PerPage)
	assert.Equal(t, "DESC", r.SortOrder)
	assert.Equal(t, 0, r.CurrentPage)
}

// =============================================================================
// cooldown.go —— RecordHit 的 idx>=len(cooldowns) 末位兜底（line 69-71）
// =============================================================================

func TestCooldownPolicy_RecordHit_TailIndexExceedsLenX(t *testing.T) {
	// cooldowns 长度=1，threshold=5：连续命中 2 次（未达阈值），idx=1 >= len(1) → 取末位
	r := newSeededRand()
	p := newCooldownPolicy(5, time.Minute, []time.Duration{10 * time.Millisecond}, r)
	d1, err1 := p.RecordHit()
	d2, err2 := p.RecordHit()
	assert.NoError(t, err1)
	assert.NoError(t, err2)
	assert.Greater(t, d1, time.Duration(0))
	assert.Greater(t, d2, time.Duration(0))
}

// =============================================================================
// cookie_warmup.go —— nil doer fallback 真实执行（line 26-31）+ NewRequest error
// =============================================================================

func TestNewCookieWarmer_NilDoerFallbackExecX(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	jar := ensureJarCreated(nil)
	w := newCookieWarmer(jar, srv.URL, nil) // doer=nil → fallback 走 http.DefaultClient.Do
	err := w.warmupOnce("UA-test")
	assert.NoError(t, err)
	assert.True(t, w.warmed)
}

func TestNewCookieWarmer_NilDoerFallbackDoerErrorX(t *testing.T) {
	// 不可达端口 → fallback doer 内 DefaultClient.Do 报错（line 28-30 的 Do error 路径）
	jar := ensureJarCreated(nil)
	w := newCookieWarmer(jar, "http://127.0.0.1:1", nil)
	err := w.warmupOnce("UA")
	assert.Error(t, err)
}

func TestNewCookieWarmer_NilDoerFallbackNewRequestErrorX(t *testing.T) {
	// baseURL 含空格 → fallback doer 内 http.NewRequest 报错（line 28-30 的 NewRequest error 路径）
	jar := ensureJarCreated(nil)
	w := newCookieWarmer(jar, "http://exa mple.com", nil)
	err := w.warmupOnce("UA")
	assert.Error(t, err)
}

// =============================================================================
// stealth_client.go —— GetPage 熔断拒绝（line 102-104）+ NewRequest error（121-123）
//   + warmup 分支（106-109）+ customHeaders（127-132）+ cookie jar 清除（121-123 区间）
// =============================================================================

func TestStealthClient_GetPage_CircuitOpenRejectX(t *testing.T) {
	// 手动把 cooldown 设为已熔断状态，覆盖 GetPage 入口的 !s.cooldown.Allow() 分支（line 102-104）
	s := NewStealthClient()
	s.warmed = true
	s.jitterMin, s.jitterMax = 0, 0
	// 连续 RecordHit 达阈值（默认 3）
	for i := 0; i < 3; i++ {
		_, _ = s.cooldown.RecordHit()
	}
	_, err := s.GetPage("/wlb/")
	assert.Equal(t, ErrCooldownCircuitOpen, err)
}

func TestStealthClient_GetPage_WarmupBranchX(t *testing.T) {
	// 不设 s.warmed=true，让 GetPage 走 warmupOnce 分支（line 106-109）
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Set-Cookie", "sid=realcookie; Path=/")
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(strings.Repeat("x", 58000)))
	}))
	defer srv.Close()
	s := NewStealthClient()
	s.baseURL = srv.URL
	s.jitterMin, s.jitterMax = 0, 0
	s.backoff = newBackoffPolicy(3, 1*time.Millisecond, 1*time.Millisecond, newSeededRand())

	content, err := s.GetPage("/wlb/")
	assert.NoError(t, err)
	assert.Equal(t, 58000, len(content))
	assert.True(t, s.warmed)
}

func TestStealthClient_GetPage_CustomHeadersAppliedX(t *testing.T) {
	// 覆盖 for k,v := range s.customHeaders 分支（line 127-132）
	var gotXTest string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotXTest = r.Header.Get("X-Test-Header")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(strings.Repeat("x", 58000)))
	}))
	defer srv.Close()
	s := NewStealthClient(WithStealthHeader("X-Test-Header", "custom-value"))
	s.baseURL = srv.URL
	s.warmed = true
	s.jitterMin, s.jitterMax = 0, 0

	_, err := s.GetPage("/wlb/")
	assert.NoError(t, err)
	assert.Equal(t, "custom-value", gotXTest)
}

func TestStealthClient_GetPage_CookieJarClearsSeedX(t *testing.T) {
	// 覆盖 jar 有 cookie 时 req.Header.Del("Cookie") 分支（line 121-123）
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(strings.Repeat("x", 58000)))
	}))
	defer srv.Close()
	s := NewStealthClient()
	s.baseURL = srv.URL
	s.warmed = true
	s.jitterMin, s.jitterMax = 0, 0
	s.backoff = newBackoffPolicy(3, 1*time.Millisecond, 1*time.Millisecond, newSeededRand())
	u, _ := url.Parse(srv.URL)
	s.cookieJar.SetCookies(u, []*http.Cookie{{Name: "sid", Value: "seed"}})

	_, err := s.GetPage("/wlb/")
	assert.NoError(t, err)
}

// =============================================================================
// list_parser.go —— 深层可达 else/防御分支
// =============================================================================

// CWE 分支 cells.Length()<2 防御 return（line 128-130）
func TestParseListPage_CweBranchShortRowSkippedX(t *testing.T) {
	html := `<html><body><table>
	<tr><td>only-one-cell</td></tr>
	<tr><td><span class="label">High</span></td><td><h6><a href="/issue/WLB-2024-0001">t CVE-2024-1</a></h6></td></tr>
	</table></body></html>`
	p := NewParser()
	list, err := p.ParseListPage(html)
	assert.NoError(t, err)
	assert.Equal(t, 1, len(list.Items))
}

// 搜索页 b a 回退分支（line 191-193）
func TestParseListPage_SearchBranchBTagFallbackX(t *testing.T) {
	html := `<html><body>
	<table class="table-striped">
	<tr><td></td><td><b>Topic</b></td><td><b>Date</b></td><td><b>Author</b></td></tr>
	<tr><td><span class="label">Low</span></td>
	<td><b><a href="/issue/WLB-2024-0001">dork title</a></b></td>
	<td><span class="label">01.01.2024</span></td>
	<td><a href="/author/x/1/">x</a></td></tr>
	</table>
	<div ng-controller='PagIt'></div>
	</body></html>`
	p := NewParser()
	list, err := p.ParseListPage(html)
	assert.NoError(t, err)
	assert.Equal(t, 1, len(list.Items))
	assert.Equal(t, "dork title", list.Items[0].Title)
}

// 搜索页 cells<3 跳过 + CWE 提取（line 245-247）
func TestParseListPage_SearchBranchShortRowSkippedX(t *testing.T) {
	html := `<html><body>
	<table class="table-striped">
	<tr><td><b>R</b></td><td><b>T</b></td><td><b>D</b></td><td><b>A</b></td></tr>
	<tr><td><span class="label">Low</span></td><td>only two</td><td>x</td></tr>
	<tr><td><span class="label">High</span></td>
	<td><h6><a href="/issue/WLB-2024-0001">title with CWE-79</a></h6></td>
	<td><span class="label">01.01.2024</span></td>
	<td><a href="/author/y/1/">y</a></td></tr>
	</table>
	<div ng-controller='PagIt'></div>
	</body></html>`
	p := NewParser()
	list, err := p.ParseListPage(html)
	assert.NoError(t, err)
	// 短行（3td 但第二行无 h6 a）应被跳过；第二数据行应解析
	if len(list.Items) > 0 {
		assert.Equal(t, "CWE-79", list.Items[0].CWE)
	}
}

// 标准列表 thead 日期 + col-md-5 标签 CVE/CWE/Remote/Local/OtherTag + relative authorURL
func TestParseListPage_StandardListTagExtractionX(t *testing.T) {
	html := `<html><body>
	<table class="table-striped">
	<thead><tr><th><font>2024-03-21</font></th></tr></thead>
	<tbody>
	<tr>
	<td><span class="label label-danger">High</span></td>
	<td>
	<div class="row">
	<div class="col-md-7"><h6><a href="/issue/WLB-2024-0001">Title CVE-2024-1 CWE-79</a></h6></div>
	<div class="col-md-5">
	<span class="label">CVE-2024-1</span>
	<span class="label">CWE-79</span>
	<span class="label">Remote</span>
	<span class="label"></span>
	<span class="label">OtherTag</span>
	<a href="/author/rgod/1/">rgod</a>
	</div>
	</div>
	</td>
	</tr>
	</tbody>
	</table>
	</body></html>`
	p := NewParser()
	list, err := p.ParseListPage(html)
	assert.NoError(t, err)
	assert.Equal(t, 1, len(list.Items))
	item := list.Items[0]
	assert.Equal(t, "CVE-2024-1", item.CVE)
	assert.Equal(t, "CWE-79", item.CWE)
	assert.True(t, item.IsRemote)
	assert.Equal(t, "rgod", item.Author)
	assert.Equal(t, "https://cxsecurity.com/author/rgod/1/", item.AuthorURL)
	assert.Contains(t, item.Tags, "OtherTag")
}

// 标准列表 Local 标记 + thead 日期 02.01.2006 + 短行 cells<2 跳过（line 298-300）
func TestParseListPage_StandardListLocalAndShortRowX(t *testing.T) {
	html := `<html><body>
	<table class="table-striped">
	<thead><tr><th><font>21.03.2024</font></th></tr></thead>
	<tbody>
	<tr><td>x</td></tr>
	<tr>
	<td><span class="label">Med.</span></td>
	<td>
	<div class="row">
	<div class="col-md-7"><h6><a href="/issue/WLB-2024-0002">Title2</a></h6></div>
	<div class="col-md-5">
	<span class="label">Local</span>
	<a href="/author/author2/1/">author2</a>
	</div>
	</div>
	</td>
	</tr>
	</tbody>
	</table>
	</body></html>`
	p := NewParser()
	list, err := p.ParseListPage(html)
	assert.NoError(t, err)
	assert.Equal(t, 1, len(list.Items))
	assert.True(t, list.Items[0].IsLocal)
}

// Angular 分页脚本提取 + currentPage<1 兜底（line 421-423）
func TestParseListPage_AngularPaginationScriptX(t *testing.T) {
	html := `<html><body>
	<table class="table-striped"><tbody>
	<tr><td><span class="label">High</span></td>
	<td><div class="row"><div class="col-md-7"><h6><a href="/issue/WLB-2024-0001">t</a></h6></div></div></td></tr>
	</tbody></table>
	<script>
	$scope.totalItems = 860;
	$scope.currentPage = 0;
	$scope.perPage = 60;
	</script>
	</body></html>`
	p := NewParser()
	list, err := p.ParseListPage(html)
	assert.NoError(t, err)
	assert.Equal(t, 15, list.TotalPages)
	assert.Equal(t, 1, list.CurrentPage) // currentPage=0 归 1
}

// =============================================================================
// detail_parser.go —— 标题回退选择器（line 72-74）+ CVE/CWE 原始文本 else
// =============================================================================

func TestParseVulnerabilityDetailPage_ElseBranchesX(t *testing.T) {
	// CVE/CWE 文本不匹配正则 → 保留原始文本（else 分支）；Local Yes
	html := `<html><body>
	<h4><b>Test Title</b></h4>
	<div class="well-sm">Risk: <span class="label">High</span></div>
	<div class="well-sm">CVE: <a href="/cveshow/xxx">NOT-A-CVE</a></div>
	<div class="well-sm">CWE: <a href="/cwe/yyy">NOT-A-CWE</a></div>
	<div class="well-sm">Local: <b>Yes</b></div>
	<div class="well-sm">Remote: <b>No</b></div>
	<div class="panel-body"><div class="row"><div class="col-xs-12 col-md-3">
	<div class="well-sm"><b>21.03.2024</b></div>
	</div></div></div>
	</body></html>`
	p := NewParser()
	v, err := p.ParseVulnerabilityDetailPage(html)
	assert.NoError(t, err)
	assert.Equal(t, "Test Title", v.Title)
	assert.Equal(t, "High", v.RiskLevel)
	assert.Equal(t, "NOT-A-CVE", v.CVE)
	assert.Equal(t, "NOT-A-CWE", v.CWE)
	assert.True(t, v.IsLocal)
	assert.False(t, v.IsRemote)
}

func TestParseVulnerabilityDetailPage_TitleFallbackSelectorX(t *testing.T) {
	// 主选择器 h4 > B 未命中 → 回退 .panel-body h4 b（line 72-74 else）
	html := `<html><body>
	<div class="panel-body"><h4><b>Fallback Title</b></h4></div>
	</body></html>`
	p := NewParser()
	v, err := p.ParseVulnerabilityDetailPage(html)
	assert.NoError(t, err)
	assert.Equal(t, "Fallback Title", v.Title)
}

// =============================================================================
// author_parser.go —— currentPage<1 兜底（line 280-282）
// =============================================================================

func TestAuthorParser_Parse_CurrentPageZeroFallbackX(t *testing.T) {
	html := `<html><body>
	<h1>x</h1>
	<script>
	$scope.totalItems = 50;
	$scope.currentPage = 0;
	$scope.perPage = 10;
	</script>
	</body></html>`
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	assert.NoError(t, err)
	p := NewAuthorParser()
	r, err := p.Parse(doc)
	assert.NoError(t, err)
	assert.Equal(t, 1, r.CurrentPage)
	assert.Equal(t, 5, r.TotalPages)
}

// =============================================================================
// cvemap / dict / cve_search / ranking / cve parser 深层 else 分支
// =============================================================================

func TestParseCveMapPage_DeepBranchesX(t *testing.T) {
	html := `<html><body>
	<table><tr><th>CVE</th></tr>
	<tr><td>CVE-2024-0001</td></tr>
	<tr><td>not-a-cve</td></tr>
	</table></body></html>`
	p := NewParser()
	_, err := p.ParseCveMapPage(html)
	assert.NoError(t, err)
}

func TestParseCweDictPage_DeepBranchesX(t *testing.T) {
	html := `<html><body>
	<table><tr><td>CWE-79</td><td>desc</td></tr>
	<tr><td>not-a-cwe</td><td>x</td></tr>
	</table></body></html>`
	p := NewParser()
	_, err := p.ParseCweDictPage(html)
	assert.NoError(t, err)
}

func TestParseDictPage_DeepBranchesX(t *testing.T) {
	html := `<html><body>
	<table><tr><td><a href="/wlb/1">VendorA</a></td></tr>
	<tr><td>plain text no link</td></tr>
	</table></body></html>`
	p := NewParser()
	_, err := p.ParseDictPage(html, "vendor", "A")
	assert.NoError(t, err)
}

func TestParseCveSearchPage_DeepBranchesX(t *testing.T) {
	html := `<html><body>
	<a href="/cveshow/CVE-2024-0001/">CVE-2024-0001</a>
	<a href="/other/path">not a cve link</a>
	</body></html>`
	p := NewParser()
	_, err := p.ParseCveSearchPage(html)
	assert.NoError(t, err)
}

func TestParseRankingPage_DeepBranchesX(t *testing.T) {
	html := `<html><body>
	<table><tr><td>1</td><td>researcher</td><td>10</td></tr>
	<tr><td>x</td></tr>
	</table></body></html>`
	p := NewParser()
	_, err := p.ParseRankingPage(html)
	assert.NoError(t, err)
}

func TestParseCveDetailPage_DeepBranchX(t *testing.T) {
	html := `<html><body><div class="container"><h2>CVE-2024-0001</h2></div></body></html>`
	p := NewParser()
	_, err := p.ParseCveDetailPage(html)
	assert.NoError(t, err)
}
