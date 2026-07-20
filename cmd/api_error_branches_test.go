package cmd

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// api handler 的剩余分支：参数校验 default、各 type 分支、crawl error、
// 缺失必填参数等错误路径。

func TestHandleCategory_AllTypesAndDefault(t *testing.T) {
	cases := []string{"wlb", "bugs", "tricks", "dorks", "cvelist", "cwelist", "exploit"}
	for _, typ := range cases {
		c, tok := setupAPITest(t, map[string]string{"/": listHTML})
		rec := httptest.NewRecorder()
		handleCategory(c).ServeHTTP(rec, authReq("GET", "/api/category?type="+typ+"&page=1", tok))
		if rec.Code != http.StatusOK {
			t.Errorf("type=%s 应 200，实际 %d body=%s", typ, rec.Code, rec.Body.String())
		}
	}
}

func TestHandleCategory_DefaultType(t *testing.T) {
	// 无 type 参数 → 默认 wlb
	c, tok := setupAPITest(t, map[string]string{"/": listHTML})
	rec := httptest.NewRecorder()
	handleCategory(c).ServeHTTP(rec, authReq("GET", "/api/category", tok))
	if rec.Code != http.StatusOK {
		t.Errorf("默认 type 应 200，实际 %d", rec.Code)
	}
}

func TestHandleCategory_UnsupportedType(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/": listHTML})
	rec := httptest.NewRecorder()
	handleCategory(c).ServeHTTP(rec, authReq("GET", "/api/category?type=unknown", tok))
	if rec.Code != http.StatusOK {
		t.Errorf("应 200（返回 JSON error），实际 %d", rec.Code)
	}
	if !contains(rec.Body.String(), "不支持的分类") {
		t.Errorf("应返回不支持的分类错误: %s", rec.Body.String())
	}
}

func TestHandleCategory_CrawlError(t *testing.T) {
	// httptest 无对应页面 → 404 → CrawlCategory 失败
	c, tok := setupAPITest(t, map[string]string{"/nomatch": listHTML})
	rec := httptest.NewRecorder()
	handleCategory(c).ServeHTTP(rec, authReq("GET", "/api/category?type=bugs", tok))
	if !contains(rec.Body.String(), "\"success\":false") {
		t.Errorf("crawl error 应返回 success=false: %s", rec.Body.String())
	}
}

func TestHandleSearch_MissingKeyword(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/search/": listHTML})
	rec := httptest.NewRecorder()
	handleSearch(c).ServeHTTP(rec, authReq("GET", "/api/search", tok))
	if !contains(rec.Body.String(), "关键词") {
		t.Errorf("缺 keyword 应提示: %s", rec.Body.String())
	}
}

func TestHandleSearch_CrawlError(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/nomatch": listHTML})
	rec := httptest.NewRecorder()
	handleSearch(c).ServeHTTP(rec, authReq("GET", "/api/search?keyword=x", tok))
	if !contains(rec.Body.String(), "\"success\":false") {
		t.Errorf("crawl error 应 success=false: %s", rec.Body.String())
	}
}

func TestHandleSearch_InvalidPerPage(t *testing.T) {
	// per_page 非 10/30 → 默认 10，仍成功
	c, tok := setupAPITest(t, map[string]string{"/search/": listHTML})
	rec := httptest.NewRecorder()
	handleSearch(c).ServeHTTP(rec, authReq("GET", "/api/search?keyword=x&per_page=99", tok))
	if rec.Code != http.StatusOK {
		t.Errorf("非法 per_page 应兜底 200，实际 %d", rec.Code)
	}
}

func TestHandleCweList_MissingID(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/cwe/": listHTML})
	rec := httptest.NewRecorder()
	handleCweList(c).ServeHTTP(rec, authReq("GET", "/api/cwe", tok))
	if !contains(rec.Body.String(), "CWE") {
		t.Errorf("缺 id 应提示 CWE: %s", rec.Body.String())
	}
}

func TestHandleCweList_CrawlError(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/nomatch": listHTML})
	rec := httptest.NewRecorder()
	handleCweList(c).ServeHTTP(rec, authReq("GET", "/api/cwe?id=CWE-79", tok))
	if !contains(rec.Body.String(), "\"success\":false") {
		t.Errorf("crawl error 应 success=false: %s", rec.Body.String())
	}
}

func TestHandleRanking_CrawlError(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/nomatch": listHTML})
	rec := httptest.NewRecorder()
	handleRanking(c).ServeHTTP(rec, authReq("GET", "/api/ranking?page=1", tok))
	if !contains(rec.Body.String(), "\"success\":false") {
		t.Errorf("crawl error 应 success=false: %s", rec.Body.String())
	}
}

func TestHandleRss_UnsupportedType(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/wlb/rss/": rssXML})
	rec := httptest.NewRecorder()
	handleRss(c).ServeHTTP(rec, authReq("GET", "/api/rss?type=unknown", tok))
	if !contains(rec.Body.String(), "不支持的 RSS") {
		t.Errorf("未知 type 应提示: %s", rec.Body.String())
	}
}

func TestHandleRss_CrawlError(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/nomatch": rssXML})
	rec := httptest.NewRecorder()
	handleRss(c).ServeHTTP(rec, authReq("GET", "/api/rss?type=all", tok))
	if !contains(rec.Body.String(), "\"success\":false") {
		t.Errorf("crawl error 应 success=false: %s", rec.Body.String())
	}
}

func TestHandleCveMap_CrawlError(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/nomatch": listHTML})
	rec := httptest.NewRecorder()
	handleCveMap(c).ServeHTTP(rec, authReq("GET", "/api/cvemap?page=1", tok))
	if !contains(rec.Body.String(), "\"success\":false") {
		t.Errorf("crawl error 应 success=false: %s", rec.Body.String())
	}
}

func TestHandleCweDict_CrawlError(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/nomatch": cweDictHTML})
	rec := httptest.NewRecorder()
	handleCweDict(c).ServeHTTP(rec, authReq("GET", "/api/cwe-dict", tok))
	if !contains(rec.Body.String(), "\"success\":false") {
		t.Errorf("crawl error 应 success=false: %s", rec.Body.String())
	}
}

func TestHandleBogus_CrawlError(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/nomatch": listHTML})
	rec := httptest.NewRecorder()
	handleBogus(c).ServeHTTP(rec, authReq("GET", "/api/bogus?page=1", tok))
	if !contains(rec.Body.String(), "\"success\":false") {
		t.Errorf("crawl error 应 success=false: %s", rec.Body.String())
	}
}

func TestHandleCveProducts_CrawlError(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/nomatch": listHTML})
	rec := httptest.NewRecorder()
	handleCveProducts(c).ServeHTTP(rec, authReq("GET", "/api/cveproducts?letter=A", tok))
	if !contains(rec.Body.String(), "\"success\":false") {
		t.Errorf("crawl error 应 success=false: %s", rec.Body.String())
	}
}

func TestHandleCveVendors_CrawlError(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/nomatch": listHTML})
	rec := httptest.NewRecorder()
	handleCveVendors(c).ServeHTTP(rec, authReq("GET", "/api/cvevendors?letter=A", tok))
	if !contains(rec.Body.String(), "\"success\":false") {
		t.Errorf("crawl error 应 success=false: %s", rec.Body.String())
	}
}

func TestHandleSearchCve_MissingKeyword(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/search/cve/": listHTML})
	rec := httptest.NewRecorder()
	handleSearchCve(c).ServeHTTP(rec, authReq("GET", "/api/search-cve", tok))
	if !contains(rec.Body.String(), "keyword") {
		t.Errorf("缺 keyword 应提示: %s", rec.Body.String())
	}
}

func TestHandleSearchCve_CrawlError(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/nomatch": listHTML})
	rec := httptest.NewRecorder()
	handleSearchCve(c).ServeHTTP(rec, authReq("GET", "/api/search-cve?keyword=x", tok))
	if !contains(rec.Body.String(), "\"success\":false") {
		t.Errorf("crawl error 应 success=false: %s", rec.Body.String())
	}
}

func TestHandleExploitList_CrawlError(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/nomatch": listHTML})
	rec := httptest.NewRecorder()
	handleExploitList(c).ServeHTTP(rec, authReq("GET", "/api/exploit?page=1", tok))
	if !contains(rec.Body.String(), "\"success\":false") {
		t.Errorf("crawl error 应 success=false: %s", rec.Body.String())
	}
}

// 注：handleExploitDetail / handleCveDetail 通过 mux.Vars(r)["id"] 取参，
// 直接调用 handler（不经 mux 路由）时 Vars 为空，id="" 会走补全分支而非校验失败，
// 故 MissingID 场景需经 mux 路由才有意义，此处不构造。

func TestHandleExploitDetail_CrawlError(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/nomatch": cveHTML})
	rec := httptest.NewRecorder()
	handleExploitDetail(c).ServeHTTP(rec, authReq("GET", "/api/exploit/WLB-2024-0001", tok))
	if !contains(rec.Body.String(), "\"success\":false") {
		t.Errorf("crawl error 应 success=false: %s", rec.Body.String())
	}
}

// 注：handleCveDetail 同样经 mux.Vars 取参，无独立 ID 校验，MissingID 不构造。

func TestHandleCveDetail_CrawlError(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/nomatch": cveHTML})
	rec := httptest.NewRecorder()
	handleCveDetail(c).ServeHTTP(rec, authReq("GET", "/api/cve/CVE-2024-1", tok))
	if !contains(rec.Body.String(), "\"success\":false") {
		t.Errorf("crawl error 应 success=false: %s", rec.Body.String())
	}
}

// 注：author parser 对空/404 响应仍返回成功结果（Country="未知"），crawl 不报错，
// 故 AuthorProfile_CrawlError 不构造（无可达 error 分支）。

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
