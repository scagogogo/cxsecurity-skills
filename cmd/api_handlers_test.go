package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// api handler 测试：构造指向 httptest（模拟 cxsecurity 站点）的 Crawler，
// 用 httptest.ResponseRecorder 直接调用各 handler，验证鉴权与 JSON 响应。

func setupAPITest(t *testing.T, pages map[string]string) (*crawler.Crawler, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for prefix, body := range pages {
			if strings.HasPrefix(r.URL.Path, prefix) {
				_, _ = w.Write([]byte(body))
				return
			}
		}
		w.WriteHeader(404)
	}))
	t.Cleanup(srv.Close)
	c := crawler.NewCrawler(
		crawler.WithClientOptions(
			crawler.WithBaseURL(srv.URL),
			crawler.WithJitter(0, 0),
			crawler.WithRetry(1, 1*time.Millisecond), // 压缩重试时间，避免 404 重试拖慢测试
		),
	)
	apiToken = "test-token"
	return c, "test-token"
}

func authReq(method, target string, token string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	req.Header.Set("X-API-Token", token)
	return req
}

func TestAuthMiddleware_BadToken(t *testing.T) {
	orig := apiToken
	apiToken = "secret"
	t.Cleanup(func() { apiToken = orig })
	h := authMiddleware(func(w http.ResponseWriter, r *http.Request) {
		t.Error("bad token 不应进入 next")
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, authReq("GET", "/api/x", "wrong"))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("应 401，实际 %d", rec.Code)
	}
}

func TestAuthMiddleware_GoodToken(t *testing.T) {
	orig := apiToken
	apiToken = "secret"
	t.Cleanup(func() { apiToken = orig })
	called := false
	h := authMiddleware(func(w http.ResponseWriter, r *http.Request) { called = true })
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, authReq("GET", "/api/x", "secret"))
	if !called {
		t.Error("good token 应进入 next")
	}
}

func TestCorsMiddleware_Options(t *testing.T) {
	enableCORS = true
	t.Cleanup(func() { enableCORS = false })
	h := corsMiddleware(func(w http.ResponseWriter, r *http.Request) {
		t.Error("OPTIONS 不应进入 next")
	})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("OPTIONS", "/api/x", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("OPTIONS 应 200，实际 %d", rec.Code)
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Error("CORS 头未设置")
	}
}

func TestGenerateRandomToken(t *testing.T) {
	tok := generateRandomToken()
	if len(tok) != 64 { // 32 bytes hex = 64 chars
		t.Errorf("token 长度应为 64，实际 %d", len(tok))
	}
}

const (
	listHTML   = `<html><body><div class="col-md-7"><h6><a href="/issue/WLB-2024-0001">Item One</a></h6></div><div ng-controller="PagIt"></div></body></html>`
	cveHTML    = `<html><body><div class="panel-body"><h4><b>CVE Title</b></h4><div class="well-sm">CVE: <a href="/cveshow/CVE-2024-1">CVE-2024-1</a></div></div></body></html>`
	authorHTML = `<html><body><h1>tester</h1><img src="/images/flags/us.png"><h4>Reported research: 5</h4></body></html>`
	rssXML     = `<?xml version="1.0"?><rss><channel><title>f</title><item><title>i</title><link>l</link><pubDate>Mon, 02 Jan 2006 15:04:05 MST</pubDate></item></channel></rss>`
	rankingHTML = `<html><body><table class="table-striped"><tr><td>1</td><td>alice</td><td>US</td><td>100</td></tr></table></body></html>`
	cweDictHTML = `<html><body><a href="/cwe/CWE-89" title="SQLi">CWE-89</a></body></html>`
)

func TestHandleExploitList(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/exploit/1": listHTML})
	rec := httptest.NewRecorder()
	handleExploitList(c).ServeHTTP(rec, authReq("GET", "/api/exploit?page=1", tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
	var resp APIResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("JSON 解析失败: %v", err)
	}
	if !resp.Success {
		t.Errorf("应 success=true: %+v", resp)
	}
}

func TestHandleExploitDetail(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/issue/WLB-2024-0001": cveHTML})
	rec := httptest.NewRecorder()
	handleExploitDetail(c).ServeHTTP(rec, authReq("GET", "/api/exploit/WLB-2024-0001", tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestHandleCveDetail(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/cveshow/CVE-2024-1": cveHTML})
	rec := httptest.NewRecorder()
	handleCveDetail(c).ServeHTTP(rec, authReq("GET", "/api/cve/CVE-2024-1", tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200，实际 %d", rec.Code)
	}
}

func TestHandleAuthorProfile(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/author/tester/1/": authorHTML})
	rec := httptest.NewRecorder()
	handleAuthorProfile(c).ServeHTTP(rec, authReq("GET", "/api/author/tester", tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestHandleSearch(t *testing.T) {
	html := `<html><body><table width="100%" border="0" cellpadding="0" cellspacing="0"><tr><td>High</td><td><a href="/issue/WLB-2024-0001">Found</a></td><td>2024-01-01</td><td>auth</td></tr></table><div ng-controller="PagIt"></div></body></html>`
	c, tok := setupAPITest(t, map[string]string{"/search/": html})
	rec := httptest.NewRecorder()
	handleSearch(c).ServeHTTP(rec, authReq("GET", "/api/search?keyword=x&page=1&per_page=10&sort_order=DESC", tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestHandleCategory(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/bugs": listHTML})
	rec := httptest.NewRecorder()
	handleCategory(c).ServeHTTP(rec, authReq("GET", "/api/category?type=bugs&page=1", tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200，实际 %d", rec.Code)
	}
}

func TestHandleCweList(t *testing.T) {
	html := `<html><body><table><tr><td h6><a href="/issue/WLB-2024-0001">Title</a></td></tr></table></body></html>`
	c, tok := setupAPITest(t, map[string]string{"/cwe/CWE-79": html})
	rec := httptest.NewRecorder()
	handleCweList(c).ServeHTTP(rec, authReq("GET", "/api/cwe?id=CWE-79", tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestHandleRanking(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/best/1/": rankingHTML})
	rec := httptest.NewRecorder()
	handleRanking(c).ServeHTTP(rec, authReq("GET", "/api/ranking?page=1", tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200，实际 %d", rec.Code)
	}
}

func TestHandleRss(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/wlb/rss/all/": rssXML})
	rec := httptest.NewRecorder()
	handleRss(c).ServeHTTP(rec, authReq("GET", "/api/rss?type=all", tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200，实际 %d", rec.Code)
	}
}

func TestHandleCveMap(t *testing.T) {
	html := `<html><body><a href="/cveshow/CVE-2024-1">CVE-2024-1</a><script>$scope.totalItems=25;$scope.currentPage=1;$scope.perPage=25;</script></body></html>`
	c, tok := setupAPITest(t, map[string]string{"/cvemap/1/": html})
	rec := httptest.NewRecorder()
	handleCveMap(c).ServeHTTP(rec, authReq("GET", "/api/cvemap?page=1", tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200，实际 %d", rec.Code)
	}
}

func TestHandleCweDict(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/allcwe": cweDictHTML})
	rec := httptest.NewRecorder()
	handleCweDict(c).ServeHTTP(rec, authReq("GET", "/api/cwe-dict", tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200，实际 %d", rec.Code)
	}
}

func TestHandleBogus(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/bogus": listHTML})
	rec := httptest.NewRecorder()
	handleBogus(c).ServeHTTP(rec, authReq("GET", "/api/bogus?page=1", tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200，实际 %d", rec.Code)
	}
}

func TestHandleCveProducts(t *testing.T) {
	html := `<html><body><a href="/cveproduct/P1">Product</a></body></html>`
	c, tok := setupAPITest(t, map[string]string{"/cveproduct/A": html})
	rec := httptest.NewRecorder()
	handleCveProducts(c).ServeHTTP(rec, authReq("GET", "/api/cveproducts?letter=A", tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200，实际 %d", rec.Code)
	}
}

func TestHandleCveVendors(t *testing.T) {
	html := `<html><body><a href="/cvevendor/V1">Vendor</a></body></html>`
	c, tok := setupAPITest(t, map[string]string{"/cvevendor/A": html})
	rec := httptest.NewRecorder()
	handleCveVendors(c).ServeHTTP(rec, authReq("GET", "/api/cvevendors?letter=A", tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200，实际 %d", rec.Code)
	}
}

func TestHandleSearchCve(t *testing.T) {
	html := `<html><body><a href="/cveshow/CVE-2024-1">CVE-2024-1</a></body></html>`
	c, tok := setupAPITest(t, map[string]string{"/search/cve/": html})
	rec := httptest.NewRecorder()
	handleSearchCve(c).ServeHTTP(rec, authReq("GET", "/api/search-cve?keyword=CVE-2024", tok))
	if rec.Code != http.StatusOK {
		t.Fatalf("应 200，实际 %d", rec.Code)
	}
}

// 鉴权失败路径（handler 未被调用，返回 401）
func TestHandleCategory_Unauthorized(t *testing.T) {
	c, _ := setupAPITest(t, map[string]string{"/bugs": listHTML})
	rec := httptest.NewRecorder()
	// 用 corsMiddleware(authMiddleware(...)) 包装，模拟真实路由
	wrapped := corsMiddleware(authMiddleware(handleCategory(c)))
	wrapped.ServeHTTP(rec, httptest.NewRequest("GET", "/api/category?type=bugs", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("无 token 应 401，实际 %d", rec.Code)
	}
}

// 确保 url 包被使用（部分 handler 内部用 url.Parse）
var _ = url.QueryEscape
