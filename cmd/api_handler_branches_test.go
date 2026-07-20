package cmd

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
)

// muxSetVars 用 gorilla/mux 的 SetURLVars 注入路由变量到 *http.Request。
// 这样直接调用 handler（不经 router.ServeHTTP）时 mux.Vars(r) 也能取到值，
// 避免为每个 {id} 路由构造完整 mux.Router。
func muxSetVars(r *http.Request, vars map[string]string) *http.Request {
	return mux.SetURLVars(r, vars)
}

// 覆盖各 handler 的剩余可达分支：
//   handleRss: exploit/dorks/vulnerabilities 三类 case
//   handleCveProducts/Vendors: letter 为空/多字符截断
//   handleBogus: page<1 兜底
//   handleSearchCve: page<0、per_page 非法、sort 非法兜底
//   handleExploitDetail: 非 WLB- 前缀自动补全

const rssPerTypeHTML = `<?xml version="1.0"?><rss><channel>
<title>f</title><item><title>i</title><link>l</link><pubDate>Mon, 02 Jan 2006 15:04:05 MST</pubDate></item>
</channel></rss>`

func TestHandleRss_AllTypes(t *testing.T) {
	cases := []string{"exploit", "dorks", "vulnerabilities"}
	for _, typ := range cases {
		c, tok := setupAPITest(t, map[string]string{"/wlb/rss/" + typ + "/": rssPerTypeHTML})
		rec := httptest.NewRecorder()
		handleRss(c).ServeHTTP(rec, authReq("GET", "/api/rss?type="+typ, tok))
		if rec.Code != http.StatusOK {
			t.Errorf("type=%s 应 200，实际 %d body=%s", typ, rec.Code, rec.Body.String())
		}
	}
}

func TestHandleRss_EmptyTypeDefaultsAll(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/wlb/rss/all/": rssPerTypeHTML})
	rec := httptest.NewRecorder()
	handleRss(c).ServeHTTP(rec, authReq("GET", "/api/rss", tok))
	if rec.Code != http.StatusOK {
		t.Errorf("空 type 应默认 all 200，实际 %d", rec.Code)
	}
}

// handleCveProducts: letter 为空→默认 A；多字符→截断首字符
func TestHandleCveProducts_LetterNormalization(t *testing.T) {
	// 空字母 → A
	c, tok := setupAPITest(t, map[string]string{"/cveproduct/A": listHTML})
	rec := httptest.NewRecorder()
	handleCveProducts(c).ServeHTTP(rec, authReq("GET", "/api/cveproducts", tok))
	if rec.Code != http.StatusOK {
		t.Errorf("空 letter 应 200，实际 %d", rec.Code)
	}

	// 多字符 → 截断首字母（大写）
	c2, tok2 := setupAPITest(t, map[string]string{"/cveproduct/B": listHTML})
	rec2 := httptest.NewRecorder()
	handleCveProducts(c2).ServeHTTP(rec2, authReq("GET", "/api/cveproducts?letter=bcd", tok2))
	if rec2.Code != http.StatusOK {
		t.Errorf("多字符 letter 应截断 200，实际 %d", rec2.Code)
	}
}

func TestHandleCveVendors_LetterNormalization(t *testing.T) {
	// 空字母 → A
	c, tok := setupAPITest(t, map[string]string{"/cvevendor/A": listHTML})
	rec := httptest.NewRecorder()
	handleCveVendors(c).ServeHTTP(rec, authReq("GET", "/api/cvevendors", tok))
	if rec.Code != http.StatusOK {
		t.Errorf("空 letter 应 200，实际 %d", rec.Code)
	}

	// 多字符 → 截断首字母
	c2, tok2 := setupAPITest(t, map[string]string{"/cvevendor/C": listHTML})
	rec2 := httptest.NewRecorder()
	handleCveVendors(c2).ServeHTTP(rec2, authReq("GET", "/api/cvevendors?letter=cde", tok2))
	if rec2.Code != http.StatusOK {
		t.Errorf("多字符 letter 应截断 200，实际 %d", rec2.Code)
	}
}

// handleBogus: page<1 兜底为 1
func TestHandleBogus_PageNormalization(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/bogus": listHTML})
	rec := httptest.NewRecorder()
	// page=0 → <1 → 兜底 1，仍成功
	handleBogus(c).ServeHTTP(rec, authReq("GET", "/api/bogus?page=0", tok))
	if rec.Code != http.StatusOK {
		t.Errorf("page=0 应兜底 200，实际 %d", rec.Code)
	}

	// page 缺省 → atoi 返回 0 → <1 → 1
	c2, tok2 := setupAPITest(t, map[string]string{"/bogus": listHTML})
	rec2 := httptest.NewRecorder()
	handleBogus(c2).ServeHTTP(rec2, authReq("GET", "/api/bogus", tok2))
	if rec2.Code != http.StatusOK {
		t.Errorf("缺 page 应兜底 200，实际 %d", rec2.Code)
	}
}

// handleSearchCve: page<0、per_page 非法、sort 非法兜底
func TestHandleSearchCve_ParameterNormalization(t *testing.T) {
	// page 负数 → 兜底 0；per_page=99 → 10；sort=bad → DESC
	c, tok := setupAPITest(t, map[string]string{"/search/cve/": listHTML})
	rec := httptest.NewRecorder()
	handleSearchCve(c).ServeHTTP(rec, authReq("GET", "/api/search-cve?keyword=x&page=-5&per_page=99&sort=bad", tok))
	if rec.Code != http.StatusOK {
		t.Errorf("非法参数应兜底 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}

	// per_page=30 合法分支
	c2, tok2 := setupAPITest(t, map[string]string{"/search/cve/": listHTML})
	rec2 := httptest.NewRecorder()
	handleSearchCve(c2).ServeHTTP(rec2, authReq("GET", "/api/search-cve?keyword=x&per_page=30&sort=ASC", tok2))
	if rec2.Code != http.StatusOK {
		t.Errorf("per_page=30 应 200，实际 %d", rec2.Code)
	}
}

// handleExploitDetail: id 无 WLB- 前缀 → 自动补全（经 mux 路由使 Vars["id"] 有值）
func TestHandleExploitDetail_PrefixCompletion(t *testing.T) {
	// 路径参数 id=123（无 WLB- 前缀），handler 补全为 WLB-123，请求 /issue/WLB-123
	c, tok := setupAPITest(t, map[string]string{"/issue/WLB-123": cveHTML})
	rec := httptest.NewRecorder()
	// 经 mux 路由匹配 {id}，使 mux.Vars(r)["id"]="123"
	req := authReq("GET", "/api/exploit/123", tok)
	// 用 mux.SetURLVars 注入路由变量（避免完整 router 构造）
	req = muxSetVars(req, map[string]string{"id": "123"})
	handleExploitDetail(c).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("无前缀 id 应补全后 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
}

// handleCveDetail / handleAuthorProfile 经 mux Vars 走成功路径
func TestHandleCveDetail_WithVars(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/cveshow/CVE-2024-1": cveHTML})
	rec := httptest.NewRecorder()
	req := muxSetVars(authReq("GET", "/api/cve/CVE-2024-1", tok), map[string]string{"id": "CVE-2024-1"})
	handleCveDetail(c).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("应 200，实际 %d", rec.Code)
	}
}

func TestHandleAuthorProfile_WithVars(t *testing.T) {
	c, tok := setupAPITest(t, map[string]string{"/author/tester/1/": authorHTML})
	rec := httptest.NewRecorder()
	req := muxSetVars(authReq("GET", "/api/author/tester", tok), map[string]string{"id": "tester"})
	handleAuthorProfile(c).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("应 200，实际 %d body=%s", rec.Code, rec.Body.String())
	}
}

// muxSetVars 用 gorilla/mux 的内部机制注入路由变量到 *http.Request。
// 这样直接调用 handler（不经 router.ServeHTTP）时 mux.Vars(r) 也能取到值，
// 避免为每个 {id} 路由构造完整 mux.Router。
// （已移至文件顶部与 muxSetVars 定义合并）
