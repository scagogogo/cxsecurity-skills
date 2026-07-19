package crawler

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestCookieWarmup_FetchesSetCookie(t *testing.T) {
	// 模拟 cxsecurity 首页下发 Set-Cookie
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "real_session_from_server"})
		w.WriteHeader(200)
	}))
	defer srv.Close()

	jar, _ := cookiejar.New(nil)
	w := newCookieWarmer(jar, srv.URL, func(method, u string) (*http.Response, error) {
		req, _ := http.NewRequest(method, u, nil)
		req.Header.Set("User-Agent", "UA")
		// 用带 jar 的 client，使 Set-Cookie 写入 jar
		cli := &http.Client{Jar: jar}
		return cli.Do(req)
	})

	if err := w.warmupOnce("UA"); err != nil {
		t.Fatalf("预热失败: %v", err)
	}
	// 验证 jar 中拿到了真实 cookie
	parsed, _ := url.Parse(srv.URL)
	cookies := jar.Cookies(parsed)
	found := false
	for _, c := range cookies {
		if c.Name == "PHPSESSID" && c.Value == "real_session_from_server" {
			found = true
		}
	}
	if !found {
		t.Errorf("预热后 Jar 应含服务器下发的 PHPSESSID，实际: %v", cookies)
	}
}

func TestCookieWarmup_OnceOnly(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(200)
	}))
	defer srv.Close()
	jar, _ := cookiejar.New(nil)
	w := newCookieWarmer(jar, srv.URL, func(method, u string) (*http.Response, error) {
		req, _ := http.NewRequest(method, u, nil)
		cli := &http.Client{Jar: jar}
		return cli.Do(req)
	})
	_ = w.warmupOnce("UA")
	_ = w.warmupOnce("UA")
	_ = w.warmupOnce("UA")
	if calls != 1 {
		t.Errorf("warmupOnce 应只发一次请求，实际 %d 次", calls)
	}
}

func TestCookieWarmup_NilJarNoPanic(t *testing.T) {
	// nil jar 应直接标记 warmed 返回，不发请求
	w := newCookieWarmer(nil, "https://example.com", nil)
	if err := w.warmupOnce("UA"); err != nil {
		t.Errorf("nil jar 不应报错: %v", err)
	}
}

func TestEnsureJarCreated(t *testing.T) {
	if ensureJarCreated(nil) == nil {
		t.Error("nil 入参应创建新 jar")
	}
	existing, _ := cookiejar.New(nil)
	if ensureJarCreated(existing) != existing {
		t.Error("非 nil 入参应原样返回")
	}
}
