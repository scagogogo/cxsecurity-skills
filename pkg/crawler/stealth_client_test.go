package crawler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewStealthClient_Defaults(t *testing.T) {
	s := NewStealthClient()
	if s.GetBaseURL() != "https://cxsecurity.com" {
		t.Errorf("baseURL 错误: %s", s.GetBaseURL())
	}
	if s.profile.UserAgent == "" {
		t.Error("profile UA 为空")
	}
	if s.profile.TLSProfile == "" {
		t.Error("profile 未绑定 TLSProfile")
	}
	if s.cookieJar == nil {
		t.Error("cookieJar 为 nil")
	}
	if s.httpClient == nil {
		t.Error("httpClient 为 nil")
	}
}

func TestStealthClient_GetPage_IDSBlock(t *testing.T) {
	// 模拟 IDS 拦截响应
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<title>Security check</title>recaptcha"))
	}))
	defer srv.Close()
	s := NewStealthClient()
	s.baseURL = srv.URL
	s.warmed = true // 跳过预热，避免联网
	s.jitterMin, s.jitterMax = 0, 0

	_, err := s.GetPage("/wlb/")
	if err == nil || !strings.Contains(err.Error(), "IDS") {
		t.Errorf("应返回 IDS 拦截错误，实际: %v", err)
	}
}

func TestStealthClient_GetPage_Normal(t *testing.T) {
	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(strings.Repeat("x", 58000)))
	}))
	defer srv.Close()
	s := NewStealthClient()
	s.baseURL = srv.URL
	s.warmed = true
	s.jitterMin, s.jitterMax = 0, 0

	content, err := s.GetPage("/wlb/")
	if err != nil {
		t.Fatalf("正常请求应成功: %v", err)
	}
	if len(content) != 58000 {
		t.Errorf("响应体长度错误: %d", len(content))
	}
	if gotUA == "" {
		t.Error("服务端未收到 UA 头")
	}
}

func TestStealthClient_DumpHeaders(t *testing.T) {
	s := NewStealthClient()
	h := s.DumpHeaders()
	if h["User-Agent"] == "" {
		t.Error("DumpHeaders 应返回 User-Agent")
	}
	if h["Sec-Fetch-Site"] != "same-origin" {
		t.Errorf("带 referer 时 Sec-Fetch-Site 应为 same-origin，实际: %s", h["Sec-Fetch-Site"])
	}
}

func TestStealthClient_GetPage_RetriesOn5xx(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls < 2 {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(strings.Repeat("x", 58000)))
	}))
	defer srv.Close()
	s := NewStealthClient()
	s.baseURL = srv.URL
	s.warmed = true
	s.jitterMin, s.jitterMax = 0, 0
	// 加速退避，避免测试慢
	s.backoff = newBackoffPolicy(3, 1, 1, nil)

	content, err := s.GetPage("/wlb/")
	if err != nil {
		t.Fatalf("5xx 后重试应最终成功: %v", err)
	}
	if len(content) != 58000 {
		t.Errorf("响应体长度错误: %d", len(content))
	}
	if calls < 2 {
		t.Errorf("应至少重试一次，实际调用 %d 次", calls)
	}
}
