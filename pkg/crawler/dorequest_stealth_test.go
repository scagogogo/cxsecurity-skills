package crawler

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDoRequest_InjectsStealthHeaders(t *testing.T) {
	var capturedUA, capturedAccept, capturedSecChUa, capturedReferer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedUA = r.Header.Get("User-Agent")
		capturedAccept = r.Header.Get("Accept")
		capturedSecChUa = r.Header.Get("Sec-Ch-Ua")
		capturedReferer = r.Header.Get("Referer")
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "<html>ok</html>")
	}))
	defer srv.Close()

	// 用自定义 baseURL + 关闭抖动（避免测试变慢）
	c := NewClient(WithJitter(0, 0))
	c.baseURL = srv.URL

	_, err := c.GetPage("/test")
	if err != nil {
		t.Fatalf("GetPage 失败: %v", err)
	}

	if capturedUA == "" {
		t.Error("未注入 User-Agent")
	}
	// UA 应来自池（含 Chrome/Firefox/Edg/Safari 之一），而非旧的 Chrome/91
	if strings.Contains(capturedUA, "Chrome/91.") {
		t.Errorf("仍使用过期 UA: %s", capturedUA)
	}
	if !strings.Contains(capturedAccept, "text/html") {
		t.Errorf("Accept 头异常: %s", capturedAccept)
	}
	if capturedReferer == "" {
		t.Error("未注入 Referer")
	}
	// Chrome/Edge 有 Sec-Ch-Ua，Firefox/Safari 无——UA 含 Chromium 系时应有
	if strings.Contains(capturedUA, "Chrome/") && !strings.Contains(capturedUA, "Firefox/") {
		if capturedSecChUa == "" {
			t.Errorf("Chromium 系 UA 应注入 Sec-Ch-Ua，UA=%s", capturedUA)
		}
	}
}

func TestDoRequest_CustomHeaderOverridesProfile(t *testing.T) {
	var capturedUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedUA = r.Header.Get("User-Agent")
		w.WriteHeader(200)
	}))
	defer srv.Close()

	c := NewClient(WithJitter(0, 0), WithHeader("User-Agent", "MyCustomAgent/1.0"))
	c.baseURL = srv.URL

	_, _ = c.GetPage("/test")
	if capturedUA != "MyCustomAgent/1.0" {
		t.Errorf("自定义头应覆盖指纹 UA，实际: %s", capturedUA)
	}
}

func TestDoRequest_JitterDelaysRequest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	c := NewClient(WithJitter(80*time.Millisecond, 120*time.Millisecond))
	c.baseURL = srv.URL

	start := time.Now()
	_, _ = c.GetPage("/test")
	elapsed := time.Since(start)

	if elapsed < 80*time.Millisecond {
		t.Errorf("抖动未生效，请求耗时 %v 短于下限 80ms", elapsed)
	}
}

func TestDoRequest_JitterDisabledWhenZero(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	c := NewClient(WithJitter(0, 0))
	c.baseURL = srv.URL

	start := time.Now()
	_, _ = c.GetPage("/test")
	elapsed := time.Since(start)

	if elapsed > 200*time.Millisecond {
		t.Errorf("抖动关闭后请求仍慢 %v，应快速返回", elapsed)
	}
}

func TestDoRequest_CookieJarPersists(t *testing.T) {
	var hitCount int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount++
		// 首次响应设置 Cookie，后续请求应自动携带
		if hitCount == 1 {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc123"})
		}
		cookie := r.Header.Get("Cookie")
		if hitCount > 1 && !strings.Contains(cookie, "session=abc123") {
			t.Errorf("第 %d 次请求未携带 Cookie，实际: %s", hitCount, cookie)
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()

	c := NewClient(WithJitter(0, 0))
	c.baseURL = srv.URL

	_, _ = c.GetPage("/first")
	_, _ = c.GetPage("/second")
	if hitCount != 2 {
		t.Errorf("请求次数错误: %d，期望 2", hitCount)
	}
}
