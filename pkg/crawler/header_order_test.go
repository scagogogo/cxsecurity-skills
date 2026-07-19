package crawler

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHeaderOrderTripper_ReordersHeaders(t *testing.T) {
	var seen []string
	// 底层 RoundTripper 记录收到头的顺序（按 chromeHeaderOrder 顺序捕获存在的头）
	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		for _, name := range chromeHeaderOrder {
			if _, ok := req.Header[http.CanonicalHeaderKey(name)]; ok {
				seen = append(seen, name)
			}
		}
		return &http.Response{StatusCode: 200, Body: http.NoBody, Header: make(http.Header)}, nil
	})
	rt := newHeaderOrderTripper(base, nil)
	req := httptest.NewRequest("GET", "https://example.com/", nil)
	// 故意乱序设置
	req.Header.Set("Priority", "u=0, i")
	req.Header.Set("User-Agent", "UA")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Sec-Ch-Ua", `"Chromium"`)
	req.Header.Set("Cookie", "a=1")

	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip 失败: %v", err)
	}
	// User-Agent 必须出现在 Priority 之前（chromeHeaderOrder 中 UA 在 Priority 前）
	idxUA := indexOf(seen, "User-Agent")
	idxPriority := indexOf(seen, "Priority")
	if idxUA < 0 || idxPriority < 0 {
		t.Fatalf("未捕获到 UA/Priority，seen=%v", seen)
	}
	if idxUA >= idxPriority {
		t.Errorf("User-Agent(idx=%d) 应在 Priority(idx=%d) 之前，seen=%v", idxUA, idxPriority, seen)
	}
}

func TestHeaderOrderTripper_NilBaseFallback(t *testing.T) {
	// nil base 应回退到 DefaultTransport，不 panic
	rt := newHeaderOrderTripper(nil, nil)
	if rt == nil {
		t.Fatal("nil base 不应返回 nil RoundTripper")
	}
}

func TestHeaderOrderTripper_PreservesUnknownHeaders(t *testing.T) {
	// 未在 order 中的头应保留
	var gotCustom string
	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		gotCustom = req.Header.Get("X-Custom-Header")
		return &http.Response{StatusCode: 200, Body: http.NoBody, Header: make(http.Header)}, nil
	})
	rt := newHeaderOrderTripper(base, nil)
	req := httptest.NewRequest("GET", "https://example.com/", nil)
	req.Header.Set("X-Custom-Header", "keep-me")
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip 失败: %v", err)
	}
	if gotCustom != "keep-me" {
		t.Errorf("未知头应保留，实际: %q", gotCustom)
	}
}

// roundTripFunc 把函数适配为 http.RoundTripper
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func indexOf(s []string, v string) int {
	for i, x := range s {
		if x == v {
			return i
		}
	}
	return -1
}
