package crawler

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestDetectIDSBlock_RedirectToBlockPath(t *testing.T) {
	req := &http.Request{URL: &url.URL{Path: "/ids/block/abc"}}
	resp := &http.Response{Request: req}
	if !detectIDSBlock(resp, nil) {
		t.Error("重定向到 /ids/block/ 应识别为 IDS 拦截")
	}
}

func TestDetectIDSBlock_SecurityCheckBody(t *testing.T) {
	body := []byte("<html><title>Security check</title><body>recaptcha here</body></html>")
	resp := &http.Response{Request: &http.Request{URL: &url.URL{Path: "/wlb/"}}}
	if !detectIDSBlock(resp, body) {
		t.Error("含 Security check 的小响应体应识别为 IDS 拦截")
	}
}

func TestDetectIDSBlock_NormalPage(t *testing.T) {
	// 正常页面：路径非拦截页、响应体大、无拦截关键词
	body := []byte(strings.Repeat("x", 58000))
	resp := &http.Response{Request: &http.Request{URL: &url.URL{Path: "/wlb/exploit1"}}}
	if detectIDSBlock(resp, body) {
		t.Error("正常大页面不应被误判为 IDS 拦截")
	}
}

func TestDetectIDSBlock_NilResp(t *testing.T) {
	if detectIDSBlock(nil, nil) {
		t.Error("nil resp 不应 panic 也不应误判")
	}
}

func TestDetectIDSBlock_NilRequestNoPanic(t *testing.T) {
	// resp 非 nil 但 Request 为 nil（防御性），不应 panic
	resp := &http.Response{Request: nil}
	if detectIDSBlock(resp, nil) {
		t.Error("Request 为 nil 的空响应不应误判为 IDS 拦截")
	}
}
