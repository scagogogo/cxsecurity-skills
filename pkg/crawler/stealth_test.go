package crawler

import (
	"math/rand"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestUserAgentPool_NonEmptyAndModern(t *testing.T) {
	if len(userAgentPool) == 0 {
		t.Fatal("UA 池为空")
	}
	for i, p := range userAgentPool {
		if p.UserAgent == "" {
			t.Errorf("第 %d 个 profile UA 为空", i)
		}
		// 必须不包含过期的 Chrome/91 等旧版本
		if strings.Contains(p.UserAgent, "Chrome/91.") || strings.Contains(p.UserAgent, "Chrome/92.") {
			t.Errorf("第 %d 个 UA 含过期版本: %s", i, p.UserAgent)
		}
		// 至少包含一个主流浏览器标识
		ok := strings.Contains(p.UserAgent, "Chrome/") || strings.Contains(p.UserAgent, "Firefox/") ||
			strings.Contains(p.UserAgent, "Edg/") || strings.Contains(p.UserAgent, "Safari/")
		if !ok {
			t.Errorf("第 %d 个 UA 非主流浏览器: %s", i, p.UserAgent)
		}
		// 每个 profile 必须绑定 TLS 指纹，避免 TLS 层与 HTTP 层指纹矛盾
		if p.TLSProfile == "" {
			t.Errorf("第 %d 个 profile 缺少 TLSProfile 绑定", i)
		}
	}
}

func TestPickBrowserProfile_RangeValid(t *testing.T) {
	r := newSeededRand()
	for i := 0; i < 20; i++ {
		p := pickBrowserProfile(r)
		if p.UserAgent == "" {
			t.Fatal("pickBrowserProfile 返回空 UA")
		}
		found := false
		for _, candidate := range userAgentPool {
			// browserProfile 含 slice 字段不可直接 ==，按 UA 比对
			if candidate.UserAgent == p.UserAgent {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("选出的 profile 不在池中: %+v", p)
		}
	}
}

func TestPickBrowserProfile_NilRandFallback(t *testing.T) {
	// nil 随机源应返回兜底值，不 panic
	p := pickBrowserProfile(nil)
	if p.UserAgent == "" {
		t.Fatal("nil rand 兜底返回空 UA")
	}
}

func TestApplyBrowserHeaders_Complete(t *testing.T) {
	p := browserProfile{
		UserAgent:  "Mozilla/5.0 TestUA",
		SecChUa:    `"Chromium";v="126"`,
		Platform:   `"Linux"`,
		AcceptLang: "en-US,en;q=0.9",
	}
	req := httptest.NewRequest("GET", "https://example.com/", nil)
	p.applyBrowserHeaders(req, "https://example.com/prev")

	required := []string{
		"User-Agent", "Accept", "Accept-Language",
		"Upgrade-Insecure-Requests", "Sec-Fetch-Dest", "Sec-Fetch-Mode",
		"Sec-Fetch-Site", "Sec-Fetch-User", "Sec-Ch-Ua", "Sec-Ch-Ua-Mobile",
		"Sec-Ch-Ua-Platform", "Referer",
	}
	for _, h := range required {
		if req.Header.Get(h) == "" {
			t.Errorf("缺失请求头: %s", h)
		}
	}
	// Accept-Encoding 必须不手动设置：交由 net/http Transport 自动协商 gzip 并透明解压
	// 手动设置会导致 Transport 认为用户自行处理压缩，返回未解压的压缩字节
	if req.Header.Get("Accept-Encoding") != "" {
		t.Errorf("Accept-Encoding 不应手动设置（交由 Transport 自动处理）: %s", req.Header.Get("Accept-Encoding"))
	}
	if req.Header.Get("User-Agent") != "Mozilla/5.0 TestUA" {
		t.Errorf("User-Agent 注入错误: %s", req.Header.Get("User-Agent"))
	}
	if req.Header.Get("Referer") != "https://example.com/prev" {
		t.Errorf("Referer 注入错误: %s", req.Header.Get("Referer"))
	}
}

func TestApplyBrowserHeaders_NoSecChUaForFirefoxSafari(t *testing.T) {
	// Firefox/Safari 不发 Sec-Ch-Ua（SecChUa 为空），不应注入
	p := browserProfile{
		UserAgent:  "Mozilla/5.0 Firefox/127.0",
		SecChUa:    "",
		Platform:   `"Windows"`,
		AcceptLang: "en-US,en;q=0.9",
	}
	req := httptest.NewRequest("GET", "https://example.com/", nil)
	p.applyBrowserHeaders(req, "")
	if req.Header.Get("Sec-Ch-Ua") != "" {
		t.Errorf("Firefox 不应注入 Sec-Ch-Ua，实际: %s", req.Header.Get("Sec-Ch-Ua"))
	}
}

func TestApplyBrowserHeaders_NoRefererWhenEmpty(t *testing.T) {
	p := userAgentPool[0]
	req := httptest.NewRequest("GET", "https://example.com/", nil)
	p.applyBrowserHeaders(req, "")
	if req.Header.Get("Referer") != "" {
		t.Errorf("空 referer 不应注入 Referer 头")
	}
}

func TestJitterSleep_BoundsAndZero(t *testing.T) {
	r := newSeededRand()
	// 零区间应立即返回
	start := time.Now()
	jitterSleep(r, 0, 0)
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Errorf("零区间抖动耗时 %v，应立即返回", elapsed)
	}
	// 正常区间应在 [min, max] 内
	start = time.Now()
	jitterSleep(r, 30*time.Millisecond, 60*time.Millisecond)
	elapsed := time.Since(start)
	if elapsed < 30*time.Millisecond {
		t.Errorf("抖动 %v 短于下限 30ms", elapsed)
	}
	if elapsed > 200*time.Millisecond {
		t.Errorf("抖动 %v 远超上限 60ms（容差 140ms）", elapsed)
	}
}

func TestJitterSleep_InvalidRange(t *testing.T) {
	r := newSeededRand()
	// max < min 应立即返回不 panic
	start := time.Now()
	jitterSleep(r, 100*time.Millisecond, 50*time.Millisecond)
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Errorf("非法区间抖动耗时 %v，应立即返回", elapsed)
	}
}

func TestNewSeededRand_NonNil(t *testing.T) {
	r := newSeededRand()
	if r == nil {
		t.Fatal("newSeededRand 返回 nil")
	}
	// 验证可产生 0-池大小范围的值不越界
	_ = r.Intn(userAgentPoolSize())
}

// 确保未使用的导入不被标记（math/rand 用于类型断言预留）
var _ = rand.New

func TestApplyBrowserHeaders_FullClientHintsForChrome(t *testing.T) {
	// Chrome/Edge profile（SecChUa 非空）应注入完整 Client Hints 与 Priority
	p := browserProfile{
		UserAgent:              "Mozilla/5.0 Chrome/126.0.0.0",
		SecChUa:                `"Chromium";v="126"`,
		SecChUaFullVersionList: `"Chromium";v="126.0.6478.126"`,
		Platform:               `"Windows"`,
		AcceptLang:             "en-US,en;q=0.9",
	}
	req := httptest.NewRequest("GET", "https://example.com/", nil)
	p.applyBrowserHeaders(req, "https://example.com/prev")

	if got := req.Header.Get("Sec-Ch-Ua-Full-Version-List"); got == "" {
		t.Error("Chrome profile 应注入 Sec-Ch-Ua-Full-Version-List")
	}
	if got := req.Header.Get("Priority"); got == "" {
		t.Error("应注入 Priority 头（Chrome 120+ 导航请求特征）")
	}
	// 有 referer 时 Sec-Fetch-Site 应为 same-origin
	if got := req.Header.Get("Sec-Fetch-Site"); got != "same-origin" {
		t.Errorf("有 referer 时 Sec-Fetch-Site 应为 same-origin，实际: %s", got)
	}
}

func TestApplyBrowserHeaders_NoFullClientHintsForFirefox(t *testing.T) {
	// Firefox profile（SecChUa 为空）不应注入任何 Sec-Ch-* 头
	p := browserProfile{
		UserAgent:  "Mozilla/5.0 Firefox/127.0",
		SecChUa:    "",
		Platform:   `"Windows"`,
		AcceptLang: "en-US,en;q=0.9",
	}
	req := httptest.NewRequest("GET", "https://example.com/", nil)
	p.applyBrowserHeaders(req, "")

	if got := req.Header.Get("Sec-Ch-Ua"); got != "" {
		t.Errorf("Firefox 不应注入 Sec-Ch-Ua，实际: %s", got)
	}
	if got := req.Header.Get("Sec-Ch-Ua-Full-Version-List"); got != "" {
		t.Errorf("Firefox 不应注入 Sec-Ch-Ua-Full-Version-List，实际: %s", got)
	}
	// 无 referer 时 Sec-Fetch-Site 应为 none
	if got := req.Header.Get("Sec-Fetch-Site"); got != "none" {
		t.Errorf("无 referer 时 Sec-Fetch-Site 应为 none，实际: %s", got)
	}
}

func TestApplyBrowserHeaders_InitCookieInjection(t *testing.T) {
	// 首请求（无已有 Cookie）应注入模拟 PHPSESSID
	p := browserProfile{
		UserAgent:   "Mozilla/5.0 Chrome/126.0.0.0",
		SecChUa:     `"Chromium";v="126"`,
		Platform:    `"Windows"`,
		AcceptLang:  "en-US,en;q=0.9",
		InitCookies: []string{"PHPSESSID=abc123", "csrf_token=xyz"},
	}
	req := httptest.NewRequest("GET", "https://example.com/", nil)
	p.applyBrowserHeaders(req, "")

	got := req.Header.Get("Cookie")
	if got == "" {
		t.Fatal("首请求应注入初始 Cookie")
	}
	if !strings.Contains(got, "PHPSESSID=abc123") {
		t.Errorf("初始 Cookie 缺少 PHPSESSID: %s", got)
	}
	if !strings.Contains(got, "csrf_token=xyz") {
		t.Errorf("初始 Cookie 缺少 csrf_token: %s", got)
	}
}

func TestApplyBrowserHeaders_NoCookieOverwrite(t *testing.T) {
	// 若请求已有 Cookie 头（Jar 已注入），不应覆盖
	p := browserProfile{
		UserAgent:   "Mozilla/5.0 Chrome/126.0.0.0",
		SecChUa:     `"Chromium";v="126"`,
		Platform:    `"Windows"`,
		AcceptLang:  "en-US,en;q=0.9",
		InitCookies: []string{"PHPSESSID=seed"},
	}
	req := httptest.NewRequest("GET", "https://example.com/", nil)
	req.Header.Set("Cookie", "PHPSESSID=real_from_server")
	p.applyBrowserHeaders(req, "")

	if got := req.Header.Get("Cookie"); got != "PHPSESSID=real_from_server" {
		t.Errorf("已有 Cookie 不应被初始种子覆盖，实际: %s", got)
	}
}

func TestJoinCookies(t *testing.T) {
	if got := joinCookies(nil); got != "" {
		t.Errorf("空输入应返回空字符串，实际: %q", got)
	}
	if got := joinCookies([]string{"a=1"}); got != "a=1" {
		t.Errorf("单元素应原样返回，实际: %q", got)
	}
	if got := joinCookies([]string{"a=1", "b=2", "c=3"}); got != "a=1; b=2; c=3" {
		t.Errorf("多元素应用 '; ' 连接，实际: %q", got)
	}
}

func TestUserAgentPool_AcceptLanguageDiversity(t *testing.T) {
	// 7 个 profile 的 Accept-Language 不应全是同一个值（语言指纹集中度过高）
	seen := make(map[string]bool)
	for _, p := range userAgentPool {
		seen[p.AcceptLang] = true
	}
	if len(seen) < 3 {
		t.Errorf("Accept-Language 多样性不足：仅 %d 个不同值，应至少 3 个", len(seen))
	}
}

func TestUserAgentPool_InitCookiesPresent(t *testing.T) {
	// 每个 profile 都应有初始 Cookie（PHPSESSID），使首请求不像无 cookie 爬虫
	for i, p := range userAgentPool {
		if len(p.InitCookies) == 0 {
			t.Errorf("第 %d 个 profile 缺少初始 Cookie", i)
		}
		foundPHPSESSID := false
		for _, c := range p.InitCookies {
			if strings.HasPrefix(c, "PHPSESSID=") {
				foundPHPSESSID = true
				break
			}
		}
		if !foundPHPSESSID {
			t.Errorf("第 %d 个 profile 初始 Cookie 缺少 PHPSESSID", i)
		}
	}
}
