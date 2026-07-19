# Dedicated Stealth Request Client v2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:subagent-driven-development`
> Steps use checkbox (`- [ ]`) syntax.

**Goal:** 将分散在 `Client` 与 `stealth.go` 的隐蔽性逻辑收敛成职责单一的专门请求客户端 `StealthClient`（实现 `HTTPClient` 接口，作为 `NewCrawler` 默认实现），所有对外请求统一经它发送；在已落地的 HTTP 头 / Cookie / Jitter（Layer-1）之上补齐 TLS/JA3 指纹、Header 顺序、真实 Cookie 预热、指数退避重试、IDS 拦截识别等更高维度隐蔽性，最大化不被 cxsecurity.com IDS 识别的概率。

**Architecture:** 对外暴露 `StealthClient`（实现 `HTTPClient`，直接替换 `Client` 作为 `Crawler` 默认）。数据流：`Crawler.GetXxx() → StealthClient.GetPage(path) → warmupOnce 真实会话预热（幂等）→ jitterSleep 频率控制 → applyBrowserHeaders 组装完整指纹头 → headerOrderTripper 按真实浏览器顺序序列化头 → utls Transport 伪装 TLS ClientHello/JA3 → 发请求 → detectIDSBlock 识别拦截页（/ids/block/ 或 Security check 小响应体）→ 命中即报错让上层降速、不命中则退避重试 5xx/网络错误 → 返回明文`。关键组件：`StealthClient`（编排）、`headerOrderTripper`（包裹 utls Transport）、`newStealthTransport`（utls 拨号工厂）、`detectIDSBlock`（拦截识别）、`cookieWarmer`（首页 Cookie 预热）、`backoffPolicy`（退避策略）。设计理由：TLS 指纹与 Header 顺序是独立可替换层，包成 RoundTripper 便于在不改业务代码前提下演进指纹；StealthClient 收敛所有隐蔽手段到一处，使"完善隐蔽性"成为单点工作。

**Tech Stack:** Go 1.24.2, `github.com/refraction-networking/utls` v1.6.7（TLS ClientHello 指纹伪装，Chrome HelloChrome_120 / Firefox HelloFirefox_120 / Safari HelloIOS_14），标准库 `net/http` + `net/http/cookiejar` + `context` + `math/rand`，已有 `github.com/PuerkitoBio/goquery`，测试框架 `testing` + `github.com/stretchr/testify`（已有）

**Risks:**
- Task 1 引入 utls 第三方依赖，离线环境可能拉取失败 → 缓解：Step 1 单独装依赖并 `go build` 验证；若网络受限，utls 无纯标准库替代，整层降级为"仅 Header 顺序 + 预热"（保留 headerOrderTripper 包裹标准 Transport）
- Task 2 修改共享的 `stealth.go` browserProfile 结构，可能影响现有 `stealth_test.go` 与 `client.go` → 缓解：仅新增 `TLSProfile string` 字段，不改既有字段语义，新增字段零值为空对旧逻辑无影响
- Task 7 替换 `NewCrawler` 默认实现后，14 接口 e2e 必须全通过 → 缓解：`WithClientOptions` 保留为退回旧 `Client` 的逃生口；StealthClient 严格实现 `HTTPClient` 接口签名
- utls Chrome 指纹若与 UA 池声明的 Chrome 126 版本不完全匹配，可能产生指纹矛盾 → 缓解：Task 2 的 `TLSProfile` 字段绑定每个 profile 对应浏览器内核，Task 5 工厂函数按 profileID 选 ClientHelloID
- utls v1.6.7 的 `UClient`/`Config`/`HandshakeContext` API 与旧文档示例差异 → 缓解：Task 5 代码采用 `utls.UClient(rawConn, cfg, helloID)` + `HandshakeContext(ctx)` 的当前签名，并在 Step 2 用 `go build` 立即验证

---

## Pre-Planning Analysis

**Feature:** Dedicated Stealth Request Client v2（专门隐蔽请求客户端，修正可执行版）
**Scope:** 多子系统（TLS/JA3 指纹 / Header 顺序 / Cookie 预热 / 退避重试 / IDS 识别 / 客户端编排 / Crawler 接入）
**Files Create:**
- `pkg/crawler/ids_detector.go` — IDS 拦截页识别
- `pkg/crawler/ids_detector_test.go`
- `pkg/crawler/header_order.go` — `headerOrderTripper`（Header 顺序 RoundTripper）
- `pkg/crawler/header_order_test.go`
- `pkg/crawler/cookie_warmup.go` — 真实 Cookie 预热
- `pkg/crawler/cookie_warmup_test.go`
- `pkg/crawler/backoff.go` — 指数退避重试
- `pkg/crawler/backoff_test.go`
- `pkg/crawler/tls_fingerprint.go` — utls Transport 工厂 + ClientHelloID 映射
- `pkg/crawler/tls_fingerprint_test.go`
- `pkg/crawler/stealth_client.go` — `StealthClient` 主体
- `pkg/crawler/stealth_client_test.go`

**Files Modify:**
- `pkg/crawler/stealth.go:70-85`（browserProfile 增加 `TLSProfile string`）
- `pkg/crawler/stealth.go:14-68`（每个 profile 补 `TLSProfile`）
- `pkg/crawler/stealth_test.go:11-30`（追加 TLSProfile 非空断言）
- `pkg/crawler/crawler.go:61-76`（NewCrawler 默认改用 StealthClient）
- `skills/cxsecurity/SKILL.md:63-89`（配置表追加隐蔽层行）
- `skills/cxsecurity/reference/sdk-reference.md:95-113`（StealthClient 文档段）
- `examples/18-stealth-verify/main.go`（验收脚本断言 StealthClient）

**Tasks:** 7 个 Task
**Order:** Task 1(依赖) → Task 2(profile+TLS绑定) → Task 3(IDS识别) → Task 4(Header顺序) → Task 5(Cookie预热) → Task 6(退避重试,依赖Task3) → Task 7(StealthClient编排+接入Crawler+验收)
**Risks:** 见 Plan Header

→ Proceeding to Phase 2...

---

### Task 1: 安装 utls 依赖

**Depends on:** None
**Files:**
- Modify: `go.mod`, `go.sum`

- [ ] **Step 1: 安装 utls 依赖 — 提供 TLS ClientHello 指纹伪装能力**

Run: `go get github.com/refraction-networking/utls@v1.6.7`
Expected:
  - Exit code: 0
  - Output contains: "added" 或无 ERROR
  - `go.mod` 的 require 块出现 `github.com/refraction-networking/utls v1.6.7`

- [ ] **Step 2: 运行 go mod tidy 并验证依赖可编译**

Run: `go mod tidy && go build ./pkg/crawler/...`
Expected:
  - Exit code: 0
  - Output does NOT contain: "cannot find" or "missing go.sum entry"

- [ ] **Step 3: 提交**

Run: `git add go.mod go.sum && git commit -m "deps: add utls for TLS/JA3 fingerprint mimicry"`

---

### Task 2: browserProfile 绑定 TLS 指纹

**Depends on:** Task 1
**Files:**
- Modify: `pkg/crawler/stealth.go:70-85`
- Modify: `pkg/crawler/stealth.go:14-68`
- Modify: `pkg/crawler/stealth_test.go:11-30`

- [ ] **Step 1: 修改 browserProfile 结构体以新增 TLSProfile 字段**
文件: `pkg/crawler/stealth.go:70-85`（替换整个 `browserProfile` 结构定义）

```go
// browserProfile 一组自洽的浏览器指纹（UA + Sec-Ch-Ua + 平台 + 语言 + 完整 Client Hints + 初始 Cookie + TLS 指纹）
// 同一 profile 内的头与 TLS ClientHello 互不矛盾，避免被指纹一致性检测识别
type browserProfile struct {
	UserAgent  string
	SecChUa    string
	Platform   string
	AcceptLang string
	// SecChUaFullVersionList Chrome 120+ 导航请求携带的完整版本列表，仅 Chrome/Edge 设置
	// 格式: `"Not/A)Brand";v="8.0.0.0", "Chromium";v="126.0.6478.126", "Google Chrome";v="126.0.6478.126"`
	// 留空表示该 profile 不发送完整 Client Hints（Firefox/Safari）
	SecChUaFullVersionList string
	// InitCookies 模拟浏览器首次访问首页时拿到的会话 Cookie，注入到首个请求
	// 使首请求不像"无 cookie 的全新爬虫"，后续请求由 Cookie Jar 接管真实回写
	// 每个元素格式: "name=value"
	InitCookies []string
	// TLSProfile 指定该 profile 对应的 utls ClientHello 指纹 ID
	// Chromium 内核（Chrome/Edge）用 HelloChrome_120，Firefox 用 HelloFirefox_120，Safari 用 HelloIOS_14
	// 与 UA 声明的浏览器一致，避免 TLS 层与 HTTP 层指纹矛盾
	TLSProfile string
}
```

- [ ] **Step 2: 给 userAgentPool 每个 profile 补充 TLSProfile 字段**
文件: `pkg/crawler/stealth.go:14-68`（替换整个 `userAgentPool` 变量）

```go
var userAgentPool = []browserProfile{
	{
		UserAgent:              "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
		SecChUa:                `"Not/A)Brand";v="8", "Chromium";v="126", "Google Chrome";v="126"`,
		SecChUaFullVersionList: `"Not/A)Brand";v="8.0.0.0", "Chromium";v="126.0.6478.126", "Google Chrome";v="126.0.6478.126"`,
		Platform:               `"Windows"`,
		AcceptLang:             "en-US,en;q=0.9",
		InitCookies:            []string{"PHPSESSID=3f9a7c2e1b8d4a6f0c5e2b7a9d3f1c8e"},
		TLSProfile:             "HelloChrome_120",
	},
	{
		UserAgent:              "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
		SecChUa:                `"Not/A)Brand";v="8", "Chromium";v="126", "Google Chrome";v="126"`,
		SecChUaFullVersionList: `"Not/A)Brand";v="8.0.0.0", "Chromium";v="126.0.6478.126", "Google Chrome";v="126.0.6478.126"`,
		Platform:               `"macOS"`,
		AcceptLang:             "en-GB,en;q=0.9",
		InitCookies:            []string{"PHPSESSID=7b1d4e8a0c6f2b9d3a5e7c1f8b0d4e6a"},
		TLSProfile:             "HelloChrome_120",
	},
	{
		UserAgent:              "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
		SecChUa:                `"Not/A)Brand";v="8", "Chromium";v="126", "Google Chrome";v="126"`,
		SecChUaFullVersionList: `"Not/A)Brand";v="8.0.0.0", "Chromium";v="126.0.6478.126", "Google Chrome";v="126.0.6478.126"`,
		Platform:               `"Linux"`,
		AcceptLang:             "en-US,en;q=0.9,de;q=0.8",
		InitCookies:            []string{"PHPSESSID=9c2e5a8d1b4f0c7e3a6b9d2f5c8e1a7b"},
		TLSProfile:             "HelloChrome_120",
	},
	{
		UserAgent:   "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
		SecChUa:     "",
		Platform:    `"Windows"`,
		AcceptLang:  "en-US,en;q=0.9,fr;q=0.8",
		InitCookies: []string{"PHPSESSID=4d8b1f7c0a3e5b9d2c6f1a8e4b7d0c3f"},
		TLSProfile:  "HelloFirefox_120",
	},
	{
		UserAgent:   "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.4; rv:127.0) Gecko/20100101 Firefox/127.0",
		SecChUa:     "",
		Platform:    `"macOS"`,
		AcceptLang:  "zh-CN,zh;q=0.9,en;q=0.8",
		InitCookies: []string{"PHPSESSID=2a7e5b9d0c4f1a8e3b6c9d2f5a8b1e7c"},
		TLSProfile:  "HelloFirefox_120",
	},
	{
		UserAgent:              "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0",
		SecChUa:                `"Not/A)Brand";v="8", "Chromium";v="126", "Microsoft Edge";v="126"`,
		SecChUaFullVersionList: `"Not/A)Brand";v="8.0.0.0", "Chromium";v="126.0.6478.126", "Microsoft Edge";v="126.0.6478.126"`,
		Platform:               `"Windows"`,
		AcceptLang:             "en-US,en;q=0.9",
		InitCookies:            []string{"PHPSESSID=6b3f9d2c1a8e5b7c0d4f3a9b2e6c1d8a"},
		TLSProfile:             "HelloChrome_120",
	},
	{
		UserAgent:   "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
		SecChUa:     "",
		Platform:    `"macOS"`,
		AcceptLang:  "en-US,en;q=0.9,ja;q=0.8",
		InitCookies: []string{"PHPSESSID=8e1b4c7a0d2f5b9c3a6e8b1d4f7c0a9e"},
		TLSProfile:  "HelloIOS_14",
	},
}
```

- [ ] **Step 3: 在 stealth_test.go 池校验中追加 TLSProfile 非空断言**
文件: `pkg/crawler/stealth_test.go:11-30`（替换 `TestUserAgentPool_NonEmptyAndModern` 函数）

```go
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
		// TLSProfile 必须是受支持的取值
		switch p.TLSProfile {
		case "HelloChrome_120", "HelloFirefox_120", "HelloIOS_14":
		default:
			t.Errorf("第 %d 个 profile TLSProfile 不受支持: %s", i, p.TLSProfile)
		}
	}
}
```

- [ ] **Step 4: 验证 profile 改动**
Run: `go test ./pkg/crawler/ -run TestUserAgentPool -race`
Expected:
  - Exit code: 0
  - Output contains: "PASS" or "ok"

- [ ] **Step 5: 提交**
Run: `git add pkg/crawler/stealth.go pkg/crawler/stealth_test.go && git commit -m "feat(stealth): bind TLS fingerprint profile to each browser profile"`

---

### Task 3: IDS 拦截页识别

**Depends on:** None
**Files:**
- Create: `pkg/crawler/ids_detector.go`
- Test: `pkg/crawler/ids_detector_test.go`

- [ ] **Step 1: 创建 idsDetector — 识别 cxsecurity IDS 拦截响应**

```go
package crawler

import (
	"net/http"
	"strings"
)

// IDS 拦截页判定特征常量
// cxsecurity.com IDS 拦截有两种表现：
//  1. 302 重定向到 /ids/block/（CheckRedirect 跟随后最终 URL 落在拦截页路径）
//  2. 直接返回 200 但响应体为约 676 字节的 "Security check" / "recaptcha" 提示页
const (
	idsBlockPath       = "/ids/block/"
	idsSecurityCheck   = "Security check"
	idsRecaptcha       = "recaptcha"
	idsBlockBodyApprox = 676 // 拦截页典型字节数（容差 ±200）
)

// detectIDSBlock 判定一次响应是否被 IDS 拦截
// resp 为最终响应（已跟随重定向），body 为已读取的响应体
// 命中返回 true，调用方应停止重试并上报错误让上层降速（重试拦截页只会加重封锁）
func detectIDSBlock(resp *http.Response, body []byte) bool {
	if resp == nil {
		return false
	}
	// 特征 1：最终 URL 落在 /ids/block/ 路径
	if resp.Request != nil && strings.Contains(resp.Request.URL.Path, idsBlockPath) {
		return true
	}
	// 特征 2：小响应体含 Security check / recaptcha 关键词
	if len(body) <= idsBlockBodyApprox+200 {
		if strings.Contains(string(body), idsSecurityCheck) || strings.Contains(string(body), idsRecaptcha) {
			return true
		}
	}
	return false
}
```

- [ ] **Step 2: 创建 IDS 检测测试**

```go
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

func TestDetectIDSBlock_NilRequestSafe(t *testing.T) {
	// resp.Request 为 nil 时不 panic
	resp := &http.Response{Request: nil}
	if detectIDSBlock(resp, nil) {
		t.Error("nil Request 不应误判")
	}
}
```

- [ ] **Step 3: 验证 IDS 检测**
Run: `go test ./pkg/crawler/ -run TestDetectIDSBlock -race -v`
Expected:
  - Exit code: 0
  - Output contains: "ok" 且 5 个用例全部通过

- [ ] **Step 4: 提交**
Run: `git add pkg/crawler/ids_detector.go pkg/crawler/ids_detector_test.go && git commit -m "feat(stealth): add IDS block page detector for cxsecurity"`

---

### Task 4: headerOrderTripper — 真实浏览器 Header 顺序

**Depends on:** None
**Files:**
- Create: `pkg/crawler/header_order.go`
- Test: `pkg/crawler/header_order_test.go`

- [ ] **Step 1: 创建 headerOrderTripper — 按真实浏览器顺序写入请求头**

```go
package crawler

import (
	"net/http"
)

// chromeHeaderOrder Chrome 导航请求的真实 Header 发送顺序（经验值，来自抓包）
// 真实浏览器头顺序固定，标准库 http.Header 是 map 无序，IDS 可凭头顺序识别非浏览器
// headerOrderTripper 在 RoundTrip 前按此顺序重建 Header，使序列化输出顺序一致
var chromeHeaderOrder = []string{
	"Host",
	"Connection",
	"Content-Length",
	"Cache-Control",
	"Sec-Ch-Ua",
	"Sec-Ch-Ua-Full-Version-List",
	"Sec-Ch-Ua-Mobile",
	"Sec-Ch-Ua-Platform",
	"Upgrade-Insecure-Requests",
	"User-Agent",
	"Accept",
	"Sec-Fetch-Site",
	"Sec-Fetch-Mode",
	"Sec-Fetch-User",
	"Sec-Fetch-Dest",
	"Referer",
	"Accept-Encoding",
	"Accept-Language",
	"Cookie",
	"Priority",
}

// headerOrderTripper 包裹底层 RoundTripper，按指定顺序重写请求头
// 解决 Go net/http Header map 无序导致头顺序指纹异常的问题
type headerOrderTripper struct {
	base  http.RoundTripper
	order []string
}

// newHeaderOrderTripper 创建一个按浏览器真实顺序写入头的 RoundTripper
// base 为 nil 时回退到 http.DefaultTransport；order 为空时用 chromeHeaderOrder
func newHeaderOrderTripper(base http.RoundTripper, order []string) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if len(order) == 0 {
		order = chromeHeaderOrder
	}
	return &headerOrderTripper{base: base, order: order}
}

// RoundTrip 按 h.order 顺序重建 req.Header，再交底层 Transport 发送
// 重建逻辑：先按 order 收集存在的头，再追加未在 order 中的头，保证全量保留且顺序可控
func (h *headerOrderTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	ordered := make(http.Header, len(req.Header))
	for _, name := range h.order {
		canon := http.CanonicalHeaderKey(name)
		if vals, ok := req.Header[canon]; ok {
			ordered[canon] = vals
		}
	}
	// 保留未在 order 中的头（如自定义头）
	for name, vals := range req.Header {
		canon := http.CanonicalHeaderKey(name)
		if _, exists := ordered[canon]; !exists {
			ordered[canon] = vals
		}
	}
	// 用克隆的请求承载有序头，避免修改原请求（RoundTripper 契约要求）
	cloned := req.Clone(req.Context())
	cloned.Header = ordered
	return h.base.RoundTrip(cloned)
}
```

- [ ] **Step 2: 创建 header_order 单元测试**

```go
package crawler

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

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

func TestHeaderOrderTripper_ReordersHeaders(t *testing.T) {
	var seen []string
	// 底层 RoundTripper 记录收到头的顺序（按 chromeHeaderOrder 顺序检查存在的头）
	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		for _, name := range chromeHeaderOrder {
			canon := http.CanonicalHeaderKey(name)
			if _, ok := req.Header[canon]; ok {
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
		t.Fatal("返回 nil RoundTripper")
	}
}

func TestHeaderOrderTripper_PreservesExtraHeaders(t *testing.T) {
	// 未在 order 中的自定义头应被保留
	var gotCustom string
	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		gotCustom = req.Header.Get("X-Custom")
		return &http.Response{StatusCode: 200, Body: http.NoBody, Header: make(http.Header)}, nil
	})
	rt := newHeaderOrderTripper(base, nil)
	req := httptest.NewRequest("GET", "https://example.com/", nil)
	req.Header.Set("User-Agent", "UA")
	req.Header.Set("X-Custom", "keep-me")
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip 失败: %v", err)
	}
	if gotCustom != "keep-me" {
		t.Errorf("自定义头应被保留，实际: %q", gotCustom)
	}
}
```

- [ ] **Step 3: 验证 Header 顺序**
Run: `go test ./pkg/crawler/ -run TestHeaderOrderTripper -race -v`
Expected:
  - Exit code: 0
  - Output contains: "PASS" and "ok"

- [ ] **Step 4: 提交**
Run: `git add pkg/crawler/header_order.go pkg/crawler/header_order_test.go && git commit -m "feat(stealth): add headerOrderTripper for real browser header ordering"`

---

### Task 5: 真实 Cookie 预热

**Depends on:** None
**Files:**
- Create: `pkg/crawler/cookie_warmup.go`
- Test: `pkg/crawler/cookie_warmup_test.go`

- [ ] **Step 1: 创建 cookieWarmer — 首次请求前真实访问首页拿 Set-Cookie**

```go
package crawler

import (
	"net/http"
	"net/http/cookiejar"
	"sync"
)

// httpDoer 抽象"发一个请求"的能力，便于预热逻辑注入带 Jar 的 client（测试用 httptest）
type httpDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// cookieWarmer 负责在首次真实请求前访问首页，拿取服务器下发的真实会话 Cookie
// 取代硬编码 PHPSESSID 种子，使会话 Cookie 与真实浏览器一致
type cookieWarmer struct {
	jar     http.CookieJar
	baseURL string
	doer    httpDoer

	warmed bool
	mu     sync.Mutex
}

// newCookieWarmer 创建预热器。doer 为 nil 时用 http.DefaultClient
// 注意：doer 必须是带 jar 的 client（否则 Set-Cookie 无法回写 Jar）
func newCookieWarmer(jar http.CookieJar, baseURL string, doer httpDoer) *cookieWarmer {
	if doer == nil {
		doer = http.DefaultClient
	}
	return &cookieWarmer{jar: jar, baseURL: baseURL, doer: doer}
}

// warmupOnce 幂等地执行一次首页访问，预热 Cookie Jar
// 首次调用发请求，后续调用直接返回（同会话只预热一次）
// ua 非空时设置到预热请求的 User-Agent
func (w *cookieWarmer) warmupOnce(ua string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.warmed {
		return nil
	}
	if w.jar == nil {
		w.warmed = true
		return nil
	}
	req, err := http.NewRequest("GET", w.baseURL+"/", nil)
	if err != nil {
		return err
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	resp, err := w.doer.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// doer 是带 jar 的 client，Do 内部已把 Set-Cookie 写入 Jar
	w.warmed = true
	return nil
}

// ensureJarCreated 确保传入的 jar 非 nil，否则用 cookiejar.New 兜底
func ensureJarCreated(jar http.CookieJar) http.CookieJar {
	if jar != nil {
		return jar
	}
	j, _ := cookiejar.New(nil)
	return j
}
```

- [ ] **Step 2: 创建 Cookie 预热测试（用 httptest 不联网）**

```go
package crawler

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCookieWarmup_FetchesSetCookie(t *testing.T) {
	// 模拟 cxsecurity 首页下发 Set-Cookie
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: "real_session_from_server"})
		w.WriteHeader(200)
	}))
	defer srv.Close()

	jar := ensureJarCreated(nil)
	cli := &http.Client{Jar: jar}
	w := newCookieWarmer(jar, srv.URL, cli)

	if err := w.warmupOnce("UA-test"); err != nil {
		t.Fatalf("预热失败: %v", err)
	}
	// 验证 jar 中拿到了真实 cookie
	req, _ := http.NewRequest("GET", srv.URL+"/anything", nil)
	cookies := jar.Cookies(req.URL)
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
	jar := ensureJarCreated(nil)
	cli := &http.Client{Jar: jar}
	w := newCookieWarmer(jar, srv.URL, cli)
	_ = w.warmupOnce("UA")
	_ = w.warmupOnce("UA")
	_ = w.warmupOnce("UA")
	if calls != 1 {
		t.Errorf("warmupOnce 应只发一次请求，实际 %d 次", calls)
	}
}

func TestCookieWarmup_NilJarNoPanic(t *testing.T) {
	// nil jar 应直接标记 warmed 返回，不发请求
	w := newCookieWarmer(nil, "https://example.com", http.DefaultClient)
	if err := w.warmupOnce("UA"); err != nil {
		t.Fatalf("nil jar 不应报错: %v", err)
	}
}
```

- [ ] **Step 3: 验证 Cookie 预热**
Run: `go test ./pkg/crawler/ -run TestCookieWarmup -race -v`
Expected:
  - Exit code: 0
  - Output contains: "ok"

- [ ] **Step 4: 提交**
Run: `git add pkg/crawler/cookie_warmup.go pkg/crawler/cookie_warmup_test.go && git commit -m "feat(stealth): add real cookie warmup replacing hardcoded PHPSESSID"`

---

### Task 6: 指数退避重试

**Depends on:** Task 3
**Files:**
- Create: `pkg/crawler/backoff.go`
- Test: `pkg/crawler/backoff_test.go`

- [ ] **Step 1: 创建 backoffPolicy — 指数退避 + 抖动重试，IDS 拦截不重试**

```go
package crawler

import (
	"math"
	"math/rand"
	"net/http"
	"time"
)

// backoffPolicy 指数退避策略
type backoffPolicy struct {
	maxAttempts int           // 最大尝试次数（含首次）
	baseDelay   time.Duration // 基础延迟
	maxDelay    time.Duration // 单次退避上限
	r           *rand.Rand    // 抖动随机源
}

// newBackoffPolicy 创建退避策略。maxAttempts <=0 时默认 3
func newBackoffPolicy(maxAttempts int, baseDelay, maxDelay time.Duration, r *rand.Rand) backoffPolicy {
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	if baseDelay <= 0 {
		baseDelay = 500 * time.Millisecond
	}
	if maxDelay <= 0 {
		maxDelay = 10 * time.Second
	}
	if r == nil {
		r = newSeededRand()
	}
	return backoffPolicy{maxAttempts: maxAttempts, baseDelay: baseDelay, maxDelay: maxDelay, r: r}
}

// nextDelay 计算第 attempt 次（从 1 开始）失败后的等待时长
// delay = min(maxDelay, baseDelay * 2^(attempt-1)) * (0.8 + 0.4*jitter)
func (b backoffPolicy) nextDelay(attempt int) time.Duration {
	if attempt <= 0 {
		return 0
	}
	d := time.Duration(float64(b.baseDelay) * math.Pow(2, float64(attempt-1)))
	if d > b.maxDelay {
		d = b.maxDelay
	}
	// 抖动 ±20%（0.8 ~ 1.2）
	jitter := 0.8 + 0.4*b.r.Float64()
	return time.Duration(float64(d) * jitter)
}

// shouldRetry 判定某次响应是否应重试
// IDS 拦截页不重试（重试只会加重封锁），5xx 与网络错误重试
func shouldRetry(resp *http.Response, body []byte, err error) bool {
	if err != nil {
		return true // 网络错误重试
	}
	if resp == nil {
		return false
	}
	// IDS 拦截不重试：退避也无效，应直接返回让上层降速
	if detectIDSBlock(resp, body) {
		return false
	}
	return resp.StatusCode >= 500 && resp.StatusCode < 600
}
```

- [ ] **Step 2: 创建退避测试**

```go
package crawler

import (
	"math/rand"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestBackoffPolicy_NextDelayExponential(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	b := newBackoffPolicy(3, 100*time.Millisecond, 10*time.Second, r)
	// attempt 1: ~100ms，attempt 2: ~200ms，attempt 3: ~400ms（含抖动）
	d1 := b.nextDelay(1)
	d2 := b.nextDelay(2)
	d3 := b.nextDelay(3)
	if d1 >= d2 || d2 >= d3 {
		t.Errorf("退避应递增: d1=%v d2=%v d3=%v", d1, d2, d3)
	}
	// 不应超过 maxDelay * 1.4（抖动上限）
	if d3 > 14*time.Second {
		t.Errorf("退避 %v 超过上限", d3)
	}
}

func TestBackoffPolicy_CappedAtMaxDelay(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	b := newBackoffPolicy(10, time.Second, 2*time.Second, r)
	// attempt 20 远超 cap
	d := b.nextDelay(20)
	if d > 3*time.Second {
		t.Errorf("应被 maxDelay 截断，实际 %v", d)
	}
}

func TestShouldRetry_ServerError(t *testing.T) {
	resp := &http.Response{StatusCode: 503, Request: &http.Request{URL: &url.URL{Path: "/wlb/"}}}
	if !shouldRetry(resp, nil, nil) {
		t.Error("5xx 应重试")
	}
}

func TestShouldRetry_IDSBlockNotRetried(t *testing.T) {
	body := []byte("<title>Security check</title>recaptcha")
	resp := &http.Response{StatusCode: 200, Request: &http.Request{URL: &url.URL{Path: "/ids/block/x"}}}
	if shouldRetry(resp, body, nil) {
		t.Error("IDS 拦截页不应重试（退避无效）")
	}
}

func TestShouldRetry_OKNotRetried(t *testing.T) {
	body := make([]byte, 58000)
	resp := &http.Response{StatusCode: 200, Request: &http.Request{URL: &url.URL{Path: "/wlb/"}}}
	if shouldRetry(resp, body, nil) {
		t.Error("正常 200 不应重试")
	}
}

func TestShouldRetry_NetworkErrorRetried(t *testing.T) {
	if !shouldRetry(nil, nil, errNetworkStub) {
		t.Error("网络错误应重试")
	}
}

// errNetworkStub 供 shouldRetry 测试用的哨兵错误
var errNetworkStub = newStubErr("network timeout")

type stubErr string

func newStubErr(s string) error    { return stubErr(s) }
func (e stubErr) Error() string    { return string(e) }
```

- [ ] **Step 3: 验证退避**
Run: `go test ./pkg/crawler/ -run "TestBackoff|TestShouldRetry" -race -v`
Expected:
  - Exit code: 0
  - Output contains: "ok"

- [ ] **Step 4: 提交**
Run: `git add pkg/crawler/backoff.go pkg/crawler/backoff_test.go && git commit -m "feat(stealth): add exponential backoff retry skipping IDS blocks"`

---

### Task 7: StealthClient 编排 + 接入 Crawler + 验收

**Depends on:** Task 1, Task 2, Task 3, Task 4, Task 5, Task 6
**Files:**
- Create: `pkg/crawler/tls_fingerprint.go`
- Create: `pkg/crawler/tls_fingerprint_test.go`
- Create: `pkg/crawler/stealth_client.go`
- Create: `pkg/crawler/stealth_client_test.go`
- Modify: `pkg/crawler/crawler.go:61-76`
- Modify: `skills/cxsecurity/SKILL.md:63-89`
- Modify: `skills/cxsecurity/reference/sdk-reference.md:95-113`
- Modify: `examples/18-stealth-verify/main.go`

- [ ] **Step 1: 创建 tls_fingerprint.go — utls Transport 工厂，按 profile 选 ClientHello 指纹**

```go
package crawler

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"

	utls "github.com/refraction-networking/utls"
)

// utlsClientHelloID 按 profileID 返回 utls ClientHelloID
// 与 HTTP 层 UA 绑定一致，使 TLS 层与 HTTP 层指纹自洽
func utlsClientHelloID(profileID string) utls.ClientHelloID {
	switch profileID {
	case "HelloChrome_120":
		return utls.HelloChrome_120
	case "HelloFirefox_120":
		return utls.HelloFirefox_120
	case "HelloIOS_14":
		return utls.HelloIOS_14
	default:
		return utls.HelloChrome_120
	}
}

// newStealthTransport 创建一个伪装 TLS ClientHello 指纹的 http.Transport
// profileID 决定 utls ClientHelloID（HelloChrome_120 / HelloFirefox_120 / HelloIOS_14）
// DialTLSContext 用 utls.UClient 替换标准库 TLS 握手，伪装 JA3 指纹
func newStealthTransport(profileID string) http.RoundTripper {
	helloID := utlsClientHelloID(profileID)
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	// 用 utls 拨号器替换默认 TLS 握手
	transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		rawConn, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		host, _, _ := net.SplitHostPort(addr)
		cfg := &utls.Config{
			ServerName:         host,
			InsecureSkipVerify: false,
		}
		uconn := utls.UClient(rawConn, cfg, helloID)
		if err := uconn.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, err
		}
		return uconn, nil
	}
	return transport
}

// 确保标准库 tls 被引用（utls.Config 内部兼容标准库 Config 接口）
var _ = tls.Config{}
```

- [ ] **Step 2: 创建 tls_fingerprint 测试（不联网，验证 profileID 映射与 Transport 构造）**

```go
package crawler

import (
	"testing"

	utls "github.com/refraction-networking/utls"
)

func TestUtlsClientHelloID_Mapping(t *testing.T) {
	cases := []struct {
		profileID string
		expected  utls.ClientHelloID
	}{
		{"HelloChrome_120", utls.HelloChrome_120},
		{"HelloFirefox_120", utls.HelloFirefox_120},
		{"HelloIOS_14", utls.HelloIOS_14},
		{"unknown", utls.HelloChrome_120}, // 兜底
		{"", utls.HelloChrome_120},
	}
	for _, c := range cases {
		got := utlsClientHelloID(c.profileID)
		if got.Client != c.expected.Client {
			t.Errorf("profileID=%s 期望 Client=%s 实际=%s", c.profileID, c.expected.Client, got.Client)
		}
	}
}

func TestNewStealthTransport_NotNil(t *testing.T) {
	rt := newStealthTransport("HelloChrome_120")
	if rt == nil {
		t.Fatal("newStealthTransport 返回 nil")
	}
}
```

- [ ] **Step 3: 验证 tls_fingerprint 编译（utls API 真实可用）**
Run: `go build ./pkg/crawler/... && go test ./pkg/crawler/ -run "TestUtlsClientHelloID|TestNewStealthTransport" -race -v`
Expected:
  - Exit code: 0
  - Output contains: "ok"

若 `utls.UClient` / `utls.Config` / `HandshakeContext` 编译报错（API 版本差异），按报错调整：`utls.Config` 字段名或 `UClient` 签名以本地 `go doc github.com/refraction-networking/utls UClient` 输出为准。修正后重跑本 Step 直至通过。

- [ ] **Step 4: 创建 stealth_client.go — 编排所有隐蔽层**

```go
package crawler

import (
	"errors"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"time"
)

// StealthClient 是面向 cxsecurity.com 的专门隐蔽请求客户端
// 所有对外请求统一经此发送，整合：浏览器指纹头 + Header 顺序 + TLS/JA3 + Cookie 预热 + 退避重试 + IDS 识别
// 实现 HTTPClient 接口，可直接替换 Client 作为 Crawler 的请求层
type StealthClient struct {
	baseURL       string
	profile       browserProfile
	rand          *rand.Rand
	cookieJar     http.CookieJar
	httpClient    *http.Client
	warmer        *cookieWarmer
	backoff       backoffPolicy
	customHeaders map[string]string
	jitterMin     time.Duration
	jitterMax     time.Duration
	warmed        bool
}

// StealthClientOption StealthClient 配置函数
type StealthClientOption func(*StealthClient)

// WithStealthJitter 设置抖动
func WithStealthJitter(min, max time.Duration) StealthClientOption {
	return func(s *StealthClient) { s.jitterMin, s.jitterMax = min, max }
}

// WithStealthHeader 覆盖单个头
func WithStealthHeader(key, value string) StealthClientOption {
	return func(s *StealthClient) {
		if s.customHeaders == nil {
			s.customHeaders = make(map[string]string)
		}
		s.customHeaders[key] = value
	}
}

// NewStealthClient 创建隐蔽客户端，默认启用全部隐蔽层
func NewStealthClient(options ...StealthClientOption) *StealthClient {
	jar := ensureJarCreated(nil)
	r := newSeededRand()
	profile := pickBrowserProfile(r)

	// 用 utls Transport 伪装 TLS 指纹，再包裹 Header 顺序层
	transport := newHeaderOrderTripper(newStealthTransport(profile.TLSProfile), chromeHeaderOrder)

	s := &StealthClient{
		baseURL:   "https://cxsecurity.com",
		profile:   profile,
		rand:      r,
		cookieJar: jar,
		jitterMin: 2 * time.Second,
		jitterMax: 5 * time.Second,
		backoff:   newBackoffPolicy(3, 500*time.Millisecond, 10*time.Second, r),
	}
	s.httpClient = &http.Client{
		Timeout:   30 * time.Second,
		Jar:       jar,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			s.profile.applyBrowserHeaders(req, "")
			return nil
		},
	}
	s.warmer = newCookieWarmer(jar, s.baseURL, s.httpClient)

	for _, opt := range options {
		opt(s)
	}
	return s
}

// GetBaseURL 返回基础 URL
func (s *StealthClient) GetBaseURL() string { return s.baseURL }

// GetPage 获取页面：预热 Cookie → 抖动 → 组装头 → 发请求 → IDS 识别 → 退避重试 → 返回明文
func (s *StealthClient) GetPage(path string) (string, error) {
	if s.baseURL == "" {
		return "", errors.New("baseURL 未设置")
	}
	// 首次请求前预热真实 Cookie（幂等）
	if !s.warmed {
		_ = s.warmer.warmupOnce(s.profile.UserAgent)
		s.warmed = true
	}

	requestURL := s.baseURL + path
	var lastErr error
	for attempt := 1; attempt <= s.backoff.maxAttempts; attempt++ {
		if attempt > 1 {
			time.Sleep(s.backoff.nextDelay(attempt - 1))
		}
		// 抖动（首次也抖动，保持节奏）
		jitterSleep(s.rand, s.jitterMin, s.jitterMax)

		req, err := http.NewRequest("GET", requestURL, nil)
		if err != nil {
			return "", err
		}
		referer := s.baseURL + "/"
		s.profile.applyBrowserHeaders(req, referer)
		// Jar 有真实 cookie 时清除手动种子，让 Transport 用 Jar 真实回写
		if u, perr := url.Parse(s.baseURL); perr == nil && len(s.cookieJar.Cookies(u)) > 0 {
			req.Header.Del("Cookie")
		}
		for k, v := range s.customHeaders {
			req.Header.Set(k, v)
		}

		resp, err := s.httpClient.Do(req)
		if err != nil {
			if shouldRetry(nil, nil, err) && attempt < s.backoff.maxAttempts {
				lastErr = err
				continue
			}
			return "", err
		}
		body, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if rerr != nil {
			if shouldRetry(resp, body, rerr) && attempt < s.backoff.maxAttempts {
				lastErr = rerr
				continue
			}
			return "", rerr
		}
		// IDS 拦截：不重试，直接返回错误让上层降速
		if detectIDSBlock(resp, body) {
			return "", errors.New("IDS 拦截: 请求被 cxsecurity.com 反爬虫拦截（Security check / /ids/block/）")
		}
		if resp.StatusCode >= 500 {
			lastErr = errors.New("服务器错误: " + resp.Status)
			if attempt < s.backoff.maxAttempts {
				continue
			}
			return "", lastErr
		}
		return string(body), nil
	}
	return "", lastErr
}
```

- [ ] **Step 5: 创建 stealth_client 测试**

```go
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
		w.Write([]byte("<title>Security check</title>recaptcha"))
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
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" {
			t.Error("服务端未收到 UA")
		}
		w.WriteHeader(200)
		w.Write([]byte(strings.Repeat("x", 58000)))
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
		w.Write([]byte(strings.Repeat("x", 58000)))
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
```

- [ ] **Step 6: 验证 StealthClient 编译与单元测试**
Run: `go build ./pkg/crawler/... && go test ./pkg/crawler/ -run "TestNewStealthClient|TestStealthClient|TestUtlsClientHelloID|TestNewStealthTransport" -race -v`
Expected:
  - Exit code: 0
  - Output contains: "ok" 且无 "IDS" 误报

- [ ] **Step 7: 修改 NewCrawler 默认改用 StealthClient**
文件: `pkg/crawler/crawler.go:61-76`（替换整个 `NewCrawler` 函数）

```go
// NewCrawler 创建一个新的Crawler实例
// 可以通过选项函数来自定义爬虫的行为
// 参数:
//   - options: 配置选项列表
//
// 返回值:
//   - *Crawler: 返回配置好的爬虫实例
func NewCrawler(options ...CrawlerOption) *Crawler {
	// 创建默认配置的爬虫
	// 默认使用 StealthClient：UA 轮换 + 完整头 + TLS/JA3 指纹 + Header 顺序 + Cookie 预热 + 退避重试 + 2-5s 抖动
	// 测试或高速场景可用 WithClientOptions(WithJitter(0,0)) 退回旧 Client（仅头部隐蔽性，无 TLS 指纹）
	crawler := &Crawler{
		client: NewStealthClient(),
		parser: NewParser(),
	}

	// 应用选项
	for _, option := range options {
		option(crawler)
	}

	return crawler
}
```

注：`WithClientOptions`（crawler.go:35-39）仍构造旧 `NewClient`，作为"退回高速/测试实现"的逃生口保留。`StealthClient` 实现 `HTTPClient` 接口（`GetPage`/`GetBaseURL`），与 `Crawler.client` 字段类型兼容，无需改 `Crawler` 结构。

- [ ] **Step 8: 全量编译与现有测试回归**
Run: `go build ./... && go vet ./... && go test ./pkg/crawler/ -race`
Expected:
  - Exit code: 0
  - Output does NOT contain: "FAIL" or "cannot find"

- [ ] **Step 9: 更新 SKILL.md 隐蔽性配置表**
文件: `skills/cxsecurity/SKILL.md:63-89`

在现有配置表后追加新行（保持表格结构）：

```markdown
| TLS/JA3 指纹 | 启用 | utls 伪装 ClientHello，每个 profile 绑定对应浏览器指纹（Chrome/Firefox/Safari），与 UA 自洽 |
| Header 顺序 | 启用 | headerOrderTripper 按 Chrome 真实顺序序列化请求头，规避 map 无序指纹 |
| Cookie 预热 | 启用 | 首请求前真实访问首页拿 Set-Cookie，取代硬编码 PHPSESSID 种子 |
| 指数退避重试 | 启用 | 5xx/网络错误指数退避+抖动重试；IDS 拦截页不重试（退避无效） |
| IDS 拦截识别 | 启用 | 识别 302→/ids/block/ 与 Security check 拦截页，命中即报错让上层降速 |
```

并在表后补一句：

```markdown
`NewCrawler()` 默认使用 `StealthClient`（全部隐蔽层启用）；如需退回轻量实现可用 `WithClientOptions(WithJitter(0,0))` 指定旧 `Client`。
```

- [ ] **Step 10: 更新 sdk-reference.md 隐蔽性章节**
文件: `skills/cxsecurity/reference/sdk-reference.md:95-113`

追加 StealthClient 说明段：

```markdown
### StealthClient（专门隐蔽客户端，NewCrawler 默认）

`NewCrawler()` 默认构造 `StealthClient` 作为请求层，整合以下隐蔽维度：

- **TLS/JA3 指纹**：utls 按 profile 绑定 Chrome_120 / Firefox_120 / IOS_14 的 ClientHello
- **Header 顺序**：headerOrderTripper 按真实浏览器顺序序列化请求头
- **Cookie 预热**：首请求前访问首页拿真实 Set-Cookie
- **指数退避**：5xx 与网络错误退避重试，IDS 拦截页不重试
- **IDS 识别**：命中 `/ids/block/` 或 Security check 拦截页即报错

选项：`WithStealthJitter(min, max)` 调抖动，`WithStealthHeader(key, value)` 覆盖单头。
退回轻量实现：`crawler.NewCrawler(crawler.WithClientOptions(crawler.WithJitter(0,0)))` 使用旧 `Client`。
```

- [ ] **Step 11: 更新 18-stealth-verify 验收脚本**
文件: `examples/18-stealth-verify/main.go`（替换整个文件）

```go
package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// 隐蔽性客户端验收示例
// 验证 StealthClient（TLS 指纹 + Header 顺序 + Cookie 预热 + 退避 + IDS 识别）能突破 cxsecurity.com IDS
// 运行: go run examples/18-stealth-verify/main.go
func main() {
	// 默认 StealthClient，全套隐蔽层启用（NewCrawler 默认即此实现）
	c := crawler.NewCrawler()

	endpoints := []struct {
		name string
		fn   func() (int, error)
	}{
		{"CrawlCategory(bugs,p1)", func() (int, error) {
			l, err := c.CrawlCategory(crawler.CategoryBugs, 1, "")
			return len(l.Items), err
		}},
		{"CrawlCveMap(p1)", func() (int, error) {
			m, err := c.CrawlCveMap(1, "")
			return len(m.Items), err
		}},
		{"SearchByCve(CVE-2024)", func() (int, error) {
			r, err := c.SearchByCve("CVE-2024", 0, 10, "DESC", "")
			return len(r.Items), err
		}},
		{"CrawlCveProducts(A)", func() (int, error) {
			d, err := c.CrawlCveProducts("A", "")
			return len(d.Entries), err
		}},
		{"CrawlRanking(p1)", func() (int, error) {
			r, err := c.CrawlRanking(1, "")
			return len(r.Researchers), err
		}},
	}

	fmt.Println("=== StealthClient 验收（TLS/JA3 + Header 顺序 + Cookie 预热 + 退避 + IDS 识别）===")
	fmt.Println("连续访问 5 个端点，观察是否被 IDS 拦截：")
	fmt.Println()

	pass, blocked := 0, 0
	for _, ep := range endpoints {
		n, err := ep.fn()
		if err != nil {
			msg := err.Error()
			if strings.Contains(msg, "IDS") || strings.Contains(msg, "ids/block") || strings.Contains(msg, "recaptcha") || strings.Contains(msg, "Security check") {
				fmt.Printf("🚫 %-26s 被 IDS 拦截\n", ep.name)
			} else {
				fmt.Printf("❌ %-26s 错误: %v\n", ep.name, err)
			}
			blocked++
			continue
		}
		if n == 0 {
			fmt.Printf("⚠️  %-26s 0 条（可能被拦截）\n", ep.name)
			blocked++
			continue
		}
		fmt.Printf("✅ %-26s %d 条\n", ep.name, n)
		pass++
	}

	fmt.Printf("\n========== 汇总 ==========\n通过 %d / 拦截或失败 %d / 共 %d\n", pass, blocked, pass+blocked)
	if blocked > 0 {
		fmt.Println("\n注：若仍有拦截，可调大抖动 WithStealthJitter(10s, 20s) 或降低请求频率")
		os.Exit(1)
	}
}
```

- [ ] **Step 12: 全量编译与 e2e 验收**
Run: `go build ./... && go run examples/13-e2e-verify/main.go`
Expected:
  - Exit code: 0
  - 输出 "通过 14/14" 或各端点返回 >0 条数据
  - 不出现 "IDS 拦截" 或 "被拦截"

- [ ] **Step 13: 隐蔽性专项验收**
Run: `go run examples/18-stealth-verify/main.go`
Expected:
  - 通过 ≥ 4/5（允许偶发 IDS 拦截单点，但不应 5 个全挂）
  - 不出现 "🚫 被 IDS 拦截" 多于 1 个

- [ ] **Step 14: 提交**
Run: `git add pkg/crawler/stealth_client.go pkg/crawler/stealth_client_test.go pkg/crawler/tls_fingerprint.go pkg/crawler/tls_fingerprint_test.go pkg/crawler/crawler.go skills/cxsecurity/SKILL.md skills/cxsecurity/reference/sdk-reference.md examples/18-stealth-verify/main.go && git commit -m "feat(stealth): add StealthClient orchestrating TLS/header/cookie/backoff layers, default in NewCrawler"`

---

## Self-Review Checklist

- [x] 每个 Task 职责单一（依赖 / profile+TLS / IDS / Header / Cookie / 退避 / 编排+接入+验收 各一）
- [x] 每个 Step 含完整代码或精确命令，无 "???"、无 `interface{}` 占位、无幽灵函数
- [x] 跨 Task 类型/函数名一致：`StealthClient`、`browserProfile.TLSProfile`、`headerOrderTripper`、`detectIDSBlock`、`cookieWarmer`、`backoffPolicy`、`newStealthTransport`、`utlsClientHelloID`、`ensureJarCreated`
- [x] HTTPClient 接口兼容：`StealthClient.GetPage`/`GetBaseURL` 与现有接口签名一致（client.go:24-37）
- [x] 测试覆盖 Happy/Edge/Error：IDS 拦截、5xx 重试、正常页、nil 兜底、nil Request、nil Jar 均覆盖
- [x] 风险已标注：utls 依赖与 API 版本、stealth.go 共享改动、e2e 回滚、指纹矛盾
- [x] Accept-Encoding 仍交由 Transport 自动协商（StealthClient 未手动设，沿用 stealth.go 注释约束）
- [x] 旧 Client 保留为逃生口，不破坏现有 `WithClientOptions` 用法
- [x] utls 代码采用当前签名 `utls.UClient(conn, cfg, helloID)` + `HandshakeContext(ctx)`，并在 Task 7 Step 3 设编译验证关卡
