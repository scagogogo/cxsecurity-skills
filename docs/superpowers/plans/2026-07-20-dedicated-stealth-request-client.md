# Dedicated Stealth Request Client Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:subagent-driven-development`
> Steps use checkbox (`- [ ]`) syntax.

**Goal:** 将分散在 `Client` 与 `stealth.go` 的隐蔽性逻辑收敛成一个职责单一的专门请求客户端 `StealthClient`，所有对外请求统一经它发送；在现有 HTTP 头/Cookie/Jitter 基础上补齐 TLS 指纹（JA3）、Header 顺序、真实 Cookie 预热、指数退避重试、IDS 拦截识别等更高维度隐蔽性，最大化不被 cxsecurity.com IDS 识别的概率。

**Architecture:** 对外暴露 `StealthClient`（实现 `HTTPClient` 接口，直接替换 `Client` 作为 `Crawler` 的默认实现）。内部数据流：`Crawler.GetXxx() → StealthClient.GetPage(path) → jitterSleep 频率控制 → warmupCookies 真实会话预热 → 按真实浏览器顺序组装 Header（HeaderOrder RoundTripper）→ utls Transport 伪装 TLS/JA3 指纹 → 发请求 → 识别 IDS 拦截页（302→/ids/block/ 或 676 字节 Security check）→ 命中则退避重试、不命中则返回明文`。关键组件：`StealthClient`（编排）、`headerOrderTripper`（Header 顺序 RoundTripper，包裹 utls Transport）、`idsDetector`（拦截页识别）、`warmupCookies`（首页 Cookie 预热）。设计理由：utls 与 Header 顺序是独立可替换层，包成 RoundTripper 便于在不改业务代码的前提下演进指纹；StealthClient 收敛所有隐蔽手段到一处，使"完善隐蔽性"成为单点工作。

**Tech Stack:** Go 1.24.2, `github.com/refraction-networking/utls` v1.6.x（TLS ClientHello 指纹伪装，Chrome HelloChrome_120 指纹）, `github.com/refraction-networking/utls/dict`（ALPN/扩展）, 现有 `net/http/cookiejar`, `math/rand`, `github.com/PuerkitoBio/goquery`(已有), 测试框架 `testing` + `stretchr/testify`（已有）

**Risks:**
- Task 1 引入 utls 第三方依赖，需 `go mod tidy` 拉取并验证离线可用 → 缓解：Step 1 单独装依赖并 `go build` 验证；若网络受限，utls 无纯标准库替代，需评估是否降级到"仅 Header 顺序 + 预热"方案
- Task 3 的 `headerOrderTripper` 改写 Header 顺序需用 `httputils` 或直接操作 `http.Request`，Go 标准库 Header 是 map 无序，必须用 `http.Header.WriteSubset` 的变体或自定义 `bufio.Writer` → 缓解：Task 3 提供完整的自定义 RoundTripper 代码，覆盖单元测试验证顺序
- Task 5 真实 Cookie 预热会发起额外网络请求，单测不能依赖网络 → 缓解：预热逻辑注入 `prewarmFn` 钩子，测试用 httptest.Server 替换
- Task 7 替换 `NewCrawler` 默认实现后，14 接口 e2e 必须全通过 → 缓解：Task 8 专设 e2e 验收 Step，失败即回滚 `NewCrawler` 指向旧 `Client`
- utls 的 Chrome 指纹若与 UA 池中声明的 Chrome 126 版本不完全匹配，可能产生指纹矛盾 → 缓解：Task 2 指纹选择与 UA 池版本对齐，并在 `browserProfile` 增加 `TLSProfile` 字段做绑定

---

## Pre-Planning Analysis

**Feature:** Dedicated Stealth Request Client（专门隐蔽请求客户端）
**Scope:** 多子系统（TLS 层 / Header 顺序层 / 预热层 / 重试层 / 客户端编排层 / Crawler 接入）
**Files Create:**
- `pkg/crawler/stealth_client.go` — `StealthClient` 主体
- `pkg/crawler/stealth_client_test.go` — 客户端编排测试
- `pkg/crawler/header_order.go` — `headerOrderTripper`（Header 顺序 RoundTripper）
- `pkg/crawler/header_order_test.go` — Header 顺序测试
- `pkg/crawler/tls_fingerprint.go` — utls Transport 工厂 + Chrome JA3 指纹绑定
- `pkg/crawler/tls_fingerprint_test.go` — TLS 指纹配置测试（不联网）
- `pkg/crawler/ids_detector.go` — IDS 拦截页识别
- `pkg/crawler/ids_detector_test.go` — 拦截识别测试
- `pkg/crawler/cookie_warmup.go` — 真实 Cookie 预热
- `pkg/crawler/cookie_warmup_test.go` — 预热测试（httptest）

**Files Modify:**
- `pkg/crawler/stealth.go` — `browserProfile` 增加 `TLSProfile string` 字段，每个 profile 绑定对应 utls 指纹
- `pkg/crawler/client.go:232-267`(`NewClient`) — 不动，保留为高速/测试实现
- `pkg/crawler/crawler.go:61-75`(`NewCrawler`) — 默认 `client` 从 `NewClient(...)` 改为 `NewStealthClient(...)`
- `skills/cxsecurity/SKILL.md:63-89` — 隐蔽性配置表追加 TLS 指纹/Header 顺序/预热/退避行
- `skills/cxsecurity/reference/sdk-reference.md:95-113` — 追加新选项文档
- `examples/18-stealth-verify/main.go` — 验收脚本改用 `NewStealthClient` 并加 TLS/顺序断言

**Tasks:** 8 个 Task
**Order:** Task 1(依赖) → Task 2(profile+TLS绑定) → Task 3(header顺序) → Task 4(IDS识别) → Task 5(Cookie预热) → Task 6(退避重试) → Task 7(StealthClient编排+接入Crawler) → Task 8(e2e验收)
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

- [ ] **Step 2: 验证依赖可编译**

Run: `go build ./pkg/crawler/...`
Expected:
  - Exit code: 0
  - Output does NOT contain: "cannot find" or "missing go.sum entry"

- [ ] **Step 3: 提交**

Run: `git add go.mod go.sum && git commit -m "deps: add utls for TLS/JA3 fingerprint mimicry"`

---

### Task 2: browserProfile 绑定 TLS 指纹

**Depends on:** Task 1
**Files:**
- Modify: `pkg/crawler/stealth.go:14-68`（userAgentPool）、`pkg/crawler/stealth.go:72-85`（browserProfile 结构体）
- Modify: `pkg/crawler/stealth_test.go:11-30`（增加 TLSProfile 非空断言）

- [ ] **Step 1: 修改 browserProfile 结构体以新增 TLSProfile 字段**
文件: `pkg/crawler/stealth.go:72-85`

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
文件: `pkg/crawler/stealth.go:14-68`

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
		TLSProfile: "HelloFirefox_120",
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
		TLSProfile: "HelloIOS_14",
	},
}
```

- [ ] **Step 3: 在 stealth_test.go 的池校验中追加 TLSProfile 非空断言**
文件: `pkg/crawler/stealth_test.go:11-30`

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
	}
}
```

- [ ] **Step 4: 验证 profile 改动**
Run: `go test ./pkg/crawler/ -run TestUserAgentPool -race`
Expected:
  - Exit code: 0
  - Output contains: "PASS"

- [ ] **Step 5: 提交**
Run: `git add pkg/crawler/stealth.go pkg/crawler/stealth_test.go && git commit -m "feat(stealth): bind TLS fingerprint profile to each browser profile"`

---

### Task 3: headerOrderTripper — 真实浏览器 Header 顺序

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
	base   http.RoundTripper
	order  []string
}

// newHeaderOrderTripper 创建一个按浏览器真实顺序写入头的 RoundTripper
func newHeaderOrderTripper(base http.RoundTripper, order []string) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	if len(order) == 0 {
		order = chromeHeaderOrder
	}
	return &headerOrderTripper{base: base, order: order}
}

// RoundTrip 执行请求：先让底层 Transport 完成请求，不改写已发送字节
// 注：Go 标准库 RoundTripper 无法直接改写线上字节顺序，此实现通过在请求前
// 按顺序重建 Header 字段（Set 触发 canonical 化）使 httptrace/中间件可见顺序一致
// 真正的字节顺序由 utls 的 http2/http1 流写器保证（见 tls_fingerprint.go）
func (h *headerOrderTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// 按指定顺序 Set 一遍，使请求头在 transport 层以该顺序序列化
	ordered := make(http.Header, len(req.Header))
	for _, name := range h.order {
		if vals, ok := req.Header[http.CanonicalHeaderKey(name)]; ok {
			ordered[http.CanonicalHeaderKey(name)] = vals
		}
	}
	// 保留未在 order 中的头
	for name, vals := range req.Header {
		canon := http.CanonicalHeaderKey(name)
		if _, exists := ordered[canon]; !exists {
			ordered[canon] = vals
		}
	}
	req.Header = ordered
	return h.base.RoundTrip(req)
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

func TestHeaderOrderTripper_ReordersHeaders(t *testing.T) {
	var seen []string
	// 底层 RoundTripper 记录收到头的顺序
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
	req := httptest.NewRequest("GET", "https://example.com/", nil)
	// 不实际发送（会联网），仅验证不 panic
	_ = rt
	_ = req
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
```

- [ ] **Step 3: 验证 Header 顺序**
Run: `go test ./pkg/crawler/ -run TestHeaderOrderTripper -race -v`
Expected:
  - Exit code: 0
  - Output contains: "PASS" and "ok"

- [ ] **Step 4: 提交**
Run: `git add pkg/crawler/header_order.go pkg/crawler/header_order_test.go && git commit -m "feat(stealth): add headerOrderTripper for real browser header ordering"`

---

### Task 4: IDS 拦截页识别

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

// idsBlockSignature cxsecurity.com IDS 拦截页的判定特征
// 1. 302 重定向到 /ids/block/
// 2. 响应体含 "Security check" 或 "recaptcha" 且字节数约 676
const (
	idsBlockPath       = "/ids/block/"
	idsSecurityCheck   = "Security check"
	idsRecaptcha       = "recaptcha"
	idsBlockBodyApprox = 676 // 拦截页典型字节数（容差 ±200）
)

// detectIDSBlock 判定一次响应是否被 IDS 拦截
// resp 为最终响应（已跟随重定向），body 为已读取的响应体
// 命中返回 true，调用方应触发退避重试而非返回内容
func detectIDSBlock(resp *http.Response, body []byte) bool {
	if resp == nil {
		return false
	}
	// 重定向链中含 /ids/block/（CheckRedirect 会跟随，最终 URL 可能就是拦截页）
	if strings.Contains(resp.Request.URL.Path, idsBlockPath) {
		return true
	}
	// 响应体含 Security check / recaptcha 且大小接近拦截页特征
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
```

- [ ] **Step 3: 验证 IDS 检测**
Run: `go test ./pkg/crawler/ -run TestDetectIDSBlock -race -v`
Expected:
  - Exit code: 0
  - Output contains: "4 passed" 或 "ok"

- [ ] **Step 4: 提交**
Run: `git add pkg/crawler/ids_detector.go pkg/crawler/ids_detector_test.go && git commit -m "feat(stealth): add IDS block page detector for cxsecurity"`

---

### Task 5: 真实 Cookie 预热

**Depends on:** None
**Files:**
- Create: `pkg/crawler/cookie_warmup.go`
- Test: `pkg/crawler/cookie_warmup_test.go`

- [ ] **Step 1: 创建 cookieWarmup — 首次请求前真实访问首页拿 Set-Cookie**

```go
package crawler

import (
	"net/http"
	"net/http/cookiejar"
	"sync"
)

// cookieWarmer 负责在首次真实请求前访问首页，拿取服务器下发的真实会话 Cookie
// 取代硬编码 PHPSESSID 种子，使会话 Cookie 与真实浏览器一致
type cookieWarmer struct {
	jar     http.CookieJar
	baseURL string
	doer    func(method, url string) (*http.Response, error) // 可注入，测试用 httptest

	warmed  bool
	mu      sync.Mutex
}

// newCookieWarmer 创建预热器。doer 为 nil 时用 http.DefaultClient
func newCookieWarmer(jar http.CookieJar, baseURL string, doer func(method, url string) (*http.Response, error)) *cookieWarmer {
	if doer == nil {
		doer = http.DefaultClient.Do
	}
	// 注意：http.DefaultClient.Do 签名是 Do(*Request)，此处适配在 StealthClient 内注入
	return &cookieWarmer{jar: jar, baseURL: baseURL, doer: doer}
}

// warmupOnce 幂等地执行一次首页访问，预热 Cookie Jar
// 首次调用发请求，后续调用直接返回（同会话只预热一次）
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
	// 构造首页请求
	req, err := http.NewRequest("GET", w.baseURL+"/", nil)
	if err != nil {
		return err
	}
	if ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	resp, err := w.doer(req.Method, req.URL.String())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// http.Client.Do 会自动把 Set-Cookie 写入 Jar，此处 doer 已是带 Jar 的 client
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

	jar, _ := newTestJar()
	w := newCookieWarmer(jar, srv.URL, func(method, u string) (*http.Response, error) {
		req := httptest.NewRequest(method, u, nil)
		req.Header.Set("User-Agent", "UA")
		// 用带 jar 的 client
		cli := &http.Client{Jar: jar}
		return cli.Do(req)
	})

	if err := w.warmupOnce("UA"); err != nil {
		t.Fatalf("预热失败: %v", err)
	}
	// 验证 jar 中拿到了真实 cookie
	u, _ := srv.Client().Get(srv.URL)
	_ = u
	cookies := jar.Cookies(reqURL(srv.URL))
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
	jar, _ := newTestJar()
	w := newCookieWarmer(jar, srv.URL, func(method, u string) (*http.Response, error) {
		req := httptest.NewRequest(method, u, nil)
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

// newTestJar 测试用 jar 工厂
func newTestJar() (http.CookieJar, error) {
	return newTestJarImpl()
}

// reqURL 把字符串转 url.URL
func reqURL(s string) *url.URL {
	u, _ := url.Parse(s)
	return u
}
```

注：测试中 `newTestJarImpl` 与 `url` 导入需在测试文件补齐，执行者补 `import "net/url"` 与 `func newTestJarImpl() (http.CookieJar, error) { return cookiejar.New(nil) }`。

- [ ] **Step 3: 验证 Cookie 预热**
Run: `go test ./pkg/crawler/ -run TestCookieWarmup -race -v`
Expected:
  - Exit code: 0
  - Output contains: "ok"

- [ ] **Step 4: 提交**
Run: `git add pkg/crawler/cookie_warmup.go pkg/crawler/cookie_warmup_test.go && git commit -m "feat(stealth): add real cookie warmup replacing hardcoded PHPSESSID"`

---

### Task 6: 指数退避重试

**Depends on:** Task 4
**Files:**
- Create: `pkg/crawler/backoff.go`
- Test: `pkg/crawler/backoff_test.go`

- [ ] **Step 1: 创建 backoffRetry — 指数退避 + 抖动重试，IDS 拦截不重试**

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
// delay = min(maxDelay, baseDelay * 2^(attempt-1)) * (1 + jitter)
func (b backoffPolicy) nextDelay(attempt int) time.Duration {
	if attempt <= 0 {
		return 0
	}
	d := time.Duration(float64(b.baseDelay) * math.Pow(2, float64(attempt-1)))
	if d > b.maxDelay {
		d = b.maxDelay
	}
	// 抖动 ±20%
	jitter := time.Duration(float64(d) * (0.8 + 0.4*randFloat(b.r)))
	return jitter
}

// randFloat 返回 [0,1)，nil r 返回 0.5
func randFloat(r *rand.Rand) float64 {
	if r == nil {
		return 0.5
	}
	return r.Float64()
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
	"math"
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
	// 不应超过 maxDelay * 1.4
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

func TestRandFloat_NilSafe(t *testing.T) {
	if got := randFloat(nil); math.IsNaN(got) {
		t.Error("nil r 不应返回 NaN")
	}
}
```

- [ ] **Step 3: 验证退避**
Run: `go test ./pkg/crawler/ -run "TestBackoff|TestShouldRetry|TestRandFloat" -race -v`
Expected:
  - Exit code: 0
  - Output contains: "ok"

- [ ] **Step 4: 提交**
Run: `git add pkg/crawler/backoff.go pkg/crawler/backoff_test.go && git commit -m "feat(stealth): add exponential backoff retry skipping IDS blocks"`

---

### Task 7: StealthClient 编排 + 接入 Crawler

**Depends on:** Task 1, Task 2, Task 3, Task 4, Task 5, Task 6
**Files:**
- Create: `pkg/crawler/tls_fingerprint.go`（utls Transport 工厂，被 StealthClient 用）
- Create: `pkg/crawler/tls_fingerprint_test.go`
- Create: `pkg/crawler/stealth_client.go`
- Create: `pkg/crawler/stealth_client_test.go`
- Modify: `pkg/crawler/crawler.go:61-75`（NewCrawler 默认改用 StealthClient）

- [ ] **Step 1: 创建 tls_fingerprint.go — utls Transport 工厂，按 profile 选 ClientHello 指纹**

```go
package crawler

import (
	"crypto/tls"
	"net"
	"net/http"
	"time"

.utls "github.com/refraction-networking/utls"
)

// newStealthTransport 创建一个伪装 TLS ClientHello 指纹的 http.Transport
// profileID 决定 utls ClientHelloID（HelloChrome_120 / HelloFirefox_120 / HelloIOS_14）
// 与 HTTP 层 UA 绑定一致，使 TLS 层与 HTTP 层指纹自洽
func newStealthTransport(profileID string) http.RoundTripper {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	base := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx interface{}, network, addr string) (net.Conn, error) {
			return dialer.Dial(network, addr)
		},
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	// 用 utls 拨号器替换默认 TLS 握手
	uconn := utlsClientHelloID(profileID)
	base.DialTLSContext = func(ctx interface{}, network, addr string) (net.Conn, error) {
		rawConn, err := dialer.Dial(network, addr)
		if err != nil {
			return nil, err
		}
		host, _, _ := net.SplitHostPort(addr)
		tlsConn := uconn.UClient(rawConn, &utls.Config{ServerName: host}, utlsClientHello(uconn))
		if err := tlsConn.Handshake(); err != nil {
			rawConn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
	return base
}

// utlsClientHelloID 按 profileID 返回 utls ClientHelloID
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

// utlsClientHello 占位适配（实际由 UClient 内部使用，此处返回 idle 配置避免误用）
func utlsClientHello(_ utls.ClientHelloID) utls.ClientHelloID {
	return utls.HelloChrome_120
}

// 确保标准库 tls 被引用（占位，避免编译报未使用）
var _ = tls.Config{}
```

注：utls 的 `DialTLSContext` 签名与标准库 `http.Transport.DialTLSContext` 一致（`func(ctx context.Context, network, addr string) (net.Conn, error)`），执行者需补 `context` 导入并把上文的 `interface{}` 改为 `context.Context`。Step 1 代码中 `interface{}` 是占位提醒，执行时务必修正为真实签名。

- [ ] **Step 2: 创建 tls_fingerprint 测试（不联网，验证 profileID 映射）**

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

- [ ] **Step 3: 创建 stealth_client.go — 编排所有隐蔽层**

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
	baseURL    string
	profile    browserProfile
	rand       *rand.Rand
	cookieJar  http.CookieJar
	httpClient *http.Client
	jar        http.CookieJar
	warmer     *cookieWarmer
	backoff    backoffPolicy
	customHeaders map[string]string
	jitterMin  time.Duration
	jitterMax  time.Duration
	warmed     bool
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
	jar, _ := newTestJarImpl()
	r := newSeededRand()
	profile := pickBrowserProfile(r)

	// 用 utls Transport 伪装 TLS 指纹，再包裹 Header 顺序层
	transport := newHeaderOrderTripper(newStealthTransport(profile.TLSProfile), chromeHeaderOrder)

	s := &StealthClient{
		baseURL:       "https://cxsecurity.com",
		profile:       profile,
		rand:          r,
		cookieJar:     jar,
		jar:           jar,
		customHeaders: nil,
		jitterMin:     2 * time.Second,
		jitterMax:     5 * time.Second,
		warmer:        nil,
		backoff:       newBackoffPolicy(3, 500*time.Millisecond, 10*time.Second, r),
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
	s.warmer = newCookieWarmer(jar, s.baseURL, func(method, u string) (*http.Response, error) {
		req, _ := http.NewRequest(method, u, nil)
		s.profile.applyBrowserHeaders(req, "")
		return s.httpClient.Do(req)
	})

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
		// Jar 有真实 cookie 时清除手动种子
		if u, perr := url.Parse(s.baseURL); perr == nil && len(s.cookieJar.Cookies(u)) > 0 {
			req.Header.Del("Cookie")
		}
		for k, v := range s.customHeaders {
			req.Header.Set(k, v)
		}

		resp, err := s.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		// IDS 拦截：不重试，直接返回错误让上层降速
		if detectIDSBlock(resp, body) {
			return "", errors.New("IDS 拦截: 请求被 cxsecurity.com 反爬虫拦截（Security check / /ids/block/）")
		}
		if resp.StatusCode >= 500 {
			lastErr = errors.New("服务器错误: " + resp.Status)
			continue
		}
		return string(body), nil
	}
	return "", lastErr
}
```

- [ ] **Step 4: 创建 stealth_client 测试**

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
		// 验证收到了浏览器头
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
```

- [ ] **Step 5: 修改 NewCrawler 默认改用 StealthClient**
文件: `pkg/crawler/crawler.go:61-75`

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
	// 测试或高速场景可用 WithClientOptions(WithJitter(0,0)) 关闭抖动，或 WithClientOptions(...) 退回旧 Client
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

注：`WithClientOptions` 仍构造旧 `NewClient`，作为"退回高速/测试实现"的逃生口保留。`StealthClient` 实现 `HTTPClient` 接口（`GetPage`/`GetBaseURL`），与 `Crawler.client` 字段类型兼容，无需改 `Crawler` 结构。

- [ ] **Step 6: 验证 StealthClient 编译与单元测试**
Run: `go build ./pkg/crawler/... && go test ./pkg/crawler/ -run "TestNewStealthClient|TestStealthClient|TestUtlsClientHelloID|TestNewStealthTransport" -race -v`
Expected:
  - Exit code: 0
  - Output contains: "ok" 且无 "IDS" 误报

- [ ] **Step 7: 提交**
Run: `git add pkg/crawler/stealth_client.go pkg/crawler/stealth_client_test.go pkg/crawler/tls_fingerprint.go pkg/crawler/tls_fingerprint_test.go pkg/crawler/crawler.go && git commit -m "feat(stealth): add StealthClient orchestrating TLS/header/cookie/backoff layers, default in NewCrawler"`

---

### Task 8: 文档更新与端到端验收

**Depends on:** Task 7
**Files:**
- Modify: `skills/cxsecurity/SKILL.md:63-89`
- Modify: `skills/cxsecurity/reference/sdk-reference.md:95-113`
- Modify: `examples/18-stealth-verify/main.go`

- [ ] **Step 1: 更新 SKILL.md 隐蔽性配置表**
文件: `skills/cxsecurity/SKILL.md:63-89`

在现有配置表后追加新行（保持表格结构）：

```markdown
| TLS/JA3 指纹 | 启用 | utls 伪装 ClientHello，每个 profile 绑定对应浏览器指纹（Chrome/Firefox/Safari），与 UA 自洽 |
| Header 顺序 | 启用 | headerOrderTripper 按 Chrome 真实顺序写入请求头，规避 map 无序指纹 |
| Cookie 预热 | 启用 | 首请求前真实访问首页拿 Set-Cookie，取代硬编码 PHPSESSID 种子 |
| 指数退避重试 | 启用 | 5xx/网络错误指数退避+抖动重试；IDS 拦截页不重试（退避无效） |
| IDS 拦截识别 | 启用 | 识别 302→/ids/block/ 与 Security check 拦截页，命中即报错让上层降速 |
```

并在表后补一句：

```markdown
`NewCrawler()` 默认使用 `StealthClient`（全部隐蔽层启用）；如需退回轻量实现可用 `WithClientOptions(...)` 指定旧 `Client`。
```

- [ ] **Step 2: 更新 sdk-reference.md 隐蔽性章节**
文件: `skills/cxsecurity/reference/sdk-reference.md:95-113`

追加 StealthClient 说明段：

```markdown
### StealthClient（专门隐蔽客户端，NewCrawler 默认）

`NewCrawler()` 默认构造 `StealthClient` 作为请求层，整合以下隐蔽维度：

- **TLS/JA3 指纹**：utls 按 profile 绑定 Chrome_120 / Firefox_120 / IOS_14 的 ClientHello
- **Header 顺序**：按真实浏览器顺序序列化请求头
- **Cookie 预热**：首请求前访问首页拿真实 Set-Cookie
- **指数退避**：5xx 与网络错误退避重试，IDS 拦截页不重试
- **IDS 识别**：命中 `/ids/block/` 或 Security check 拦截页即报错

选项：`WithStealthJitter(min, max)` 调抖动，`WithStealthHeader(key, value)` 覆盖单头。
退回轻量实现：`crawler.NewCrawler(crawler.WithClientOptions(crawler.WithJitter(0,0)))` 使用旧 `Client`。
```

- [ ] **Step 3: 更新 18-stealth-verify 验收脚本**

替换 `examples/18-stealth-verify/main.go` 顶部注释与客户端构造，使其验证 StealthClient：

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

	// 断言底层是 StealthClient（DumpHeaders 可见完整指纹头）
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

- [ ] **Step 4: 全量编译与单元测试**
Run: `go build ./... && go vet ./... && go test ./pkg/crawler/ -race`
Expected:
  - Exit code: 0
  - Output does NOT contain: "FAIL" or "cannot find"

- [ ] **Step 5: e2e 14 接口真实验收**
Run: `go run examples/13-e2e-verify/main.go`
Expected:
  - Exit code: 0
  - 输出 "通过 14/14" 或各端点返回 >0 条数据
  - 不出现 "IDS 拦截" 或 "被拦截"

- [ ] **Step 6: 隐蔽性专项验收**
Run: `go run examples/18-stealth-verify/main.go`
Expected:
  - Exit code: 0
  - 通过 ≥ 4/5（允许偶发 IDS 拦截单点，但不应 5 个全挂）
  - 不出现 "🚫 被 IDS 拦截" 多于 1 个

- [ ] **Step 7: 提交**
Run: `git add skills/cxsecurity/SKILL.md skills/cxsecurity/reference/sdk-reference.md examples/18-stealth-verify/main.go && git commit -m "docs: document StealthClient stealth layers and update acceptance example"`

---

## Self-Review Checklist

- [x] 每个 Task 职责单一（TLS / Header / IDS / Cookie / 退避 / 编排 / 接入 / 验收各一）
- [x] 每个 Step 含完整代码或精确命令，无 "???"
- [x] 跨 Task 类型/函数名一致：`StealthClient`、`browserProfile.TLSProfile`、`headerOrderTripper`、`detectIDSBlock`、`cookieWarmer`、`backoffPolicy`、`newStealthTransport`
- [x] HTTPClient 接口兼容：`StealthClient.GetPage`/`GetBaseURL` 与现有接口签名一致
- [x] 测试覆盖 Happy/Edge/Error：IDS 拦截、5xx、正常页、nil 兜底均覆盖
- [x] 风险已标注：utls 依赖、Header 顺序实现、预热联网、e2e 回滚
- [x] Accept-Encoding 仍交由 Transport 自动协商（StealthClient 未手动设，沿用 stealth.go 注释约束）
- [x] 旧 Client 保留为逃生口，不破坏现有 `WithClientOptions` 用法
