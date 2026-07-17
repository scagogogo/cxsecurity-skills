# 隐蔽 HTTP 客户端改造（反爬规避）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:subagent-driven-development`
> Steps use checkbox (`- [ ]`) syntax.

**Goal:** 改造 `pkg/crawler` 的 HTTP 客户端，使其具备足够隐蔽性——轮换的真实浏览器 UA、完整浏览器请求头、请求间隔抖动、Cookie Jar 会话保持，降低被 cxsecurity.com IDS 反爬虫识别的概率。

**Architecture:** 用户/CLI 调用 `NewCrawler()` → 内部 `NewClient()` 默认启用隐蔽性 → 每个 `Client` 实例创建时从 UA 池随机选定一个真实浏览器指纹（Chrome/Firefox/Edge/Safari，版本为 2024-2025 现行版）并在整个生命周期内固定 → `doRequest` 每次请求注入完整浏览器头（Accept/Accept-Language/Accept-Encoding/Sec-Ch-Ua/Sec-Fetch-*）+ 该实例固定 UA + Referer + 请求前随机抖动延迟（默认 2-5s，可配置）→ `http.Client` 启用内存 Cookie Jar 会话保持 + 自定义 CheckRedirect 透传头。数据流：请求构造层（stealth.go 提供 UA 池 + 头模板）→ 注入层（doRequest）→ 传输层（http.Client + Transport + Jar）。

**Tech Stack:** Go 1.24.2, net/http 标准库, net/http/cookiejar, math/rand（UA 选择与抖动）

**Risks:**
- UA 轮换若每次请求都换 → 同一会话指纹跳变反而异常 → 缓解：UA 按 Client 实例固定，仅跨实例轮换（NewClient 时选定一次）
- 请求抖动过短 → 仍触发频率 IDS → 缓解：默认 jitter 2-5s，可通过 `WithJitter` 配置为 0 关闭
- Cookie Jar 持久化 → 可能违反 robots 限定 → 缓解：仅内存 Jar，不落盘，Client 销毁即失效
- 现有测试 `TestGetPageWithDelay` 等可能依赖固定行为 → 缓解：抖动默认在 doRequest 内，测试用 httptest.Server 不受影响；若测试变慢则用 `WithJitter(0)` 关闭

---

## 接口调研结论（背景，非任务）

通过抓取 robots.txt、首页导航、`/mapastrony`、`*pl` 路径与 `/cverss/*` 探测，确认站点**无更多有价值的数据接口**：

| 路径 | 结论 |
|------|------|
| `/bugspl/`、`/trickspl/`、`/dorkspl/`、`/exploitpl/`、`/boguspl/`、`/cvepl/`、`/cvelistpl/`、`/cwepl/`、`/cwelistpl/`、`/cvemap/pl/`、`/wlbpl/`、`/cveprodukty/`、`/searchpl/*` | **波兰语（Polish）镜像**，与英文版同数据不同语言。robots.txt `Disallow: /*pl/*` 已排除。无封装价值 |
| `/cverss/fullmap/` | 返回 `DEPRECATED`（10 字节），已废弃 |
| `/cverss/`、`/cverss/all/`、`/cverss/1/` | 均 302 重定向到首页，无独立 CVE RSS 数据 |
| `/search/author/` | 实为 WLB 搜索表单（`FORM name="searchwlb"`，字段 inQuery/sort/limit/FROMYEA...），与 `SearchVulnerabilities` 同入口，非按作者搜索 |
| `/ascii/` | 302 到首页，非数据接口 |

**结论：现有 14 个接口已是站点全部真实数据接口。本轮聚焦隐蔽性改造。**

---

### Task 1: 创建隐蔽性配置层 — UA 池与浏览器头模板

**Depends on:** None
**Files:**
- Create: `pkg/crawler/stealth.go`
- Create: `pkg/crawler/stealth_test.go`

- [ ] **Step 1: 创建 stealth.go — 定义 UA 池、浏览器头模板、抖动配置**

```go
package crawler

import (
	"fmt"
	"math/rand"
	"net/http"
	"time"
)

// userAgentPool 真实浏览器 User-Agent 池（2024-2025 现行版本）
// 覆盖 Chrome / Firefox / Edge / Safari 四大浏览器，桌面端为主
// 每个 UA 配套一组与之匹配的 Sec-Ch-Ua 头，避免指纹自相矛盾
var userAgentPool = []browserProfile{
	{
		UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
		SecChUa:   `"Not/A)Brand";v="8", "Chromium";v="126", "Google Chrome";v="126"`,
		Platform:  `"Windows"`,
		AcceptLang: "en-US,en;q=0.9",
	},
	{
		UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
		SecChUa:   `"Not/A)Brand";v="8", "Chromium";v="126", "Google Chrome";v="126"`,
		Platform:  `"macOS"`,
		AcceptLang: "en-US,en;q=0.9",
	},
	{
		UserAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
		SecChUa:   `"Not/A)Brand";v="8", "Chromium";v="126", "Google Chrome";v="126"`,
		Platform:  `"Linux"`,
		AcceptLang: "en-US,en;q=0.9",
	},
	{
		UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
		SecChUa:   "",
		Platform:  `"Windows"`,
		AcceptLang: "en-US,en;q=0.9",
	},
	{
		UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.4; rv:127.0) Gecko/20100101 Firefox/127.0",
		SecChUa:   "",
		Platform:  `"macOS"`,
		AcceptLang: "en-US,en;q=0.9",
	},
	{
		UserAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0",
		SecChUa:   `"Not/A)Brand";v="8", "Chromium";v="126", "Microsoft Edge";v="126"`,
		Platform:  `"Windows"`,
		AcceptLang: "en-US,en;q=0.9",
	},
	{
		UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
		SecChUa:   "",
		Platform:  `"macOS"`,
		AcceptLang: "en-US,en;q=0.9",
	},
}

// browserProfile 一组自洽的浏览器指纹（UA + Sec-Ch-Ua + 平台 + 语言）
// 同一 profile 内的头互不矛盾，避免被指纹一致性检测识别
type browserProfile struct {
	UserAgent  string
	SecChUa    string
	Platform   string
	AcceptLang string
}

// pickBrowserProfile 从 UA 池随机选定一个浏览器指纹
// 每个 Client 实例在创建时调用一次，生命周期内固定，避免同会话指纹跳变
func pickBrowserProfile(r *rand.Rand) browserProfile {
	if r == nil {
		// 兜底：无随机源时取第一个（Chrome/Windows）
		return userAgentPool[0]
	}
	return userAgentPool[r.Intn(len(userAgentPool))]
}

// applyBrowserHeaders 将浏览器指纹注入到请求头，模拟真实浏览器导航请求
// 包含 Accept / Accept-Language / Accept-Encoding / Sec-Ch-Ua / Sec-Fetch-* / Upgrade-Insecure-Requests
func (p browserProfile) applyBrowserHeaders(req *http.Request, referer string) {
	req.Header.Set("User-Agent", p.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7")
	req.Header.Set("Accept-Language", p.AcceptLang)
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	req.Header.Set("Upgrade-Insecure-Requests", "1")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "none")
	req.Header.Set("Sec-Fetch-User", "?1")
	if p.SecChUa != "" {
		req.Header.Set("Sec-Ch-Ua", p.SecChUa)
		req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
		req.Header.Set("Sec-Ch-Ua-Platform", p.Platform)
	}
	if referer != "" {
		req.Header.Set("Referer", referer)
	}
}

// jitterSleep 在 min-max 之间随机休眠，模拟人类请求间隔，规避频率型 IDS
// min/max 为 0 时立即返回（用于测试或关闭抖动场景）
func jitterSleep(r *rand.Rand, min, max time.Duration) {
	if min <= 0 || max <= 0 || max < min {
		return
	}
	delta := max - min
	var d time.Duration
	if r != nil {
		d = min + time.Duration(r.Int63n(int64(delta+1)))
	} else {
		d = min + delta/2
	}
	time.Sleep(d)
}

// newSeededRand 创建一个带种子的局部随机源（避免使用全局 rand 锁竞争）
func newSeededRand() *rand.Rand {
	return rand.New(rand.NewSource(time.Now().UnixNano()))
}

// formatUA 用于测试与日志，返回 UA 池大小
func userAgentPoolSize() int {
	return len(userAgentPool)
}

// 确保 fmt 被使用（日志/调试预留）
var _ = fmt.Sprintf
```

- [ ] **Step 2: 创建 stealth_test.go — 验证 UA 池、头注入、抖动**

```go
package crawler

import (
	"math/rand"
	"net/http"
	"net/http/httptest"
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
		// 必须包含现代浏览器标识，拒绝过期的 Chrome/91 等旧版本
		if contains(p.UserAgent, "Chrome/91.") || contains(p.UserAgent, "Chrome/92.") {
			t.Errorf("第 %d 个 UA 含过期版本: %s", i, p.UserAgent)
		}
		// 至少包含一个主流浏览器标识
		ok := contains(p.UserAgent, "Chrome/") || contains(p.UserAgent, "Firefox/") ||
			contains(p.UserAgent, "Edg/") || contains(p.UserAgent, "Safari/")
		if !ok {
			t.Errorf("第 %d 个 UA 非主流浏览器: %s", i, p.UserAgent)
		}
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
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
			if candidate == p {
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
		"User-Agent", "Accept", "Accept-Language", "Accept-Encoding",
		"Upgrade-Insecure-Requests", "Sec-Fetch-Dest", "Sec-Fetch-Mode",
		"Sec-Fetch-Site", "Sec-Fetch-User", "Sec-Ch-Ua", "Sec-Ch-Ua-Mobile",
		"Sec-Ch-Ua-Platform", "Referer",
	}
	for _, h := range required {
		if req.Header.Get(h) == "" {
			t.Errorf("缺失请求头: %s", h)
		}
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
```

- [ ] **Step 3: 验证 stealth 包编译与测试**
Run: `go test ./pkg/crawler/ -run 'TestUserAgentPool|TestPickBrowserProfile|TestApplyBrowserHeaders|TestJitterSleep|TestNewSeededRand' -v -count=1`
Expected:
  - Exit code: 0
  - Output contains: "ok" and "PASS"
  - Output does NOT contain: "FAIL" or "panic"

- [ ] **Step 4: 提交**
Run: `git add pkg/crawler/stealth.go pkg/crawler/stealth_test.go && git commit -m "feat(crawler): add stealth layer with rotating browser UA pool and full headers"`

---

### Task 2: 改造 Client 结构体与构造 — 启用隐蔽性、Cookie Jar、抖动选项

**Depends on:** Task 1
**Files:**
- Modify: `pkg/crawler/client.go:74-79`（Client 结构体加 stealth 字段）
- Modify: `pkg/crawler/client.go:204-220`（NewClient 默认启用隐蔽性 + Jar）
- Create: `pkg/crawler/client_stealth_test.go`（构造层测试）

- [ ] **Step 1: 修改 Client 结构体 — 增加 stealth 相关字段**
文件: `pkg/crawler/client.go:74-79`（替换 Client 结构体定义）

```go
// Client 是HTTP客户端的具体实现。
//
// 隐蔽性设计（反爬规避）：
// - profile: 每个 Client 实例创建时从 UA 池随机选定的浏览器指纹，生命周期内固定
// - rand: 局部随机源，用于请求抖动，避免全局锁竞争
// - jitterMin/jitterMax: 请求间随机延迟范围，模拟人类节奏
// - cookieJar: 内存 Cookie 会话保持，使多次请求像同一浏览器会话
type Client struct {
	client        *http.Client      // 标准HTTP客户端
	baseURL       string            // 网站基础URL
	maxRetries    int               // 最大重试次数
	retryDelay    time.Duration     // 重试间隔时间
	customHeaders map[string]string // 自定义HTTP头
	profile       browserProfile    // 实例固定的浏览器指纹（UA + Sec-Ch-Ua 等）
	rand          *rand.Rand        // 局部随机源（UA 选择已用，抖动复用）
	jitterMin     time.Duration     // 请求前随机抖动下限
	jitterMax     time.Duration     // 请求前随机抖动上限
	cookieJar     http.CookieJar    // 内存 Cookie Jar
}
```

- [ ] **Step 2: 修改 NewClient — 默认启用隐蔽性、Cookie Jar、抖动**
文件: `pkg/crawler/client.go:204-220`（替换 NewClient 函数，在 `import` 块补 `"net/http/cookiejar"` 和 `"math/rand"`）

补充 import（在 client.go 顶部 import 块追加两行）:
```go
import (
	// ... 现有 import ...
	"math/rand"
	"net/http/cookiejar"
)
```

替换 NewClient 函数:
```go
// NewClient 创建一个新的Client实例，默认启用隐蔽性配置：
//   - 从 UA 池随机选定一个真实浏览器指纹（Chrome/Firefox/Edge/Safari 现行版）
//   - 注入完整浏览器请求头（Accept/Sec-Ch-Ua/Sec-Fetch-* 等）
//   - 内存 Cookie Jar 会话保持
//   - 请求前 2-5s 随机抖动，规避频率型 IDS
//
// 可通过选项覆盖：WithJitter(0,0) 关闭抖动、WithHeader 覆盖单个头。
func NewClient(options ...ClientOption) *Client {
	jar, _ := cookiejar.New(nil) // 内存 Jar，错误仅在不合法 options 时出现，nil options 安全
	c := &Client{
		client: &http.Client{
			Timeout: 30 * time.Second,
			Jar:     jar,
		},
		baseURL:    "https://cxsecurity.com",
		rand:       newSeededRand(),
		jitterMin:  2 * time.Second,
		jitterMax:  5 * time.Second,
		cookieJar:  jar,
	}
	// 选定本实例固定的浏览器指纹
	c.profile = pickBrowserProfile(c.rand)
	// 应用自定义重定向策略：透传请求头，限制最多 10 次跳转
	c.client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		// 重定向请求复用实例指纹头
		c.profile.applyBrowserHeaders(req, "")
		return nil
	}
	for _, opt := range options {
		opt(c)
	}
	return c
}
```

- [ ] **Step 3: 新增 WithJitter 选项 — 配置请求抖动范围**
文件: `pkg/crawler/client.go`（在 WithHeader 函数后追加）

```go
// WithJitter 设置请求间随机抖动延迟范围，模拟人类请求节奏以规避频率型 IDS。
// min/max 同时为 0 时关闭抖动（用于测试或高速场景）。
//
// 用法:
//
//	client := NewClient(WithJitter(1*time.Second, 3*time.Second))
//	client := NewClient(WithJitter(0, 0)) // 关闭抖动
func WithJitter(min, max time.Duration) ClientOption {
	return func(c *Client) {
		c.jitterMin = min
		c.jitterMax = max
	}
}
```

- [ ] **Step 4: 创建 client_stealth_test.go — 验证构造层隐蔽性**
文件: `pkg/crawler/client_stealth_test.go`

```go
package crawler

import (
	"testing"
	"time"
)

func TestNewClient_DefaultStealthEnabled(t *testing.T) {
	c := NewClient()
	if c.profile.UserAgent == "" {
		t.Error("NewClient 未选定浏览器指纹（profile.UserAgent 为空）")
	}
	if c.rand == nil {
		t.Error("NewClient 未初始化随机源")
	}
	if c.cookieJar == nil {
		t.Error("NewClient 未启用 Cookie Jar")
	}
	if c.client.Jar == nil {
		t.Error("http.Client 未挂载 Cookie Jar")
	}
	if c.jitterMin != 2*time.Second || c.jitterMax != 5*time.Second {
		t.Errorf("默认抖动范围错误: min=%v max=%v，期望 2s/5s", c.jitterMin, c.jitterMax)
	}
}

func TestNewClient_ProfileFixedAcrossInstance(t *testing.T) {
	// 同一实例多次取 profile 应相同（生命周期内固定）
	c := NewClient()
	first := c.profile
	for i := 0; i < 10; i++ {
		if c.profile != first {
			t.Fatal("同一 Client 实例的 profile 不应变化")
		}
	}
}

func TestWithJitter_CustomRange(t *testing.T) {
	c := NewClient(WithJitter(100*time.Millisecond, 200*time.Millisecond))
	if c.jitterMin != 100*time.Millisecond || c.jitterMax != 200*time.Millisecond {
		t.Errorf("自定义抖动范围错误: min=%v max=%v", c.jitterMin, c.jitterMax)
	}
}

func TestWithJitter_DisableJitter(t *testing.T) {
	c := NewClient(WithJitter(0, 0))
	if c.jitterMin != 0 || c.jitterMax != 0 {
		t.Errorf("关闭抖动后范围非零: min=%v max=%v", c.jitterMin, c.jitterMax)
	}
}

func TestNewClient_RandomUADiversity(t *testing.T) {
	// 多次创建实例应能覆盖池中不同 UA（统计性验证，允许少数未命中）
	seen := make(map[string]bool)
	for i := 0; i < 50; i++ {
		c := NewClient()
		seen[c.profile.UserAgent] = true
	}
	// 池有 7 个，50 次创建至少应命中 3 个不同 UA
	if len(seen) < 3 {
		t.Errorf("UA 轮换多样性不足: 50 次创建仅命中 %d 个不同 UA", len(seen))
	}
}

func TestNewClient_CheckRedirectSet(t *testing.T) {
	c := NewClient()
	if c.client.CheckRedirect == nil {
		t.Error("未设置 CheckRedirect 策略")
	}
}
```

- [ ] **Step 5: 验证构造层编译与测试**
Run: `go test ./pkg/crawler/ -run 'TestNewClient_|TestWithJitter' -v -count=1`
Expected:
  - Exit code: 0
  - Output contains: "ok" and "PASS"
  - Output does NOT contain: "FAIL"

- [ ] **Step 6: 提交**
Run: `git add pkg/crawler/client.go pkg/crawler/client_stealth_test.go && git commit -m "feat(crawler): enable stealth by default in NewClient with cookie jar and jitter"`

---

### Task 3: 改造 doRequest — 注入完整浏览器头、抖动、Referer

**Depends on:** Task 2
**Files:**
- Modify: `pkg/crawler/client.go:309-345`（替换 doRequest 函数）
- Create: `pkg/crawler/dorequest_stealth_test.go`（请求注入测试）

- [ ] **Step 1: 修改 doRequest — 注入浏览器头 + 请求抖动 + Referer**
文件: `pkg/crawler/client.go:309-345`（替换整个 doRequest 函数）

```go
// doRequest 执行实际 HTTP 请求，注入隐蔽性要素：
//  1. 请求前随机抖动（jitterMin-jitterMax），模拟人类节奏
//  2. 注入实例固定的浏览器指纹头（UA/Accept/Sec-Ch-Ua/Sec-Fetch-* 等）
//  3. 设置 Referer 为 baseURL，模拟站内导航
//  4. 自定义头覆盖（WithHeader 优先级最高）
//  5. Cookie Jar 自动携带会话 Cookie
func (c *Client) doRequest(path string) (string, error) {
	// 请求前抖动，规避频率型 IDS
	jitterSleep(c.rand, c.jitterMin, c.jitterMax)

	url := c.baseURL + path

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", err
	}

	// 注入实例固定的浏览器指纹头 + Referer（站内导航）
	c.profile.applyBrowserHeaders(req, c.baseURL+"/")

	// 自定义头覆盖（优先级最高，可覆盖指纹头）
	for key, value := range c.customHeaders {
		req.Header.Set(key, value)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	// 读取响应内容
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}

	// 检查状态码，某些状态码需要重试
	if resp.StatusCode >= 500 && resp.StatusCode < 600 {
		return "", errors.New("服务器错误: " + resp.Status)
	}

	return string(bodyBytes), nil
}
```

- [ ] **Step 2: 创建 dorequest_stealth_test.go — 验证请求头注入与抖动**
文件: `pkg/crawler/dorequest_stealth_test.go`

```go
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
```

- [ ] **Step 3: 验证 doRequest 改造与全部 client 测试**
Run: `go test ./pkg/crawler/ -run 'TestDoRequest_|TestGetPage' -v -count=1`
Expected:
  - Exit code: 0
  - Output contains: "ok" and "PASS"
  - Output does NOT contain: "FAIL"

- [ ] **Step 4: 提交**
Run: `git add pkg/crawler/client.go pkg/crawler/dorequest_stealth_test.go && git commit -m "feat(crawler): inject full browser headers, jitter, and referer in doRequest"`

---

### Task 4: 修复现有测试兼容性 — 关闭抖动避免拖慢

**Depends on:** Task 3
**Files:**
- Modify: `pkg/crawler/client_test.go`（受抖动影响的测试加 WithJitter(0,0)）
- Modify: `pkg/crawler/crawler_test.go`（如需）

- [ ] **Step 1: 排查受抖动影响的现有测试**
Run: `go test ./pkg/crawler/ -run 'TestGetPage|TestRetry|TestClientWithTimeout|TestNewCrawlerWithOptions' -v -count=1 2>&1 | tail -40`
Expected:
  - 记录哪些测试因默认 2-5s 抖动而变慢或失败
  - 这些测试需在创建 Client 时加 `WithJitter(0, 0)`

- [ ] **Step 2: 修改受影响测试 — 关闭抖动**

逐个排查 Step 1 输出中变慢/失败的测试。对每个直接构造 Client 且不测抖动的测试，在其 `NewClient(...)` 调用中追加 `WithJitter(0, 0)`。

典型修改模式（以 client_test.go 中 `TestGetPageWithRedirect` 为例，若它变慢）:
文件: `pkg/crawler/client_test.go`（对每个受影响测试的 NewClient 调用）

修改前（示例）:
```go
client := NewClient()
```

修改后:
```go
client := NewClient(WithJitter(0, 0))
```

注意：
- 只修改"直接构造 Client 且因抖动变慢"的测试
- 不修改 mockClient 路径的测试（它们不走 doRequest 的抖动）
- `TestNewCrawlerWithOptions` 等用 httptest.Server 的测试加 `WithJitter(0, 0)` 即可
- 若某测试本就测延迟（如 `TestGetPageWithDelay`），保持其语义，仅在必要时关闭默认抖动

- [ ] **Step 3: 验证全部 client 测试通过且不拖慢**
Run: `go test ./pkg/crawler/ -run 'Test' -short -count=1 -timeout 120s 2>&1 | tail -20`
Expected:
  - Exit code: 0
  - Output contains: "ok"
  - Output does NOT contain: "FAIL" or "panic"
  - 整体耗时 < 60s（排除真实网络的 e2e 测试）

- [ ] **Step 4: 提交**
Run: `git add pkg/crawler/client_test.go pkg/crawler/crawler_test.go && git commit -m "test(crawler): disable default jitter in unit tests to avoid slowdown"`

---

### Task 5: 真实网络验收 — 验证隐蔽性降低 IDS 拦截

**Depends on:** Task 4
**Files:**
- Modify: `examples/13-e2e-verify/main.go`（若 e2e 因 IDS 失败，验证改造后是否恢复）
- Create: `examples/18-stealth-verify/main.go`（隐蔽性专项验收示例）

- [ ] **Step 1: 创建 18-stealth-verify 示例 — 专项验收隐蔽性**
文件: `examples/18-stealth-verify/main.go`

```go
package main

import (
	"fmt"
	"strings"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// 隐蔽性客户端验收示例
// 验证改造后的客户端能以更低概率被 IDS 拦截，连续访问多个端点
// 运行: go run examples/18-stealth-verify/main.go
func main() {
	// 使用默认隐蔽配置（UA 轮换 + 完整头 + 2-5s 抖动 + Cookie Jar）
	c := crawler.NewCrawler()

	// 打印本实例选定的浏览器指纹
	fmt.Println("=== 隐蔽性配置验收 ===")
	fmt.Printf("（UA 由 NewClient 随机选定，本实例固定使用）\n\n")

	// 连续访问 5 个不同端点，验证不被 IDS 拦截
	// IDS 拦截特征：返回 676 字节 "Security check" 页或 302 到 /ids/block/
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
			return len(r.Authors), err
		}},
	}

	pass, blocked := 0, 0
	for _, ep := range endpoints {
		n, err := ep.fn()
		if err != nil {
			msg := err.Error()
			if strings.Contains(msg, "Security check") || strings.Contains(msg, "ids/block") || strings.Contains(msg, "recaptcha") {
				fmt.Printf("🚫 %-26s 被 IDS 拦截\n", ep.name)
				blocked++
			} else {
				fmt.Printf("❌ %-26s 错误: %v\n", ep.name, err)
				blocked++
			}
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
		fmt.Println("\n注：若仍有拦截，可调大抖动范围 WithJitter(10s, 20s) 或降低请求频率")
		os.Exit(1)
	}
}
```

- [ ] **Step 2: 修复 18-stealth-verify 缺失的 os 导入**
文件: `examples/18-stealth-verify/main.go`（补充 import）

```go
import (
	"fmt"
	"os"
	"strings"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)
```

- [ ] **Step 3: 验证编译**
Run: `go build ./... 2>&1 | head`
Expected:
  - Exit code: 0
  - Output: 空（无编译错误）

- [ ] **Step 4: 真实网络运行 18-stealth-verify 验收**
Run: `go run examples/18-stealth-verify/main.go 2>&1 | tail -15`
Expected:
  - Exit code: 0（理想）或非 0（若 IDS 仍部分拦截）
  - Output contains: "通过"（至少部分端点成功）
  - 被拦截的端点数 < 改造前（改造前 search/wlb 几乎必被拦截）

注：若全部 5 个端点通过 → 隐蔽性改造成功；若仍有部分拦截 → 记录具体端点，后续可调大抖动。这是真实网络验收，结果受站点当前 IDS 策略影响，非代码 Bug。

- [ ] **Step 5: 更新 SKILL.md 与 reference 文档 — 记录隐蔽性配置**
文件: `skills/cxsecurity/SKILL.md`（在"接口总览"后追加"隐蔽性配置"小节）

在 `## 接口总览（14 个）` 表格之后、`所有接口均真实抓取...` 之后追加:
```markdown

## 隐蔽性配置（反爬规避）

HTTP 客户端默认启用隐蔽性，降低被 cxsecurity.com IDS 反爬虫识别的概率：

| 特性 | 默认值 | 说明 |
|------|--------|------|
| 浏览器 UA 轮换 | 启用 | 每个 Client 实例从 7 个真实浏览器指纹（Chrome/Firefox/Edge/Safari 现行版）随机选定一个，生命周期内固定 |
| 完整浏览器请求头 | 启用 | Accept/Accept-Language/Accept-Encoding/Sec-Ch-Ua/Sec-Fetch-*/Upgrade-Insecure-Requests |
| 请求抖动 | 2-5s | 每次请求前随机延迟，模拟人类节奏，规避频率型 IDS |
| Cookie Jar | 启用 | 内存会话保持，多次请求像同一浏览器 |
| Referer | baseURL | 模拟站内导航 |
| 自定义头覆盖 | WithHeader | 优先级最高，可覆盖任意指纹头 |

调整方式（函数式选项）:
\`\`\`go
// 关闭抖动（高速场景/测试）
c := crawler.NewCrawler(crawler.WithClientOptions(crawler.WithJitter(0, 0)))
// 自定义抖动范围
c := crawler.NewCrawler(crawler.WithClientOptions(crawler.WithJitter(10*time.Second, 20*time.Second)))
// 自定义 UA
c := crawler.NewCrawler(crawler.WithClientOptions(crawler.WithHeader("User-Agent", "MyAgent/1.0")))
\`\`\`
```

- [ ] **Step 6: 更新 sdk-reference.md — 补 WithJitter 选项文档**
文件: `skills/cxsecurity/reference/sdk-reference.md`（在 NewCrawler/客户端选项段落附近追加）

```markdown
### 隐蔽性与反爬选项

`NewClient` 默认启用隐蔽性：UA 轮换（7 个真实浏览器指纹）、完整浏览器请求头、2-5s 请求抖动、内存 Cookie Jar。

```go
// 关闭抖动（测试/高速场景）
c := crawler.NewClient(crawler.WithJitter(0, 0))
// 自定义抖动
c := crawler.NewClient(crawler.WithJitter(10*time.Second, 20*time.Second))
// 覆盖单个头（优先级高于指纹）
c := crawler.NewClient(crawler.WithHeader("User-Agent", "Custom/1.0"))
```

`WithJitter(min, max time.Duration)`：设置请求前随机延迟范围，`0,0` 关闭。
```

- [ ] **Step 7: 提交**
Run: `git add examples/18-stealth-verify/main.go examples/13-e2e-verify/main.go skills/cxsecurity/SKILL.md skills/cxsecurity/reference/sdk-reference.md && git commit -m "feat(examples): add stealth verification, document anti-crawler stealth config"`
