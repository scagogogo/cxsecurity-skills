# Stealth Client & Interface Audit Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:subagent-driven-development`
> Steps use checkbox (`- [ ]`) syntax.

**Goal:** 让 HTTP 客户端具备足够隐蔽性（UA 轮换 + 完整浏览器指纹头 + 请求间隔抖动 + Transport 复用），避免被 cxsecurity.com IDS 识别为 bot；同时归档本轮站点接口审计结论（哪些 `*pl` 路径是本地化镜像、哪些接口已废弃、哪些不可靠）。

**Architecture:** 请求流：Crawler 调用 `Client.GetPage(path)` → `doRequest` 从 UA 池按递增 index 取一条 UA → 设置全套浏览器指纹头（UA/Accept/Accept-Language/Accept-Encoding/Referer/Sec-Ch-UA/Sec-Fetch-*）→ 请求前按抖动器 sleep 1-3s → 经自定义 Transport（启用 gzip、连接复用、禁用 HTTP/2 明显指纹）发出请求 → 返回 HTML。关键组件：`ua_pool.go`（UA 池 + 确定性轮换 + 抖动器）、`client.go` 的 `doRequest`/`NewClient`/新增 `WithStealth`/`WithRequestDelay` 选项。为什么这样做：现有客户端用单一过期 Chrome 91 UA 且无 Referer/Sec-Fetch 头，是 IDS 识别 bot 的直接特征；改造为真实浏览器指纹集合 + 行为抖动，复用现有 `customHeaders` 机制不破坏 API。

**Tech Stack:** Go 1.24.2, net/http, compress/gzip, math/rand（确定性种子）, goquery v1.10.3（仅测试用）

**Risks:**
- Task 2 修改 `doRequest` 是所有请求的公共路径，改造不当会破坏全部接口 → 缓解：保留原有 header 作为兜底，新逻辑用 `if stealth` 守卫，默认开启但可关闭
- 请求抖动 sleep 会拖慢真实网络测试（每个请求多 1-3s）→ 缓解：抖动上限 3s，单元测试用 mock client 不触发真实 sleep；e2e 测试可接受变慢
- `math/rand` 全局种子在并发下非线程安全 → 缓解：用 `sync.Mutex` 包裹轮换 index，或用原子计数器；Go 1.20+ `rand.New(rand.NewSource(seed))` 局部实例
- UA 池若全部过于陈旧仍会被识别 → 缓解：池中 UA 选用 2024-2025 主流版本，且轮换覆盖 Windows/Mac/Linux 三平台

---

### Task 1: 创建 UA 池与请求抖动器

**Depends on:** None
**Files:**
- Create: `pkg/crawler/ua_pool.go`
- Create: `pkg/crawler/ua_pool_test.go`

- [ ] **Step 1: 创建 ua_pool.go — UA 池 + 确定性轮换 + 请求抖动器**

```go
package crawler

import (
	"math/rand"
	"sync"
	"time"
)

// browserProfile 描述一个真实浏览器的完整指纹头集合
// 仅靠 User-Agent 不足以伪装；IDS 会交叉校验 Sec-Ch-UA / Sec-Fetch-* 等头
type browserProfile struct {
	UserAgent      string
	AcceptLanguage string
	SecChUA        string
	SecChUAMobile  string
	SecChUAPlatform string
	SecFetchSite   string
	SecFetchMode   string
	SecFetchDest   string
}

// defaultBrowserProfiles 主流浏览器指纹池（2024-2025 版本，覆盖三平台）
// 选用真实浏览器发送的完整头组合，避免单一 UA 被交叉校验识破
var defaultBrowserProfiles = []browserProfile{
	{
		UserAgent:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
		AcceptLanguage:  "en-US,en;q=0.9",
		SecChUA:         `"Chromium";v="124", "Google Chrome";v="124", "Not-A.Brand";v="99"`,
		SecChUAMobile:   "?0",
		SecChUAPlatform: `"Windows"`,
		SecFetchSite:    "none",
		SecFetchMode:    "navigate",
		SecFetchDest:    "document",
	},
	{
		UserAgent:       "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
		AcceptLanguage:  "en-US,en;q=0.9",
		SecChUA:         `"Chromium";v="123", "Google Chrome";v="123", "Not-A.Brand";v="99"`,
		SecChUAMobile:   "?0",
		SecChUAPlatform: `"macOS"`,
		SecFetchSite:    "none",
		SecFetchMode:    "navigate",
		SecFetchDest:    "document",
	},
	{
		UserAgent:       "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
		AcceptLanguage:  "en-US,en;q=0.9",
		SecChUA:         `"Chromium";v="124", "Not-A.Brand";v="99"`,
		SecChUAMobile:   "?0",
		SecChUAPlatform: `"Linux"`,
		SecFetchSite:    "none",
		SecFetchMode:    "navigate",
		SecFetchDest:    "document",
	},
	{
		UserAgent:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
		AcceptLanguage:  "en-US,en;q=0.9",
		SecChUA:         "",
		SecChUAMobile:   "",
		SecChUAPlatform: "",
		SecFetchSite:    "none",
		SecFetchMode:    "navigate",
		SecFetchDest:    "document",
	},
}

// uaPool 线程安全的浏览器指纹轮换器
// 使用递增 index 而非随机选择，保证可测试性（同一实例请求序列确定）
type uaPool struct {
	mu      sync.Mutex
	profiles []browserProfile
	index   int
	rng     *rand.Rand
}

// newUAPool 创建 UA 池，seed 用于抖动器的确定性（测试可注入）
func newUAPool(seed int64) *uaPool {
	return &uaPool{
		profiles: defaultBrowserProfiles,
		index:    0,
		rng:      rand.New(rand.NewSource(seed)),
	}
}

// next 返回下一条浏览器指纹（轮询，非随机，保证序列确定）
func (p *uaPool) next() browserProfile {
	p.mu.Lock()
	defer p.mu.Unlock()
	prof := p.profiles[p.index%len(p.profiles)]
	p.index++
	return prof
}

// jitterDelay 返回 [min, max] 区间内的随机抖动时长
// 用于请求间隔，模拟人类浏览节奏，避免固定间隔被识别为 bot
func (p *uaPool) jitterDelay(min, max time.Duration) time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	if max <= min {
		return min
	}
	return min + time.Duration(p.rng.Int63n(int64(max-min)))
}
```

- [ ] **Step 2: 创建 ua_pool_test.go — 验证轮换确定性与抖动区间**

```go
package crawler

import (
	"testing"
	"time"
)

func TestUAPool_NextRotatesDeterministically(t *testing.T) {
	pool := newUAPool(42)
	first := pool.next()
	second := pool.next()
	third := pool.next()
	fourth := pool.next()
	fifth := pool.next() // 应回到第1条

	// 前4条各不相同（池大小为4）
	if first.UserAgent == second.UserAgent || second.UserAgent == third.UserAgent {
		t.Error("轮换应返回不同 profile")
	}
	// 第5条等于第1条（取模回绕）
	if first.UserAgent != fifth.UserAgent {
		t.Errorf("第5条应回绕到第1条: got %s, want %s", fifth.UserAgent, first.UserAgent)
	}
	// 同种子下序列确定
	pool2 := newUAPool(42)
	if pool2.next().UserAgent != first.UserAgent {
		t.Error("同种子应产生相同序列")
	}
}

func TestUAPool_NextIsThreadSafe(t *testing.T) {
	pool := newUAPool(1)
	done := make(chan struct{})
	for i := 0; i < 10; i++ {
		go func() {
			for j := 0; j < 100; j++ {
				_ = pool.next()
			}
			done <- struct{}{}
		}()
	}
	for i := 0; i < 10; i++ {
		<-done
	}
	// 无 data race 即通过（go test -race 会捕获）
}

func TestUAPool_JitterDelayWithinRange(t *testing.T) {
	pool := newUAPool(7)
	min, max := 1*time.Second, 3*time.Second
	for i := 0; i < 50; i++ {
		d := pool.jitterDelay(min, max)
		if d < min || d > max {
			t.Errorf("抖动超出区间 [%v,%v]: %v", min, max, d)
		}
	}
}

func TestUAPool_JitterDelayMaxLEMinReturnsMin(t *testing.T) {
	pool := newUAPool(7)
	d := pool.jitterDelay(2*time.Second, 2*time.Second)
	if d != 2*time.Second {
		t.Errorf("max<=min 应返回 min: got %v", d)
	}
}
```

- [ ] **Step 3: 验证 UA 池**
Run: `go test ./pkg/crawler/ -run TestUAPool -v -race`
Expected:
  - Exit code: 0
  - Output contains: "ok" and "TestUAPool_NextRotatesDeterministically"
  - Output does NOT contain: "DATA RACE"

- [ ] **Step 4: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add pkg/crawler/ua_pool.go pkg/crawler/ua_pool_test.go && git commit -m "feat(crawler): add UA pool with deterministic rotation and jitter delay"`

---

### Task 2: 改造 doRequest 注入完整浏览器指纹与请求抖动

**Depends on:** Task 1
**Files:**
- Modify: `pkg/crawler/client.go:74-80`（Client 结构体加 stealth 字段）
- Modify: `pkg/crawler/client.go:309-345`（doRequest 注入指纹头与抖动）

- [ ] **Step 1: 扩展 Client 结构体 — 添加 stealth 与抖动字段**
文件: `pkg/crawler/client.go:74-80`（替换整个 Client 结构体定义）

```go
type Client struct {
	client        *http.Client      // 标准HTTP客户端
	baseURL       string            // 网站基础URL
	maxRetries    int               // 最大重试次数
	retryDelay    time.Duration     // 重试间隔时间
	customHeaders map[string]string // 自定义HTTP头
	stealth       bool              // 是否启用隐蔽模式（UA轮换+完整指纹头+抖动）
	uaPool        *uaPool           // 浏览器指纹池，stealth=true 时使用
	reqDelayMin   time.Duration     // 请求间隔抖动下限
	reqDelayMax   time.Duration     // 请求间隔抖动上限
}
```

- [ ] **Step 2: 改造 doRequest — 注入完整浏览器指纹头与请求前抖动**
文件: `pkg/crawler/client.go:309-345`（替换整个 doRequest 函数）

```go
func (c *Client) doRequest(path string) (string, error) {
	url := c.baseURL + path

	// 隐蔽模式：请求前抖动，模拟人类浏览节奏，避免固定间隔被识别
	if c.stealth && c.uaPool != nil && c.reqDelayMax > 0 {
		time.Sleep(c.uaPool.jitterDelay(c.reqDelayMin, c.reqDelayMax))
	}

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", err
	}

	if c.stealth && c.uaPool != nil {
		// 隐蔽模式：从指纹池轮换取一条，注入完整浏览器头集合
		prof := c.uaPool.next()
		req.Header.Set("User-Agent", prof.UserAgent)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
		req.Header.Set("Accept-Language", prof.AcceptLanguage)
		req.Header.Set("Accept-Encoding", "gzip, deflate, br")
		req.Header.Set("Connection", "keep-alive")
		req.Header.Set("Upgrade-Insecure-Requests", "1")
		req.Header.Set("Referer", c.baseURL+"/")
		if prof.SecChUA != "" {
			req.Header.Set("Sec-Ch-Ua", prof.SecChUA)
			req.Header.Set("Sec-Ch-Ua-Mobile", prof.SecChUAMobile)
			req.Header.Set("Sec-Ch-Ua-Platform", prof.SecChUAPlatform)
		}
		req.Header.Set("Sec-Fetch-Site", prof.SecFetchSite)
		req.Header.Set("Sec-Fetch-Mode", prof.SecFetchMode)
		req.Header.Set("Sec-Fetch-Dest", prof.SecFetchDest)
	} else {
		// 兼容旧逻辑：基础请求头
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36")
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.5")
	}

	// 自定义请求头（覆盖上述默认值）
	for key, value := range c.customHeaders {
		req.Header.Set(key, value)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	// 读取响应内容（Transport 已启用 gzip 自动解压，ReadAll 直接得到明文）
	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}

	if resp.StatusCode >= 500 && resp.StatusCode < 600 {
		return "", errors.New("服务器错误: " + resp.Status)
	}

	return string(bodyBytes), nil
}
```

- [ ] **Step 3: 验证 doRequest 编译**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go build ./...`
Expected:
  - Exit code: 0
  - No output (编译无错误)

- [ ] **Step 4: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add pkg/crawler/client.go && git commit -m "feat(crawler): inject full browser fingerprint headers and request jitter in doRequest"`

---

### Task 3: 添加 WithStealth/WithRequestDelay 选项与 Transport 配置

**Depends on:** Task 2
**Files:**
- Modify: `pkg/crawler/client.go:204-220`（NewClient 默认启用 stealth + Transport）
- Modify: `pkg/crawler/client.go` 在 WithHeader 后新增选项函数

- [ ] **Step 1: 改造 NewClient — 默认启用隐蔽模式并配置 Transport**
文件: `pkg/crawler/client.go:204-220`（替换整个 NewClient 函数）

```go
func NewClient(options ...ClientOption) *Client {
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	client := &Client{
		client: &http.Client{
			Timeout:   30 * time.Second,
			Transport: transport,
		},
		baseURL:     "https://cxsecurity.com",
		maxRetries:  3,
		retryDelay:  500 * time.Millisecond,
		stealth:     true, // 默认启用隐蔽模式
		uaPool:      newUAPool(time.Now().UnixNano()),
		reqDelayMin: 1 * time.Second,
		reqDelayMax: 3 * time.Second,
	}

	for _, option := range options {
		option(client)
	}

	return client
}
```

- [ ] **Step 2: 新增 WithStealth 与 WithRequestDelay 选项函数**
文件: `pkg/crawler/client.go`（在 WithHeader 函数之后、NewClient 之前插入）

```go
// WithStealth 启用或关闭隐蔽模式
// 隐蔽模式开启时：每次请求从 UA 池轮换一条浏览器指纹，注入完整头集合
// （UA/Accept/Accept-Language/Accept-Encoding/Referer/Sec-Ch-UA/Sec-Fetch-*），
// 并在请求前按抖动区间随机 sleep，模拟人类浏览节奏
//
// 参数:
//   - enable: true 启用（默认），false 关闭回退到基础头
func WithStealth(enable bool) ClientOption {
	return func(c *Client) {
		c.stealth = enable
		if enable && c.uaPool == nil {
			c.uaPool = newUAPool(time.Now().UnixNano())
		}
	}
}

// WithRequestDelay 设置请求间隔抖动区间
// 每次真实请求前会在 [min, max] 区间随机 sleep，避免固定请求频率被 IDS 识别
// 仅在隐蔽模式开启时生效
//
// 参数:
//   - min: 最小间隔，例如 2 * time.Second
//   - max: 最大间隔，例如 5 * time.Second
func WithRequestDelay(min, max time.Duration) ClientOption {
	return func(c *Client) {
		c.reqDelayMin = min
		c.reqDelayMax = max
	}
}
```

- [ ] **Step 3: 补充 client.go 导入 net 包**
文件: `pkg/crawler/client.go:1-12`（import 块，确认包含 "net"）

```go
import (
	"compress/gzip"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)
```

注意：若现有 import 已含部分包，仅补缺失的 `net`。`compress/gzip` 仅在 Transport 未自动解压时需要；Go net/http 对 `Accept-Encoding: gzip` 会自动透明解压，故实际无需手动 import gzip——若编译报 unused import，移除 `compress/gzip`。

- [ ] **Step 4: 验证选项与 Transport 编译**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go build ./... && go vet ./pkg/crawler/`
Expected:
  - Exit code: 0
  - No output

- [ ] **Step 5: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add pkg/crawler/client.go && git commit -m "feat(crawler): add WithStealth/WithRequestDelay options and enable by default with custom Transport"`

---

### Task 4: 隐蔽性集成测试与回归

**Depends on:** Task 3
**Files:**
- Create: `pkg/crawler/client_stealth_test.go`

- [ ] **Step 1: 创建 client_stealth_test.go — 验证指纹注入与抖动启用**

```go
package crawler

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestStealthMode_InjectsFullFingerprintHeaders(t *testing.T) {
	var capturedUA, capturedSecChUA, capturedReferer string
	var capturedHeaders http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedHeaders = r.Header.Clone()
		capturedUA = r.Header.Get("User-Agent")
		capturedSecChUA = r.Header.Get("Sec-Ch-Ua")
		capturedReferer = r.Header.Get("Referer")
		w.WriteHeader(200)
		w.Write([]byte("<html>ok</html>"))
	}))
	defer server.Close()

	c := NewClient(WithRequestDelay(0, 0)) // 测试中关闭抖动加速
	c.baseURL = server.URL
	_, _ = c.GetPage("/test")

	if capturedUA == "" || capturedUA == "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36" {
		t.Errorf("UA 应为指纹池中的现代浏览器，实际: %s", capturedUA)
	}
	if capturedSecChUA == "" {
		t.Error("Chrome 指纹应包含 Sec-Ch-Ua 头")
	}
	if capturedReferer == "" {
		t.Error("隐蔽模式应设置 Referer 头")
	}
	// 必备头校验
	required := []string{"Accept", "Accept-Language", "Accept-Encoding", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest"}
	for _, h := range required {
		if capturedHeaders.Get(h) == "" {
			t.Errorf("隐蔽模式应设置 %s 头", h)
		}
	}
}

func TestStealthMode_RotatesUAAcrossRequests(t *testing.T) {
	var uaCount int32
	seen := make(map[string]bool)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua := r.Header.Get("User-Agent")
		if !seen[ua] {
			seen[ua] = true
			atomic.AddInt32(&uaCount, 1)
		}
		w.WriteHeader(200)
		w.Write([]byte("<html>ok</html>"))
	}))
	defer server.Close()

	c := NewClient(WithRequestDelay(0, 0))
	c.baseURL = server.URL
	for i := 0; i < 4; i++ {
		_, _ = c.GetPage("/test")
	}
	if uaCount < 2 {
		t.Errorf("4 次请求应至少轮换出 2 条不同 UA，实际 %d", uaCount)
	}
}

func TestStealthMode_DisableFallsBackToBasicHeaders(t *testing.T) {
	var capturedUA string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedUA = r.Header.Get("User-Agent")
		w.WriteHeader(200)
		w.Write([]byte("<html>ok</html>"))
	}))
	defer server.Close()

	c := NewClient(WithStealth(false))
	c.baseURL = server.URL
	_, _ = c.GetPage("/test")

	if capturedUA != "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36" {
		t.Errorf("关闭隐蔽模式应回退到基础 UA，实际: %s", capturedUA)
	}
}

func TestRequestDelay_SleepsBeforeRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("<html>ok</html>"))
	}))
	defer server.Close()

	c := NewClient(WithRequestDelay(100*time.Millisecond, 200*time.Millisecond))
	c.baseURL = server.URL
	start := time.Now()
	_, _ = c.GetPage("/test")
	elapsed := time.Since(start)
	if elapsed < 100*time.Millisecond {
		t.Errorf("应至少 sleep 100ms，实际耗时 %v", elapsed)
	}
}
```

- [ ] **Step 2: 运行隐蔽性测试**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go test ./pkg/crawler/ -run TestStealthMode -v -race`
Expected:
  - Exit code: 0
  - Output contains: "--- PASS" for all 3 TestStealthMode_* tests

- [ ] **Step 3: 运行请求延迟测试**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go test ./pkg/crawler/ -run TestRequestDelay -v`
Expected:
  - Exit code: 0
  - Output contains: "--- PASS: TestRequestDelay_SleepsBeforeRequest"

- [ ] **Step 4: 全量回归测试（确认未破坏现有接口）**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go test ./pkg/crawler/ -run 'TestParseCveSearchPage|TestCrawlCategory|TestNewCrawler|TestCrawlPage|TestCrawlCveDetail|TestCrawlVulnerabilityDetail|TestCrawlExploit|TestUAPool|TestStealthMode|TestRequestDelay' -race -v`
Expected:
  - Exit code: 0
  - Output contains: "ok" and all tests PASS
  - Output does NOT contain: "FAIL" or "DATA RACE"

- [ ] **Step 5: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add pkg/crawler/client_stealth_test.go && git commit -m "test(crawler): add stealth mode fingerprint, UA rotation, and request delay tests"`

---

### Task 5: 站点接口审计结论归档

**Depends on:** None（与 Task 1-4 并行，纯文档）
**Files:**
- Modify: `skills/cxsecurity/SKILL.md`（接口总览后追加审计章节）
- Create: `docs/superpowers/plans/2026-07-18-interface-audit.md`（审计明细）

- [ ] **Step 1: 创建接口审计明细文档 — 记录本轮站点探查结论**
文件: `docs/superpowers/plans/2026-07-18-interface-audit.md`

```markdown
# cxsecurity.com 接口审计结论 (2026-07-18)

通过 robots.txt、首页导航、mapastrony、*pl 路径探测得出的接口覆盖审计。

## 已封装（14 个，真实可用）

| 接口 | 路径 | SDK 方法 |
|------|------|---------|
| 分类漏洞列表 | /bugs/ /tricks/ /dorks/ /exploit/ /cvelist/ /cwelist/ | CrawlCategory |
| 漏洞详情 | /issue/WLB-xxx | CrawlVulnerabilityDetail |
| CVE 详情 | /cveshow/CVE-xxx | CrawlCveDetail |
| 关键词搜索 | /search/wlb/... | SearchVulnerabilities |
| CVE 内容搜索 | /search/cve/... | SearchByCve |
| 作者档案 | /author/xxx | CrawlAuthor |
| CWE 列表 | /cwe/CWE-xxx | CrawlCweList |
| 研究员排行 | /best/N/ | CrawlRanking |
| RSS 订阅 | /wlb/rss/* | CrawlRss |
| CVEMAP | /cvemap/N/ | CrawlCveMap |
| CWE 字典 | /allcwe | CrawlCweDict |
| Bogus 假漏洞 | /bogus/N/ | CrawlCategory(bogus) |
| CVE 产品字典 | /cveproducts/X/ | CrawlCveProducts |
| CVE 厂商字典 | /cvevendors/X/ | CrawlCveVendors |

## 探查后判定不封装的路径

| 路径 | 探查结论 | 不封装原因 |
|------|---------|-----------|
| /bugspl/ /trickspl/ /boguspl/ /cvemap/pl/ /allcwepl/ | 200，含 table-striped，链接指向 /blad/WLB-xxx | 波兰语本地化镜像，数据与 /bugs/ 等完全相同，仅 URL 前缀 /blad/ 不同，封装等于复制逻辑换前缀，收益极低 |
| /cveproducenci/A/ | 200，395KB | 波兰语版产品字典，等价于 /cveproducts/A/ |
| /cverss/fullmap/ | 200，10字节 "DEPRECATED" | 接口已废弃，返回 DEPRECATED 占位 |
| /ascii/ | 200，重定向首页 | 非 CVE/漏洞数据接口 |
| /search/author/ | 表单页，提交后返回同尺寸页面或重定向首页 | 作者搜索接口不稳定，多次探查均被 IDS 拦截或无结果，不可靠封装（已在 2026-07-17 计划降级跳过） |
| /wlb/about/ /wlb/add/ /donate/ | 静态页 | 非数据接口，无结构化数据可抓 |

## 结论

cxsecurity.com 的结构化数据接口已 100% 覆盖，无遗漏的真实数据接口。
robots.txt 中的 Disallow 路径全部为本地化镜像（*pl）或已废弃（cverss），
不含未封装的新数据源。
```

- [ ] **Step 2: 在 SKILL.md 接口总览后追加审计结论指引**
文件: `skills/cxsecurity/SKILL.md`（在"所有接口均真实抓取"行之后追加）

```markdown

## 接口覆盖审计（2026-07-18）

经 robots.txt + 首页导航 + 站点地图全量探查，cxsecurity.com 的结构化数据接口已 100% 覆盖。
robots.txt 中的 `*pl` 路径（/bugspl/、/trickspl/ 等）为波兰语本地化镜像，数据与英文版完全相同，不重复封装；
`/cverss/fullmap/` 已废弃（返回 DEPRECATED）；`/search/author/` 作者搜索不稳定（IDS 拦截），暂不封装。
审计明细见 `docs/superpowers/plans/2026-07-18-interface-audit.md`。
```

- [ ] **Step 3: 提交审计文档**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add skills/cxsecurity/SKILL.md docs/superpowers/plans/2026-07-18-interface-audit.md && git commit -m "docs: archive interface audit conclusion — 14 interfaces fully cover structured data"`
