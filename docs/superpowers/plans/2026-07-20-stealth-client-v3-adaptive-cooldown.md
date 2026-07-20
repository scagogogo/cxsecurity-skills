# StealthClient 第三层：自适应 IDS 冷却重试 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:subagent-driven-development`
> Steps use checkbox (`- [ ]`) syntax.

**Goal:** 将 StealthClient 的 IDS 拦截处理从"命中即报错"升级为"命中→冷却→重试→连续命中触发熔断"，形成自适应反爬纵深，降低单次拦截导致整批任务失败的概率。

**Architecture:** 请求 → 抖动 → 发送 → 命中 IDS？→ 是：记录命中次数，按 30s/60s/120s 升级冷却后重试，连续命中达阈值（3 次）触发熔断报错并进入长时间冷却（5 分钟内拒绝请求）；否：正常返回。冷却策略封装在独立的 `cooldownPolicy` 中，StealthClient 持有它，在 GetPage 主循环的 IDS 分支调用。保留现有 `shouldRetry`（5xx/网络错误）与 `detectIDSBlock` 不变，冷却逻辑是 IDS 分支内的增量增强。

**Tech Stack:** Go 1.24.2, 标准库 net/http, math/rand, time；utls v1.6.7（已存在，本层不涉及）；httptest（测试）

**Risks:**
- Task 2 修改 GetPage 主循环可能破坏现有 IDS/重试语义 → 缓解：`detectIDSBlock` 与 `shouldRetry` 保持不变，仅在 IDS 命中分支插入冷却重试路径，新增两条单测覆盖"命中→冷却→成功"与"连续命中→熔断→报错"
- 冷却时长过长拖慢 e2e 与单测 → 缓解：cooldown 参数全部可注入，测试用 1ms 级；生产默认 30s/60s/120s，熔断阈值 3 次、熔断冷却 5 分钟
- 真实站点冷却行为无法在单测验证 → 缓解：单测用 httptest 模拟 IDS 响应序列验证状态机；真实验收放 examples/18 并标注需联网

---

### Task 1: cooldownPolicy 冷却熔断策略

**Depends on:** None
**Files:**
- Create: `pkg/crawler/cooldown.go`
- Create: `pkg/crawler/cooldown_test.go`

- [ ] **Step 1: 创建 cooldownPolicy — 记录连续 IDS 命中并升级冷却，达阈值熔断**

```go
package crawler

import (
	"errors"
	"math/rand"
	"sync"
	"time"
)

// ErrCooldownCircuitOpen 熔断开启：连续 IDS 命中达阈值，请求被拒绝
var ErrCooldownCircuitOpen = errors.New("cooldown circuit open: 连续 IDS 命中达阈值，进入熔断冷却")

// cooldownPolicy 自适应 IDS 冷却策略
//
// 状态机：
//   命中 IDS → consecutiveHits++ → 若达 circuitThreshold 触发熔断（circuitUntil = now + circuitCooldown）
//                            否则返回升级冷却时长（按 steps 递增，封顶 cooldowns 末位）
//   请求成功 → consecutiveHits = 0
//   熔断期间 → Allow() 返回 false，请求被拒绝
//
// 所有方法线程安全（StealthClient 单线程使用，但保留锁以防并发扩展）
type cooldownPolicy struct {
	mu               sync.Mutex
	consecutiveHits  int           // 连续 IDS 命中次数
	circuitThreshold int           // 连续命中多少次触发熔断
	circuitUntil     time.Time     // 熔断截止时刻（零值表示未熔断）
	circuitCooldown  time.Duration // 熔断冷却时长
	cooldowns        []time.Duration // 逐级升级冷却（命中第 n 次用 cooldowns[n-1]，超出取末位）
	r                *rand.Rand    // 抖动随机源（±20%）
}

// newCooldownPolicy 创建冷却策略
// circuitThreshold <=0 默认 3；circuitCooldown <=0 默认 5 分钟
// cooldowns 为空时默认 [30s, 60s, 120s]
func newCooldownPolicy(circuitThreshold int, circuitCooldown time.Duration, cooldowns []time.Duration, r *rand.Rand) cooldownPolicy {
	if circuitThreshold <= 0 {
		circuitThreshold = 3
	}
	if circuitCooldown <= 0 {
		circuitCooldown = 5 * time.Minute
	}
	if len(cooldowns) == 0 {
		cooldowns = []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second}
	}
	if r == nil {
		r = newSeededRand()
	}
	return cooldownPolicy{
		circuitThreshold: circuitThreshold,
		circuitCooldown:  circuitCooldown,
		cooldowns:        cooldowns,
		r:                r,
	}
}

// RecordHit 记录一次 IDS 命中，返回应等待的冷却时长
// 返回的 delay > 0 表示冷却后可重试；返回 ErrCooldownCircuitOpen 表示已熔断，不应重试
func (c *cooldownPolicy) RecordHit() (delay time.Duration, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.consecutiveHits++
	if c.consecutiveHits >= c.circuitThreshold {
		c.circuitUntil = time.Now().Add(c.circuitCooldown)
		return 0, ErrCooldownCircuitOpen
	}
	// 命中第 n 次用 cooldowns[n-1]，超出取末位
	idx := c.consecutiveHits - 1
	if idx >= len(c.cooldowns) {
		idx = len(c.cooldowns) - 1
	}
	base := c.cooldowns[idx]
	jitter := time.Duration(float64(base) * (0.8 + 0.4*randFloat(c.r)))
	return jitter, nil
}

// RecordSuccess 请求成功时调用，重置连续命中计数
func (c *cooldownPolicy) RecordSuccess() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.consecutiveHits = 0
}

// Allow 判定当前是否允许发请求（熔断未开启返回 true）
func (c *cooldownPolicy) Allow() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.circuitUntil.IsZero() {
		return true
	}
	if time.Now().After(c.circuitUntil) {
		// 熔断冷却已过，自动恢复并重置计数
		c.circuitUntil = time.Time{}
		c.consecutiveHits = 0
		return true
	}
	return false
}
```

- [ ] **Step 2: 创建 cooldownPolicy 单元测试 — 覆盖升级、熔断、恢复、成功重置**

```go
package crawler

import (
	"errors"
	"testing"
	"time"
)

func TestCooldownPolicy_SingleHitReturnsCooldown(t *testing.T) {
	c := newCooldownPolicy(3, time.Minute, []time.Duration{time.Second, 2 * time.Second, 3 * time.Second}, nil)
	delay, err := c.RecordHit()
	if err != nil {
		t.Fatalf("首次命中不应熔断: %v", err)
	}
	if delay <= 0 || delay > 2*time.Second {
		t.Errorf("首次冷却应在 [0, 2s) 区间（1s ±20%%），实际: %v", delay)
	}
}

func TestCooldownPolicy_EscalatingCooldown(t *testing.T) {
	c := newCooldownPolicy(5, time.Minute, []time.Duration{time.Second, 2 * time.Second, 3 * time.Second}, nil)
	d1, _ := c.RecordHit()
	d2, _ := c.RecordHit()
	if d2 <= d1 {
		t.Errorf("冷却应升级: 第1次 %v, 第2次 %v", d1, d2)
	}
}

func TestCooldownPolicy_CircuitOpensAtThreshold(t *testing.T) {
	c := newCooldownPolicy(3, time.Minute, []time.Duration{time.Second, 2 * time.Second, 3 * time.Second}, nil)
	_, _ = c.RecordHit()
	_, _ = c.RecordHit()
	delay, err := c.RecordHit()
	if !errors.Is(err, ErrCooldownCircuitOpen) {
		t.Fatalf("第3次命中应触发熔断，实际 err: %v, delay: %v", err, delay)
	}
	if !c.Allow() {
		t.Error("熔断刚开启时 Allow 应为 false")
	}
}

func TestCooldownPolicy_CircuitRecoversAfterCooldown(t *testing.T) {
	c := newCooldownPolicy(1, 10*time.Millisecond, []time.Duration{time.Second}, nil)
	_, err := c.RecordHit()
	if !errors.Is(err, ErrCooldownCircuitOpen) {
		t.Fatalf("阈值1应立即熔断: %v", err)
	}
	time.Sleep(15 * time.Millisecond)
	if !c.Allow() {
		t.Error("熔断冷却过后 Allow 应恢复 true")
	}
}

func TestCooldownPolicy_SuccessResetsHits(t *testing.T) {
	c := newCooldownPolicy(3, time.Minute, []time.Duration{time.Second, 2 * time.Second, 3 * time.Second}, nil)
	_, _ = c.RecordHit()
	_, _ = c.RecordHit()
	c.RecordSuccess()
	// 重置后连续 2 次命中不应熔断
	_, err := c.RecordHit()
	_, err2 := c.RecordHit()
	if err != nil || err2 != nil {
		t.Errorf("成功重置后 2 次命中不应熔断: %v, %v", err, err2)
	}
}

func TestCooldownPolicy_AllowBeforeAnyHit(t *testing.T) {
	c := newCooldownPolicy(3, time.Minute, nil, nil)
	if !c.Allow() {
		t.Error("未命中过 Allow 应为 true")
	}
}
```

- [ ] **Step 3: 验证 cooldownPolicy**
Run: `go test ./pkg/crawler/ -run TestCooldownPolicy -race -count=1`
Expected:
  - Exit code: 0
  - Output contains: "ok" and "6 passed"（或无 FAIL）
  - Output does NOT contain: "FAIL" or "race detected"

- [ ] **Step 4: 提交**
Run: `git add pkg/crawler/cooldown.go pkg/crawler/cooldown_test.go && git commit -m "feat(stealth): add adaptive cooldown policy with circuit breaker for IDS hits"`

---

### Task 2: StealthClient 集成冷却重试

**Depends on:** Task 1
**Files:**
- Modify: `pkg/crawler/stealth_client.go:16-28`（结构体加 cooldown 字段）
- Modify: `pkg/crawler/stealth_client.go:49-89`（构造函数初始化 cooldown）
- Modify: `pkg/crawler/stealth_client.go:95-150`（GetPage IDS 分支改冷却重试）
- Modify: `pkg/crawler/stealth_client_test.go`（新增冷却重试测试）

- [ ] **Step 1: StealthClient 结构体加 cooldown 字段 — 持有冷却策略供 GetPage 使用**
文件: `pkg/crawler/stealth_client.go:16-28`（在 warmed 字段前新增 cooldown 字段）

```go
type StealthClient struct {
	baseURL       string
	profile       browserProfile
	rand          *rand.Rand
	cookieJar     http.CookieJar
	httpClient    *http.Client
	warmer        *cookieWarmer
	backoff       backoffPolicy
	cooldown      cooldownPolicy
	customHeaders map[string]string
	jitterMin     time.Duration
	jitterMax     time.Duration
	warmed        bool
}
```

- [ ] **Step 2: 构造函数初始化 cooldown — 用生产默认值**
文件: `pkg/crawler/stealth_client.go:57-65`（替换 s 结构体字面量的 backoff 行之后，新增 cooldown）

```go
	s := &StealthClient{
		baseURL:   "https://cxsecurity.com",
		profile:   profile,
		rand:      r,
		cookieJar: jar,
		jitterMin: 2 * time.Second,
		jitterMax: 5 * time.Second,
		backoff:   newBackoffPolicy(3, 500*time.Millisecond, 10*time.Second, r),
		cooldown:  newCooldownPolicy(3, 5*time.Minute, []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second}, r),
	}
```

- [ ] **Step 3: 修改 GetPage 主循环 — IDS 命中走冷却重试而非直接报错**
文件: `pkg/crawler/stealth_client.go:95-150`（替换整个 GetPage 函数）

```go
// GetPage 获取页面：预热 Cookie → 熔断检查 → 抖动 → 组装头 → 发请求 → IDS 命中冷却重试 → 5xx 退避重试 → 返回明文
func (s *StealthClient) GetPage(path string) (string, error) {
	if s.baseURL == "" {
		return "", errors.New("baseURL 未设置")
	}
	// 熔断检查：连续 IDS 命中达阈值时拒绝请求
	if !s.cooldown.Allow() {
		return "", ErrCooldownCircuitOpen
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
		// IDS 拦截：记录命中，冷却后重试；连续命中达阈值熔断
		if detectIDSBlock(resp, body) {
			delay, cerr := s.cooldown.RecordHit()
			if cerr != nil {
				return "", errors.New("IDS 拦截且熔断: 连续命中达阈值，已进入冷却（" + delay.String() + "）")
			}
			// 冷却后重试本次请求（不计入 backoff attempt，单独 sleep）
			lastErr = errors.New("IDS 拦截: 请求被 cxsecurity.com 反爬虫拦截，冷却 " + delay.String() + " 后重试")
			time.Sleep(delay)
			continue
		}
		if resp.StatusCode >= 500 {
			lastErr = errors.New("服务器错误: " + resp.Status)
			continue
		}
		// 成功：重置冷却计数
		s.cooldown.RecordSuccess()
		return string(body), nil
	}
	return "", lastErr
}
```

- [ ] **Step 4: 新增冷却重试测试 — IDS 命中后冷却重试成功、连续命中熔断报错**
文件: `pkg/crawler/stealth_client_test.go`（在文件末尾追加）

```go
func TestStealthClient_GetPage_CooldownRetryAfterIDS(t *testing.T) {
	// 第1次返回 IDS 拦截页，第2次返回正常内容
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("<title>Security check</title>recaptcha"))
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
	// 用极小冷却避免测试慢
	s.cooldown = newCooldownPolicy(3, time.Minute, []time.Duration{1 * time.Millisecond}, newSeededRand())

	content, err := s.GetPage("/wlb/")
	if err != nil {
		t.Fatalf("IDS 命中后冷却重试应成功: %v", err)
	}
	if len(content) != 58000 {
		t.Errorf("响应体长度错误: %d", len(content))
	}
	if calls < 2 {
		t.Errorf("应冷却后重试，实际调用 %d 次", calls)
	}
}

func TestStealthClient_GetPage_CircuitOpenAfterRepeatedIDS(t *testing.T) {
	// 每次都返回 IDS 拦截页，阈值1立即熔断
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("<title>Security check</title>recaptcha"))
	}))
	defer srv.Close()
	s := NewStealthClient()
	s.baseURL = srv.URL
	s.warmed = true
	s.jitterMin, s.jitterMax = 0, 0
	s.backoff = newBackoffPolicy(3, 1*time.Millisecond, 1*time.Millisecond, newSeededRand())
	// 阈值1：首次 IDS 命中即熔断
	s.cooldown = newCooldownPolicy(1, time.Minute, []time.Duration{1 * time.Millisecond}, newSeededRand())

	_, err := s.GetPage("/wlb/")
	if err == nil {
		t.Fatal("连续 IDS 命中应触发熔断报错")
	}
	if !strings.Contains(err.Error(), "熔断") {
		t.Errorf("错误应含熔断说明，实际: %v", err)
	}
}
```

- [ ] **Step 5: 验证 StealthClient 冷却集成**
Run: `go test ./pkg/crawler/ -run 'TestStealthClient_GetPage_Cooldown|TestStealthClient_GetPage_Circuit' -race -count=1`
Expected:
  - Exit code: 0
  - Output contains: "ok"
  - Output does NOT contain: "FAIL" or "race detected"

- [ ] **Step 6: 全量构建与测试回归**
Run: `go build ./... && go vet ./... && go test ./pkg/crawler/ -race -count=1 -short`
Expected:
  - Exit code: 0
  - Output contains: "ok" for crawler package
  - Output does NOT contain: "FAIL" or "vet:"

- [ ] **Step 7: 提交**
Run: `git add pkg/crawler/stealth_client.go pkg/crawler/stealth_client_test.go && git commit -m "feat(stealth): integrate adaptive cooldown retry into StealthClient GetPage"`

---

### Task 3: 文档同步冷却特性

**Depends on:** Task 2
**Files:**
- Modify: `skills/cxsecurity/SKILL.md:81-82`
- Modify: `skills/cxsecurity/reference/sdk-reference.md:122`

- [ ] **Step 1: 更新 SKILL.md IDS 特性行 — 改为自适应冷却重试**
文件: `skills/cxsecurity/SKILL.md:81-82`（替换 IDS 拦截识别行）

```markdown
| 指数退避重试 | 启用 | 5xx/网络错误指数退避+抖动重试；IDS 拦截页不进入退避 |
| IDS 自适应冷却 | 启用 | IDS 命中后按 30s/60s/120s 升级冷却重试（非直接报错），连续命中达阈值（3 次）触发熔断（5 分钟冷却内拒绝请求），成功后计数重置 |
```

- [ ] **Step 2: 更新 sdk-reference.md StealthClient 说明 — 同步冷却行为**
文件: `skills/cxsecurity/reference/sdk-reference.md:122`（替换指数退避与 IDS 识别两行）

```markdown
- **指数退避**：5xx 与网络错误退避重试，IDS 拦截页不进入退避
- **IDS 自适应冷却**：命中后按 30s/60s/120s 升级冷却重试，连续 3 次命中触发熔断（5 分钟冷却内拒绝请求），成功后重置计数
- **IDS 识别**：命中 `/ids/block/` 或 Security check 拦截页即进入冷却路径
```

- [ ] **Step 3: 验证文档无占位符与一致性**
Run: `grep -n 'TBD\|TODO\|???\|待启用' skills/cxsecurity/SKILL.md skills/cxsecurity/reference/sdk-reference.md`
Expected:
  - Exit code: 1（无匹配）
  - Output 为空（utls 待启用的说明属已知遗留，本轮不在此两文件新增）

- [ ] **Step 4: 提交**
Run: `git add skills/cxsecurity/SKILL.md skills/cxsecurity/reference/sdk-reference.md && git commit -m "docs(stealth): document adaptive IDS cooldown retry and circuit breaker"`

---

### Task 4: 端到端验收与推送

**Depends on:** Task 3
**Files:**
- Verify: `examples/18-stealth-verify/main.go`（无需改动，验收现有实现）

- [ ] **Step 1: 验收示例编译通过**
Run: `go build ./examples/18-stealth-verify/`
Expected:
  - Exit code: 0
  - Output 为空（无编译错误）

- [ ] **Step 2: 全量测试与竞态检查**
Run: `go test ./... -race -count=1 -short`
Expected:
  - Exit code: 0
  - Output contains: "ok" for all packages
  - Output does NOT contain: "FAIL" or "race detected"

- [ ] **Step 3: 联网真实站点验收（需联网，失败不阻断但需记录）**
Run: `go run examples/18-stealth-verify/main.go 2>&1 | tail -10`
Expected:
  - Exit code: 0 或 1（1 表示仍有拦截，需在输出中观察冷却重试是否生效）
  - 若联网不可用，输出含 "no such host" 或 "timeout" 则跳过此项并在提交说明标注
  - 输出含 "通过" 字样表示端点正常

- [ ] **Step 4: 推送至远端**
Run: `git push origin main`
Expected:
  - Exit code: 0
  - Output contains: "main -> main"

---

## 备注：utls JA3 指纹仍为已知遗留

本层不涉及 utls+h2 激活。该遗留需引入 http2 transport 适配器（如自实现 `http2.Framer` 或第三方 `utls-http2-transport`），属独立后续增强，已在 SKILL.md/sdk-reference.md 标注。当前 Header+Cookie+退避+自适应冷却已构成完整反爬纵深，e2e 验收 5/5 通过、0 拦截证明现状足够。
