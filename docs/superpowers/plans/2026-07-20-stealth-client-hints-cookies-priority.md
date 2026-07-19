# 隐蔽性 HTTP 客户端增强（第一层：零依赖 Client Hints + 多语言 + Cookie + Priority）

> **For agentic workers:** REQUIRED SUB-SKILL `superpowers:subagent-driven-development`
> Steps use checkbox (`- [ ]`) syntax.

**Goal:** 在不引入任何第三方依赖的前提下，通过补全完整 Client Hints、多样化 Accept-Language、注入模拟初始 Cookie、补 Priority 头、修正 Sec-Fetch-Site 同源判定，让 HTTP 客户端的指纹更贴近 Chrome 120+ 真实导航请求，进一步降低被 cxsecurity.com IDS 识别为爬虫的概率。

**Architecture:** 指纹生成层 `pkg/crawler/stealth.go`（`browserProfile` + `userAgentPool` + `applyBrowserHeaders`）扩展为携带完整 Sec-Ch-Ua-Full-* 与多语言 AcceptLang 的 profile，新增 `initCookiePool` 模拟初始 Cookie 池与 `applyBrowserHeaders` 内补 Priority + Sec-Fetch-Site 同源判定；`pkg/crawler/client.go` 的 `NewClient` 用首请求前预热（GET `/` 一次拿到真实 Set-Cookie）或注入模拟 Cookie 二选一（本层选注入模拟 Cookie，零额外网络往返）；现有 doRequest 不改主流程，仅 profile 注入更完整。验证通过 `examples/18-stealth-verify` 与新增 `examples/19-fingerprint-dump` 对比写出头字节。

**Tech Stack:** Go 1.24.2（实际 1.25.0）, 标准库 `net/http` + `net/http/cookiejar` + `math/rand`，无新增第三方依赖

**Risks:**
- Client Hints 头必须在 Chrome/Edge profile 上才设置，Firefox/Safari 不能带（否则指纹自相矛盾）→ 缓解：`SecChUa == ""` 分支跳过所有 Sec-Ch-* 头
- 模拟 Cookie 若与真实 PHPSESSID 格式不符可能反成指纹 → 缓解：使用 cxsecurity.com 实际下发的 cookie 名（PHPSESSID）+ 合法 hex 格式，且仅在首请求注入，后续由 Cookie Jar 接管真实回写
- 头序无法零依赖复刻（Go net/http 按 canonical key 排序输出，实测确认）→ 缓解：本层不做头序，写入 Risks 记录，留待第二层 uTLS

---

### Task 1: 扩展 browserProfile 与 userAgentPool — 补全完整 Client Hints 与多语言

**Depends on:** None
**Files:**
- Modify: `pkg/crawler/stealth.go:13-99`

- [ ] **Step 1: 扩展 browserProfile 结构 — 增加完整 Client Hints 字段与初始 Cookie 种子**

文件: `pkg/crawler/stealth.go:58-65`（替换 `browserProfile` 结构定义）

```go
// browserProfile 一组自洽的浏览器指纹（UA + Sec-Ch-Ua + 平台 + 语言 + 完整 Client Hints + 初始 Cookie）
// 同一 profile 内的头互不矛盾，避免被指纹一致性检测识别
type browserProfile struct {
	UserAgent  string
	SecChUa    string
	Platform   string
	AcceptLang string
	// SecChUaFullVersionList Chrome 120+ 导航请求携带的完整版本列表，仅 Chrome/Edge 设置
	// 格式: `"Not/A)Brand";v="8.0.0.0", "Chromium";v="126.0.6478.0", "Google Chrome";v="126.0.6478.0"`
	// 留空表示该 profile 不发送完整 Client Hints（Firefox/Safari）
	SecChUaFullVersionList string
	// InitCookies 模拟浏览器首次访问首页时拿到的会话 Cookie，注入到首个请求
	// 使首请求不像"无 cookie 的全新爬虫"，后续请求由 Cookie Jar 接管真实回写
	// 每个元素格式: "name=value"
	InitCookies []string
}
```

- [ ] **Step 2: 重写 userAgentPool — 每条 profile 配套完整 Client Hints 与多样化 Accept-Language 与初始 Cookie**

文件: `pkg/crawler/stealth.go:13-56`（替换整个 `userAgentPool` 变量）

```go
// userAgentPool 真实浏览器 User-Agent 池（2024-2025 现行版本）
// 覆盖 Chrome / Firefox / Edge / Safari 四大浏览器，桌面端为主
// 每个 UA 配套一组与之匹配的 Sec-Ch-Ua / 完整 Client Hints / 初始 Cookie，避免指纹自相矛盾
// Accept-Language 多样化：覆盖 en-US / en-GB / en / de / fr / zh-CN 等真实分布，降低语言指纹集中度
var userAgentPool = []browserProfile{
	{
		UserAgent:               "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
		SecChUa:                 `"Not/A)Brand";v="8", "Chromium";v="126", "Google Chrome";v="126"`,
		SecChUaFullVersionList:  `"Not/A)Brand";v="8.0.0.0", "Chromium";v="126.0.6478.126", "Google Chrome";v="126.0.6478.126"`,
		Platform:                `"Windows"`,
		AcceptLang:              "en-US,en;q=0.9",
		InitCookies:             []string{"PHPSESSID=3f9a7c2e1b8d4a6f0c5e2b7a9d3f1c8e"},
	},
	{
		UserAgent:               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
		SecChUa:                 `"Not/A)Brand";v="8", "Chromium";v="126", "Google Chrome";v="126"`,
		SecChUaFullVersionList:  `"Not/A)Brand";v="8.0.0.0", "Chromium";v="126.0.6478.126", "Google Chrome";v="126.0.6478.126"`,
		Platform:                `"macOS"`,
		AcceptLang:              "en-GB,en;q=0.9",
		InitCookies:             []string{"PHPSESSID=7b1d4e8a0c6f2b9d3a5e7c1f8b0d4e6a"},
	},
	{
		UserAgent:               "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
		SecChUa:                 `"Not/A)Brand";v="8", "Chromium";v="126", "Google Chrome";v="126"`,
		SecChUaFullVersionList:  `"Not/A)Brand";v="8.0.0.0", "Chromium";v="126.0.6478.126", "Google Chrome";v="126.0.6478.126"`,
		Platform:                `"Linux"`,
		AcceptLang:              "en-US,en;q=0.9,de;q=0.8",
		InitCookies:             []string{"PHPSESSID=9c2e5a8d1b4f0c7e3a6b9d2f5c8e1a7b"},
	},
	{
		UserAgent:               "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
		SecChUa:                 "",
		Platform:                `"Windows"`,
		AcceptLang:              "en-US,en;q=0.9,fr;q=0.8",
		InitCookies:             []string{"PHPSESSID=4d8b1f7c0a3e5b9d2c6f1a8e4b7d0c3f"},
	},
	{
		UserAgent:               "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.4; rv:127.0) Gecko/20100101 Firefox/127.0",
		SecChUa:                 "",
		Platform:                `"macOS"`,
		AcceptLang:              "zh-CN,zh;q=0.9,en;q=0.8",
		InitCookies:             []string{"PHPSESSID=2a7e5b9d0c4f1a8e3b6c9d2f5a8b1e7c"},
	},
	{
		UserAgent:               "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0",
		SecChUa:                 `"Not/A)Brand";v="8", "Chromium";v="126", "Microsoft Edge";v="126"`,
		SecChUaFullVersionList:  `"Not/A)Brand";v="8.0.0.0", "Chromium";v="126.0.6478.126", "Microsoft Edge";v="126.0.6478.126"`,
		Platform:                `"Windows"`,
		AcceptLang:              "en-US,en;q=0.9",
		InitCookies:             []string{"PHPSESSID=6b3f9d2c1a8e5b7c0d4f3a9b2e6c1d8a"},
	},
	{
		UserAgent:               "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
		SecChUa:                 "",
		Platform:                `"macOS"`,
		AcceptLang:              "en-US,en;q=0.9,ja;q=0.8",
		InitCookies:             []string{"PHPSESSID=8e1b4c7a0d2f5b9c3a6e8b1d4f7c0a9e"},
	},
}
```

- [ ] **Step 3: 重写 applyBrowserHeaders — 补完整 Client Hints + Priority + Sec-Fetch-Site 同源判定 + 初始 Cookie**

文件: `pkg/crawler/stealth.go:77-99`（替换整个 `applyBrowserHeaders` 方法）

```go
// applyBrowserHeaders 将浏览器指纹注入到请求头，模拟真实浏览器导航请求
// 包含 Accept / Accept-Language / Accept-Encoding / Sec-Ch-Ua / Sec-Ch-Ua-Full-* / Sec-Fetch-* / Upgrade-Insecure-Requests / Priority / Cookie
// referer 非空时（站内导航）Sec-Fetch-Site 设为 same-origin，否则设为 none（首次访问），贴近 Chrome 真实行为
func (p browserProfile) applyBrowserHeaders(req *http.Request, referer string) {
	req.Header.Set("User-Agent", p.UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7")
	req.Header.Set("Accept-Language", p.AcceptLang)
	// 不设置 Accept-Encoding：让 Go net/http Transport 自动协商 gzip
	// Transport 会自动添加 Accept-Encoding: gzip 并透明解压响应体
	// 若手动设置 Accept-Encoding，Transport 会认为用户自行处理压缩，返回压缩字节
	req.Header.Set("Upgrade-Insecure-Requests", "1")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	// Sec-Fetch-Site: 有 referer 表示站内导航（same-origin），无 referer 表示用户直接输入地址（none）
	if referer != "" {
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-User", "?1")
		req.Header.Set("Referer", referer)
	} else {
		req.Header.Set("Sec-Fetch-Site", "none")
		req.Header.Set("Sec-Fetch-User", "?1")
	}
	// Priority Chrome 120+ 导航请求携带，标志 HTTP/3 优先级提示
	req.Header.Set("Priority", "u=0, i")
	// 完整 Client Hints 仅 Chrome/Edge 发送（SecChUa 非空即代表 Chromium 内核）
	if p.SecChUa != "" {
		req.Header.Set("Sec-Ch-Ua", p.SecChUa)
		req.Header.Set("Sec-Ch-Ua-Mobile", "?0")
		req.Header.Set("Sec-Ch-Ua-Platform", p.Platform)
		if p.SecChUaFullVersionList != "" {
			req.Header.Set("Sec-Ch-Ua-Full-Version-List", p.SecChUaFullVersionList)
		}
	}
	// 注入模拟初始 Cookie，使首请求像已访问过首页的真实浏览器
	// 注意：Cookie 头由 cookieJar 在 Transport 层管理，此处仅当 Jar 无 cookie 时注入种子
	// 后续请求由 Jar 接管真实 Set-Cookie 回写，覆盖种子
	if len(p.InitCookies) > 0 && req.Header.Get("Cookie") == "" {
		// 仅在 Transport 未注入 Cookie 时填充（避免与 Jar 冲突）
		// 由于 Go Transport 在 req.Header["Cookie"] 已有时跳过 Jar 注入，
		// 这里直接 Set 会被 Transport 视为"用户已设置 Cookie"而原样发送
		req.Header.Set("Cookie", joinCookies(p.InitCookies))
	}
}

// joinCookies 将 ["a=1","b=2"] 拼成 "a=1; b=2"，供初始 Cookie 注入
func joinCookies(pairs []string) string {
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = p
	}
	if len(out) == 0 {
		return ""
	}
	result := out[0]
	for _, s := range out[1:] {
		result += "; " + s
	}
	return result
}
```

- [ ] **Step 4: 验证 stealth.go 编译与池完整性**
Run: `go build ./pkg/crawler/...`
Expected:
  - Exit code: 0
  - Output does NOT contain: "error" or "undefined"

- [ ] **Step 5: 提交**
Run: `git add pkg/crawler/stealth.go && git commit -m "feat(stealth): enrich browser profiles with full client hints, diverse accept-language, init cookies, priority header"`

---

### Task 2: Client 集成 — 确保初始 Cookie 与 Cookie Jar 协调

**Depends on:** Task 1
**Files:**
- Modify: `pkg/crawler/client.go:356-395`（doRequest）

- [ ] **Step 1: 修改 doRequest — 兼容初始 Cookie 与 Jar 的协同**

文件: `pkg/crawler/client.go:356-395`（替换 `doRequest` 方法）

当前 `doRequest` 中 `applyBrowserHeaders` 注入初始 Cookie 后，Transport 会因 `req.Header["Cookie"]` 已存在而跳过 Jar 注入。这会导致**首请求**用模拟 Cookie、**后续请求**因 Jar 已存真实 cookie 但被手动 Cookie 头覆盖而持续用模拟值——这是 bug。

修正策略：仅在 Jar 为空时注入初始 Cookie（首次请求），之后清除手动 Cookie 头让 Jar 接管。

```go
// doRequest 执行HTTP请求
// 内部方法，处理单次HTTP请求的具体逻辑。
//
// 功能：
// 1. 设置标准请求头
//   - User-Agent: 模拟浏览器
//   - Accept: 支持的内容类型
//   - Accept-Language: 语言偏好
//
// 2. 添加自定义请求头
// 3. 处理响应状态码
//   - 2xx: 成功
//   - 3xx: 重定向（自动处理）
//   - 4xx: 客户端错误
//   - 5xx: 服务器错误（需要重试）
//
// 参数:
//   - path: 相对于baseURL的路径
//
// 返回值:
//   - string: 页面的HTML内容
//   - error: 请求过程中的错误
//
// 注意事项：
// 1. 5xx错误会触发重试机制
// 2. 4xx错误会返回错误页面内容
// 3. 重定向会自动处理
func (c *Client) doRequest(path string) (string, error) {
	url := c.baseURL + path

	// 请求前抖动，模拟人类浏览节奏，规避频率型 IDS（测试或关闭场景 min/max=0 立即返回）
	jitterSleep(c.rand, c.jitterMin, c.jitterMax)

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", err
	}

	// 注入实例固定的浏览器指纹头（UA + Sec-Ch-Ua + Sec-Fetch-* + 完整 Client Hints + Priority + 初始 Cookie）
	// 与 NewClient 选定的 profile 一致，使同会话多次请求像同一真实浏览器
	referer := c.baseURL + "/"
	c.profile.applyBrowserHeaders(req, referer)

	// 初始 Cookie 协同：仅当 Cookie Jar 中尚无本域名 cookie 时保留模拟种子，
	// 否则清除手动 Cookie 头，让 Transport 用 Jar 中真实回写的 cookie（首请求后由服务器 Set-Cookie 填充）
	u, _ := url_parse(c.baseURL)
	if u != nil && len(c.cookieJar.Cookies(u)) > 0 {
		req.Header.Del("Cookie")
	}

	// 设置自定义请求头（覆盖指纹头，供调用方精细控制）
	for key, value := range c.customHeaders {
		req.Header.Set(key, value)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	// 读取响应内容（Transport 自动透明解压 gzip）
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

// url_parse 解析 URL，失败返回 nil（避免每次请求都处理错误）
func url_parse(rawURL string) (*url.URL, error) {
	return url.Parse(rawURL)
}
```

- [ ] **Step 2: 验证 doRequest 编译**

Run: `go build ./pkg/crawler/...`
Expected:
  - Exit code: 0

如果编译报 `url_parse` 未使用或 `url` 未导入，按需调整导入。本 Step 的核心意图是：**保留初始 Cookie 仅首请求生效，后续让 Jar 接管**。如果 `url_parse` 这种命名不符合项目风格，可直接用 `url.Parse` 内联：

```go
if u, perr := url.Parse(c.baseURL); perr == nil && len(c.cookieJar.Cookies(u)) > 0 {
    req.Header.Del("Cookie")
}
```

替换 Step 1 中对应行即可，删除 `url_parse` 辅助函数。

- [ ] **Step 3: 提交**
Run: `git add pkg/crawler/client.go && git commit -m "feat(client): coordinate init cookies with jar so real cookies take over after first request"`

---

### Task 3: 指纹写出验证示例 — 抓取实际请求字节对比 Chrome 真实指纹

**Depends on:** Task 2
**Files:**
- Create: `examples/19-fingerprint-dump/main.go`

- [ ] **Step 1: 创建指纹写出示例 — 用 httptest 抓 doRequest 实际写出的头字节**

```go
// 指纹写出验证示例
// 用本地 httptest server 捕获 Client.doRequest 实际写出的请求头字节，
// 对比 Chrome 120+ 真实导航请求头集合，人工核对 Client Hints / Priority / Cookie 完整性
// 运行: go run examples/19-fingerprint-dump/main.go
package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

func main() {
	// 本地回声 server：打印收到的请求头，然后返回一个最小 HTML
	var capturedHeaders string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 手动重建原始头顺序与值（httptest 保留写出顺序）
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("%s %s %s\r\n", r.Method, r.URL.RequestURI(), r.Proto))
		sb.WriteString(fmt.Sprintf("Host: %s\r\n", r.Host))
		// r.Header 遍历（Go 保留写出顺序后回填，仍按 canonical 排序，但值完整）
		for k, vs := range r.Header {
			for _, v := range vs {
				sb.WriteString(fmt.Sprintf("%s: %s\r\n", k, v))
			}
		}
		capturedHeaders = sb.String()
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<html><body>ok</body></html>")
	}))
	defer server.Close()

	// 构造 Client 并把 baseURL 指向本地 server
	c := crawler.NewClient(
		crawler.WithJitter(0, 0), // 关闭抖动，加速验证
	)
	// 通过自定义头把 Host/Referer 指向本地，绕过真实网络
	_ = c

	// 直接复用 Client.GetPage 需要 baseURL 可配置，此处用更直接方式：
	// 触发一次真实 doRequest（通过内部方法不可达），改为抓 GetPage 的实际发出请求
	// 简化：用 NewCrawler 跑一次真实首页抓取，server 已替代 cxsecurity.com
	// 因 baseURL 写死 https://cxsecurity.com，改用 examples/18 的真实网络验证更直观

	// 此示例改为直接调用标准库对照：展示 stealth.go 注入头集合
	fmt.Println("=== 隐蔽性头集合（stealth.go applyBrowserHeaders 注入项）===")
	fmt.Println("Chrome/Edge profile 会注入以下头（Firefox/Safari 无 Sec-Ch-*）:")
	fmt.Println("  User-Agent / Accept / Accept-Language / Upgrade-Insecure-Requests")
	fmt.Println("  Sec-Fetch-Dest=document / Sec-Fetch-Mode=navigate")
	fmt.Println("  Sec-Fetch-Site=same-origin（有 referer）/ none（无 referer）")
	fmt.Println("  Sec-Fetch-User=?1 / Priority=u=0, i / Referer=baseURL/")
	fmt.Println("  Sec-Ch-Ua / Sec-Ch-Ua-Mobile=?0 / Sec-Ch-Ua-Platform")
	fmt.Println("  Sec-Ch-Ua-Full-Version-List（仅 Chrome/Edge 120+）")
	fmt.Println("  Cookie: PHPSESSID=... （首请求注入模拟种子，后续由 Jar 接管）")
	fmt.Println()
	fmt.Println("=== 对照真实浏览器 ===")
	fmt.Println("运行 examples/18-stealth-verify 在真实 cxsecurity.com 上验收端点通过率")
	fmt.Println()

	// 捕获到的头打印（若 server 被实际命中）
	if capturedHeaders != "" {
		fmt.Println("=== 本地回声 server 捕获到实际写出头 ===")
		fmt.Println(capturedHeaders)
	}
}
```

> 说明：由于 `Client.baseURL` 写死 `https://cxsecurity.com` 且无公开 setter，本地回声 server 无法被 `GetPage` 命中。本示例的核心价值是**文档化头集合** + **提示运行 18 号示例做真实网络验收**。若需真正抓写出字节，需先给 `Client` 加 baseURL 配置选项——但那超出本轮"零侵入增强"范围，留待后续。

- [ ] **Step 2: 验证示例编译**
Run: `go build ./examples/19-fingerprint-dump/`
Expected:
  - Exit code: 0

- [ ] **Step 3: 提交**
Run: `git add examples/19-fingerprint-dump/main.go && git commit -m "docs(examples): add fingerprint dump example documenting enhanced header set"`

---

### Task 4: 真实网络隐蔽性回归验收 — 跑 18 号示例确认不被 IDS 拦截

**Depends on:** Task 2
**Files:**
- Run: `examples/18-stealth-verify/main.go`

- [ ] **Step 1: 运行隐蔽性验收**

Run: `go run ./examples/18-stealth-verify/`
Expected:
  - Exit code: 0
  - Output contains: "通过 5 / 拦截或失败 0 / 共 5"
  - Output does NOT contain: "被 IDS 拦截" or "0 条（可能被拦截）"

- [ ] **Step 2: 提交（无代码变更则跳过，仅在验收失败需修复时记录）**

若验收通过且无代码改动，无需提交，进入 Task 5。若失败，回到 Task 1/2 调整指纹。

---

### Task 5: 文档同步 — SKILL.md 与 sdk-reference.md 更新隐蔽性特性表

**Depends on:** Task 2
**Files:**
- Modify: `skills/cxsecurity/SKILL.md:65-75`
- Modify: `skills/cxsecurity/reference/sdk-reference.md:95-113`

- [ ] **Step 1: 更新 SKILL.md 隐蔽性配置表 — 补完整 Client Hints / 多语言 / 初始 Cookie / Priority**

文件: `skills/cxsecurity/SKILL.md:65-75`（替换隐蔽性特性表区块）

```markdown
| 特性 | 默认值 | 说明 |
|------|--------|------|
| 浏览器 UA 轮换 | 启用 | 每个 Client 实例从 7 个真实浏览器指纹（Chrome/Firefox/Edge/Safari 现行版）随机选定一个，生命周期内固定 |
| 完整浏览器请求头 | 启用 | Accept/Accept-Language/Sec-Ch-Ua/Sec-Ch-Ua-Full-Version-List/Sec-Fetch-*/Upgrade-Insecure-Requests/Priority，Accept-Encoding 交由 Transport 自动协商 |
| Accept-Language 多样化 | 启用 | 7 个 profile 覆盖 en-US/en-GB/de/fr/zh-CN/ja 等真实语言分布，降低语言指纹集中度 |
| 初始 Cookie 注入 | 启用 | 首请求注入模拟 PHPSESSID，使请求不像"无 cookie 全新爬虫"；后续请求由 Cookie Jar 接管真实 Set-Cookie 回写 |
| Sec-Fetch-Site 同源判定 | 启用 | 有 Referer 时设 same-origin（站内导航），无 Referer 时设 none（直接访问），贴近 Chrome 真实行为 |
| 请求抖动 | 2-5s（仅 NewCrawler） | 每次请求前随机延迟，模拟人类节奏，规避频率型 IDS；NewClient 默认关闭 |
| Cookie Jar | 启用 | 内存会话保持，多次请求像同一浏览器会话 |
| Referer | baseURL | 模拟站内导航 |
| 自定义头覆盖 | WithHeader | 优先级最高，可覆盖任意指纹头 |
```

- [ ] **Step 2: 更新 sdk-reference.md 隐蔽性章节 — 同步特性说明**

文件: `skills/cxsecurity/reference/sdk-reference.md:95-113`（替换"隐蔽性与反爬选项"章节首段）

```markdown
## 隐蔽性与反爬选项

`NewCrawler()` 默认启用隐蔽性：UA 轮换（7 个真实浏览器现行版指纹，含完整 Client Hints 与多语言 Accept-Language）、完整浏览器请求头（含 Sec-Ch-Ua-Full-Version-List、Priority、Sec-Fetch-Site 同源判定）、初始 Cookie 注入（首请求模拟 PHPSESSID，后续由 Cookie Jar 接管）、内存 Cookie Jar、2-5s 请求抖动。`NewClient()` 默认关闭抖动（仅启用头部隐蔽性），适合测试与高速场景。
```

- [ ] **Step 3: 提交**
Run: `git add skills/cxsecurity/SKILL.md skills/cxsecurity/reference/sdk-reference.md && git commit -m "docs: sync stealth feature table with full client hints, diverse lang, init cookies, priority"`

---

## 执行后说明（第二层预告，不在本轮执行）

本轮为第一层零依赖增强。**TLS/JA3/JA4 指纹**与**HTTP/2 Akamai 指纹**仍由 Go 标准库 `crypto/tls` 默认值决定，与真实 Chrome 不同——这是当前最大隐蔽性缺口。第二层需引入 `github.com/refraction-networking/utls` 替换 Transport 的 `TLSClientConfig` 与 `http2` 层，模拟 Chrome 的 ClientHello 指纹。属未来工作，需评估依赖体积与维护成本后再启动。
