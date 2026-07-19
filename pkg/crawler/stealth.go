package crawler

import (
	"fmt"
	"math/rand"
	"net/http"
	"time"
)

// userAgentPool 真实浏览器 User-Agent 池（2024-2025 现行版本）
// 覆盖 Chrome / Firefox / Edge / Safari 四大浏览器，桌面端为主
// 每个 UA 配套一组与之匹配的 Sec-Ch-Ua / 完整 Client Hints / 初始 Cookie，避免指纹自相矛盾
// Accept-Language 多样化：覆盖 en-US / en-GB / de / fr / zh-CN / ja 等真实分布，降低语言指纹集中度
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

// browserProfile 一组自洽的浏览器指纹（UA + Sec-Ch-Ua + 平台 + 语言 + 完整 Client Hints + 初始 Cookie）
// 同一 profile 内的头互不矛盾，避免被指纹一致性检测识别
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
		req.Header.Set("Referer", referer)
	} else {
		req.Header.Set("Sec-Fetch-Site", "none")
	}
	req.Header.Set("Sec-Fetch-User", "?1")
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
	// 后续请求由 Jar 接管真实 Set-Cookie 回写，覆盖种子（见 client.doRequest 的协同逻辑）
	if len(p.InitCookies) > 0 && req.Header.Get("Cookie") == "" {
		req.Header.Set("Cookie", joinCookies(p.InitCookies))
	}
}

// joinCookies 将 ["a=1","b=2"] 拼成 "a=1; b=2"，供初始 Cookie 注入
func joinCookies(pairs []string) string {
	if len(pairs) == 0 {
		return ""
	}
	result := pairs[0]
	for _, s := range pairs[1:] {
		result += "; " + s
	}
	return result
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

// userAgentPoolSize 返回 UA 池大小，用于测试与日志
func userAgentPoolSize() int {
	return len(userAgentPool)
}

// 确保 fmt 被使用（日志/调试预留）
var _ = fmt.Sprintf
