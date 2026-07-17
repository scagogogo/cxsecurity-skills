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
		UserAgent:  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
		SecChUa:    `"Not/A)Brand";v="8", "Chromium";v="126", "Google Chrome";v="126"`,
		Platform:   `"Windows"`,
		AcceptLang: "en-US,en;q=0.9",
	},
	{
		UserAgent:  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
		SecChUa:    `"Not/A)Brand";v="8", "Chromium";v="126", "Google Chrome";v="126"`,
		Platform:   `"macOS"`,
		AcceptLang: "en-US,en;q=0.9",
	},
	{
		UserAgent:  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
		SecChUa:    `"Not/A)Brand";v="8", "Chromium";v="126", "Google Chrome";v="126"`,
		Platform:   `"Linux"`,
		AcceptLang: "en-US,en;q=0.9",
	},
	{
		UserAgent:  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
		SecChUa:    "",
		Platform:   `"Windows"`,
		AcceptLang: "en-US,en;q=0.9",
	},
	{
		UserAgent:  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.4; rv:127.0) Gecko/20100101 Firefox/127.0",
		SecChUa:    "",
		Platform:   `"macOS"`,
		AcceptLang: "en-US,en;q=0.9",
	},
	{
		UserAgent:  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0",
		SecChUa:    `"Not/A)Brand";v="8", "Chromium";v="126", "Microsoft Edge";v="126"`,
		Platform:   `"Windows"`,
		AcceptLang: "en-US,en;q=0.9",
	},
	{
		UserAgent:  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
		SecChUa:    "",
		Platform:   `"macOS"`,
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
	// 不设置 Accept-Encoding：让 Go net/http Transport 自动协商 gzip
	// Transport 会自动添加 Accept-Encoding: gzip 并透明解压响应体
	// 若手动设置 Accept-Encoding，Transport 会认为用户自行处理压缩，返回压缩字节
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

// userAgentPoolSize 返回 UA 池大小，用于测试与日志
func userAgentPoolSize() int {
	return len(userAgentPool)
}

// 确保 fmt 被使用（日志/调试预留）
var _ = fmt.Sprintf
