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
	// doer 发起首页请求，由调用方注入（通常为带 Jar 的 *http.Client）
	// doer 内部必须用携带本 jar 的 client 发请求，Set-Cookie 才会写入 jar
	doer func(method, url string) (*http.Response, error)

	warmed bool
	mu     sync.Mutex
}

// newCookieWarmer 创建预热器。doer 为 nil 时用 http.DefaultClient（无 Jar，仅占位）
// 生产路径由 StealthClient 注入带 Jar 的 doer
func newCookieWarmer(jar http.CookieJar, baseURL string, doer func(method, url string) (*http.Response, error)) *cookieWarmer {
	if doer == nil {
		doer = func(method, u string) (*http.Response, error) {
			req, err := http.NewRequest(method, u, nil)
			if err != nil {
				return nil, err
			}
			return http.DefaultClient.Do(req)
		}
	}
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
	// doer 内部用带 Jar 的 client 发请求，Set-Cookie 已自动写入 Jar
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
