package crawler

import (
	"errors"
	"io"
	"math/rand"
	"net/http"
	"net/http/cookiejar"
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
	cooldown      cooldownPolicy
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

// WithStealthBaseURL 设置 StealthClient 的基础 URL，供测试或自定义站点使用。
// 默认为 "https://cxsecurity.com"。
func WithStealthBaseURL(baseURL string) StealthClientOption {
	return func(s *StealthClient) { s.baseURL = baseURL }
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
	jar, _ := cookiejar.New(nil)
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
		cooldown:  newCooldownPolicy(3, 5*time.Minute, []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second}, newSeededRand()),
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
	// 预热 doer 用带 Jar 的 httpClient，使首页 Set-Cookie 写入 Jar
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

// DumpHeaders 返回当前 StealthClient 浏览器指纹会注入到导航请求的完整头列表，供调试与隐蔽性审计
func (s *StealthClient) DumpHeaders() map[string]string {
	req, _ := http.NewRequest("GET", s.baseURL+"/", nil)
	s.profile.applyBrowserHeaders(req, s.baseURL+"/")
	out := make(map[string]string, len(req.Header))
	for k, vs := range req.Header {
		if len(vs) > 0 {
			out[k] = vs[0]
		}
	}
	return out
}
