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

// HTTPClient 定义HTTP客户端接口，用于发送HTTP请求和获取页面内容。
// 这个接口的设计目的是将HTTP请求逻辑与爬虫逻辑分离，便于测试和扩展。
//
// 接口包含两个主要方法：
// 1. GetPage: 获取指定路径的页面内容
// 2. GetBaseURL: 获取基础URL
//
// 实现这个接口时需要注意：
// - 处理HTTP错误和重试逻辑
// - 设置适当的请求头和超时
// - 处理不同的响应状态码
type HTTPClient interface {
	// GetPage 获取指定路径的页面内容
	// 参数:
	//   - path: 相对于baseURL的路径
	// 返回值:
	//   - string: 页面的HTML内容
	//   - error: 请求过程中的错误
	GetPage(path string) (string, error)

	// GetBaseURL 获取基础URL
	// 返回值:
	//   - string: 网站的基础URL
	GetBaseURL() string
}

// ClientOption 是设置Client选项的函数类型
// 使用函数选项模式来配置Client实例，支持链式调用
// 例如：
//
//	client := NewClient(
//	    WithTimeout(30*time.Second),
//	    WithProxy("http://proxy.example.com"),
//	    WithRetry(3, 500*time.Millisecond),
//	)
type ClientOption func(*Client)

// Client 是一个功能强大的HTTP客户端，专门用于爬取网页内容。
// 它提供了丰富的配置选项和容错机制，确保稳定可靠的网页获取。
//
// 主要特性：
// 1. 超时控制：可配置请求超时时间，防止请求阻塞
// 2. 代理支持：支持HTTP/HTTPS代理，便于绕过访问限制
// 3. 自动重试：遇到临时错误时自动重试，提高成功率
// 4. 自定义请求头：支持添加自定义HTTP头，模拟浏览器行为
//
// 使用示例：
//
//	client := NewClient(
//	    WithTimeout(30*time.Second),
//	    WithRetry(3, 500*time.Millisecond),
//	)
//	content, err := client.GetPage("/path")
//	if err != nil {
//	    log.Fatal(err)
//	}
//	fmt.Println(content)
//
// 注意事项：
// 1. 请求失败时会自动重试，直到达到最大重试次数
// 2. 每次重试之间有可配置的延迟时间
// 3. 支持处理各种HTTP状态码，包括重定向
// 4. 自动处理响应编码，确保正确解析页面内容
// Client 是HTTP客户端的具体实现。
//
// 隐蔽性设计（反爬规避）：
// - profile: 每个 Client 实例创建时从 UA 池随机选定的浏览器指纹，生命周期内固定
// - rand: 局部随机源，用于请求抖动，避免全局锁竞争
// - jitterMin/jitterMax: 请求间随机延迟范围，模拟人类节奏
// - cookieJar: 内存 Cookie 会话保持，使多次请求像同一浏览器会话
type Client struct {
	client        *http.Client // 标准HTTP客户端
	baseURL       string       // 网站基础URL
	maxRetries    int          // 最大重试次数
	retryDelay    time.Duration    // 重试间隔时间
	customHeaders map[string]string // 自定义HTTP头
	profile       browserProfile // 实例固定的浏览器指纹（UA + Sec-Ch-Ua 等）
	rand          *rand.Rand     // 局部随机源（UA 选择已用，抖动复用）
	jitterMin     time.Duration  // 请求前随机抖动下限
	jitterMax     time.Duration  // 请求前随机抖动上限
	cookieJar     http.CookieJar // 内存 Cookie Jar
}

// WithTimeout 设置客户端超时时间
// 超时时间包括连接建立、请求发送和响应接收的总时间。
// 如果请求超过设定时间，将返回超时错误。
//
// 参数:
//   - timeout: 超时时间，例如 30 * time.Second
//
// 返回值:
//   - ClientOption: 返回一个配置函数
//
// 示例:
//
//	client := NewClient(WithTimeout(30 * time.Second))
func WithTimeout(timeout time.Duration) ClientOption {
	return func(c *Client) {
		c.client.Timeout = timeout
	}
}

// WithProxy 设置HTTP代理
// 支持HTTP和HTTPS代理，用于访问需要代理的网站。
// 如果代理URL无效，将忽略该设置。
//
// 参数:
//   - proxyURL: 代理服务器URL，例如 "http://proxy.example.com:8080"
//
// 返回值:
//   - ClientOption: 返回一个配置函数
//
// 示例:
//
//	client := NewClient(WithProxy("http://proxy.example.com:8080"))
func WithProxy(proxyURL string) ClientOption {
	return func(c *Client) {
		if proxyURL != "" {
			proxy, err := url.Parse(proxyURL)
			if err == nil {
				c.client.Transport = &http.Transport{
					Proxy: http.ProxyURL(proxy),
				}
			}
		}
	}
}

// WithRetry 设置重试参数
// 当请求失败时（如服务器错误、网络超时等），将自动重试。
// 每次重试之间会等待指定的延迟时间。
//
// 参数:
//   - maxRetries: 最大重试次数，建议设置为3-5
//   - retryDelay: 重试间隔时间，建议设置为500ms-1s
//
// 返回值:
//   - ClientOption: 返回一个配置函数
//
// 示例:
//
//	client := NewClient(WithRetry(3, 500 * time.Millisecond))
func WithRetry(maxRetries int, retryDelay time.Duration) ClientOption {
	return func(c *Client) {
		if maxRetries > 0 {
			c.maxRetries = maxRetries
		}
		if retryDelay > 0 {
			c.retryDelay = retryDelay
		}
	}
}

// WithHeader 添加自定义HTTP头
// 可以添加多个自定义头，用于模拟浏览器行为或满足特定的请求要求。
// 如果key已存在，value将被覆盖。
//
// 参数:
//   - key: HTTP头名称，例如 "User-Agent"
//   - value: HTTP头值，例如 "Mozilla/5.0 ..."
//
// 返回值:
//   - ClientOption: 返回一个配置函数
//
// 示例:
//
//	client := NewClient(
//	    WithHeader("User-Agent", "Custom Agent"),
//	    WithHeader("Accept-Language", "zh-CN,zh;q=0.9"),
//	)
func WithHeader(key, value string) ClientOption {
	return func(c *Client) {
		if c.customHeaders == nil {
			c.customHeaders = make(map[string]string)
		}
		c.customHeaders[key] = value
	}
}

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

// WithBaseURL 设置客户端的基础 URL，供测试或自定义站点使用。
// 默认为 "https://cxsecurity.com"。
func WithBaseURL(baseURL string) ClientOption {
	return func(c *Client) {
		c.baseURL = baseURL
	}
}

// NewClient 创建一个新的Client实例
// 默认配置:
//   - 超时时间: 30秒
//   - 基础URL: https://cxsecurity.com
//   - 最大重试次数: 3
//   - 重试间隔: 500毫秒
//   - 基本请求头: User-Agent, Accept, Accept-Language
//
// 参数:
//   - options: 配置选项列表，可以组合多个选项
//
// 返回值:
//   - *Client: 新创建的客户端实例
//
// 示例:
//
//	// 创建默认配置的客户端
//	client := NewClient()
//
//	// 创建自定义配置的客户端
//	client := NewClient(
//	    WithTimeout(30 * time.Second),
//	    WithProxy("http://proxy.example.com:8080"),
//	    WithRetry(3, 500 * time.Millisecond),
//	    WithHeader("User-Agent", "Custom Agent"),
//	)
func NewClient(options ...ClientOption) *Client {
	jar, _ := cookiejar.New(nil) // 内存 Jar，nil options 安全
	c := &Client{
		client: &http.Client{
			Timeout: 30 * time.Second,
			Jar:     jar,
		},
		baseURL:    "https://cxsecurity.com",
		maxRetries: 3,
		retryDelay: 500 * time.Millisecond,
		rand:       newSeededRand(),
		// 抖动默认关闭：零成本隐蔽性头（UA/Sec-Ch-Ua/Cookie Jar/Referer）默认启用，
		// 但频率控制（抖动）会拖慢测试，故仅真实爬虫通过 WithJitter 显式开启
		jitterMin: 0,
		jitterMax: 0,
		cookieJar: jar,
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

	// 应用选项
	for _, option := range options {
		option(c)
	}

	return c
}

// GetBaseURL 返回客户端配置的基础URL
// 这个URL用于构建完整的请求URL。
//
// 返回值:
//   - string: 网站的基础URL，例如 "https://cxsecurity.com"
func (c *Client) GetBaseURL() string {
	return c.baseURL
}

// GetPage 获取指定URL的页面内容
// 这个方法会自动处理重试、超时和错误。
//
// 功能：
// 1. 自动重试失败的请求
// 2. 处理HTTP状态码
// 3. 设置必要的请求头
// 4. 支持自定义请求头
//
// 参数:
//   - path: 相对于baseURL的路径，例如 "/exploit/1"
//
// 返回值:
//   - string: 页面的HTML内容
//   - error: 请求过程中的错误，包括：
//   - 网络错误
//   - 超时错误
//   - 服务器错误（5xx）
//   - URL错误
//
// 示例:
//
//	content, err := client.GetPage("/exploit/1")
//	if err != nil {
//	    log.Fatal(err)
//	}
//	fmt.Println(content)
func (c *Client) GetPage(path string) (string, error) {
	// 检查baseURL是否为空
	if c.baseURL == "" {
		return "", errors.New("baseURL未设置")
	}

	// 添加重试机制
	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if attempt > 0 {
			// 如果不是第一次尝试，则等待一段时间
			time.Sleep(c.retryDelay)
		}

		content, err := c.doRequest(path)
		if err == nil {
			return content, nil
		}
		lastErr = err
	}

	return "", lastErr
}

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
	requestURL := c.baseURL + path

	// 请求前抖动，模拟人类浏览节奏，规避频率型 IDS（测试或关闭场景 min/max=0 立即返回）
	jitterSleep(c.rand, c.jitterMin, c.jitterMax)

	req, err := http.NewRequest("GET", requestURL, nil)
	if err != nil {
		return "", err
	}

	// 注入实例固定的浏览器指纹头（UA + Sec-Ch-Ua + Sec-Fetch-* + 完整 Client Hints + Priority + 初始 Cookie）
	// 与 NewClient 选定的 profile 一致，使同会话多次请求像同一真实浏览器
	referer := c.baseURL + "/"
	c.profile.applyBrowserHeaders(req, referer)

	// 初始 Cookie 协同：applyBrowserHeaders 注入了模拟种子 Cookie，但若 Cookie Jar 中已有本域名真实 cookie
	// （首请求后由服务器 Set-Cookie 填充），则清除手动 Cookie 头，让 Transport 用 Jar 中真实回写的 cookie
	// 避免手动 Cookie 头长期覆盖 Jar，导致会话 cookie 失效
	if u, perr := url.Parse(c.baseURL); perr == nil && len(c.cookieJar.Cookies(u)) > 0 {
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

// DumpHeaders 返回当前 Client 实例浏览器指纹会注入到导航请求的完整头列表，供调试与隐蔽性审计。
// 返回的 map key 为头名（canonical 形式），value 为头值；不发起任何网络请求。
// 通过模拟一个站内导航请求（带 referer）抓取 applyBrowserHeaders 的全部产物。
func (c *Client) DumpHeaders() map[string]string {
	req, _ := http.NewRequest("GET", c.baseURL+"/", nil)
	c.profile.applyBrowserHeaders(req, c.baseURL+"/")
	out := make(map[string]string, len(req.Header))
	for k, vs := range req.Header {
		if len(vs) > 0 {
			out[k] = vs[0]
		}
	}
	return out
}
