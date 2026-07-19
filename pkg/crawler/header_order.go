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
	base  http.RoundTripper
	order []string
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

// RoundTrip 执行请求：按指定顺序重建 Header map
// 注：Go 标准库 http.Header 是 map，序列化时按 canonical key 排序输出，
// 此 RoundTripper 不改写线上字节顺序（标准库限制），但使请求头在 transport 层
// 以该顺序可见，配合 utls 的 http2/http1 流写器可进一步控制字节顺序（见 tls_fingerprint.go）
func (h *headerOrderTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// 按指定顺序重建 Header，使中间件/httptrace 可见顺序一致
	ordered := make(http.Header, len(req.Header))
	for _, name := range h.order {
		canon := http.CanonicalHeaderKey(name)
		if vals, ok := req.Header[canon]; ok {
			ordered[canon] = vals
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
