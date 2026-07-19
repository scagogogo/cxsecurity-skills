package crawler

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"

	utls "github.com/refraction-networking/utls"
)

// newStealthTransport 创建一个隐蔽性增强的 http.Transport
//
// 设计权衡（utls 与 HTTP/2 冲突）：
// utls 的 *UConn 非标准库 *tls.Conn，标准库 http.Transport 的 HTTP/2 升级
// 无法识别 utls 连接的 ALPN 协商结果。cxsecurity.com 前置强制 HTTP/2（ALPN 选 h2），
// 若用 utls DialTLSContext，服务器返回 HTTP/2 帧但客户端按 HTTP/1.x 解析 → malformed response。
// 故当前 Transport 暂用标准库 crypto/tls（保留 HTTP/2 兼容），utls JA3 指纹伪装
// 作为可选能力保留（utlsClientHelloID / UTLSIdToSpec 可用），待引入 http2 transport 后启用。
//
// profileID 参数保留，供未来 utls 集成使用；当前仅用于日志/绑定一致性
func newStealthTransport(profileID string) http.RoundTripper {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	base := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true, // 标准库 HTTP/2，cxsecurity.com 强制 h2 需此
		TLSClientConfig: &tls.Config{
			// 标准 ALPN，让服务器协商 h2 或 http/1.1，标准库均能处理
			NextProtos: []string{"h2", "http/1.1"},
		},
	}
	_ = profileID // 预留：未来 utls 集成按 profileID 选 ClientHelloID
	return base
}

// utlsClientHelloID 按 profileID 返回 utls ClientHelloID
// 当前 Transport 未启用 utls，此函数供 tls_fingerprint_test 验证映射与未来集成使用
func utlsClientHelloID(profileID string) utls.ClientHelloID {
	switch profileID {
	case "HelloChrome_120":
		return utls.HelloChrome_120
	case "HelloFirefox_120":
		return utls.HelloFirefox_120
	case "HelloIOS_14":
		return utls.HelloIOS_14
	default:
		return utls.HelloChrome_120
	}
}

// applyHTTPOnlyALPN 尝试把 utls 指纹的 ALPN 改为只声明 http/1.1
// 当前未启用 utls，保留供未来 h2 兼容方案使用
//nolint:unused
func applyHTTPOnlyALPN(uconn *utls.UConn, helloID utls.ClientHelloID) {
	spec, err := utls.UTLSIdToSpec(helloID)
	if err != nil {
		return
	}
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
		}
	}
	_ = uconn.ApplyPreset(&spec)
}
