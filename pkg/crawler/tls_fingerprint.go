package crawler

import (
	"context"
	"net"
	"net/http"
	"time"

	utls "github.com/refraction-networking/utls"
)

// newStealthTransport 创建一个伪装 TLS ClientHello 指纹的 http.Transport
// profileID 决定 utls ClientHelloID（HelloChrome_120 / HelloFirefox_120 / HelloIOS_14）
// 与 HTTP 层 UA 绑定一致，使 TLS 层与 HTTP 层指纹自洽
func newStealthTransport(profileID string) http.RoundTripper {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	helloID := utlsClientHelloID(profileID)
	base := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}
	// 用 utls 拨号器替换默认 TLS 握手，伪装 ClientHello 指纹（JA3）
	base.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		rawConn, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		host, _, _ := net.SplitHostPort(addr)
		tlsConn := utls.UClient(rawConn, &utls.Config{ServerName: host}, helloID)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
	return base
}

// utlsClientHelloID 按 profileID 返回 utls ClientHelloID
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
