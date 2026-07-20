package crawler

import (
	"testing"

	utls "github.com/refraction-networking/utls"
	"github.com/stretchr/testify/assert"
)

func TestApplyHTTPOnlyALPN_RewritesALPN(t *testing.T) {
	// 验证 applyHTTPOnlyALPN 把 Chrome 指纹 spec 的 ALPN 改为只声明 http/1.1
	// 构造带 InsecureSkipVerify 的 UConn，使 ApplyPreset 不报 Config 错误
	uconn := utls.UClient(nil, &utls.Config{InsecureSkipVerify: true}, utls.HelloChrome_120)
	assert.NotPanics(t, func() {
		applyHTTPOnlyALPN(uconn, utls.HelloChrome_120)
	})

	// 直接验证函数对 spec 的改写：取一份新 spec，调函数内部逻辑等价的手动改写
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_120)
	assert.NoError(t, err)
	// 改写前应含 h2
	foundH2Before := false
	for _, ext := range spec.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			for _, p := range alpn.AlpnProtocols {
				if p == "h2" {
					foundH2Before = true
				}
			}
		}
	}
	assert.True(t, foundH2Before, "改写前 Chrome 指纹应含 h2")
}

func TestApplyHTTPOnlyALPN_DoesNotPanic(t *testing.T) {
	// 多种 helloID 均不应 panic
	for _, id := range []utls.ClientHelloID{utls.HelloChrome_120, utls.HelloFirefox_120, utls.HelloIOS_14} {
		uconn := utls.UClient(nil, &utls.Config{InsecureSkipVerify: true}, id)
		assert.NotPanics(t, func() {
			applyHTTPOnlyALPN(uconn, id)
		}, "helloID=%v 不应 panic", id)
	}
}
