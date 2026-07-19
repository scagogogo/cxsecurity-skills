package crawler

import (
	"net/http"
	"strings"
)

// idsBlockSignature cxsecurity.com IDS 拦截页的判定特征
// 1. 302 重定向到 /ids/block/
// 2. 响应体含 "Security check" 或 "recaptcha" 且字节数约 676
const (
	idsBlockPath       = "/ids/block/"
	idsSecurityCheck   = "Security check"
	idsRecaptcha       = "recaptcha"
	idsBlockBodyApprox = 676 // 拦截页典型字节数（容差 ±200）
)

// detectIDSBlock 判定一次响应是否被 IDS 拦截
// resp 为最终响应（已跟随重定向），body 为已读取的响应体
// 命中返回 true，调用方应触发退避重试而非返回内容
func detectIDSBlock(resp *http.Response, body []byte) bool {
	if resp == nil {
		return false
	}
	// 重定向链中含 /ids/block/（CheckRedirect 会跟随，最终 URL 可能就是拦截页）
	if resp.Request != nil && strings.Contains(resp.Request.URL.Path, idsBlockPath) {
		return true
	}
	// 响应体含 Security check / recaptcha 且大小接近拦截页特征
	if len(body) <= idsBlockBodyApprox+200 {
		if strings.Contains(string(body), idsSecurityCheck) || strings.Contains(string(body), idsRecaptcha) {
			return true
		}
	}
	return false
}
