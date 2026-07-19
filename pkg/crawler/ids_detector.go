package crawler

import (
	"net/http"
	"strings"
)

// IDS 拦截页判定特征常量
// cxsecurity.com IDS 拦截有两种表现：
//  1. 302 重定向到 /ids/block/（CheckRedirect 跟随后最终 URL 落在拦截页路径）
//  2. 直接返回 200 但响应体为约 676 字节的 "Security check" / "recaptcha" 提示页
const (
	idsBlockPath       = "/ids/block/"
	idsSecurityCheck   = "Security check"
	idsRecaptcha       = "recaptcha"
	idsBlockBodyApprox = 676 // 拦截页典型字节数（容差 ±200）
)

// detectIDSBlock 判定一次响应是否被 IDS 拦截
// resp 为最终响应（已跟随重定向），body 为已读取的响应体
// 命中返回 true，调用方应停止重试并上报错误让上层降速（重试拦截页只会加重封锁）
func detectIDSBlock(resp *http.Response, body []byte) bool {
	if resp == nil {
		return false
	}
	// 特征 1：最终 URL 落在 /ids/block/ 路径
	if resp.Request != nil && strings.Contains(resp.Request.URL.Path, idsBlockPath) {
		return true
	}
	// 特征 2：小响应体含 Security check / recaptcha 关键词
	if len(body) <= idsBlockBodyApprox+200 {
		if strings.Contains(string(body), idsSecurityCheck) || strings.Contains(string(body), idsRecaptcha) {
			return true
		}
	}
	return false
}
