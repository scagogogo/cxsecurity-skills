// 指纹注入审计示例
// 调用 Client.DumpHeaders 打印当前实例浏览器指纹注入到导航请求的完整头集合，
// 对照 Chrome 120+ 真实导航请求特征，核对 Client Hints / Priority / Cookie / Sec-Fetch-Site 完整性。
// 运行: go run examples/19-fingerprint-dump/main.go
package main

import (
	"fmt"
	"strings"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

func main() {
	c := crawler.NewClient(crawler.WithJitter(0, 0))
	h := c.DumpHeaders()

	fmt.Println("=== 当前实例浏览器指纹注入的头集合（站内导航，带 Referer）===")
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	// 按 canonical 排序输出，便于对照
	for _, k := range sortedKeys(keys) {
		fmt.Printf("  %s: %s\n", k, h[k])
	}

	fmt.Println()
	fmt.Println("=== 隐蔽性关键项核对（对照 Chrome 120+ 真实导航请求）===")
	checks := []struct {
		name string
		key  string
		want string
	}{
		{"User-Agent 浏览器指纹", "User-Agent", ""},
		{"Accept 内容协商", "Accept", ""},
		{"Accept-Language 多样化", "Accept-Language", ""},
		{"Upgrade-Insecure-Requests", "Upgrade-Insecure-Requests", "1"},
		{"Sec-Fetch-Dest", "Sec-Fetch-Dest", "document"},
		{"Sec-Fetch-Mode", "Sec-Fetch-Mode", "navigate"},
		{"Sec-Fetch-Site 同源判定", "Sec-Fetch-Site", "same-origin"},
		{"Sec-Fetch-User", "Sec-Fetch-User", "?1"},
		{"Priority 优先级提示", "Priority", "u=0, i"},
		{"Referer 站内导航", "Referer", ""},
		{"Cookie 初始种子", "Cookie", "PHPSESSID="},
	}

	pass, fail := 0, 0
	isChrome := strings.Contains(h["User-Agent"], "Chrome/") || strings.Contains(h["User-Agent"], "Edg/")
	for _, ck := range checks {
		val := h[ck.key]
		ok := val != ""
		if ck.want != "" && !strings.Contains(val, ck.want) {
			ok = false
		}
		// Chrome 专属头：仅在 Chrome/Edge 实例上要求存在
		if ck.key == "Sec-Ch-Ua" || ck.key == "Sec-Ch-Ua-Full-Version-List" {
			continue
		}
		if ok {
			fmt.Printf("  ✅ %-30s %s\n", ck.name, trunc(val))
			pass++
		} else {
			fmt.Printf("  ❌ %-30s 缺失或不符（实际: %q）\n", ck.name, val)
			fail++
		}
	}

	// Chrome 专属 Client Hints
	if isChrome {
		fmt.Println()
		fmt.Println("=== Chrome/Edge 专属完整 Client Hints ===")
		for _, k := range []string{"Sec-Ch-Ua", "Sec-Ch-Ua-Mobile", "Sec-Ch-Ua-Platform", "Sec-Ch-Ua-Full-Version-List"} {
			if v := h[k]; v != "" {
				fmt.Printf("  ✅ %-30s %s\n", k, trunc(v))
				pass++
			} else {
				fmt.Printf("  ❌ %-30s 缺失\n", k)
				fail++
			}
		}
	} else {
		fmt.Println()
		fmt.Println("=== Firefox/Safari 实例（不发送 Sec-Ch-*，符合预期）===")
		if h["Sec-Ch-Ua"] == "" {
			fmt.Println("  ✅ Firefox/Safari 不注入 Sec-Ch-Ua（指纹自洽）")
			pass++
		} else {
			fmt.Println("  ❌ Firefox/Safari 不应注入 Sec-Ch-Ua")
			fail++
		}
	}

	fmt.Printf("\n========== 汇总 ==========\n通过 %d / 不符 %d\n", pass, fail)
}

func sortedKeys(keys []string) []string {
	// 简单冒泡排序，避免引入 sort 包用于示例
	for i := 0; i < len(keys); i++ {
		for j := i + 1; j < len(keys); j++ {
			if keys[i] > keys[j] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	return keys
}

func trunc(s string) string {
	const max = 80
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}
