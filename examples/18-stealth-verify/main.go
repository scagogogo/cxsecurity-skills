package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// 隐蔽性客户端验收示例
// 验证 StealthClient（完整浏览器头 + Header 顺序 + Cookie 预热 + 退避 + IDS 识别）能突破 cxsecurity.com IDS
// 注：utls TLS/JA3 指纹因 cxsecurity 强制 HTTP/2 暂未在请求路径启用，见 sdk-reference.md 说明
// 运行: go run examples/18-stealth-verify/main.go
func main() {
	// 默认 StealthClient，全套隐蔽层启用（NewCrawler 默认即此实现）
	c := crawler.NewCrawler()

	endpoints := []struct {
		name string
		fn   func() (int, error)
	}{
		{"CrawlCategory(bugs,p1)", func() (int, error) {
			l, err := c.CrawlCategory(crawler.CategoryBugs, 1, "")
			return len(l.Items), err
		}},
		{"CrawlCveMap(p1)", func() (int, error) {
			m, err := c.CrawlCveMap(1, "")
			return len(m.Items), err
		}},
		{"SearchByCve(CVE-2024)", func() (int, error) {
			r, err := c.SearchByCve("CVE-2024", 0, 10, "DESC", "")
			return len(r.Items), err
		}},
		{"CrawlCveProducts(A)", func() (int, error) {
			d, err := c.CrawlCveProducts("A", "")
			return len(d.Entries), err
		}},
		{"CrawlRanking(p1)", func() (int, error) {
			r, err := c.CrawlRanking(1, "")
			return len(r.Researchers), err
		}},
	}

	fmt.Println("=== StealthClient 验收（完整浏览器头 + Header 顺序 + Cookie 预热 + 退避 + IDS 识别）===")
	fmt.Println("连续访问 5 个端点，观察是否被 IDS 拦截：")
	fmt.Println()

	pass, blocked := 0, 0
	for _, ep := range endpoints {
		n, err := ep.fn()
		if err != nil {
			msg := err.Error()
			if strings.Contains(msg, "IDS") || strings.Contains(msg, "ids/block") || strings.Contains(msg, "recaptcha") || strings.Contains(msg, "Security check") {
				fmt.Printf("🚫 %-26s 被 IDS 拦截\n", ep.name)
			} else {
				fmt.Printf("❌ %-26s 错误: %v\n", ep.name, err)
			}
			blocked++
			continue
		}
		if n == 0 {
			fmt.Printf("⚠️  %-26s 0 条（可能被拦截）\n", ep.name)
			blocked++
			continue
		}
		fmt.Printf("✅ %-26s %d 条\n", ep.name, n)
		pass++
	}

	fmt.Printf("\n========== 汇总 ==========\n通过 %d / 拦截或失败 %d / 共 %d\n", pass, blocked, pass+blocked)
	if blocked > 0 {
		fmt.Println("\n注：若仍有拦截，可调大抖动 WithStealthJitter(10s, 20s) 或降低请求频率")
		os.Exit(1)
	}
}
