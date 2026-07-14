package main

import (
	"fmt"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// CWE 列表示例
// 演示如何爬取某个 CWE 分类下的所有漏洞，例如 CWE-79（跨站脚本）
//
// 输出样例：
// [CWE-79] 解析到 20 条漏洞
//   #1 [Low] XenForo XSS CVE Scanner — CVE-2026-35055 — 2026-07-03
//   ...
func main() {
	c := crawler.NewCrawler()
	// 爬取 CWE-79（跨站脚本）下的漏洞列表，传入 "79" 会自动规范化为 "CWE-79"
	list, err := c.CrawlCweList("79", "")
	if err != nil {
		fmt.Printf("爬取失败: %v\n", err)
		return
	}
	fmt.Printf("[CWE-79] 解析到 %d 条漏洞\n", len(list.Items))
	for i, item := range list.Items {
		if i >= 5 {
			break
		}
		date := ""
		if !item.Date.IsZero() {
			date = item.Date.Format("2006-01-02")
		}
		fmt.Printf("  #%d [%s] %s — %s — %s\n", i+1, item.RiskLevel, item.Title, item.CVE, date)
	}
}
