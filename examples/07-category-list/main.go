package main

import (
	"fmt"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// 分类列表示例
// 演示如何爬取 cxsecurity.com 的各类漏洞列表：
// /wlb/(全部) /bugs/(仅Bugs) /tricks/(仅Tricks) /dorks/(仅Dorks) /cvelist/(仅CVE) /cwelist/(仅CWE)
//
// 输出样例：
// [bugs] 解析到 60 条漏洞
//   #1 [Low] XenForo XSS CVE Scanner — Xasthur — 2026-07-03
//   ...
func main() {
	c := crawler.NewCrawler()
	// 爬取 "仅 Bugs" 分类
	list, err := c.CrawlCategory(crawler.CategoryBugs, 1, "")
	if err != nil {
		fmt.Printf("爬取失败: %v\n", err)
		return
	}
	fmt.Printf("[bugs] 解析到 %d 条漏洞\n", len(list.Items))
	// 只打印前 5 条
	for i, item := range list.Items {
		if i >= 5 {
			break
		}
		date := ""
		if !item.Date.IsZero() {
			date = item.Date.Format("2006-01-02")
		}
		fmt.Printf("  #%d [%s] %s — %s — %s\n", i+1, item.RiskLevel, item.Title, item.Author, date)
	}
}
