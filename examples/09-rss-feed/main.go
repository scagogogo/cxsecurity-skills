package main

import (
	"fmt"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// RSS 订阅示例
// 演示如何获取 cxsecurity.com 的 RSS 订阅源
//
// 输出样例：
// [RSS all] CXSECURITY Database RSS Feed - CXSecurity.com
// 共 20 条订阅
//   #1 WLB-2026070004 — XenForo XSS CVE Scanner — Xasthur — 2026-07-03 15:40
//   ...
func main() {
	c := crawler.NewCrawler()
	// 爬取 "全部" RSS 订阅源
	feed, err := c.CrawlRss(crawler.RssAll, "")
	if err != nil {
		fmt.Printf("爬取失败: %v\n", err)
		return
	}
	fmt.Printf("[RSS %s] %s\n", feed.Title, feed.Link)
	fmt.Printf("共 %d 条订阅\n", len(feed.Items))
	for i, item := range feed.Items {
		if i >= 5 {
			break
		}
		date := ""
		if !item.PubDate.IsZero() {
			date = item.PubDate.Format("2006-01-02 15:04")
		}
		fmt.Printf("  #%d %s — %s — %s — %s\n", i+1, item.GUID, item.Title, item.Creator, date)
	}
}
