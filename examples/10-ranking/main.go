package main

import (
	"fmt"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// 研究员 TOP1000 排行表示例
// 演示如何获取 cxsecurity.com 的研究员排行榜
//
// 输出样例：
// [TOP1000 第1页] 共 100 名研究员
//   #1 KingSkrupellos (gb) — 968 个漏洞
//   #2 indoushka (dz) — 946 个漏洞
//   ...
func main() {
	c := crawler.NewCrawler()
	// 爬取排行榜第 1 页
	ranking, err := c.CrawlRanking(1, "")
	if err != nil {
		fmt.Printf("爬取失败: %v\n", err)
		return
	}
	fmt.Printf("[TOP1000 第1页] 共 %d 名研究员\n", len(ranking.Researchers))
	for _, r := range ranking.Researchers {
		if r.Rank > 10 {
			break
		}
		fmt.Printf("  #%d %s (%s) — %d 个漏洞\n", r.Rank, r.Name, r.Country, r.Count)
	}
}
