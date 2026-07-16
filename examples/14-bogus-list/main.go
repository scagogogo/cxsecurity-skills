package main

import (
	"fmt"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// 爬取 cxsecurity.com/bogus/ Fake Notes 假漏洞列表
// 运行: go run examples/14-bogus-list/main.go
func main() {
	c := crawler.NewCrawler()
	list, err := c.CrawlCategory(crawler.CategoryBogus, 1, "bogus.json")
	if err != nil {
		fmt.Printf("爬取失败: %v\n", err)
		return
	}
	fmt.Printf("Bogus Fake Notes 第 1 页，共 %d 条：\n\n", len(list.Items))
	for i, item := range list.Items {
		if i >= 10 {
			fmt.Println("...(仅显示前 10 条)")
			break
		}
		date := ""
		if !item.Date.IsZero() {
			date = item.Date.Format("2006-01-02")
		}
		fmt.Printf("[%s] %s  作者:%s  日期:%s\n", item.RiskLevel, item.Title, item.Author, date)
	}
	fmt.Println("\n完整结果已保存到 bogus.json")
}
