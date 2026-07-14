package main

import (
	"fmt"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// CVEMAP 全站 CVE 列表示例
// 演示如何获取 cxsecurity.com/cvemap/N/ 的全站 CVE 列表，可作为遍历全站CVE的入口
//
// 输出样例：
// [CVEMAP 第1页] 共 25 个 CVE，总 3000 项 / 120 页
//   #1 CVE-2024-50066
//   #2 CVE-2024-10045
//   ...
func main() {
	c := crawler.NewCrawler()
	// 爬取 CVEMAP 第 1 页
	list, err := c.CrawlCveMap(1, "")
	if err != nil {
		fmt.Printf("爬取失败: %v\n", err)
		return
	}
	fmt.Printf("[CVEMAP 第%d页] 共 %d 个 CVE，总 %d 项 / %d 页\n",
		list.CurrentPage, len(list.Items), list.TotalItems, list.TotalPages)
	for i, item := range list.Items {
		if i >= 5 {
			break
		}
		fmt.Printf("  #%d %s\n", i+1, item.CveID)
	}
}
