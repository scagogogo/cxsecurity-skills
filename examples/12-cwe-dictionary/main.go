package main

import (
	"fmt"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// CWE 字典示例
// 演示如何获取 cxsecurity.com/allcwe/ 的 CWE 字典，含编号与标题描述
//
// 输出样例：
// [CWE 字典] 共 60 条
//   CWE-89 — Improper Neutralization of Special Elements (SQL Injection)
//   CWE-79 — Cross-site Scripting
//   ...
func main() {
	c := crawler.NewCrawler()
	dict, err := c.CrawlCweDict("")
	if err != nil {
		fmt.Printf("爬取失败: %v\n", err)
		return
	}
	fmt.Printf("[CWE 字典] 共 %d 条\n", len(dict.Entries))
	for i, e := range dict.Entries {
		if i >= 5 {
			break
		}
		fmt.Printf("  %s — %s\n", e.CweID, e.Title)
	}
}
