package cmd

import (
	"fmt"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/spf13/cobra"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

var bogusPage int

var bogusCmd = &cobra.Command{
	Use:   "bogus",
	Short: "爬取 Fake Notes 假漏洞列表",
	Long:  `爬取 cxsecurity.com/bogus/ 的假漏洞（Fake Notes）列表，按页码翻页。`,
	Run: func(cmd *cobra.Command, args []string) {
		c := crawler.NewCrawler()
		list, err := c.CrawlCategory(crawler.CategoryBogus, bogusPage, categoryOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			return
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("Bogus Fake Notes 第 %d 页（共 %d 条）", list.CurrentPage, len(list.Items)))
		t.AppendHeader(table.Row{"风险", "标题", "作者", "日期"})
		for _, item := range list.Items {
			date := ""
			if !item.Date.IsZero() {
				date = item.Date.Format("2006-01-02")
			}
			t.AppendRow(table.Row{item.RiskLevel, item.Title, item.Author, date})
		}
		t.SetStyle(table.StyleLight)
		t.Style().Color.Header = text.Colors{text.FgCyan}
		fmt.Println(t.Render())
		if categoryOutput != "" {
			fmt.Printf("\n结果已保存到: %s\n", categoryOutput)
		}
	},
}

func init() {
	bogusCmd.Flags().IntVarP(&bogusPage, "page", "p", 1, "页码（从 1 开始）")
	bogusCmd.Flags().StringVarP(&categoryOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(bogusCmd)
}
