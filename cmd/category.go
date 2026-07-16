package cmd

import (
	"fmt"
	"os"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/spf13/cobra"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

var (
	categoryType   string
	categoryPage   int
	categoryOutput string
)

var categoryCmd = &cobra.Command{
	Use:   "category",
	Short: "按分类爬取漏洞列表",
	Long:  `爬取 cxsecurity.com 的分类漏洞列表，支持: wlb(全部) / bugs(仅Bugs) / tricks(仅Tricks) / dorks(仅Dorks) / cvelist(仅CVE) / cwelist(仅CWE) / exploit(仅Exploits) / bogus(假漏洞Fake Notes)`,
	Run: func(cmd *cobra.Command, args []string) {
		c := crawler.NewCrawler()
		var cat crawler.Category
		switch categoryType {
		case "wlb":
			cat = crawler.CategoryFull
		case "bugs":
			cat = crawler.CategoryBugs
		case "tricks":
			cat = crawler.CategoryTricks
		case "dorks":
			cat = crawler.CategoryDorks
		case "cvelist":
			cat = crawler.CategoryCveList
		case "cwelist":
			cat = crawler.CategoryCweList
		case "exploit":
			cat = crawler.CategoryExploit
		case "bogus":
			cat = crawler.CategoryBogus
		default:
			fmt.Println("错误: 不支持的分类，可选: wlb/bugs/tricks/dorks/cvelist/cwelist/exploit/bogus")
			os.Exit(1)
		}
		list, err := c.CrawlCategory(cat, categoryPage, categoryOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			os.Exit(1)
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("分类 %s 第 %d 页（共 %d 条）", categoryType, list.CurrentPage, len(list.Items)))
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
	categoryCmd.Flags().StringVarP(&categoryType, "type", "t", "wlb", "分类: wlb/bugs/tricks/dorks/cvelist/cwelist/exploit/bogus")
	categoryCmd.Flags().IntVarP(&categoryPage, "page", "p", 1, "页码（exploit/bogus 生效）")
	categoryCmd.Flags().StringVarP(&categoryOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(categoryCmd)
}
