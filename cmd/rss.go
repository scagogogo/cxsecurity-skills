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
	rssType   string
	rssOutput string
)

var rssCmd = &cobra.Command{
	Use:   "rss",
	Short: "爬取 RSS 订阅源",
	Long:  `爬取 cxsecurity.com 的 RSS 订阅源，支持: all(全部) / exploit(仅Exploits) / dorks(仅Dorks) / vulnerabilities(漏洞)`,
	Run: func(cmd *cobra.Command, args []string) {
		c := crawler.NewCrawler()
		var cat crawler.RssCategory
		switch rssType {
		case "all":
			cat = crawler.RssAll
		case "exploit":
			cat = crawler.RssExploit
		case "dorks":
			cat = crawler.RssDorks
		case "vulnerabilities":
			cat = crawler.RssVulnerabilities
		default:
			fmt.Println("错误: 不支持的分类，可选: all/exploit/dorks/vulnerabilities")
			os.Exit(1)
		}
		feed, err := c.CrawlRss(cat, rssOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			os.Exit(1)
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("RSS %s（共 %d 条）", rssType, len(feed.Items)))
		t.AppendHeader(table.Row{"标题", "作者", "ID", "发布日期"})
		for _, item := range feed.Items {
			date := ""
			if !item.PubDate.IsZero() {
				date = item.PubDate.Format("2006-01-02 15:04")
			}
			t.AppendRow(table.Row{item.Title, item.Creator, item.GUID, date})
		}
		t.SetStyle(table.StyleLight)
		t.Style().Color.Header = text.Colors{text.FgCyan}
		fmt.Println(t.Render())
		if rssOutput != "" {
			fmt.Printf("\n结果已保存到: %s\n", rssOutput)
		}
	},
}

func init() {
	rssCmd.Flags().StringVarP(&rssType, "type", "t", "all", "分类: all/exploit/dorks/vulnerabilities")
	rssCmd.Flags().StringVarP(&rssOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(rssCmd)
}
