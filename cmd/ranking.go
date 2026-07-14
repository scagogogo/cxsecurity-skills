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
	rankingPage   int
	rankingOutput string
)

var rankingCmd = &cobra.Command{
	Use:   "ranking",
	Short: "爬取研究员 TOP1000 排行榜",
	Long:  `爬取 cxsecurity.com/best/N/ 的研究员排行榜，按已报告漏洞数量降序排列`,
	Run: func(cmd *cobra.Command, args []string) {
		c := crawler.NewCrawler()
		ranking, err := c.CrawlRanking(rankingPage, rankingOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			os.Exit(1)
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("研究员排行榜 第 %d 页（共 %d 名）", rankingPage, len(ranking.Researchers)))
		t.AppendHeader(table.Row{"排名", "研究员", "国家", "报告数"})
		for _, r := range ranking.Researchers {
			t.AppendRow(table.Row{r.Rank, r.Name, r.Country, r.Count})
		}
		t.SetStyle(table.StyleLight)
		t.Style().Color.Header = text.Colors{text.FgCyan}
		fmt.Println(t.Render())
		if rankingOutput != "" {
			fmt.Printf("\n结果已保存到: %s\n", rankingOutput)
		}
	},
}

func init() {
	rankingCmd.Flags().IntVarP(&rankingPage, "page", "p", 1, "页码（每页约100名）")
	rankingCmd.Flags().StringVarP(&rankingOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(rankingCmd)
}
