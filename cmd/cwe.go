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
	cweID     string
	cweOutput string
)

var cweCmd = &cobra.Command{
	Use:   "cwe",
	Short: "爬取指定 CWE 下的漏洞列表",
	Long:  `爬取 cxsecurity.com/cwe/CWE-xxx 下属于该 CWE 分类的漏洞列表，例如 --id CWE-79`,
	Run: func(cmd *cobra.Command, args []string) {
		if cweID == "" {
			fmt.Println("错误: 必须指定 --id，例如 --id CWE-79")
			os.Exit(1)
		}
		c := crawler.NewCrawler()
		list, err := c.CrawlCweList(cweID, cweOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			os.Exit(1)
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("CWE %s 下的漏洞（共 %d 条）", cweID, len(list.Items)))
		t.AppendHeader(table.Row{"风险", "标题", "CVE", "日期"})
		for _, item := range list.Items {
			date := ""
			if !item.Date.IsZero() {
				date = item.Date.Format("2006-01-02")
			}
			t.AppendRow(table.Row{item.RiskLevel, item.Title, item.CVE, date})
		}
		t.SetStyle(table.StyleLight)
		t.Style().Color.Header = text.Colors{text.FgCyan}
		fmt.Println(t.Render())
		if cweOutput != "" {
			fmt.Printf("\n结果已保存到: %s\n", cweOutput)
		}
	},
}

func init() {
	cweCmd.Flags().StringVarP(&cweID, "id", "i", "", "CWE 编号，如 CWE-79 或 79（必填）")
	cweCmd.Flags().StringVarP(&cweOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(cweCmd)
}
