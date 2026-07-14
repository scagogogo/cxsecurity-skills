package cmd

import (
	"fmt"
	"os"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/spf13/cobra"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

var cweDictOutput string

var cweDictCmd = &cobra.Command{
	Use:   "cwe-dict",
	Short: "爬取 CWE 字典",
	Long:  `爬取 cxsecurity.com/allcwe/ 的 CWE 字典，约60个CWE条目含编号与标题描述`,
	Run: func(cmd *cobra.Command, args []string) {
		c := crawler.NewCrawler()
		dict, err := c.CrawlCweDict(cweDictOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			os.Exit(1)
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("CWE 字典（共 %d 条）", len(dict.Entries)))
		t.AppendHeader(table.Row{"CWE 编号", "标题描述"})
		for _, e := range dict.Entries {
			t.AppendRow(table.Row{e.CweID, e.Title})
		}
		t.SetStyle(table.StyleLight)
		t.Style().Color.Header = text.Colors{text.FgCyan}
		fmt.Println(t.Render())
		if cweDictOutput != "" {
			fmt.Printf("\n结果已保存到: %s\n", cweDictOutput)
		}
	},
}

func init() {
	cweDictCmd.Flags().StringVarP(&cweDictOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(cweDictCmd)
}
