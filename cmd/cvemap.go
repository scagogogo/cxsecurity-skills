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
	cvemapPage   int
	cvemapOutput string
)

var cvemapCmd = &cobra.Command{
	Use:   "cvemap",
	Short: "爬取 CVEMAP 全站 CVE 列表",
	Long:  `爬取 cxsecurity.com/cvemap/N/ 的全站 CVE 列表，每页25条，共约3000项，可作为遍历全站CVE的入口`,
	Run: func(cmd *cobra.Command, args []string) {
		c := crawler.NewCrawler()
		list, err := c.CrawlCveMap(cvemapPage, cvemapOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			os.Exit(1)
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("CVEMAP 第 %d 页（共 %d 条，总 %d 页/%d 项）", list.CurrentPage, len(list.Items), list.TotalPages, list.TotalItems))
		t.AppendHeader(table.Row{"序号", "CVE 编号", "详情URL"})
		for i, item := range list.Items {
			t.AppendRow(table.Row{i + 1, item.CveID, item.URL})
		}
		t.SetStyle(table.StyleLight)
		t.Style().Color.Header = text.Colors{text.FgCyan}
		fmt.Println(t.Render())
		if cvemapOutput != "" {
			fmt.Printf("\n结果已保存到: %s\n", cvemapOutput)
		}
	},
}

func init() {
	cvemapCmd.Flags().IntVarP(&cvemapPage, "page", "p", 1, "页码（每页25条）")
	cvemapCmd.Flags().StringVarP(&cvemapOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(cvemapCmd)
}
