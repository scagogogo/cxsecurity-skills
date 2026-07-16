package cmd

import (
	"fmt"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/spf13/cobra"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

var productLetter string

var cveproductsCmd = &cobra.Command{
	Use:   "cveproducts",
	Short: "爬取 CVE 受影响产品字典",
	Long:  `爬取 cxsecurity.com/cveproducts/{字母}/ 的产品字典，按字母 A-Z 分页。`,
	Run: func(cmd *cobra.Command, args []string) {
		c := crawler.NewCrawler()
		page, err := c.CrawlCveProducts(productLetter, categoryOutput)
		if err != nil {
			fmt.Printf("爬取失败: %v\n", err)
			return
		}
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("CVE Products 字母 %s（共 %d 条）", page.Letter, len(page.Entries)))
		t.AppendHeader(table.Row{"序号", "产品名称", "详情链接"})
		for i, e := range page.Entries {
			t.AppendRow(table.Row{i + 1, e.Name, e.URL})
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
	cveproductsCmd.Flags().StringVarP(&productLetter, "letter", "l", "A", "字母分页（A-Z）")
	cveproductsCmd.Flags().StringVarP(&categoryOutput, "output", "o", "", "结果保存路径(JSON)")
	rootCmd.AddCommand(cveproductsCmd)
}
