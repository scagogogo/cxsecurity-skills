package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/spf13/cobra"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

var (
	searchCveKeyword   string
	searchCvePage      int
	searchCvePerPage   int
	searchCveSortOrder string
	searchCveOutput    string
	searchCveSilent    bool
)

// searchCveCmd 按 CVE 内容搜索子命令，走 /search/cve/... 端点
// 与 search（按漏洞标题 /search/wlb/... 返回 issue/WLB 链接）不同，
// 本命令返回的是 cveshow CVE 详情链接列表
var searchCveCmd = &cobra.Command{
	Use:   "search-cve",
	Short: "按 CVE 内容搜索（返回 cveshow CVE 链接）",
	Long: `按 CVE 编号或 CVE 描述内容在 cxsecurity.com 上搜索 (/search/cve/...)，
返回去重后的 cveshow CVE 详情链接列表，结果保存为 JSON 格式。

与 search 命令的区别：
- search     走 /search/wlb/...，按漏洞标题搜索，返回 issue/WLB 链接
- search-cve 走 /search/cve/...，按 CVE 内容搜索，返回 cveshow/CVE 链接`,
	Run: func(cmd *cobra.Command, args []string) {
		c := crawler.NewCrawler()

		// 校验每页数量
		if searchCvePerPage != 10 && searchCvePerPage != 30 {
			fmt.Println("警告: 每页数量只能为10或30，已自动设置为10")
			searchCvePerPage = 10
		}

		// 校验排序顺序
		sortOrder := "DESC"
		if searchCveSortOrder != "" {
			upper := strings.ToUpper(searchCveSortOrder)
			if upper == "ASC" || upper == "DESC" {
				sortOrder = upper
			} else {
				fmt.Println("警告: 排序顺序只能为ASC或DESC，已自动设置为DESC")
			}
		}

		// 显示搜索开始提示
		if !searchCveSilent {
			fmt.Printf("\n%s %s %s\n\n",
				text.Colors{text.FgHiBlue, text.Bold}.Sprint("🔍 正在按 CVE 内容搜索:"),
				text.Colors{text.FgHiWhite, text.Bold}.Sprint(searchCveKeyword),
				text.Colors{text.FgHiBlack}.Sprintf("(排序: %s, 每页: %d, 页码: %d)", sortOrder, searchCvePerPage, searchCvePage))
		}

		result, err := c.SearchByCve(searchCveKeyword, searchCvePage, searchCvePerPage, sortOrder, searchCveOutput)
		if err != nil {
			fmt.Printf("\n%s %v\n", text.Colors{text.FgHiRed, text.Bold}.Sprint("❌ 搜索失败:"), err)
			os.Exit(1)
		}

		if len(result.Items) == 0 {
			fmt.Printf("%s 未找到匹配的 CVE\n", text.Colors{text.FgHiYellow}.Sprint("⚠️"))
			if searchCveOutput != "" {
				fmt.Printf("结果已保存到: %s\n", searchCveOutput)
			}
			return
		}

		// 表格输出
		t := table.NewWriter()
		t.SetTitle(fmt.Sprintf("CVE 搜索结果（共 %d 条，关键词: %s）", len(result.Items), searchCveKeyword))
		t.AppendHeader(table.Row{"序号", "CVE 编号", "标题", "详情URL"})
		for i, item := range result.Items {
			t.AppendRow(table.Row{i + 1, item.CveID, item.Title, item.URL})
		}
		t.SetStyle(table.StyleLight)
		t.Style().Color.Header = text.Colors{text.FgCyan}
		fmt.Println(t.Render())

		if searchCveOutput != "" {
			fmt.Printf("\n结果已保存到: %s\n", searchCveOutput)
		}
	},
}

func init() {
	searchCveCmd.Flags().StringVarP(&searchCveKeyword, "keyword", "k", "CVE-2024", "搜索关键词（CVE 编号或描述片段）")
	searchCveCmd.Flags().IntVarP(&searchCvePage, "page", "p", 0, "页码（从0开始）")
	searchCveCmd.Flags().IntVarP(&searchCvePerPage, "per-page", "n", 10, "每页记录数(10或30)")
	searchCveCmd.Flags().StringVarP(&searchCveSortOrder, "sort", "s", "DESC", "排序顺序(ASC或DESC)")
	searchCveCmd.Flags().StringVarP(&searchCveOutput, "output", "o", "", "结果保存路径(JSON)")
	searchCveCmd.Flags().BoolVar(&searchCveSilent, "silent", false, "静默模式，不显示进度提示")
	rootCmd.AddCommand(searchCveCmd)
}
