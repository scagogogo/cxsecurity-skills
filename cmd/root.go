package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

var rootCmd = &cobra.Command{
	Use:   "cxcrawler",
	Short: "CXSecurity爬虫工具",
	Long: `CXSecurity爬虫工具是一个用于爬取CXSecurity网站数据的命令行工具，
可以爬取漏洞列表页面和CVE详情页面，并将结果保存为JSON格式。`,
}

// newCrawler 是创建 Crawler 的工厂变量，默认指向 crawler.NewCrawler。
// 暴露为包级变量是为了在测试中替换为指向 httptest 的实例，
// 使各子命令 Run 闭包的业务逻辑可在不发真实网络请求的前提下被覆盖。
var newCrawler = crawler.NewCrawler

// Execute 执行rootCmd
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func init() {
	// 这里可以添加全局标志
}
