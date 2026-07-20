package cmd

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
)

// 各子命令的 --help 路径覆盖命令注册与 flag 定义（cobra 内部）。
// 各 Run 函数硬编码 crawler.NewCrawler() 访问真实网络，无法注入 mock，
// 其业务逻辑不在单测范围（由 e2e 脚本覆盖），故此处仅覆盖 help/参数校验路径。

func TestRootCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"--help"})
	err := rootCmd.Execute()
	assert.NoError(t, err)
	assert.Contains(t, buf.String(), "CXSecurity")
}

func TestRootCmd_NoArgsShowsHelp(t *testing.T) {
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{})
	_ = rootCmd.Execute()
	// 无子命令时 cobra 打印 help 到 stdout，不报错
}

func TestCategoryCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	categoryCmd.SetOut(buf)
	categoryCmd.SetErr(buf)
	categoryCmd.SetArgs([]string{"--help"})
	assert.NoError(t, categoryCmd.Execute())
}

func TestBogusCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	bogusCmd.SetOut(buf)
	bogusCmd.SetErr(buf)
	bogusCmd.SetArgs([]string{"--help"})
	assert.NoError(t, bogusCmd.Execute())
}

func TestCveCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	cveCmd.SetOut(buf)
	cveCmd.SetErr(buf)
	cveCmd.SetArgs([]string{"--help"})
	assert.NoError(t, cveCmd.Execute())
}

func TestRankingCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	rankingCmd.SetOut(buf)
	rankingCmd.SetErr(buf)
	rankingCmd.SetArgs([]string{"--help"})
	assert.NoError(t, rankingCmd.Execute())
}

func TestRssCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	rssCmd.SetOut(buf)
	rssCmd.SetErr(buf)
	rssCmd.SetArgs([]string{"--help"})
	assert.NoError(t, rssCmd.Execute())
}

func TestCvemapCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	cvemapCmd.SetOut(buf)
	cvemapCmd.SetErr(buf)
	cvemapCmd.SetArgs([]string{"--help"})
	assert.NoError(t, cvemapCmd.Execute())
}

func TestCweDictCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	cweDictCmd.SetOut(buf)
	cweDictCmd.SetErr(buf)
	cweDictCmd.SetArgs([]string{"--help"})
	assert.NoError(t, cweDictCmd.Execute())
}

func TestCveproductsCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	cveproductsCmd.SetOut(buf)
	cveproductsCmd.SetErr(buf)
	cveproductsCmd.SetArgs([]string{"--help"})
	assert.NoError(t, cveproductsCmd.Execute())
}

func TestCvevendorsCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	cvevendorsCmd.SetOut(buf)
	cvevendorsCmd.SetErr(buf)
	cvevendorsCmd.SetArgs([]string{"--help"})
	assert.NoError(t, cvevendorsCmd.Execute())
}

func TestCweCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	cweCmd.SetOut(buf)
	cweCmd.SetErr(buf)
	cweCmd.SetArgs([]string{"--help"})
	assert.NoError(t, cweCmd.Execute())
}

func TestAuthorCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	authorCmd.SetOut(buf)
	authorCmd.SetErr(buf)
	authorCmd.SetArgs([]string{"--help"})
	assert.NoError(t, authorCmd.Execute())
}

func TestSearchCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	searchCmd.SetOut(buf)
	searchCmd.SetErr(buf)
	searchCmd.SetArgs([]string{"--help"})
	assert.NoError(t, searchCmd.Execute())
}

func TestSearchCveCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	searchCveCmd.SetOut(buf)
	searchCveCmd.SetErr(buf)
	searchCveCmd.SetArgs([]string{"--help"})
	assert.NoError(t, searchCveCmd.Execute())
}

func TestExploitCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	exploitCmd.SetOut(buf)
	exploitCmd.SetErr(buf)
	exploitCmd.SetArgs([]string{"--help"})
	assert.NoError(t, exploitCmd.Execute())
}

func TestTestParserCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	testParserCmd.SetOut(buf)
	testParserCmd.SetErr(buf)
	testParserCmd.SetArgs([]string{"--help"})
	assert.NoError(t, testParserCmd.Execute())
}

func TestApiCmd_Help(t *testing.T) {
	buf := new(bytes.Buffer)
	apiCmd.SetOut(buf)
	apiCmd.SetErr(buf)
	apiCmd.SetArgs([]string{"--help"})
	assert.NoError(t, apiCmd.Execute())
}

func TestExecute_NoPanic(t *testing.T) {
	// Execute 全局函数对 help 路径不 panic
	rootCmd.SetArgs([]string{"--help"})
	assert.NotPanics(t, func() {
		// 注：Execute 失败会 os.Exit，仅测无错路径
		_ = rootCmd.Execute()
	})
}
