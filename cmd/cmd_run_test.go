package cmd

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// cmd 子命令 Run 闭包内调用 newCrawler() 并访问网络。
// 本测试组通过替换包级 newCrawler 为指向 httptest 的工厂，
// 使各 Run 业务逻辑（爬取→解析→表格渲染→可选保存）在不发真实请求的前提下被覆盖。
//
// 注意：Run 闭包在失败路径调用 os.Exit(1)，会终止测试进程，故仅覆盖成功路径。
// 成功路径不发 os.Exit，可安全直接调用 Run(cmd, nil)。

var cmdTestMu sync.Mutex // 保护 newCrawler 替换的全局互斥，避免 -race 下并行串扰

// withTestServer 启动按 path 返回预设内容的 httptest server，
// 并把包级 newCrawler 替换为指向该 server 的工厂，测试结束后还原。
func withTestServer(t *testing.T, pages map[string]string, fn func(srvURL string)) {
	t.Helper()
	cmdTestMu.Lock()
	defer cmdTestMu.Unlock()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, ok := pages[r.URL.Path]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		// 前缀匹配兜底
		for prefix, body := range pages {
			if strings.HasPrefix(r.URL.Path, prefix) {
				_, _ = w.Write([]byte(body))
				return
			}
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	orig := newCrawler
	newCrawler = func(options ...crawler.CrawlerOption) *crawler.Crawler {
		opts := append([]crawler.CrawlerOption{
			crawler.WithClientOptions(
				crawler.WithBaseURL(srv.URL),
				crawler.WithJitter(0, 0),
				crawler.WithRetry(1, 1*time.Millisecond),
			),
		}, options...)
		return crawler.NewCrawler(opts...)
	}
	defer func() { newCrawler = orig }()
	fn(srv.URL)
}

// test-parser：纯本地文件解析，无网络，覆盖 Run 全路径（含 output 保存）
func TestTestParserCmd_RunWithLocalFile(t *testing.T) {
	tmp := t.TempDir()
	in := filepath.Join(tmp, "in.html")
	out := filepath.Join(tmp, "out.json")
	html := `<html><body>
	<div class="panel-body"><h4><b>Test Title</b></h4>
	<div class="well-sm">Risk: <span class="label">High</span></div>
	<div class="well-sm"><b>2007.03.21</b></div>
	</div></body></html>`
	if err := os.WriteFile(in, []byte(html), 0644); err != nil {
		t.Fatal(err)
	}
	testInputFile = in
	testOutputFile = out
	// test_parserCmd 直接 fmt.Printf 到 stdout，无法重定向；这里仅验证不 panic + 文件生成
	assertNotPanics(t, func() { testParserCmd.Run(testParserCmd, nil) })
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("输出文件未生成: %v", err)
	}
	if !strings.Contains(string(data), "Test Title") {
		t.Errorf("输出 JSON 缺标题: %s", data)
	}
}

// ranking：httptest 返回排行榜 HTML，覆盖 Run 成功路径
func TestRankingCmd_RunSuccess(t *testing.T) {
	html := `<html><body><table class="table-striped">
	<tr><th>Rank</th><th>Name</th><th>Country</th><th>Count</th></tr>
	<tr><td>1</td><td>alice</td><td>US</td><td>100</td></tr>
	</table></body></html>`
	withTestServer(t, map[string]string{"/best/1/": html}, func(_ string) {
		rankingPage = 1
		rankingOutput = ""
		assertNotPanics(t, func() { rankingCmd.Run(rankingCmd, nil) })
	})
}

// rss：httptest 返回 RSS XML，覆盖 Run 成功路径
func TestRssCmd_RunSuccess(t *testing.T) {
	xml := `<?xml version="1.0"?><rss><channel>
	<title>feed</title>
	<item><title>i</title><link>l</link><pubDate>Mon, 02 Jan 2006 15:04:05 MST</pubDate></item>
	</channel></rss>`
	withTestServer(t, map[string]string{"/wlb/rss/all/": xml}, func(_ string) {
		rssType = "all"
		rssOutput = ""
		assertNotPanics(t, func() { rssCmd.Run(rssCmd, nil) })
	})
}

// category：httptest 返回列表 HTML，覆盖 Run 成功路径
func TestCategoryCmd_RunSuccess(t *testing.T) {
	html := `<html><body>
	<div class="col-md-7"><h6><a href="/issue/WLB-2024-0001">Title One</a></h6></div>
	<div ng-controller="PagIt"></div>
	</body></html>`
	withTestServer(t, map[string]string{"/bugs": html}, func(_ string) {
		categoryType = "bugs"
		categoryPage = 1
		categoryOutput = ""
		assertNotPanics(t, func() { categoryCmd.Run(categoryCmd, nil) })
	})
}

func assertNotPanics(t *testing.T, fn func()) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("Run panic: %v", r)
		}
	}()
	fn()
}
