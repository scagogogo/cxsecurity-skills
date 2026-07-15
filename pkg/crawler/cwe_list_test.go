package crawler

import "testing"

// cweListHTMLFixture 模拟 /cwe/CWE-79 页面结构：
// <TR><TD><span class="label">Low</span></TD><TD><h6><A href=".../issue/WLB-xxx">标题</A></h6></TD><TD><font>日期</font></TD>...</TR>
var cweListHTMLFixture = `<html><body>
<table border="0">
<tr>
<td width="17"><center><span class="label label-success">Low</span></center></td>
<td width="550"><h6><A href="https://cxsecurity.com/issue/WLB-2026070004" title="XenForo XSS CVE Scanner">XenForo XSS CVE Scanner</A></h6></td>
<td><font>03.07.2026</font></td>
<td><a href="/author/Xasthur/1/">Xasthur</a></td>
</tr>
<tr>
<td><center><span class="label label-warning">Med.</span></center></td>
<td><h6><A href="https://cxsecurity.com/issue/WLB-2026060009" title="Test CWE-79 item">Test CWE-79 item</A></h6></td>
<td><font>09.04.2026</font></td>
<td><a href="/author/CodeSecLab/1/">CodeSecLab</a></td>
</tr>
</table>
</body></html>`

func TestParseListPage_CweDetailPage(t *testing.T) {
	p := NewParser()
	list, err := p.ParseListPage(cweListHTMLFixture)
	if err != nil {
		t.Fatalf("期望无错误，实际: %v", err)
	}
	if len(list.Items) != 2 {
		t.Fatalf("期望解析 2 条漏洞，实际 %d", len(list.Items))
	}
	first := list.Items[0]
	if first.Title != "XenForo XSS CVE Scanner" {
		t.Errorf("期望标题 'XenForo XSS CVE Scanner'，实际 '%s'", first.Title)
	}
	if first.URL != "https://cxsecurity.com/issue/WLB-2026070004" {
		t.Errorf("URL 不匹配: %s", first.URL)
	}
	if first.RiskLevel != "Low" {
		t.Errorf("期望风险 Low，实际 %s", first.RiskLevel)
	}
	if !first.Date.IsZero() && first.Date.Format("2006-01-02") != "2026-07-03" {
		t.Errorf("日期不匹配: %s", first.Date.Format("2006-01-02"))
	}
}

func TestCrawlCweList_NormalizeId(t *testing.T) {
	mock := &MockCategoryClient{HTML: cweListHTMLFixture}
	c := &Crawler{client: mock, parser: NewParser()}
	// 传 "79" 应被规范化为 "CWE-79"
	_, err := c.CrawlCweList("79", "")
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if mock.LastPath != "/cwe/CWE-79" {
		t.Errorf("期望路径 /cwe/CWE-79，实际 %s", mock.LastPath)
	}
}

func TestCrawlCweList_FullId(t *testing.T) {
	mock := &MockCategoryClient{HTML: cweListHTMLFixture}
	c := &Crawler{client: mock, parser: NewParser()}
	list, err := c.CrawlCweList("CWE-79", "")
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if mock.LastPath != "/cwe/CWE-79" {
		t.Errorf("期望路径 /cwe/CWE-79，实际 %s", mock.LastPath)
	}
	if len(list.Items) != 2 {
		t.Errorf("期望 2 条，实际 %d", len(list.Items))
	}
}

// TestParseListPage_StandardListRegression 确认扩展后标准列表页（table-striped 结构）解析回归正常
func TestParseListPage_StandardListRegression(t *testing.T) {
	p := NewParser()
	// 使用 Task1 中的 bugListHTMLFixture（标准 table-striped 列表结构，同包可见）
	list, err := p.ParseListPage(bugListHTMLFixture)
	if err != nil {
		t.Fatalf("标准列表解析失败: %v", err)
	}
	if len(list.Items) != 1 {
		t.Errorf("期望 1 条，实际 %d", len(list.Items))
	}
	if list.Items[0].Title != "XenForo XSS CVE Scanner" {
		t.Errorf("标题不匹配: %s", list.Items[0].Title)
	}
}

// searchPageHTMLFixture 模拟 /search/wlb/... 真实搜索结果页结构：
// 无 col-md-7，4 列表格（risk/topic/date/author），且有 Angular 分页控制器 div[ng-controller='PagIt']
// 修复前列表页因 PagIt 误判为搜索页解析 0 条；此 fixture 确保搜索页正确走搜索分支
var searchPageHTMLFixture = `<html><body>
<table width="100%" border="0" cellpadding="0" cellspacing="0">
<tr>
<td></td>
<td><b><center>Topic</center></b></td>
<td><b><center>Date</center></b></td>
<td><b><center>Author</center></b></td>
</tr>
<tr>
<td><span class="label label-success">Low</span></td>
<td><h6><A href="/issue/WLB-2026060010" title="PHP Link Directory SQL Injection">PHP Link Directory SQL Injection</A></h6></td>
<td><span class="label">10.06.2026</span></td>
<td><a href="/author/tester/1/">tester</a></td>
</tr>
</table>
<div ng-controller="PagIt"></div>
</body></html>`

// TestParseListPage_SearchPageUsesSearchBranch 确保搜索页（无 col-md-7、有 PagIt）
// 走搜索分支并正确解析出含作者字段的条目，而非被误判为 CWE 页或列表页
func TestParseListPage_SearchPageUsesSearchBranch(t *testing.T) {
	p := NewParser()
	list, err := p.ParseListPage(searchPageHTMLFixture)
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if len(list.Items) == 0 {
		t.Fatal("期望搜索页解析出至少 1 条，实际 0 条")
	}
	if list.Items[0].Title != "PHP Link Directory SQL Injection" {
		t.Errorf("期望标题 PHP Link Directory SQL Injection，实际 %s", list.Items[0].Title)
	}
	if list.Items[0].Author != "tester" {
		t.Errorf("期望作者 tester（搜索分支应提取作者），实际 %q", list.Items[0].Author)
	}
}

// dorksPageHTMLFixture 模拟 /dorks/ 页面结构：
// table-striped + PagIt（走搜索分支），但标题用 b a 包裹（无 h6），需回退查找
var dorksPageHTMLFixture = `<html><body>
<table class="table-striped">
<tr><td></td><td><b>Topic</b></td><td><b>Date</b></td><td><b>Author</b></td></tr>
<tr>
<td><center><h5><span class="label label-warning">Med.</span></h5></center></td>
<td><b><a href="https://cxsecurity.com/issue/WLB-2026060010" title="KNX dork">KNX visualisering dork</a></b></td>
<td><span class="label">10.06.2026</span></td>
<td><a href="/author/tester/1/">tester</a></td>
</tr>
</table>
<div ng-controller="PagIt"></div>
</body></html>`

// TestParseListPage_DorksPageBTagFallback 确保 /dorks/ 页（标题在 b a 内无 h6）
// 通过回退查找正确解析标题，不返回 0 条
func TestParseListPage_DorksPageBTagFallback(t *testing.T) {
	p := NewParser()
	list, err := p.ParseListPage(dorksPageHTMLFixture)
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if len(list.Items) != 1 {
		t.Fatalf("期望 dorks 页解析 1 条，实际 %d", len(list.Items))
	}
	if list.Items[0].Title != "KNX visualisering dork" {
		t.Errorf("期望标题 KNX visualisering dork，实际 %s", list.Items[0].Title)
	}
}
