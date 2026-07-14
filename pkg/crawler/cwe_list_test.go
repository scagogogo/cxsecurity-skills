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
