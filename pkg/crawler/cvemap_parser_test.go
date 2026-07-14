package crawler

import "testing"

// cvemapHTMLFixture 模拟 /cvemap/1/ 页面结构
var cvemapHTMLFixture = `<html><body>
<table><tr><td>
<A href="https://cxsecurity.com/cveshow/CVE-2024-50066/" title="CVE-2024-50066">CVE-2024-50066</A>
<A href="https://cxsecurity.com/cveshow/CVE-2024-10045/" title="CVE-2024-10045">CVE-2024-10045</A>
<A href="https://cxsecurity.com/cveshow/CVE-2022-23861/" title="CVE-2022-23861">CVE-2022-23861</A>
</td></tr></table>
<script>
app.controller('PagIt', function($scope) {
  $scope.totalItems = 3000;
  $scope.currentPage = 1;
  $scope.perPage = 25;
});
</script>
</body></html>`

func TestParseCveMapPage(t *testing.T) {
	p := NewParser()
	list, err := p.ParseCveMapPage(cvemapHTMLFixture)
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if len(list.Items) != 3 {
		t.Fatalf("期望 3 个 CVE，实际 %d", len(list.Items))
	}
	if list.Items[0].CveID != "CVE-2024-50066" {
		t.Errorf("期望 CVE-2024-50066，实际 %s", list.Items[0].CveID)
	}
	if list.Items[0].URL != "https://cxsecurity.com/cveshow/CVE-2024-50066/" {
		t.Errorf("URL 不匹配: %s", list.Items[0].URL)
	}
	if list.TotalItems != 3000 {
		t.Errorf("期望 totalItems 3000，实际 %d", list.TotalItems)
	}
	if list.PerPage != 25 {
		t.Errorf("期望 perPage 25，实际 %d", list.PerPage)
	}
	if list.TotalPages != 120 {
		t.Errorf("期望总页数 120，实际 %d", list.TotalPages)
	}
	if list.CurrentPage != 1 {
		t.Errorf("期望 currentPage 1，实际 %d", list.CurrentPage)
	}
}

func TestParseCveMapPage_Empty(t *testing.T) {
	p := NewParser()
	_, err := p.ParseCveMapPage("")
	if err == nil {
		t.Error("空内容期望返回错误")
	}
}

func TestParseCveMapPage_NoPaging(t *testing.T) {
	p := NewParser()
	// 无分页脚本，应返回默认 totalPages=1
	list, err := p.ParseCveMapPage(`<html><A href="https://cxsecurity.com/cveshow/CVE-2024-1/">CVE-2024-1</A></html>`)
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if len(list.Items) != 1 {
		t.Fatalf("期望 1 个 CVE，实际 %d", len(list.Items))
	}
	if list.TotalPages != 1 {
		t.Errorf("无分页脚本时期望 totalPages=1，实际 %d", list.TotalPages)
	}
}

// cweDictHTMLFixture 模拟 /allcwe/ 页面结构
var cweDictHTMLFixture = `<html><body>
<table>
<TR>
<TD width="140"><CENTER><h5><A href="https://cxsecurity.com/cwe/CWE-89" title="Improper Neutralization of Special Elements (SQL Injection)">CWE-89</A></h5></CENTER></TD>
<TD width="485"><h6><A href="https://cxsecurity.com/cwe/CWE-89" title="Improper Neutralization of Special Elements (SQL Injection)">Improper Neutralization of Special Elements (SQL Injection)</A></h6></TD>
</TR>
<TR>
<TD><A href="https://cxsecurity.com/cwe/CWE-79" title="Cross-site Scripting">CWE-79</A></TD>
<TD><A href="https://cxsecurity.com/cwe/CWE-79" title="Cross-site Scripting">Cross-site Scripting</A></TD>
</TR>
</table>
</body></html>`

func TestParseCweDictPage(t *testing.T) {
	p := NewParser()
	dict, err := p.ParseCweDictPage(cweDictHTMLFixture)
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if len(dict.Entries) != 2 {
		t.Fatalf("期望 2 个 CWE，实际 %d", len(dict.Entries))
	}
	first := dict.Entries[0]
	if first.CweID != "CWE-89" {
		t.Errorf("期望 CWE-89，实际 %s", first.CweID)
	}
	if first.Title != "Improper Neutralization of Special Elements (SQL Injection)" {
		t.Errorf("标题不匹配: %s", first.Title)
	}
}

func TestParseCweDictPage_Empty(t *testing.T) {
	p := NewParser()
	_, err := p.ParseCweDictPage("")
	if err == nil {
		t.Error("空内容期望返回错误")
	}
}

func TestCrawlCveMap_PageMapping(t *testing.T) {
	mock := &MockCategoryClient{HTML: cvemapHTMLFixture}
	c := &Crawler{client: mock, parser: NewParser()}
	_, err := c.CrawlCveMap(5, "")
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if mock.LastPath != "/cvemap/5/" {
		t.Errorf("期望路径 /cvemap/5/，实际 %s", mock.LastPath)
	}
}

func TestCrawlCweDict_PathMapping(t *testing.T) {
	mock := &MockCategoryClient{HTML: cweDictHTMLFixture}
	c := &Crawler{client: mock, parser: NewParser()}
	_, err := c.CrawlCweDict("")
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if mock.LastPath != "/allcwe/" {
		t.Errorf("期望路径 /allcwe/，实际 %s", mock.LastPath)
	}
}
