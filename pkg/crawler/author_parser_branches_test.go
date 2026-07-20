package crawler

import (
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/assert"
)

// 构造覆盖 AuthorParser.Parse 全部分支的 HTML
// 覆盖：国家代码映射命中/未命中、Reported research 数字、
// Twitter/Website/Zone-H/Description 四个联系信息分支、
// 漏洞表（日期三种格式、URL 绝对/相对、WLB ID 提取含/不含斜杠、
// Remote/Local 标记、Tags font）、分页脚本
const authorFullHTML = `<html><body>
<h1>TestAuthor</h1>
<img src="/img/flags/us.png" alt="flag">
<h4>Reported research: 42</h4>
<div class="jumbotron">
  <h4><small class="text-muted">- Twitter Link @tw</small></h4>
  <h4><small class="text-muted">- Website Link https://example.com</small></h4>
  <h4><small class="text-muted">- Zone-H Link https://zone-h.org</small></h4>
  <h4><small class="text-muted">- Description of profile hello</small></h4>
</div>
<table class="table-striped">
  <tr><th>Risk</th><th>Title</th><th>Date</th></tr>
  <tr>
    <td><span class="label">High</span></td>
    <td><h6><a href="/issue/WLB-2024-0001">Vuln One <font color='#FF8C00'>(XSS)</font></a><div class="col-md-3"><h6><u>Remote</u></h6></div></h6></td>
    <td><h6>2024-01-02</h6></td>
  </tr>
  <tr>
    <td><span class="label">Medium</span></td>
    <td><h6><a href="https://cxsecurity.com/issue/WLB-2024-0002/">Vuln Two</a></h6></td>
    <td><h6>03.02.2024</h6></td>
  </tr>
  <tr>
    <td><span class="label">Low</span></td>
    <td><h6><a href="/issue/WLB-2024-0003">Vuln Three</a><div class="col-md-3"><h6><u>Local</u></h6></div></h6></td>
    <td><h6>2024.03.04</h6></td>
  </tr>
  <tr><td>x</td></tr>
</table>
<script>$scope.currentPage = 2; $scope.totalItems = 100; $scope.perPage = 30;</script>
</body></html>`

func TestAuthorParser_Parse_AllBranches(t *testing.T) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(authorFullHTML))
	assert.NoError(t, err)
	p := NewAuthorParser()
	r, err := p.Parse(doc)
	assert.NoError(t, err)
	assert.Equal(t, "TestAuthor", r.Name)
	assert.Equal(t, "US", r.CountryCode) // us.png → US，countryCodeMap 命中
	assert.NotEmpty(t, r.Country)
	assert.Equal(t, 42, r.ReportedCount)
	assert.Contains(t, r.Twitter, "tw")
	assert.Contains(t, r.Website, "example.com")
	assert.Contains(t, r.ZoneH, "zone-h")
	assert.Contains(t, r.Description, "hello")
	assert.Len(t, r.Vulnerabilities, 3)
	// 第一条：相对 URL 补全 + Remote + WLB ID（无斜杠）
	assert.Equal(t, "https://cxsecurity.com/issue/WLB-2024-0001", r.Vulnerabilities[0].URL)
	assert.True(t, r.Vulnerabilities[0].IsRemote)
	assert.Equal(t, "WLB-2024-0001", r.Vulnerabilities[0].ID)
	assert.Contains(t, r.Vulnerabilities[0].Tags, "XSS")
	// 第二条：绝对 URL（不改）+ WLB ID 含斜杠截断
	assert.True(t, strings.HasPrefix(r.Vulnerabilities[1].URL, "https://"))
	assert.Equal(t, "WLB-2024-0002", r.Vulnerabilities[1].ID)
	// 第三条：Local 标记 + 日期格式 2006.01.02
	assert.True(t, r.Vulnerabilities[2].IsLocal)
	// 分页
	assert.Equal(t, 2, r.CurrentPage)
}

// 国家代码未命中 → Country="未知"
func TestAuthorParser_Parse_UnknownCountry(t *testing.T) {
	html := `<html><body><h1>X</h1><img src="/img/flags/zz.png"></body></html>`
	doc, _ := goquery.NewDocumentFromReader(strings.NewReader(html))
	p := NewAuthorParser()
	r, err := p.Parse(doc)
	assert.NoError(t, err)
	assert.Equal(t, "ZZ", r.CountryCode)
	assert.Equal(t, "未知", r.Country)
}

// 无国旗图片 → countryCode 空 → Country="未知"
func TestAuthorParser_Parse_NoFlag(t *testing.T) {
	html := `<html><body><h1>X</h1></body></html>`
	doc, _ := goquery.NewDocumentFromReader(strings.NewReader(html))
	p := NewAuthorParser()
	r, err := p.Parse(doc)
	assert.NoError(t, err)
	assert.Empty(t, r.CountryCode)
	assert.Equal(t, "未知", r.Country)
}

// Reported research 非数字 → ReportedCount=0
func TestAuthorParser_Parse_ResearchCountNonNumeric(t *testing.T) {
	html := `<html><body><h1>X</h1><h4>Reported research: abc</h4></body></html>`
	doc, _ := goquery.NewDocumentFromReader(strings.NewReader(html))
	p := NewAuthorParser()
	r, err := p.Parse(doc)
	assert.NoError(t, err)
	assert.Equal(t, 0, r.ReportedCount)
}

// URL 无 WLB- 前缀 → 不提取 ID
func TestAuthorParser_Parse_URLWithoutWLB(t *testing.T) {
	html := `<html><body><h1>X</h1>
	<table class="table-striped"><tr><th></th><th></th><th></th></tr>
	<tr><td><span class="label">High</span></td>
	<td><h6><a href="/other/path">Title</a></h6></td>
	<td><h6>2024-01-01</h6></td></tr>
	</table></body></html>`
	doc, _ := goquery.NewDocumentFromReader(strings.NewReader(html))
	p := NewAuthorParser()
	r, err := p.Parse(doc)
	assert.NoError(t, err)
	assert.Len(t, r.Vulnerabilities, 1)
	assert.Empty(t, r.Vulnerabilities[0].ID)
}
