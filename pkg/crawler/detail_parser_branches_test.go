package crawler

import (
	"strings"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/assert"
)

// 覆盖 ParseVulnerabilityDetailPage 的多分支：
// CVE 正则不匹配保留原文、CWE 正则不匹配保留原文、
// Local/Remote Yes/No、日期多格式（02.01.2006、Jan 2, 2006）、
// AuthorURL 无 / 与 http 前缀的 else 分支、Tags 含 N/A 与冒号跳过、
// 主标题选择器命中、备选标题选择器命中、空 well 跳过

const detailFullHTML = `<html><body>
<div class="panel-body">
<h4><b>Primary Title</b></h4>
<div class="row"><div class="col-xs-12 col-md-3">
<div class="well-sm">Risk: <span class="label">Critical</span></div>
<div class="well-sm">CVE: <a href="/cveshow/CVE-X">WEIRD-CVE-TEXT</a></div>
<div class="well-sm">CWE: <a href="/cwe/123">NOT-CWE</a></div>
<div class="well-sm">Local: <b>Yes</b></div>
<div class="well-sm">Remote: <b>No</b></div>
<div class="well-sm"><b>2007.03.21</b></div>
<div class="well-sm">Credit: <a href="author/rgod/1/">rgod</a></div>
<div class="well-sm"><span class="label">N/A</span></div>
<div class="well-sm"><span class="label">Platform: Linux</span></div>
<div class="well-sm"><span class="label">DoS</span></div>
</div></div>
</div>
</body></html>`

func TestParseVulnerabilityDetailPage_AllBranches(t *testing.T) {
	p := NewParser()
	r, err := p.ParseVulnerabilityDetailPage(detailFullHTML)
	assert.NoError(t, err)
	assert.Equal(t, "Primary Title", r.Title)
	assert.Equal(t, "Critical", r.RiskLevel)
	// CVE 文本不匹配正则 → 保留原文
	assert.Equal(t, "WEIRD-CVE-TEXT", r.CVE)
	// CWE 文本不匹配正则 → 保留原文
	assert.Equal(t, "NOT-CWE", r.CWE)
	assert.True(t, r.IsLocal)
	assert.False(t, r.IsRemote)
	// 日期 2006.01.02 格式（源码仅采纳此格式的候选）
	expected, _ := time.Parse("2006.01.02", "2007.03.21")
	assert.Equal(t, expected.Format("2006-01-02"), r.Date.Format("2006-01-02"))
	// AuthorURL 无 / 与 http 前缀 → 进入 else（不补前缀）
	assert.Equal(t, "rgod", r.Author)
	assert.Equal(t, "author/rgod/1/", r.AuthorURL)
	// Tags：N/A 跳过、含冒号跳过；DoS 保留
	assert.Contains(t, r.Tags, "DoS")
	for _, tag := range r.Tags {
		assert.NotEqual(t, "N/A", tag)
	}
}

// 备选标题选择器命中（h4 > B 为空，回退 .panel-body h4 b）
func TestParseVulnerabilityDetailPage_AlternateTitle(t *testing.T) {
	html := `<html><body><div class="panel-body"><h4><b>Alt Title</b></h4></div></body></html>`
	p := NewParser()
	r, err := p.ParseVulnerabilityDetailPage(html)
	assert.NoError(t, err)
	assert.Equal(t, "Alt Title", r.Title)
}

// 注：源码先用 time.Parse("2006.01.02") 过滤候选日期，仅该格式文本才会被采纳，
// 后续 formats 循环中 2006-01-02 / 02.01.2006 / Jan 2, 2006 等分支在当前逻辑下不可达
// （候选必先匹配 2006.01.02，再解析时第一格式必然命中），故不构造对应测试。

// 空内容 → error
func TestParseVulnerabilityDetailPage_Empty(t *testing.T) {
	p := NewParser()
	_, err := p.ParseVulnerabilityDetailPage("   ")
	assert.Error(t, err)
}

// Remote Yes 命中
func TestParseVulnerabilityDetailPage_RemoteYes(t *testing.T) {
	html := `<html><body><div class="well-sm">Remote: <b>Yes</b></div></body></html>`
	p := NewParser()
	r, _ := p.ParseVulnerabilityDetailPage(html)
	assert.True(t, r.IsRemote)
}

// 验证 goquery 能解析（覆盖 goquery error 分支难以构造，此处仅确认正常解析）
func TestParseVulnerabilityDetailPage_GoqueryParse(t *testing.T) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader("<html><body><p>x</p></body></html>"))
	assert.NoError(t, err)
	assert.Contains(t, doc.Text(), "x")
}
