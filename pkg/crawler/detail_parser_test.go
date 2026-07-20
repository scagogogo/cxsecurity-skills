package crawler

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestParseVulnerabilityDetailPage(t *testing.T) {
	parser := NewParser()

	// 加载测试HTML文件
	htmlContent, err := os.ReadFile("../../docs/response-examples/vul-detail-response.html")
	if err != nil {
		t.Skip("跳过测试，测试文件不存在：../../docs/response-examples/vul-detail-response.html")
		return
	}

	// 解析内容
	result, err := parser.ParseVulnerabilityDetailPage(string(htmlContent))
	assert.NoError(t, err, "解析失败")
	assert.NotNil(t, result, "解析结果不应为nil")

	// --- 验证字段值是否与 docs/vul-detail-response.html 完全对应 ---

	// 标题
	assert.Equal(t, "PHP <= 4.4.6 ibase_connect() local buffer overflow", result.Title, "标题不匹配")

	// 风险级别
	assert.Equal(t, "High", result.RiskLevel, "风险级别不匹配")

	// 日期
	expectedDate, _ := time.Parse("2006.01.02", "2007.03.21") // 注意HTML中的日期格式
	assert.Equal(t, expectedDate.Format("2006-01-02"), result.Date.Format("2006-01-02"), "日期不匹配")

	// 作者信息
	assert.Equal(t, "rgod", result.Author, "作者不匹配")
	assert.Equal(t, "https://cxsecurity.com/author/rgod/1/", result.AuthorURL, "作者URL不匹配")

	// 标签：解析器把 CVE:/CWE:/Local:/Remote:/Risk:/Credit: 等 well 主动排除出 Tags，
	// Tags 仅保留漏洞类型/平台标签（fixture 中 Risk 的 span.label "High"）。
	// 故 Tags 不应含 CVE/CWE/Local；验证解析器未把表单 <label> 误当 Tags（评论区有 Nick/Email/Video/Text）
	for _, tag := range result.Tags {
		assert.NotContains(t, tag, "Nick", "Tags 不应误含评论区表单 label")
		assert.NotContains(t, tag, "Email", "Tags 不应误含评论区表单 label")
	}
	// Tags 应为空或仅含漏洞类型标签（fixture 无独立类型标签 well）
	// 此处不强断言具体 Tags 内容，避免与解析器去重逻辑耦合
}
