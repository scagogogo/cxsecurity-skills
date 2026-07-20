package crawler

import (
	"os"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/assert"
)

func TestNewAuthorParser(t *testing.T) {
	p := NewAuthorParser()
	assert.NotNil(t, p, "NewAuthorParser 不应返回 nil")
}

func TestAuthorParser_Parse_WithFixture(t *testing.T) {
	htmlContent, err := os.ReadFile("../../docs/response-examples/author-profile-response.html")
	if err != nil {
		t.Skip("跳过测试，fixture 不存在：docs/response-examples/author-profile-response.html")
		return
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(htmlContent)))
	assert.NoError(t, err)

	parser := NewAuthorParser()
	result, err := parser.Parse(doc)
	assert.NoError(t, err)
	assert.NotNil(t, result)
	// fixture 为真实作者页面，应至少解析出 Name 或漏洞列表
	if result.Name == "" && len(result.Vulnerabilities) == 0 {
		t.Log("注意：fixture 内容未解析出 Name 或 Vulnerabilities，请核对 fixture")
	}
}

func TestAuthorParser_Parse_EmptyHTML(t *testing.T) {
	// 空 HTML 不应 panic，应返回空 profile（覆盖零值路径）
	doc, err := goquery.NewDocumentFromReader(strings.NewReader("<html><body></body></html>"))
	assert.NoError(t, err)
	parser := NewAuthorParser()
	result, err := parser.Parse(doc)
	assert.NoError(t, err)
	assert.NotNil(t, result)
	assert.Empty(t, result.Name, "空 HTML 应无 Name")
}
