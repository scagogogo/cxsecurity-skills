package crawler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
	"github.com/stretchr/testify/assert"
)

// CrawlCategory 的 page>1 拼页码后缀 + page<1 兜底为 1
func TestCrawlCategory_PageNormalization(t *testing.T) {
	seen := map[string]string{}
	mc := &mockClient{getPageFunc: func(p string) (string, error) {
		seen[p] = p
		return "<html></html>", nil
	}}
	c := &Crawler{client: mc, parser: NewParser()}

	// page<1 → 路径为分类本身（/bugs）
	if _, err := c.CrawlCategory(CategoryBugs, 0, ""); err != nil {
		t.Fatalf("page=0 失败: %v", err)
	}
	assert.Contains(t, seen, string(CategoryBugs))

	// page>1 → 拼接页码（/bugs2）
	if _, err := c.CrawlCategory(CategoryBugs, 2, ""); err != nil {
		t.Fatalf("page=2 失败: %v", err)
	}
	assert.Contains(t, seen, string(CategoryBugs)+"2")
}

// CrawlCweList 的 cweID 无 CWE- 前缀 → 自动补全
func TestCrawlCweList_IDNormalization(t *testing.T) {
	seen := map[string]string{}
	mc := &mockClient{getPageFunc: func(p string) (string, error) {
		seen[p] = p
		return "<html></html>", nil
	}}
	c := &Crawler{client: mc, parser: NewParser()}

	// 传 "79" → 补全为 /cwe/CWE-79
	if _, err := c.CrawlCweList("79", ""); err != nil {
		t.Fatalf("cweID=79 失败: %v", err)
	}
	assert.Contains(t, seen, "/cwe/CWE-79")

	// 传 "cwe-79"（小写）→ ToUpper 后识别前缀，不重复补
	if _, err := c.CrawlCweList("cwe-79", ""); err != nil {
		t.Fatalf("cweID=cwe-79 失败: %v", err)
	}
	assert.Contains(t, seen, "/cwe/cwe-79")
}

// Client 的 CheckRedirect 熔断分支（>=10 次重定向）
func TestClient_CheckRedirect_TooManyRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()
	cli := NewClient()
	cli.baseURL = srv.URL
	_, err := cli.GetPage("/loop")
	if err == nil {
		t.Error("超过 10 次重定向应返回错误")
	}
}

// Client WithJitter 选项生效（覆盖 jitterMin/Max 设置分支）
func TestClient_WithJitter(t *testing.T) {
	cli := NewClient(WithJitter(0, 0))
	if cli.jitterMin != 0 || cli.jitterMax != 0 {
		t.Errorf("WithJitter 未生效: %v-%v", cli.jitterMin, cli.jitterMax)
	}
	// 兜底：模型默认值不破坏
	_ = model.VulnerabilityList{}
}
