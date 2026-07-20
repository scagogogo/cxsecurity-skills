package crawler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
	"github.com/stretchr/testify/assert"
)

// doRequest 的 5xx 状态码分支
func TestClient_DoRequest_ServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	cli := NewClient()
	cli.baseURL = srv.URL
	_, err := cli.GetPage("/x")
	assert.Error(t, err)
}

// doRequest 的 cookieJar 已有 cookie → Del("Cookie") 分支
func TestClient_DoRequest_JarHasCookie(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 首请求种 cookie
		if r.Header.Get("Cookie") == "" {
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "v"})
			w.WriteHeader(200)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	cli := NewClient()
	cli.baseURL = srv.URL
	// 第一次请求让 Jar 写入 cookie
	_, _ = cli.GetPage("/seed")
	// 第二次请求触发 Jar 有 cookie → Del Cookie 分支
	_, err := cli.GetPage("/again")
	assert.NoError(t, err)
}

// SearchByCve 的 save error 分支（outputPath 在不可创建目录下）——补强 83.3% 缺口
func TestSearchByCve_OrderBranches(t *testing.T) {
	// 覆盖 order=ASC 与 order=DESC 两个分支（均返回成功）
	for _, order := range []string{"ASC", "DESC"} {
		mc := &mockClient{getPageFunc: func(p string) (string, error) {
			return "<html><body><a href=\"/cveshow/CVE-2024-1\">CVE-2024-1</a></body></html>", nil
		}}
		c := &Crawler{client: mc, parser: NewParser()}
		_, err := c.SearchByCve("x", 0, 10, order, "")
		assert.NoError(t, err, "order=%s 失败", order)
	}
}

// SearchVulnerabilitiesAdvanced 的 save error 分支
func TestSearchVulnerabilitiesAdvanced_SaveError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &mockParser{
		parseListPageFunc: func(string) (*model.VulnerabilityList, error) {
			return &model.VulnerabilityList{Items: []model.Vulnerability{{Title: "x"}}}, nil
		},
	}}
	_, err := c.SearchVulnerabilitiesAdvanced("x", 1, 10, "DESC", "/nonexistent_root_xyz/sub/r.json")
	assert.Error(t, err)
}
