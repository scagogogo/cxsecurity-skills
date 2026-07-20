package crawler

import (
	"testing"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
	"github.com/stretchr/testify/assert"
)

// assertError 返回一个 error
func assertError(msg string) error { return &simpleError{msg: msg} }

type simpleError struct{ msg string }

func (e *simpleError) Error() string { return e.msg }

// errParser 始终返回 parse error，覆盖各 CrawlXxx 的 parse error 分支
type errParser struct{}

func (e *errParser) ParseListPage(string) (*model.VulnerabilityList, error) {
	return nil, assertError("parse error")
}
func (e *errParser) ParseVulnerabilityDetailPage(string) (*model.Vulnerability, error) {
	return nil, assertError("parse error")
}
func (e *errParser) ParseCveDetailPage(string) (*model.CveDetail, error) {
	return nil, assertError("parse error")
}
func (e *errParser) ParseRankingPage(string) (*model.Ranking, error) {
	return nil, assertError("parse error")
}
func (e *errParser) ParseRssFeed(string) (*model.RssFeed, error) {
	return nil, assertError("parse error")
}
func (e *errParser) ParseCveMapPage(string) (*model.CveMapList, error) {
	return nil, assertError("parse error")
}
func (e *errParser) ParseCweDictPage(string) (*model.CweDict, error) {
	return nil, assertError("parse error")
}
func (e *errParser) ParseDictPage(string, string, string) (*model.DictPage, error) {
	return nil, assertError("parse error")
}
func (e *errParser) ParseCveSearchPage(string) (*model.CveSearchResult, error) {
	return nil, assertError("parse error")
}

// okClient 始终返回非空 HTML，不报错
type okClient struct{}

func (o *okClient) GetPage(string) (string, error) { return "<html></html>", nil }
func (o *okClient) GetBaseURL() string             { return "https://cxsecurity.com" }

func TestCrawlPage_ParseError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &errParser{}}
	_, err := c.CrawlPage("/x", "")
	assert.Error(t, err)
}

func TestCrawlCategory_ParseError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &errParser{}}
	_, err := c.CrawlCategory(CategoryBugs, 1, "")
	assert.Error(t, err)
}

func TestCrawlCweList_ParseError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &errParser{}}
	_, err := c.CrawlCweList("79", "")
	assert.Error(t, err)
}

func TestCrawlRanking_ParseError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &errParser{}}
	_, err := c.CrawlRanking(1, "")
	assert.Error(t, err)
}

func TestCrawlRss_ParseError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &errParser{}}
	_, err := c.CrawlRss(RssAll, "")
	assert.Error(t, err)
}

func TestCrawlCveMap_ParseError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &errParser{}}
	_, err := c.CrawlCveMap(1, "")
	assert.Error(t, err)
}

func TestCrawlCweDict_ParseError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &errParser{}}
	_, err := c.CrawlCweDict("")
	assert.Error(t, err)
}

func TestCrawlDict_ParseError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &errParser{}}
	_, err := c.CrawlCveProducts("A", "")
	assert.Error(t, err)
	_, err = c.CrawlCveVendors("A", "")
	assert.Error(t, err)
}

func TestCrawlVulnerabilityDetail_ParseError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &errParser{}}
	_, err := c.CrawlVulnerabilityDetail("/issue/WLB-2024-0001", "")
	assert.Error(t, err)
}

func TestCrawlCveDetail_ParseError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &errParser{}}
	_, err := c.CrawlCveDetail("CVE-2024-1", "")
	assert.Error(t, err)
}

func TestCrawlAuthor_ParseError(t *testing.T) {
	// CrawlAuthor 用 goquery.NewDocumentFromReader 解析 HTML 后调 AuthorParser.Parse
	// 给空 HTML 让 goquery 成功，AuthorParser.Parse 对空 HTML 返回 nil error
	// 此测试覆盖 getPage error 分支（用 errClient）
	c := &Crawler{client: &errClient{}, parser: &errParser{}}
	_, err := c.CrawlAuthor("x", "")
	assert.Error(t, err)
}

func TestSearchVulnerabilities_ParseError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &errParser{}}
	_, err := c.SearchVulnerabilities("x", 1, "")
	assert.Error(t, err)
}

func TestSearchByCve_ParseError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &errParser{}}
	_, err := c.SearchByCve("x", 0, 10, "DESC", "")
	assert.Error(t, err)
}

// errClient 始终返回 getPage error
type errClient struct{}

func (e *errClient) GetPage(string) (string, error) { return "", assertError("network error") }
func (e *errClient) GetBaseURL() string             { return "https://cxsecurity.com" }

// 覆盖带 outputPath 的 save error 分支（用不可写路径触发 saveResult 失败）
func TestCrawlPage_SaveError(t *testing.T) {
	// 用 mockParser 返回有效结果，但 outputPath 不可写
	mp := &mockParser{
		parseListPageFunc: func(string) (*model.VulnerabilityList, error) {
			return &model.VulnerabilityList{Items: []model.Vulnerability{{Title: "x"}}}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	_, err := c.CrawlPage("/x", "/nonexistent_root/a/b/list.json")
	assert.Error(t, err)
}

func TestCrawlCategory_SaveError(t *testing.T) {
	mp := &mockParser{
		parseListPageFunc: func(string) (*model.VulnerabilityList, error) {
			return &model.VulnerabilityList{Items: []model.Vulnerability{{Title: "x"}}}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	_, err := c.CrawlCategory(CategoryBugs, 1, "/nonexistent_root/a/b/list.json")
	assert.Error(t, err)
}
