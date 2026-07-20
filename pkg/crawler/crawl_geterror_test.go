package crawler

import (
	"testing"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
	"github.com/stretchr/testify/assert"
)

// 覆盖各 Crawl 方法的 GetPage error 分支（errClient 返回网络错误）
// 与 page<1 等参数兜底分支、save error 分支。
// CrawlAuthor_GetPageError / SearchByCve_GetPageError 见 coverage_crawl_test.go。

func TestCrawlPage_GetPageError(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: &mockParser{}}
	_, err := c.CrawlPage("/x", "")
	assert.Error(t, err)
}

func TestCrawlCategory_GetPageError(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: &mockParser{}}
	_, err := c.CrawlCategory(CategoryBugs, 1, "")
	assert.Error(t, err)
}

func TestCrawlCweList_GetPageError(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: &mockParser{}}
	_, err := c.CrawlCweList("79", "")
	assert.Error(t, err)
}

func TestCrawlRanking_GetPageErrorAndPageGuard(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: &mockParser{}}
	// page<1 → 兜底为 1，然后 GetPage 失败
	_, err := c.CrawlRanking(0, "")
	assert.Error(t, err)
}

func TestCrawlRss_GetPageError(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: &mockParser{}}
	_, err := c.CrawlRss(RssAll, "")
	assert.Error(t, err)
}

func TestCrawlCveMap_GetPageErrorAndPageGuard(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: &mockParser{}}
	_, err := c.CrawlCveMap(0, "")
	assert.Error(t, err)
}

func TestCrawlCweDict_GetPageError(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: &mockParser{}}
	_, err := c.CrawlCweDict("")
	assert.Error(t, err)
}

func TestCrawlCveProducts_GetPageError(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: &mockParser{}}
	_, err := c.CrawlCveProducts("A", "")
	assert.Error(t, err)
}

func TestCrawlCveVendors_GetPageError(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: &mockParser{}}
	_, err := c.CrawlCveVendors("A", "")
	assert.Error(t, err)
}

func TestCrawlVulnerabilityDetail_GetPageError(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: &mockParser{}}
	_, err := c.CrawlVulnerabilityDetail("/issue/WLB-2024-0001", "")
	assert.Error(t, err)
}

func TestCrawlCveDetail_GetPageError(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: &mockParser{}}
	_, err := c.CrawlCveDetail("CVE-2024-1", "")
	assert.Error(t, err)
}

func TestSearchVulnerabilities_GetPageError(t *testing.T) {
	c := &Crawler{client: &errClient{}, parser: &mockParser{}}
	_, err := c.SearchVulnerabilities("x", 1, "")
	assert.Error(t, err)
}

// 各 Crawl 方法的 save error 分支（outputPath 在不可创建目录下 → MkdirAll 失败）
func TestCrawlRanking_SaveError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &mockParser{
		parseRankingPageFunc: func(string) (*model.Ranking, error) {
			return &model.Ranking{Researchers: []model.Researcher{{Name: "r"}}}, nil
		},
	}}
	_, err := c.CrawlRanking(1, "/nonexistent_root_xyz/sub/r.json")
	assert.Error(t, err)
}

func TestCrawlRss_SaveError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &mockParser{
		parseRssFeedFunc: func(string) (*model.RssFeed, error) {
			return &model.RssFeed{Title: "f"}, nil
		},
	}}
	_, err := c.CrawlRss(RssAll, "/nonexistent_root_xyz/sub/r.json")
	assert.Error(t, err)
}

func TestCrawlCveMap_SaveError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &mockParser{
		parseCveMapPageFunc: func(string) (*model.CveMapList, error) {
			return &model.CveMapList{Items: []model.CveMapEntry{{CveID: "CVE-1"}}}, nil
		},
	}}
	_, err := c.CrawlCveMap(1, "/nonexistent_root_xyz/sub/r.json")
	assert.Error(t, err)
}

func TestCrawlCweDict_SaveError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &mockParser{
		parseCweDictPageFunc: func(string) (*model.CweDict, error) {
			return &model.CweDict{Entries: []model.CweDictEntry{{CweID: "CWE-79"}}}, nil
		},
	}}
	_, err := c.CrawlCweDict("/nonexistent_root_xyz/sub/r.json")
	assert.Error(t, err)
}

func TestCrawlVulnerabilityDetail_SaveError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &mockParser{
		parseVulnerabilityDetailPageFunc: func(string) (*model.Vulnerability, error) {
			return &model.Vulnerability{Title: "v"}, nil
		},
	}}
	_, err := c.CrawlVulnerabilityDetail("/issue/WLB-2024-0001", "/nonexistent_root_xyz/sub/r.json")
	assert.Error(t, err)
}

func TestCrawlCveDetail_SaveError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &mockParser{
		parseCveDetailPageFunc: func(string) (*model.CveDetail, error) {
			return &model.CveDetail{CveID: "CVE-1"}, nil
		},
	}}
	_, err := c.CrawlCveDetail("CVE-2024-1", "/nonexistent_root_xyz/sub/r.json")
	assert.Error(t, err)
}

func TestCrawlAuthor_SaveError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &mockParser{}}
	_, err := c.CrawlAuthor("tester", "/nonexistent_root_xyz/sub/r.json")
	assert.Error(t, err)
}

func TestCrawlCweList_SaveError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &mockParser{
		parseListPageFunc: func(string) (*model.VulnerabilityList, error) {
			return &model.VulnerabilityList{Items: []model.Vulnerability{{Title: "x"}}}, nil
		},
	}}
	_, err := c.CrawlCweList("CWE-79", "/nonexistent_root_xyz/sub/r.json")
	assert.Error(t, err)
}

func TestCrawlCveProducts_SaveError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &mockParser{
		parseDictPageFunc: func(string, string, string) (*model.DictPage, error) {
			return &model.DictPage{Entries: []model.DictEntry{{Name: "x"}}}, nil
		},
	}}
	_, err := c.CrawlCveProducts("A", "/nonexistent_root_xyz/sub/r.json")
	assert.Error(t, err)
}

func TestSearchByCve_SaveError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &mockParser{
		parseCveSearchPageFunc: func(string) (*model.CveSearchResult, error) {
			return &model.CveSearchResult{Items: []model.CveSearchItem{{CveID: "CVE-1"}}}, nil
		},
	}}
	_, err := c.SearchByCve("x", 0, 10, "DESC", "/nonexistent_root_xyz/sub/r.json")
	assert.Error(t, err)
}

func TestSearchVulnerabilities_SaveError(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &mockParser{
		parseListPageFunc: func(string) (*model.VulnerabilityList, error) {
			return &model.VulnerabilityList{Items: []model.Vulnerability{{Title: "x"}}}, nil
		},
	}}
	_, err := c.SearchVulnerabilities("x", 1, "/nonexistent_root_xyz/sub/r.json")
	assert.Error(t, err)
}
