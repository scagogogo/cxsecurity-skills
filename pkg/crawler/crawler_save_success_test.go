package crawler

import (
	"path/filepath"
	"testing"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
)

// 覆盖各 CrawlXxx 的 outputPath 非空 → save 成功分支
// 用 okClient 返回 HTML + mockParser 返回有效结果 + TempDir outputPath

func TestCrawlPage_SaveSuccess(t *testing.T) {
	mp := &mockParser{
		parseListPageFunc: func(string) (*model.VulnerabilityList, error) {
			return &model.VulnerabilityList{Items: []model.Vulnerability{{Title: "x"}}}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	out := filepath.Join(t.TempDir(), "list.json")
	_, err := c.CrawlPage("/x", out)
	if err != nil {
		t.Fatalf("CrawlPage save 失败: %v", err)
	}
}

func TestCrawlCategory_SaveSuccess(t *testing.T) {
	mp := &mockParser{
		parseListPageFunc: func(string) (*model.VulnerabilityList, error) {
			return &model.VulnerabilityList{Items: []model.Vulnerability{{Title: "x"}}}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	out := filepath.Join(t.TempDir(), "cat.json")
	_, err := c.CrawlCategory(CategoryBugs, 1, out)
	if err != nil {
		t.Fatalf("CrawlCategory save 失败: %v", err)
	}
}

func TestCrawlCweList_SaveSuccess(t *testing.T) {
	mp := &mockParser{
		parseListPageFunc: func(string) (*model.VulnerabilityList, error) {
			return &model.VulnerabilityList{Items: []model.Vulnerability{{Title: "x"}}}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	out := filepath.Join(t.TempDir(), "cwe.json")
	_, err := c.CrawlCweList("CWE-79", out)
	if err != nil {
		t.Fatalf("CrawlCweList save 失败: %v", err)
	}
}

func TestCrawlRanking_SaveSuccess(t *testing.T) {
	mp := &mockParser{
		parseRankingPageFunc: func(string) (*model.Ranking, error) {
			return &model.Ranking{Researchers: []model.Researcher{{Name: "r"}}}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	out := filepath.Join(t.TempDir(), "ranking.json")
	_, err := c.CrawlRanking(1, out)
	if err != nil {
		t.Fatalf("CrawlRanking save 失败: %v", err)
	}
}

func TestCrawlRss_SaveSuccess(t *testing.T) {
	mp := &mockParser{
		parseRssFeedFunc: func(string) (*model.RssFeed, error) {
			return &model.RssFeed{Title: "f"}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	out := filepath.Join(t.TempDir(), "rss.json")
	_, err := c.CrawlRss(RssAll, out)
	if err != nil {
		t.Fatalf("CrawlRss save 失败: %v", err)
	}
}

func TestCrawlCveMap_SaveSuccess(t *testing.T) {
	mp := &mockParser{
		parseCveMapPageFunc: func(string) (*model.CveMapList, error) {
			return &model.CveMapList{Items: []model.CveMapEntry{{CveID: "CVE-1"}}}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	out := filepath.Join(t.TempDir(), "cvemap.json")
	_, err := c.CrawlCveMap(1, out)
	if err != nil {
		t.Fatalf("CrawlCveMap save 失败: %v", err)
	}
}

func TestCrawlCweDict_SaveSuccess(t *testing.T) {
	mp := &mockParser{
		parseCweDictPageFunc: func(string) (*model.CweDict, error) {
			return &model.CweDict{Entries: []model.CweDictEntry{{CweID: "CWE-79"}}}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	out := filepath.Join(t.TempDir(), "cwedict.json")
	_, err := c.CrawlCweDict(out)
	if err != nil {
		t.Fatalf("CrawlCweDict save 失败: %v", err)
	}
}

func TestCrawlDict_SaveSuccess(t *testing.T) {
	mp := &mockParser{
		parseDictPageFunc: func(string, string, string) (*model.DictPage, error) {
			return &model.DictPage{Entries: []model.DictEntry{{Name: "x"}}}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	out := filepath.Join(t.TempDir(), "dict.json")
	_, err := c.CrawlCveProducts("A", out)
	if err != nil {
		t.Fatalf("CrawlCveProducts save 失败: %v", err)
	}
	_, err = c.CrawlCveVendors("A", out)
	if err != nil {
		t.Fatalf("CrawlCveVendors save 失败: %v", err)
	}
}

func TestCrawlVulnerabilityDetail_SaveSuccess(t *testing.T) {
	mp := &mockParser{
		parseVulnerabilityDetailPageFunc: func(string) (*model.Vulnerability, error) {
			return &model.Vulnerability{Title: "v"}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	out := filepath.Join(t.TempDir(), "vuln.json")
	_, err := c.CrawlVulnerabilityDetail("/issue/WLB-2024-0001", out)
	if err != nil {
		t.Fatalf("CrawlVulnerabilityDetail save 失败: %v", err)
	}
}

func TestCrawlCveDetail_SaveSuccess(t *testing.T) {
	mp := &mockParser{
		parseCveDetailPageFunc: func(string) (*model.CveDetail, error) {
			return &model.CveDetail{CveID: "CVE-1"}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	out := filepath.Join(t.TempDir(), "cve.json")
	_, err := c.CrawlCveDetail("CVE-2024-1", out)
	if err != nil {
		t.Fatalf("CrawlCveDetail save 失败: %v", err)
	}
}

func TestCrawlAuthor_SaveSuccess(t *testing.T) {
	c := &Crawler{client: &okClient{}, parser: &mockParser{}}
	out := filepath.Join(t.TempDir(), "author.json")
	_, err := c.CrawlAuthor("tester", out)
	if err != nil {
		t.Fatalf("CrawlAuthor save 失败: %v", err)
	}
}

func TestSearchByCve_SaveSuccess(t *testing.T) {
	mp := &mockParser{
		parseCveSearchPageFunc: func(string) (*model.CveSearchResult, error) {
			return &model.CveSearchResult{Items: []model.CveSearchItem{{CveID: "CVE-1"}}}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	out := filepath.Join(t.TempDir(), "cvesearch.json")
	_, err := c.SearchByCve("x", 0, 10, "DESC", out)
	if err != nil {
		t.Fatalf("SearchByCve save 失败: %v", err)
	}
}

func TestSearchVulnerabilities_SaveSuccess(t *testing.T) {
	mp := &mockParser{
		parseListPageFunc: func(string) (*model.VulnerabilityList, error) {
			return &model.VulnerabilityList{Items: []model.Vulnerability{{Title: "x"}}}, nil
		},
	}
	c := &Crawler{client: &okClient{}, parser: mp}
	out := filepath.Join(t.TempDir(), "search.json")
	_, err := c.SearchVulnerabilities("x", 1, out)
	if err != nil {
		t.Fatalf("SearchVulnerabilities save 失败: %v", err)
	}
}
