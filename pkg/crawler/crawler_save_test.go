package crawler

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
	"github.com/stretchr/testify/assert"
)

func TestSaveRankingResult_Success(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "sub", "ranking.json")
	err := c.saveRankingResult(&model.Ranking{Researchers: []model.Researcher{{Name: "r1"}}}, out)
	assert.NoError(t, err)
	data, err := os.ReadFile(out)
	assert.NoError(t, err)
	assert.Contains(t, string(data), "r1")
}

func TestSaveRankingResult_MkdirFail(t *testing.T) {
	c := &Crawler{}
	err := c.saveRankingResult(&model.Ranking{}, "/nonexistent_root/x/ranking.json")
	assert.Error(t, err)
}

func TestSaveRssResult_Success(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "rss.json")
	err := c.saveRssResult(&model.RssFeed{Title: "feed"}, out)
	assert.NoError(t, err)
	data, err := os.ReadFile(out)
	assert.NoError(t, err)
	assert.Contains(t, string(data), "feed")
}

func TestSaveRssResult_MkdirFail(t *testing.T) {
	c := &Crawler{}
	err := c.saveRssResult(&model.RssFeed{}, "/nonexistent_root/x/rss.json")
	assert.Error(t, err)
}

func TestSaveCveMapResult_Success(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "sub", "cvemap.json")
	err := c.saveCveMapResult(&model.CveMapList{Items: []model.CveMapEntry{{CveID: "CVE-2024-0001"}}}, out)
	assert.NoError(t, err)
	data, err := os.ReadFile(out)
	assert.NoError(t, err)
	assert.Contains(t, string(data), "CVE-2024-0001")
}

func TestSaveCveMapResult_MkdirFail(t *testing.T) {
	c := &Crawler{}
	err := c.saveCveMapResult(&model.CveMapList{}, "/nonexistent_root/x/cvemap.json")
	assert.Error(t, err)
}

func TestSaveCweDictResult_Success(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "cwedict.json")
	err := c.saveCweDictResult(&model.CweDict{Entries: []model.CweDictEntry{{CweID: "CWE-79"}}}, out)
	assert.NoError(t, err)
	data, err := os.ReadFile(out)
	assert.NoError(t, err)
	assert.Contains(t, string(data), "CWE-79")
}

// 覆盖其余 save* 方法的成功 + MkdirFail 分支，将 save* 提至 100%

func TestSaveResult_Success(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "sub", "list.json")
	err := c.saveResult(&model.VulnerabilityList{Items: []model.Vulnerability{{Title: "v1"}}}, out)
	assert.NoError(t, err)
	data, err := os.ReadFile(out)
	assert.NoError(t, err)
	assert.Contains(t, string(data), "v1")
}

func TestSaveResult_MkdirFail(t *testing.T) {
	c := &Crawler{}
	err := c.saveResult(&model.VulnerabilityList{}, "/nonexistent_root/x/list.json")
	assert.Error(t, err)
}

func TestSaveVulnerabilityDetailResult_Success(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "vuln.json")
	err := c.saveVulnerabilityDetailResult(&model.Vulnerability{Title: "vd"}, out)
	assert.NoError(t, err)
	data, err := os.ReadFile(out)
	assert.NoError(t, err)
	assert.Contains(t, string(data), "vd")
}

func TestSaveVulnerabilityDetailResult_MkdirFail(t *testing.T) {
	c := &Crawler{}
	err := c.saveVulnerabilityDetailResult(&model.Vulnerability{}, "/nonexistent_root/x/vuln.json")
	assert.Error(t, err)
}

func TestSaveCveDetailResult_Success(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "sub", "cve.json")
	err := c.saveCveDetailResult(&model.CveDetail{CveID: "CVE-2024-1"}, out)
	assert.NoError(t, err)
	data, err := os.ReadFile(out)
	assert.NoError(t, err)
	assert.Contains(t, string(data), "CVE-2024-1")
}

func TestSaveCveDetailResult_MkdirFail(t *testing.T) {
	c := &Crawler{}
	err := c.saveCveDetailResult(&model.CveDetail{}, "/nonexistent_root/x/cve.json")
	assert.Error(t, err)
}

func TestSaveAuthorResult_Success(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "author.json")
	err := c.saveAuthorResult(&model.AuthorProfile{Name: "a1"}, out)
	assert.NoError(t, err)
	data, err := os.ReadFile(out)
	assert.NoError(t, err)
	assert.Contains(t, string(data), "a1")
}

func TestSaveAuthorResult_MkdirFail(t *testing.T) {
	c := &Crawler{}
	err := c.saveAuthorResult(&model.AuthorProfile{}, "/nonexistent_root/x/author.json")
	assert.Error(t, err)
}

func TestSaveSearchResult_Success(t *testing.T) {
	out := filepath.Join(t.TempDir(), "sub", "search.json")
	err := saveSearchResult(&SearchResult{Keyword: "kw"}, out)
	assert.NoError(t, err)
	data, err := os.ReadFile(out)
	assert.NoError(t, err)
	assert.Contains(t, string(data), "kw")
}

func TestSaveSearchResult_MkdirFail(t *testing.T) {
	err := saveSearchResult(&SearchResult{}, "/nonexistent_root/x/search.json")
	assert.Error(t, err)
}

func TestSaveDictResult_Success(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "dict.json")
	err := c.saveDictResult(&model.DictPage{Letter: "A"}, out)
	assert.NoError(t, err)
	data, err := os.ReadFile(out)
	assert.NoError(t, err)
	assert.Contains(t, string(data), "A")
}

func TestSaveCweDictResult_MkdirFail(t *testing.T) {
	c := &Crawler{}
	err := c.saveCweDictResult(&model.CweDict{}, "/nonexistent_root/x/cwedict.json")
	assert.Error(t, err)
}
