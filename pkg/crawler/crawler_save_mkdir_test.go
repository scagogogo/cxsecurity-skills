package crawler

import (
	"testing"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
	"github.com/stretchr/testify/assert"
)

// 覆盖各 save* 方法的 MkdirAll error 分支
// （outputPath 在不可创建的根目录下 → MkdirAll 失败）

func TestSaveRankingResult_MkdirError(t *testing.T) {
	assert.Error(t, (&Crawler{}).saveRankingResult(&model.Ranking{}, "/nonexistent_root_xyz/sub/r.json"))
}

func TestSaveRssResult_MkdirError(t *testing.T) {
	assert.Error(t, (&Crawler{}).saveRssResult(&model.RssFeed{}, "/nonexistent_root_xyz/sub/r.json"))
}

func TestSaveCveMapResult_MkdirError(t *testing.T) {
	assert.Error(t, (&Crawler{}).saveCveMapResult(&model.CveMapList{}, "/nonexistent_root_xyz/sub/r.json"))
}

func TestSaveCweDictResult_MkdirError(t *testing.T) {
	assert.Error(t, (&Crawler{}).saveCweDictResult(&model.CweDict{}, "/nonexistent_root_xyz/sub/r.json"))
}

func TestSaveVulnerabilityDetailResult_MkdirError(t *testing.T) {
	assert.Error(t, (&Crawler{}).saveVulnerabilityDetailResult(&model.Vulnerability{}, "/nonexistent_root_xyz/sub/r.json"))
}

func TestSaveCveDetailResult_MkdirError(t *testing.T) {
	assert.Error(t, (&Crawler{}).saveCveDetailResult(&model.CveDetail{}, "/nonexistent_root_xyz/sub/r.json"))
}

func TestSaveAuthorResult_MkdirError(t *testing.T) {
	assert.Error(t, (&Crawler{}).saveAuthorResult(&model.AuthorProfile{}, "/nonexistent_root_xyz/sub/r.json"))
}

func TestSaveResult_MkdirError(t *testing.T) {
	assert.Error(t, (&Crawler{}).saveResult(&model.VulnerabilityList{}, "/nonexistent_root_xyz/sub/r.json"))
}

func TestSaveCveSearchResult_MkdirError(t *testing.T) {
	assert.Error(t, (&Crawler{}).saveCveSearchResult(&model.CveSearchResult{}, "/nonexistent_root_xyz/sub/r.json"))
}

func TestSaveSearchResult_MkdirError(t *testing.T) {
	assert.Error(t, saveSearchResult(&SearchResult{}, "/nonexistent_root_xyz/sub/r.json"))
}
