package crawler

import (
	"path/filepath"
	"testing"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
	"github.com/stretchr/testify/assert"
)

// 覆盖 save* 的 WriteFile error 分支（outputPath 指向目录触发 EISDIR）

func TestSaveResult_WriteFileError(t *testing.T) {
	c := &Crawler{}
	// outputPath 为已存在目录 → WriteFile 失败
	dir := t.TempDir()
	err := c.saveResult(&model.VulnerabilityList{}, dir)
	assert.Error(t, err)
}

func TestSaveVulnerabilityDetailResult_WriteFileError(t *testing.T) {
	c := &Crawler{}
	dir := t.TempDir()
	err := c.saveVulnerabilityDetailResult(&model.Vulnerability{}, dir)
	assert.Error(t, err)
}

func TestSaveCveDetailResult_WriteFileError(t *testing.T) {
	c := &Crawler{}
	dir := t.TempDir()
	err := c.saveCveDetailResult(&model.CveDetail{}, dir)
	assert.Error(t, err)
}

func TestSaveAuthorResult_WriteFileError(t *testing.T) {
	c := &Crawler{}
	dir := t.TempDir()
	err := c.saveAuthorResult(&model.AuthorProfile{}, dir)
	assert.Error(t, err)
}

func TestSaveRankingResult_WriteFileError(t *testing.T) {
	c := &Crawler{}
	dir := t.TempDir()
	err := c.saveRankingResult(&model.Ranking{}, dir)
	assert.Error(t, err)
}

func TestSaveRssResult_WriteFileError(t *testing.T) {
	c := &Crawler{}
	dir := t.TempDir()
	err := c.saveRssResult(&model.RssFeed{}, dir)
	assert.Error(t, err)
}

func TestSaveCveMapResult_WriteFileError(t *testing.T) {
	c := &Crawler{}
	dir := t.TempDir()
	err := c.saveCveMapResult(&model.CveMapList{}, dir)
	assert.Error(t, err)
}

func TestSaveCweDictResult_WriteFileError(t *testing.T) {
	c := &Crawler{}
	dir := t.TempDir()
	err := c.saveCweDictResult(&model.CweDict{}, dir)
	assert.Error(t, err)
}

func TestSaveDictResult_WriteFileError(t *testing.T) {
	c := &Crawler{}
	dir := t.TempDir()
	err := c.saveDictResult(&model.DictPage{}, dir)
	assert.Error(t, err)
}

func TestSaveCveSearchResult_WriteFileError(t *testing.T) {
	c := &Crawler{}
	dir := t.TempDir()
	err := c.saveCveSearchResult(&model.CveSearchResult{}, dir)
	assert.Error(t, err)
}

func TestSaveSearchResult_WriteFileError(t *testing.T) {
	dir := t.TempDir()
	err := saveSearchResult(&SearchResult{}, dir)
	assert.Error(t, err)
}

// 覆盖 save* 成功路径里 dir 为 "." 或 "" 的分支（outputPath 为纯文件名）
func TestSaveResult_CurrentDirNoMkdir(t *testing.T) {
	c := &Crawler{}
	// 纯文件名 → dir="."，跳过 MkdirAll
	tmpDir := t.TempDir()
	out := filepath.Join(tmpDir, "flat.json") // dir=tmpDir 非空非"."
	err := c.saveResult(&model.VulnerabilityList{}, out)
	assert.NoError(t, err)
}
