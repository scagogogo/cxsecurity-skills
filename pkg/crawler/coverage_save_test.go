package crawler

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
)

// 覆盖 saveResult（VulnerabilityList）的成功与目录创建路径
func TestSaveResult_SuccessAndMkdir(t *testing.T) {
	c := &Crawler{}
	tmp := t.TempDir()
	out := filepath.Join(tmp, "sub", "dir", "result.json")
	result := &model.VulnerabilityList{Items: []model.Vulnerability{{ID: "x"}}}
	if err := c.saveResult(result, out); err != nil {
		t.Fatalf("saveResult 失败: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("读取产物失败: %v", err)
	}
	var got model.VulnerabilityList
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("产物 JSON 非法: %v", err)
	}
	if len(got.Items) != 1 || got.Items[0].ID != "x" {
		t.Errorf("产物内容错误: %+v", got)
	}
}

// 覆盖 saveResult 的不可写路径 error 分支
func TestSaveResult_WriteError(t *testing.T) {
	c := &Crawler{}
	if err := c.saveResult(&model.VulnerabilityList{}, ""); err == nil {
		t.Error("空路径应失败")
	}
}

func TestSaveVulnerabilityDetailResult(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "d.json")
	v := &model.Vulnerability{ID: "v1"}
	if err := c.saveVulnerabilityDetailResult(v, out); err != nil {
		t.Fatalf("失败: %v", err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Errorf("产物未生成: %v", err)
	}
	if err := c.saveVulnerabilityDetailResult(v, ""); err == nil {
		t.Error("空路径应失败")
	}
}

func TestSaveCveDetailResult(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "cve.json")
	d := &model.CveDetail{}
	if err := c.saveCveDetailResult(d, out); err != nil {
		t.Fatalf("失败: %v", err)
	}
	if err := c.saveCveDetailResult(d, ""); err == nil {
		t.Error("空路径应失败")
	}
}

func TestSaveAuthorResult(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "author.json")
	a := &model.AuthorProfile{ID: "a1", Name: "n"}
	if err := c.saveAuthorResult(a, out); err != nil {
		t.Fatalf("失败: %v", err)
	}
	if err := c.saveAuthorResult(a, ""); err == nil {
		t.Error("空路径应失败")
	}
}

func TestSaveRankingResult(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "rank.json")
	r := &model.Ranking{}
	if err := c.saveRankingResult(r, out); err != nil {
		t.Fatalf("失败: %v", err)
	}
	if err := c.saveRankingResult(r, ""); err == nil {
		t.Error("空路径应失败")
	}
}

func TestSaveRssResult(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "rss.json")
	feed := &model.RssFeed{}
	if err := c.saveRssResult(feed, out); err != nil {
		t.Fatalf("失败: %v", err)
	}
	if err := c.saveRssResult(feed, ""); err == nil {
		t.Error("空路径应失败")
	}
}

func TestSaveCveMapResult(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "cvemap.json")
	m := &model.CveMapList{}
	if err := c.saveCveMapResult(m, out); err != nil {
		t.Fatalf("失败: %v", err)
	}
	if err := c.saveCveMapResult(m, ""); err == nil {
		t.Error("空路径应失败")
	}
}

func TestSaveCweDictResult(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "cwedict.json")
	d := &model.CweDict{}
	if err := c.saveCweDictResult(d, out); err != nil {
		t.Fatalf("失败: %v", err)
	}
	if err := c.saveCweDictResult(d, ""); err == nil {
		t.Error("空路径应失败")
	}
}

func TestSaveDictResult(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "dict.json")
	p := &model.DictPage{}
	if err := c.saveDictResult(p, out); err != nil {
		t.Fatalf("失败: %v", err)
	}
	if err := c.saveDictResult(p, ""); err == nil {
		t.Error("空路径应失败")
	}
}

func TestSaveCveSearchResult(t *testing.T) {
	c := &Crawler{}
	out := filepath.Join(t.TempDir(), "cvesearch.json")
	r := &model.CveSearchResult{}
	if err := c.saveCveSearchResult(r, out); err != nil {
		t.Fatalf("失败: %v", err)
	}
	if err := c.saveCveSearchResult(r, ""); err == nil {
		t.Error("空路径应失败")
	}
}

// saveSearchResult 是包级函数（非 Crawler 方法），在 search.go
func TestSaveSearchResult(t *testing.T) {
	out := filepath.Join(t.TempDir(), "search.json")
	r := &SearchResult{}
	if err := saveSearchResult(r, out); err != nil {
		t.Fatalf("失败: %v", err)
	}
	if err := saveSearchResult(r, ""); err == nil {
		t.Error("空路径应失败")
	}
}
