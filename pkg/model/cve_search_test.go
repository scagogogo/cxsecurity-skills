package model

import (
	"encoding/json"
	"testing"
)

func TestCveSearchResultRoundTrip(t *testing.T) {
	r := CveSearchResult{
		Items: []CveSearchItem{
			{CveID: "CVE-2024-0001", URL: "/cveshow/CVE-2024-0001", Title: "t1"},
		},
		Keyword:     "CVE-2024",
		CurrentPage: 0,
		PerPage:     10,
		SortOrder:   "DESC",
	}
	bytes, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("序列化 CveSearchResult 失败: %v", err)
	}
	var decoded CveSearchResult
	if err := json.Unmarshal(bytes, &decoded); err != nil {
		t.Fatalf("反序列化 CveSearchResult 失败: %v", err)
	}
	if len(decoded.Items) != 1 || decoded.Items[0].CveID != "CVE-2024-0001" {
		t.Errorf("CveSearchItem 不匹配: %+v", decoded.Items)
	}
	if decoded.Keyword != "CVE-2024" || decoded.PerPage != 10 || decoded.SortOrder != "DESC" {
		t.Errorf("元数据字段不匹配: %+v", decoded)
	}
}

func TestCveSearchResultEmpty(t *testing.T) {
	r := CveSearchResult{}
	bytes, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("空 CveSearchResult 序列化失败: %v", err)
	}
	if string(bytes) == "" {
		t.Error("空 CveSearchResult 序列化不应为空")
	}
}
