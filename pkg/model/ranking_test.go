package model

import (
	"encoding/json"
	"testing"
)

func TestRankingRoundTrip(t *testing.T) {
	r := Ranking{
		CurrentPage: 1,
		TotalPages:  3,
		Researchers: []Researcher{
			{Rank: 1, Name: "r1", Country: "tr", AuthorURL: "/author/r1/1/", Count: 100},
			{Rank: 2, Name: "r2", Country: "us", Count: 90},
		},
	}
	bytes, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("序列化 Ranking 失败: %v", err)
	}
	var decoded Ranking
	if err := json.Unmarshal(bytes, &decoded); err != nil {
		t.Fatalf("反序列化 Ranking 失败: %v", err)
	}
	if len(decoded.Researchers) != 2 {
		t.Errorf("Researchers 长度不匹配: got %d", len(decoded.Researchers))
	}
	if decoded.Researchers[0].Name != "r1" || decoded.Researchers[0].Count != 100 {
		t.Errorf("Researcher 字段不匹配: %+v", decoded.Researchers[0])
	}
	if decoded.CurrentPage != 1 || decoded.TotalPages != 3 {
		t.Errorf("分页字段不匹配: %+v", decoded)
	}
}

func TestRankingEmpty(t *testing.T) {
	r := Ranking{}
	bytes, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("空 Ranking 序列化失败: %v", err)
	}
	var decoded Ranking
	if err := json.Unmarshal(bytes, &decoded); err != nil {
		t.Fatalf("空 Ranking 反序列化失败: %v", err)
	}
	if len(decoded.Researchers) != 0 {
		t.Errorf("空 Ranking Researchers 应为 0: got %d", len(decoded.Researchers))
	}
}
