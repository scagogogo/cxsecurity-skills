package model

import (
	"encoding/json"
	"testing"
)

func TestAuthorProfileMarshalJSON(t *testing.T) {
	a := AuthorProfile{
		ID:            "KingSkrupellos",
		Name:          "KingSkrupellos",
		Country:       "Turkey",
		CountryCode:   "TR",
		ReportedCount: 100,
		Twitter:       "https://twitter.com/x",
		Website:       "https://example.com",
		ZoneH:         "https://zone-h.org",
		Description:   "desc",
		Vulnerabilities: []Vulnerability{
			{Title: "v1", RiskLevel: "High"},
		},
		CurrentPage: 1,
		TotalPages:  5,
	}
	bytes, err := json.Marshal(a)
	if err != nil {
		t.Fatalf("MarshalJSON 失败: %v", err)
	}
	var decoded AuthorProfile
	if err := json.Unmarshal(bytes, &decoded); err != nil {
		t.Fatalf("反序列化失败: %v", err)
	}
	if decoded.ID != "KingSkrupellos" {
		t.Errorf("ID 不匹配: got %s", decoded.ID)
	}
	if decoded.ReportedCount != 100 {
		t.Errorf("ReportedCount 不匹配: got %d", decoded.ReportedCount)
	}
	if len(decoded.Vulnerabilities) != 1 {
		t.Errorf("Vulnerabilities 长度不匹配: got %d", len(decoded.Vulnerabilities))
	}
}

func TestAuthorProfileMarshalJSON_Empty(t *testing.T) {
	a := AuthorProfile{}
	bytes, err := json.Marshal(a)
	if err != nil {
		t.Fatalf("空对象 MarshalJSON 失败: %v", err)
	}
	if string(bytes) == "" {
		t.Error("空对象序列化结果不应为空字符串")
	}
}

func TestAuthorRoundTrip(t *testing.T) {
	author := Author{
		Name:                  "tester",
		Country:               "US",
		ReportedResearchCount: 3,
		Vulnerabilities: []AuthorVulnerability{
			{Date: "2024-01-01", Title: "t1", URL: "/issue/1", RiskLevel: "High", Tags: []string{"xss"}},
		},
	}
	bytes, err := json.Marshal(author)
	if err != nil {
		t.Fatalf("序列化 Author 失败: %v", err)
	}
	var decoded Author
	if err := json.Unmarshal(bytes, &decoded); err != nil {
		t.Fatalf("反序列化 Author 失败: %v", err)
	}
	if decoded.Name != "tester" || decoded.ReportedResearchCount != 3 {
		t.Errorf("Author 字段不匹配: %+v", decoded)
	}
	if len(decoded.Vulnerabilities) != 1 || decoded.Vulnerabilities[0].Title != "t1" {
		t.Errorf("AuthorVulnerability 不匹配: %+v", decoded.Vulnerabilities)
	}
}
