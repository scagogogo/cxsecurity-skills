package model

import (
	"encoding/json"
	"testing"
)

func TestAuthorProfile_MarshalJSON(t *testing.T) {
	a := AuthorProfile{
		ID:            "a1",
		Name:          "tester",
		Country:       "CN",
		CountryCode:   "CN",
		ReportedCount: 5,
		Vulnerabilities: []Vulnerability{{ID: "v1"}},
	}
	data, err := json.Marshal(a)
	if err != nil {
		t.Fatalf("MarshalJSON 失败: %v", err)
	}
	if len(data) == 0 {
		t.Error("序列化产物为空")
	}
	var got AuthorProfile
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("反序列化失败: %v", err)
	}
	if got.ID != "a1" || got.Name != "tester" {
		t.Errorf("round-trip 内容错误: %+v", got)
	}
}

func TestAuthorProfile_MarshalJSON_Empty(t *testing.T) {
	a := AuthorProfile{}
	if _, err := json.Marshal(a); err != nil {
		t.Fatalf("零值序列化失败: %v", err)
	}
}
