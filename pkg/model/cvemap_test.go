package model

import (
	"encoding/json"
	"testing"
)

func TestCveMapListRoundTrip(t *testing.T) {
	l := CveMapList{
		Items: []CveMapEntry{
			{CveID: "CVE-2024-0001", URL: "/cve/CVE-2024-0001"},
		},
		CurrentPage: 1,
		TotalPages:  3,
		TotalItems:  90,
		PerPage:     30,
	}
	bytes, err := json.Marshal(l)
	if err != nil {
		t.Fatalf("序列化 CveMapList 失败: %v", err)
	}
	var decoded CveMapList
	if err := json.Unmarshal(bytes, &decoded); err != nil {
		t.Fatalf("反序列化 CveMapList 失败: %v", err)
	}
	if len(decoded.Items) != 1 || decoded.Items[0].CveID != "CVE-2024-0001" {
		t.Errorf("CveMapEntry 不匹配: %+v", decoded.Items)
	}
	if decoded.CurrentPage != 1 || decoded.TotalPages != 3 || decoded.TotalItems != 90 || decoded.PerPage != 30 {
		t.Errorf("分页字段不匹配: %+v", decoded)
	}
}

func TestCweDictRoundTrip(t *testing.T) {
	d := CweDict{
		Entries: []CweDictEntry{
			{CweID: "CWE-79", Title: "XSS", URL: "/cwe/79"},
		},
	}
	bytes, err := json.Marshal(d)
	if err != nil {
		t.Fatalf("序列化 CweDict 失败: %v", err)
	}
	var decoded CweDict
	if err := json.Unmarshal(bytes, &decoded); err != nil {
		t.Fatalf("反序列化 CweDict 失败: %v", err)
	}
	if len(decoded.Entries) != 1 || decoded.Entries[0].CweID != "CWE-79" {
		t.Errorf("CweDictEntry 不匹配: %+v", decoded.Entries)
	}
}
