package model

import (
	"encoding/json"
	"testing"
)

func TestDictPageRoundTrip(t *testing.T) {
	p := DictPage{
		Entries: []DictEntry{
			{Name: "ProductA", URL: "/product/A", Type: "product"},
			{Name: "VendorB", URL: "/vendor/B", Type: "vendor"},
		},
		Letter: "A",
		Type:   "product",
	}
	bytes, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("序列化 DictPage 失败: %v", err)
	}
	var decoded DictPage
	if err := json.Unmarshal(bytes, &decoded); err != nil {
		t.Fatalf("反序列化 DictPage 失败: %v", err)
	}
	if len(decoded.Entries) != 2 {
		t.Errorf("Entries 长度不匹配: got %d", len(decoded.Entries))
	}
	if decoded.Entries[0].Type != "product" || decoded.Letter != "A" {
		t.Errorf("DictPage 字段不匹配: %+v", decoded)
	}
}

func TestDictPageEmpty(t *testing.T) {
	p := DictPage{}
	bytes, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("空 DictPage 序列化失败: %v", err)
	}
	var decoded DictPage
	if err := json.Unmarshal(bytes, &decoded); err != nil {
		t.Fatalf("空 DictPage 反序列化失败: %v", err)
	}
	if len(decoded.Entries) != 0 {
		t.Errorf("空 DictPage Entries 应为 0: got %d", len(decoded.Entries))
	}
}
