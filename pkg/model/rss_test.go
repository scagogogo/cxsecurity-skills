package model

import (
	"encoding/json"
	"testing"
	"time"
)

func TestRssFeedRoundTrip(t *testing.T) {
	pubDate := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	lastBuild := time.Date(2024, 1, 3, 0, 0, 0, 0, time.UTC)
	f := RssFeed{
		Title:       "feed",
		Link:        "https://cxsecurity.com",
		Description: "desc",
		LastBuild:   lastBuild,
		Items: []RssItem{
			{Title: "i1", Link: "/issue/1", GUID: "WLB-2026070004", PubDate: pubDate, Creator: "author", Description: "d1"},
		},
	}
	bytes, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("序列化 RssFeed 失败: %v", err)
	}
	var decoded RssFeed
	if err := json.Unmarshal(bytes, &decoded); err != nil {
		t.Fatalf("反序列化 RssFeed 失败: %v", err)
	}
	if len(decoded.Items) != 1 || decoded.Items[0].Title != "i1" {
		t.Errorf("RssItem 不匹配: %+v", decoded.Items)
	}
	if decoded.Items[0].GUID != "WLB-2026070004" || decoded.Items[0].Creator != "author" {
		t.Errorf("RssItem 元数据不匹配: %+v", decoded.Items[0])
	}
}

func TestRssFeedEmpty(t *testing.T) {
	f := RssFeed{}
	bytes, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("空 RssFeed 序列化失败: %v", err)
	}
	if string(bytes) == "" {
		t.Error("空 RssFeed 序列化不应为空")
	}
}
