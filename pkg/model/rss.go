package model

import "time"

// RssItem 表示 RSS 订阅源中的一条漏洞条目
type RssItem struct {
	Title       string    `json:"title,omitempty"`        // 漏洞标题
	Link        string    `json:"link,omitempty"`         // 漏洞详情页URL
	GUID        string    `json:"guid,omitempty"`         // 漏洞ID（如 WLB-2026070004）
	PubDate     time.Time `json:"pub_date,omitempty"`     // 发布日期
	Creator     string    `json:"creator,omitempty"`      // 作者（dc:creator）
	Description string    `json:"description,omitempty"` // 漏洞描述摘要
}

// RssFeed 表示一个 RSS 订阅源
type RssFeed struct {
	Title       string    `json:"title,omitempty"`        // 订阅源标题
	Link        string    `json:"link,omitempty"`         // 订阅源链接
	Description string    `json:"description,omitempty"`  // 订阅源描述
	LastBuild   time.Time `json:"last_build,omitempty"`  // 最后更新时间
	Items       []RssItem `json:"items"`                 // 条目列表
}
