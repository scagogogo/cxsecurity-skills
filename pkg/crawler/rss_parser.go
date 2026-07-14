package crawler

import (
	"encoding/xml"
	"fmt"
	"strings"
	"time"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
)

// rssXML 是 RSS XML 的内部反序列化结构
type rssXML struct {
	XMLName xml.Name     `xml:"rss"`
	Channel rssChannelXML `xml:"channel"`
}

// rssChannelXML 对应 RSS <channel> 节点
type rssChannelXML struct {
	Title       string      `xml:"title"`
	Link        string      `xml:"link"`
	Description string      `xml:"description"`
	LastBuild   string      `xml:"lastBuildDate"`
	Items       []rssItemXML `xml:"item"`
}

// rssItemXML 对应 RSS <item> 节点
// 注意：dc:creator 命名空间需用完整路径，xml 库按命名空间解析
type rssItemXML struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	GUID        string `xml:"guid"`
	PubDate     string `xml:"pubDate"`
	Creator     string `xml:"creator"`
	Description string `xml:"description"`
}

// RssParser 解析 cxsecurity.com 的 RSS XML 订阅源
type RssParser struct{}

// NewRssParser 创建一个新的 RssParser 实例
func NewRssParser() *RssParser {
	return &RssParser{}
}

// Parse 解析 RSS XML 内容
// 参数: xmlContent RSS XML 字符串
// 返回: 解析后的 RssFeed 对象
func (p *RssParser) Parse(xmlContent string) (*model.RssFeed, error) {
	if strings.TrimSpace(xmlContent) == "" {
		return nil, fmt.Errorf("RSS content is empty")
	}
	var raw rssXML
	if err := xml.Unmarshal([]byte(xmlContent), &raw); err != nil {
		return nil, fmt.Errorf("failed to parse RSS XML: %w", err)
	}
	feed := &model.RssFeed{
		Title:       raw.Channel.Title,
		Link:        raw.Channel.Link,
		Description: raw.Channel.Description,
		Items:       make([]model.RssItem, 0, len(raw.Channel.Items)),
	}
	feed.LastBuild = parseRssDate(raw.Channel.LastBuild)
	for _, it := range raw.Channel.Items {
		item := model.RssItem{
			Title:       it.Title,
			Link:        it.Link,
			GUID:        it.GUID,
			Creator:     it.Creator,
			Description: it.Description,
			PubDate:     parseRssDate(it.PubDate),
		}
		feed.Items = append(feed.Items, item)
	}
	return feed, nil
}

// ParseRssFeed 实现 HTMLParser 接口，委托给 RssParser
func (p *Parser) ParseRssFeed(xmlContent string) (*model.RssFeed, error) {
	return NewRssParser().Parse(xmlContent)
}

// parseRssDate 解析 RSS 日期格式，如 "Fri, 03 Jul 2026 15:40:56 +0000"
func parseRssDate(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	layouts := []string{
		time.RFC1123Z,
		time.RFC1123,
		time.RFC3339,
		"2006-01-02 15:04:05 MST",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}
