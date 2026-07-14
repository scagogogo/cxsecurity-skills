package crawler

import (
	"testing"
)

// rssXMLFixture 模拟 /wlb/rss/all/ 的 XML 内容
var rssXMLFixture = `<?xml version="1.0" encoding="UTF-8" ?>
<rss version="2.0" encoding="UTF-8" xmlns:dc="http://purl.org/dc/elements/1.1/">
<channel>
<title>CXSECURITY Database RSS Feed - CXSecurity.com</title>
<link>https://cxsecurity.com/wlb/</link>
<description>CXSECURITY Database RSS Feed</description>
<lastBuildDate>Tue, 14 Jul 2026 14:50:52 +0000</lastBuildDate>
<item>
<title>XenForo XSS CVE Scanner</title>
<link>https://cxsecurity.com/issue/WLB-2026070004</link>
<guid>WLB-2026070004</guid>
<dc:creator>Xasthur</dc:creator>
<description>Topic: XenForo XSS CVE Scanner Risk: Low</description>
<pubDate>Fri, 03 Jul 2026 15:40:56 +0000</pubDate>
</item>
<item>
<title>KNX visualisering - Broken Access Control</title>
<link>https://cxsecurity.com/issue/WLB-2026070003</link>
<guid>WLB-2026070003</guid>
<dc:creator>Anonymous</dc:creator>
<description>Topic: KNX visualisering Risk: Med.</description>
<pubDate>Thu, 02 Jul 2026 10:00:00 +0000</pubDate>
</item>
</channel>
</rss>`

func TestRssParser_Parse(t *testing.T) {
	p := NewRssParser()
	feed, err := p.Parse(rssXMLFixture)
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if feed.Title != "CXSECURITY Database RSS Feed - CXSecurity.com" {
		t.Errorf("标题不匹配: %s", feed.Title)
	}
	if len(feed.Items) != 2 {
		t.Fatalf("期望 2 条，实际 %d", len(feed.Items))
	}
	first := feed.Items[0]
	if first.Title != "XenForo XSS CVE Scanner" {
		t.Errorf("标题不匹配: %s", first.Title)
	}
	if first.GUID != "WLB-2026070004" {
		t.Errorf("GUID 不匹配: %s", first.GUID)
	}
	if first.Creator != "Xasthur" {
		t.Errorf("作者不匹配: %s", first.Creator)
	}
	if first.PubDate.IsZero() {
		t.Error("发布日期不应为零值")
	}
	if first.PubDate.Year() != 2026 {
		t.Errorf("期望 2026 年，实际 %d", first.PubDate.Year())
	}
}

func TestRssParser_ParseEmpty(t *testing.T) {
	p := NewRssParser()
	_, err := p.Parse("")
	if err == nil {
		t.Error("空内容期望返回错误")
	}
}

func TestRssParser_ParseInvalidXML(t *testing.T) {
	p := NewRssParser()
	_, err := p.Parse("<<<not xml>>>")
	if err == nil {
		t.Error("非法 XML 期望返回错误")
	}
}

func TestCrawlRss_AllCategory(t *testing.T) {
	mock := &MockCategoryClient{HTML: rssXMLFixture}
	c := &Crawler{client: mock, parser: NewParser()}
	feed, err := c.CrawlRss(RssAll, "")
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if mock.LastPath != "/wlb/rss/all/" {
		t.Errorf("期望路径 /wlb/rss/all/，实际 %s", mock.LastPath)
	}
	if len(feed.Items) != 2 {
		t.Errorf("期望 2 条，实际 %d", len(feed.Items))
	}
}

func TestCrawlRss_ExploitCategory(t *testing.T) {
	mock := &MockCategoryClient{HTML: rssXMLFixture}
	c := &Crawler{client: mock, parser: NewParser()}
	_, err := c.CrawlRss(RssExploit, "")
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if mock.LastPath != "/wlb/rss/exploit/" {
		t.Errorf("期望路径 /wlb/rss/exploit/，实际 %s", mock.LastPath)
	}
}
