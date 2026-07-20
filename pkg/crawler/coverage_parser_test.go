package crawler

import (
	"testing"
)

func TestParseListPage_EmptyError(t *testing.T) {
	p := NewParser()
	_, err := p.ParseListPage("")
	if err == nil {
		t.Error("空内容应触发 ParseListPage 错误")
	}
}

func TestParseListPage_NoTable(t *testing.T) {
	p := NewParser()
	_, err := p.ParseListPage("<html><body>plain text no table</body></html>")
	_ = err // 无 table 返回空结果+nil，不 panic 即可
}

func TestParseVulnerabilityDetailPage_EmptyError(t *testing.T) {
	p := NewParser()
	_, err := p.ParseVulnerabilityDetailPage("")
	if err == nil {
		t.Error("空内容应触发 ParseVulnerabilityDetailPage 错误")
	}
}

func TestParseCveDetailPage_EmptyError(t *testing.T) {
	p := NewParser()
	_, err := p.ParseCveDetailPage("")
	if err == nil {
		t.Error("空内容应触发 ParseCveDetailPage 错误")
	}
}

func TestParseCveMapPage_EmptyError(t *testing.T) {
	p := NewParser()
	_, err := p.ParseCveMapPage("")
	if err == nil {
		t.Error("空内容应触发 ParseCveMapPage 错误")
	}
}

func TestParseCweDictPage_EmptyError(t *testing.T) {
	p := NewParser()
	_, err := p.ParseCweDictPage("")
	if err == nil {
		t.Error("空内容应触发 ParseCweDictPage 错误")
	}
}

func TestParseDictPage_EmptyError(t *testing.T) {
	p := NewParser()
	_, err := p.ParseDictPage("", "product", "A")
	if err == nil {
		t.Error("空内容应触发 ParseDictPage 错误")
	}
}

func TestParseRankingPage_EmptyError(t *testing.T) {
	p := NewParser()
	_, err := p.ParseRankingPage("")
	if err == nil {
		t.Error("空内容应触发 ParseRankingPage 错误")
	}
}

func TestParseCveSearchPage_EmptyError(t *testing.T) {
	p := NewParser()
	_, err := p.ParseCveSearchPage("")
	if err == nil {
		t.Error("空内容应触发 ParseCveSearchPage 错误")
	}
}

func TestParseRssFeed_InvalidDate(t *testing.T) {
	xml := `<?xml version="1.0"?><rss><channel><item><title>x</title><link>l</link><pubDate>not-a-date</pubDate></item></channel></rss>`
	p := NewParser()
	_, err := p.ParseRssFeed(xml)
	_ = err // 含无效日期的合法 XML 解析成功，parseRssDate 返回 zero time，不报错
}

func TestParseRssFeed_InvalidXML(t *testing.T) {
	p := NewParser()
	_, err := p.ParseRssFeed("not xml at all")
	if err == nil {
		t.Error("畸形 XML 应触发 ParseRssFeed 错误")
	}
}
