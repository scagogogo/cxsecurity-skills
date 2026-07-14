package crawler

import "testing"

// rankingHTMLFixture 模拟 /best/1/ 页面结构
var rankingHTMLFixture = `<html><body>
<table>
<tr><td>Place</td><td>Name &amp; Reported bugs</td></tr>
<tr>
<td>1</td>
<td><a href="/author/KingSkrupellos/1/">KingSkrupellos</a> (gb) 968</td>
</tr>
<tr>
<td>2</td>
<td><a href="/author/indoushka/1/">indoushka</a> (dz) 946</td>
</tr>
<tr>
<td>3</td>
<td>malvuln (us) 687</td>
</tr>
</table>
</body></html>`

func TestParseRankingPage(t *testing.T) {
	p := NewParser()
	ranking, err := p.ParseRankingPage(rankingHTMLFixture)
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if len(ranking.Researchers) != 3 {
		t.Fatalf("期望 3 名研究员，实际 %d", len(ranking.Researchers))
	}
	first := ranking.Researchers[0]
	if first.Rank != 1 {
		t.Errorf("期望排名 1，实际 %d", first.Rank)
	}
	if first.Name != "KingSkrupellos" {
		t.Errorf("期望名称 KingSkrupellos，实际 '%s'", first.Name)
	}
	if first.Country != "gb" {
		t.Errorf("期望国家 gb，实际 '%s'", first.Country)
	}
	if first.Count != 968 {
		t.Errorf("期望数量 968，实际 %d", first.Count)
	}
	if first.AuthorURL != "https://cxsecurity.com/author/KingSkrupellos/1/" {
		t.Errorf("AuthorURL 不匹配: %s", first.AuthorURL)
	}
	// 第三条无链接，验证 fallback
	third := ranking.Researchers[2]
	if third.Name != "malvuln" || third.Country != "us" || third.Count != 687 {
		t.Errorf("第三条解析异常: %+v", third)
	}
}

func TestParseRankingPage_Empty(t *testing.T) {
	p := NewParser()
	_, err := p.ParseRankingPage("")
	if err == nil {
		t.Error("空内容期望返回错误")
	}
}

func TestCrawlRanking_PageMapping(t *testing.T) {
	mock := &MockCategoryClient{HTML: rankingHTMLFixture}
	c := &Crawler{client: mock, parser: NewParser()}
	_, err := c.CrawlRanking(5, "")
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if mock.LastPath != "/best/5/" {
		t.Errorf("期望路径 /best/5/，实际 %s", mock.LastPath)
	}
}
