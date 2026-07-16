package crawler

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/PuerkitoBio/goquery"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
)

// ParseCveSearchPage 解析 cxsecurity.com 按 CVE 内容搜索的结果页
// URL 形如 /search/cve/DESC/AND/2026.7.17.1999.1.1/0/10/CVE-2024/
// 结果页主体是若干 a 链接指向 /cveshow/CVE-xxx/，无 table-striped 列表结构
//
// 参数:
//   - htmlContent: 搜索结果页 HTML
func (p *Parser) ParseCveSearchPage(htmlContent string) (*model.CveSearchResult, error) {
	if strings.TrimSpace(htmlContent) == "" {
		return nil, fmt.Errorf("HTML content is empty")
	}

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(htmlContent))
	if err != nil {
		return nil, fmt.Errorf("failed to parse HTML: %w", err)
	}

	result := &model.CveSearchResult{
		Items: []model.CveSearchItem{},
	}

	cvePattern := regexp.MustCompile(`CVE-\d{4}-\d+`)

	// 遍历所有 cveshow CVE 链接（去重）
	seen := make(map[string]bool)
	doc.Find("a[href*='/cveshow/CVE-']").Each(func(i int, s *goquery.Selection) {
		href, exists := s.Attr("href")
		if !exists {
			return
		}
		cveID := cvePattern.FindString(href)
		if cveID == "" || seen[cveID] {
			return
		}
		seen[cveID] = true
		url := href
		if !strings.HasPrefix(url, "http") {
			if strings.HasPrefix(url, "/") {
				url = "https://cxsecurity.com" + url
			} else {
				url = "https://cxsecurity.com/" + url
			}
		}
		result.Items = append(result.Items, model.CveSearchItem{
			CveID: cveID,
			URL:   url,
			Title: strings.TrimSpace(s.Text()),
		})
	})

	return result, nil
}
