package crawler

import (
	"fmt"
	"strings"

	"github.com/PuerkitoBio/goquery"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
)

// ParseDictPage 解析 cxsecurity.com 的 CVE 产品/厂商字典页面
// 字典页 URL 形如 /cveproducts/A/ 或 /cvevendors/A/，按字母 A-Z 分页
// 页面主体是一个多列表格（9 列，仅 4 列填数据），每个含数据的 td 内有一个 a 链接
// 指向 /cveproduct/{id}/{slug}/ 或 /cvevendor/{id}/{slug}/
//
// 解析策略：不按列索引取值（列位置不稳定），而是遍历整个表格内所有匹配类型的 a 链接
//
// 参数:
//   - htmlContent: 字典页 HTML
//   - dictType: "product" 或 "vendor"
//   - letter: 当前字母分页，如 "A"
func (p *Parser) ParseDictPage(htmlContent string, dictType string, letter string) (*model.DictPage, error) {
	if strings.TrimSpace(htmlContent) == "" {
		return nil, fmt.Errorf("HTML content is empty")
	}

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(htmlContent))
	if err != nil {
		return nil, fmt.Errorf("failed to parse HTML: %w", err)
	}

	result := &model.DictPage{
		Letter:  letter,
		Type:    dictType,
		Entries: []model.DictEntry{},
	}

	// 根据字典类型确定链接前缀
	linkPrefix := "/cveproduct/"
	if dictType == "vendor" {
		linkPrefix = "/cvevendor/"
	}

	// 遍历页面所有匹配的 a 链接，提取名称与 URL
	doc.Find(fmt.Sprintf("a[href*='%s']", linkPrefix)).Each(func(i int, s *goquery.Selection) {
		name := strings.TrimSpace(s.Text())
		href, exists := s.Attr("href")
		if !exists || name == "" {
			return
		}
		// 规范化为完整 URL
		url := href
		if !strings.HasPrefix(url, "http") {
			if strings.HasPrefix(url, "/") {
				url = "https://cxsecurity.com" + url
			} else {
				url = "https://cxsecurity.com/" + url
			}
		}
		result.Entries = append(result.Entries, model.DictEntry{
			Name: name,
			URL:  url,
			Type: dictType,
		})
	})

	return result, nil
}
