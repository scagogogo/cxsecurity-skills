package crawler

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/PuerkitoBio/goquery"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
)

// ParseRankingPage 解析 TOP1000 研究员排行榜页面（/best/N/）
// best 页结构：<tr><td>1</td><td><a href="/author/xxx/1/">Name</a> (gb) 968</td>...</tr>
// 或无链接：<tr><td>3</td><td>malvuln (us) 687</td></tr>
//
// 参数:
//   - htmlContent: 页面的HTML内容
//
// 返回值:
//   - *model.Ranking: 解析后的排行榜对象
//   - error: 解析过程中的错误
func (p *Parser) ParseRankingPage(htmlContent string) (*model.Ranking, error) {
	if strings.TrimSpace(htmlContent) == "" {
		return nil, fmt.Errorf("HTML content is empty")
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(htmlContent))
	if err != nil {
		return nil, fmt.Errorf("failed to parse HTML: %w", err)
	}
	result := &model.Ranking{
		CurrentPage: 1,
		TotalPages:  1,
		Researchers: []model.Researcher{},
	}

	// 排行榜行：序号 + 研究员（带国家代码括号）+ 数量
	countryRe := regexp.MustCompile(`\(([a-z]{2})\)\s*(\d+)`)
	doc.Find("table tr").Each(func(i int, row *goquery.Selection) {
		cells := row.Find("td")
		if cells.Length() < 2 {
			return
		}
		// 第一列是排名数字
		rankStr := strings.TrimSpace(cells.Eq(0).Text())
		rank, err := strconv.Atoi(rankStr)
		if err != nil || rank < 1 {
			return // 跳过表头或非数据行
		}
		// 第二列含名称、国家代码、数量
		nameCell := cells.Eq(1)
		// 优先取 author 链接的文本
		nameLink := nameCell.Find("a[href*='/author/']")
		name := strings.TrimSpace(nameLink.Text())
		authorURL, _ := nameLink.Attr("href")
		// 从整段文本中提取国家代码和数量，如 "KingSkrupellos (gb) 968"
		matches := countryRe.FindStringSubmatch(nameCell.Text())
		var country string
		count := 0
		if len(matches) >= 3 {
			country = matches[1]
			count, _ = strconv.Atoi(matches[2])
		}
		// 无链接时，取整段文本再去掉尾部 " (xx) 数字"
		if name == "" {
			raw := strings.TrimSpace(nameCell.Text())
			if idx := strings.Index(raw, " ("); idx > 0 {
				name = strings.TrimSpace(raw[:idx])
			} else {
				name = raw
			}
		}
		// 修正 authorURL
		if authorURL != "" && !strings.HasPrefix(authorURL, "http") {
			authorURL = "https://cxsecurity.com" + authorURL
		}
		if name != "" {
			result.Researchers = append(result.Researchers, model.Researcher{
				Rank:      rank,
				Name:      name,
				Country:   country,
				AuthorURL: authorURL,
				Count:     count,
			})
		}
	})
	return result, nil
}
