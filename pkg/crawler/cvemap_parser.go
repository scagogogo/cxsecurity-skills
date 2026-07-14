package crawler

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/PuerkitoBio/goquery"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
)

// ParseCveMapPage 解析 CVEMAP 列表页面（/cvemap/N/）
// 页面结构：<A href="https://cxsecurity.com/cveshow/CVE-xxx/" title="CVE-xxx">CVE-xxx</A>
// 分页：Angular $scope.totalItems / perPage / currentPage 脚本
//
// 参数:
//   - htmlContent: CVEMAP 页面 HTML
//
// 返回值:
//   - *model.CveMapList: 当页 CVE 列表与分页信息
//   - error: 解析错误
func (p *Parser) ParseCveMapPage(htmlContent string) (*model.CveMapList, error) {
	if strings.TrimSpace(htmlContent) == "" {
		return nil, fmt.Errorf("HTML content is empty")
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(htmlContent))
	if err != nil {
		return nil, fmt.Errorf("failed to parse HTML: %w", err)
	}
	result := &model.CveMapList{
		Items: []model.CveMapEntry{},
	}
	// 提取所有 cveshow CVE 链接
	cveRe := regexp.MustCompile(`CVE-\d{4}-\d+`)
	seen := make(map[string]bool)
	doc.Find("a[href*='/cveshow/CVE-']").Each(func(i int, s *goquery.Selection) {
		href, _ := s.Attr("href")
		matches := cveRe.FindString(href)
		if matches == "" || seen[matches] {
			return
		}
		seen[matches] = true
		url := href
		if !strings.HasPrefix(url, "http") {
			url = "https://cxsecurity.com" + url
		}
		result.Items = append(result.Items, model.CveMapEntry{
			CveID: matches,
			URL:   url,
		})
	})

	// 提取分页信息（Angular 脚本）
	var totalItems, currentPage, perPage int
	doc.Find("script").Each(func(i int, s *goquery.Selection) {
		scriptContent := s.Text()
		if !strings.Contains(scriptContent, "totalItems") {
			return
		}
		reTotal := regexp.MustCompile(`\$scope\.totalItems\s*=\s*(\d+)`)
		reCurrent := regexp.MustCompile(`\$scope\.currentPage\s*=\s*(\d+)`)
		rePerPage := regexp.MustCompile(`\$scope\.perPage\s*=\s*(\d+)`)
		if m := reTotal.FindStringSubmatch(scriptContent); len(m) > 1 {
			totalItems, _ = strconv.Atoi(m[1])
		}
		if m := reCurrent.FindStringSubmatch(scriptContent); len(m) > 1 {
			currentPage, _ = strconv.Atoi(m[1])
		}
		if m := rePerPage.FindStringSubmatch(scriptContent); len(m) > 1 {
			perPage, _ = strconv.Atoi(m[1])
		}
	})
	result.TotalItems = totalItems
	result.PerPage = perPage
	if currentPage < 1 {
		currentPage = 1
	}
	result.CurrentPage = currentPage
	// 计算总页数
	totalPages := 1
	if perPage > 0 && totalItems > 0 {
		totalPages = (totalItems + perPage - 1) / perPage
	}
	result.TotalPages = totalPages
	return result, nil
}

// ParseCweDictPage 解析 CWE 字典页面（/allcwe）
// 页面结构：<TR><TD><A href=".../cwe/CWE-89" title="...">CWE-89</A></TD><TD><A href="..." title="...">标题描述</A></TD></TR>
//
// 参数:
//   - htmlContent: CWE 字典页面 HTML
//
// 返回值:
//   - *model.CweDict: CWE 条目列表
//   - error: 解析错误
func (p *Parser) ParseCweDictPage(htmlContent string) (*model.CweDict, error) {
	if strings.TrimSpace(htmlContent) == "" {
		return nil, fmt.Errorf("HTML content is empty")
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(htmlContent))
	if err != nil {
		return nil, fmt.Errorf("failed to parse HTML: %w", err)
	}
	result := &model.CweDict{Entries: []model.CweDictEntry{}}
	cweRe := regexp.MustCompile(`CWE-\d+`)
	seen := make(map[string]bool)
	doc.Find("a[href*='/cwe/CWE-']").Each(func(i int, s *goquery.Selection) {
		href, _ := s.Attr("href")
		title, _ := s.Attr("title")
		matches := cweRe.FindString(href)
		if matches == "" || seen[matches] {
			return
		}
		// 同一 CWE 在编号列和标题列各出现一次，只取第一次，优先取有 title 的
		seen[matches] = true
		url := href
		if !strings.HasPrefix(url, "http") {
			url = "https://cxsecurity.com" + url
		}
		if title == "" {
			title = strings.TrimSpace(s.Text())
		}
		result.Entries = append(result.Entries, model.CweDictEntry{
			CweID: matches,
			Title: title,
			URL:   url,
		})
	})
	return result, nil
}
