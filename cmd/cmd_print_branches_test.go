package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
	"github.com/scagogogo/cxsecurity-skills/pkg/model"
)

// 覆盖 printCveResult 全部分支：长描述截断、CVSS 高/中/低三档颜色、
// 各 impact 字段、AffectedSoftware >3、References >2 含长 URL 截断、RelatedVulnerabilities。

func TestPrintCveResult_AllBranches(t *testing.T) {
	longDesc := strings.Repeat("A", 200) // 超过 contentWidth-13 触发截断
	longURL := "https://example.com/" + strings.Repeat("x", 200)
	r := &model.CveDetail{
		CveID:               "CVE-2024-1",
		Published:           time.Now(),
		Modified:            time.Now(),
		Description:         longDesc,
		Type:                "XSS",
		CvssBaseScore:       9.5, // >=7.0 → FgRed
		CvssImpactScore:     8.0,
		CvssExploitScore:    3.0,
		ExploitRange:        "remote",
		AttackComplexity:    "low",
		Authentication:      "none",
		ConfidentialityImpact: "complete",
		IntegrityImpact:     "complete",
		AvailabilityImpact:  "complete",
		AffectedSoftware: []model.AffectedSoftware{
			{VendorName: "v1", ProductName: "p1"},
			{VendorName: "v2", ProductName: "p2"},
			{VendorName: "v3", ProductName: "p3"},
			{VendorName: "v4", ProductName: "p4"},
			{VendorName: "v5", ProductName: "p5"},
		},
		References:           []string{longURL, "ref2", "ref3", "ref4"},
		RelatedVulnerabilities: []model.Vulnerability{{Title: "related", CVE: "CVE-2024-2"}},
	}
	assertNotPanics(t, func() { printCveResult(r, "/tmp/out.json") })
	assertNotPanics(t, func() { printCveResult(r, "") })
}

func TestPrintCveResult_MediumLowScore(t *testing.T) {
	// CVSS 中档（>=4.0 且 <7.0 → FgYellow）+ 低档（<4.0 → FgGreen）
	r := &model.CveDetail{
		CveID:           "CVE-2024-2",
		Published:       time.Now(),
		CvssBaseScore:   5.0, // 中档
		CvssImpactScore: 4.0,
	}
	assertNotPanics(t, func() { printCveResult(r, "") })

	r2 := &model.CveDetail{
		CveID:         "CVE-2024-3",
		Published:     time.Now(),
		CvssBaseScore: 2.0, // 低档 FgGreen
	}
	assertNotPanics(t, func() { printCveResult(r2, "") })
}

// printAuthorResult 剩余分支：空联系方式、长描述截断
func TestPrintAuthorResult_LongDescription(t *testing.T) {
	r := &model.AuthorProfile{
		Name:        "tester",
		Country:     "未知",
		Description: strings.Repeat("描述", 100), // 长描述触发截断
	}
	assertNotPanics(t, func() { printAuthorResult(r, "") })
}

// printExploitResult 剩余分支：detail 的 CVE/CWE/Tags 字段、列表分页信息
func TestPrintExploitResult_DetailFull(t *testing.T) {
	v := &model.Vulnerability{
		Title:     "detail",
		RiskLevel: "High",
		CVE:       "CVE-2024-1",
		CWE:       "CWE-79",
		Tags:      []string{"DoS", "RCE"},
		Author:    "auth",
		IsRemote:  true,
		IsLocal:   false,
	}
	assertNotPanics(t, func() { printExploitResult(v, "") })
}

func TestPrintExploitResult_ListWithPagination(t *testing.T) {
	list := &model.VulnerabilityList{
		Items: []model.Vulnerability{
			{Title: "a", RiskLevel: "High"},
			{Title: "b", RiskLevel: "Low"},
		},
		CurrentPage: 2,
		TotalPages:  10,
	}
	assertNotPanics(t, func() { printExploitResult(list, "") })
}

// printSearchResult 剩余分支：空结果、长 URL 截断
func TestPrintSearchResult_LongURL(t *testing.T) {
	r := &crawler.SearchResult{
		Keyword:     "x",
		CurrentPage: 1,
		TotalPages:  1,
		Vulnerabilities: []crawler.SearchVulnerability{
			{Title: "found", URL: "https://example.com/" + strings.Repeat("x", 100)},
		},
	}
	assertNotPanics(t, func() { printSearchResult(r, "") })
	// 空结果
	assertNotPanics(t, func() { printSearchResult(&crawler.SearchResult{}, "") })
}
