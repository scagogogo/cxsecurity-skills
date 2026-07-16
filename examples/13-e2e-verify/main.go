package main

import (
	"fmt"
	"os"

	"github.com/scagogogo/cxsecurity-skills/pkg/crawler"
)

// 端到端真实数据验证示例
// 用 SDK 真实访问 cxsecurity.com，验证每个接口能否拿到数据
// 运行: go run examples/13-e2e-verify/main.go
func main() {
	c := crawler.NewCrawler()
	pass, fail := 0, 0

	check := func(name string, got int, err error) {
		if err != nil {
			fmt.Printf("❌ %-28s 错误: %v\n", name, err)
			fail++
			return
		}
		if got == 0 {
			fmt.Printf("⚠️  %-28s 无数据（0 条）\n", name)
			fail++
			return
		}
		fmt.Printf("✅ %-28s 拿到 %d 条\n", name, got)
		pass++
	}

	// 1. 漏洞列表（exploit 分类）
	list, err := c.CrawlCategory(crawler.CategoryExploit, 1, "")
	check("CrawlCategory(exploit)", len(list.Items), err)

	// 2. 漏洞详情（取列表第一条）
	if err == nil && len(list.Items) > 0 {
		v, derr := c.CrawlVulnerabilityDetail("/issue/"+list.Items[0].ID, "")
		got := 0
		if v != nil && v.Title != "" {
			got = 1
		}
		check("CrawlVulnerabilityDetail", got, derr)
	} else {
		check("CrawlVulnerabilityDetail", 0, fmt.Errorf("前置列表失败"))
	}

	// 3. CVE 详情
	if v, err := c.CrawlCveDetail("CVE-2024-3094", ""); err == nil {
		got := 0
		if v != nil && v.CveID != "" {
			got = 1
		}
		check("CrawlCveDetail", got, err)
	} else {
		check("CrawlCveDetail", 0, err)
	}

	// 4. 搜索
	if r, err := c.SearchVulnerabilities("sql injection", 1, ""); err == nil {
		check("SearchVulnerabilities", len(r.Vulnerabilities), err)
	} else {
		check("SearchVulnerabilities", 0, err)
	}

	// 5. 作者信息
	if a, err := c.CrawlAuthor("KingSkrupellos", ""); err == nil {
		got := 0
		if a != nil && a.Name != "" {
			got = 1
		}
		check("CrawlAuthor", got, err)
	} else {
		check("CrawlAuthor", 0, err)
	}

	// 6. CWE 列表
	if cl, err := c.CrawlCweList("CWE-79", ""); err == nil {
		check("CrawlCweList(CWE-79)", len(cl.Items), err)
	} else {
		check("CrawlCweList(CWE-79)", 0, err)
	}

	// 7. 研究员排行
	if r, err := c.CrawlRanking(1, ""); err == nil {
		check("CrawlRanking", len(r.Researchers), err)
	} else {
		check("CrawlRanking", 0, err)
	}

	// 8. RSS
	if f, err := c.CrawlRss(crawler.RssAll, ""); err == nil {
		check("CrawlRss(all)", len(f.Items), err)
	} else {
		check("CrawlRss(all)", 0, err)
	}

	// 9. CVEMAP
	if m, err := c.CrawlCveMap(1, ""); err == nil {
		check("CrawlCveMap(p1)", len(m.Items), err)
	} else {
		check("CrawlCveMap(p1)", 0, err)
	}

	// 10. CWE 字典
	if d, err := c.CrawlCweDict(""); err == nil {
		check("CrawlCweDict", len(d.Entries), err)
	} else {
		check("CrawlCweDict", 0, err)
	}

	// 11. Bogus 假漏洞列表
	if bl, err := c.CrawlCategory(crawler.CategoryBogus, 1, ""); err == nil {
		check("CrawlCategory(bogus)", len(bl.Items), err)
	} else {
		check("CrawlCategory(bogus)", 0, err)
	}

	// 12. CVE 产品字典
	if cp, err := c.CrawlCveProducts("A", ""); err == nil {
		check("CrawlCveProducts(A)", len(cp.Entries), err)
	} else {
		check("CrawlCveProducts(A)", 0, err)
	}

	// 13. CVE 厂商字典
	if cv, err := c.CrawlCveVendors("A", ""); err == nil {
		check("CrawlCveVendors(A)", len(cv.Entries), err)
	} else {
		check("CrawlCveVendors(A)", 0, err)
	}

	// 14. 按 CVE 内容搜索（/search/cve/...，返回 cveshow 链接）
	if sc, err := c.SearchByCve("CVE-2024", 0, 10, "DESC", ""); err == nil {
		check("SearchByCve(CVE-2024)", len(sc.Items), err)
	} else {
		check("SearchByCve(CVE-2024)", 0, err)
	}

	fmt.Printf("\n========== 汇总 ==========\n通过 %d / 失败 %d / 共 %d\n", pass, fail, pass+fail)
	if fail > 0 {
		os.Exit(1)
	}
}
