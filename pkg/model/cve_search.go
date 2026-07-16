package model

// CveSearchResult 表示按 CVE 内容搜索（/search/cve/...）的结果
// 与按漏洞标题搜索（/search/wlb/...，返回 issue 链接）不同，
// CVE 搜索返回的是 cveshow CVE 详情链接列表
type CveSearchResult struct {
	// Keyword 搜索关键词
	Keyword string `json:"keyword"`
	// CurrentPage 当前页码
	CurrentPage int `json:"current_page"`
	// PerPage 每页条数
	PerPage int `json:"per_page"`
	// SortOrder 排序方式 ASC/DESC
	SortOrder string `json:"sort_order"`
	// Items 搜索结果 CVE 条目
	Items []CveSearchItem `json:"items"`
}

// CveSearchItem 单条 CVE 搜索结果
type CveSearchItem struct {
	// CveID CVE 编号，如 CVE-2024-10115
	CveID string `json:"cve_id"`
	// URL CVE 详情链接，如 https://cxsecurity.com/cveshow/CVE-2024-10115/
	URL string `json:"url"`
	// Title 链接文本（通常同 CVE 编号或描述）
	Title string `json:"title"`
}
