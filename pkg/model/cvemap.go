package model

// CveMapEntry 表示 CVEMAP 列表中的一个 CVE 条目
type CveMapEntry struct {
	CveID string `json:"cve_id,omitempty"` // CVE 编号，如 CVE-2024-50066
	URL   string `json:"url,omitempty"`    // CVE 详情页URL
}

// CveMapList 表示 CVEMAP 一个分页的解析结果
type CveMapList struct {
	Items       []CveMapEntry `json:"items"`        // 当页 CVE 条目
	CurrentPage int           `json:"current_page"` // 当前页码
	TotalPages  int           `json:"total_pages"`  // 总页数
	TotalItems  int           `json:"total_items"`  // 总条目数
	PerPage     int           `json:"per_page"`     // 每页条目数
}

// CweDictEntry 表示 CWE 字典中的一个条目
type CweDictEntry struct {
	CweID string `json:"cwe_id,omitempty"` // CWE 编号，如 CWE-79
	Title string `json:"title,omitempty"` // CWE 标题描述
	URL   string `json:"url,omitempty"`   // CWE 详情页URL
}

// CweDict 表示 CWE 字典的解析结果
type CweDict struct {
	Entries []CweDictEntry `json:"entries"` // CWE 条目列表
}
