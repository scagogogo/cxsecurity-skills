package model

// DictEntry 表示 cxsecurity.com 字典页（cveproducts/cvevendors）中的一个条目
// 字典页按字母 A-Z 分页，每页含若干产品或厂商条目，点击进入其 CVE 列表
type DictEntry struct {
	// Name 条目名称，如 "Apache HTTP Server"
	Name string `json:"name"`
	// URL 条目详情链接，如 https://cxsecurity.com/cveproduct/15048/...
	URL string `json:"url"`
	// Type 条目类型："product" 或 "vendor"
	Type string `json:"type"`
}

// DictPage 表示一个字母分页的字典结果
type DictPage struct {
	// Letter 当前字母分页，如 "A"
	Letter string `json:"letter"`
	// Type 字典类型："product" 或 "vendor"
	Type string `json:"type"`
	// Entries 当前页所有条目
	Entries []DictEntry `json:"entries"`
}
