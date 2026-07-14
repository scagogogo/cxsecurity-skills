package model

// Researcher 表示排行榜中的一名研究员
type Researcher struct {
	Rank      int    `json:"rank"`                 // 排名
	Name      string `json:"name"`                 // 研究员名称
	Country   string `json:"country,omitempty"`    // 国家代码（小写，如 gb, dz, us, de）
	AuthorURL string `json:"author_url,omitempty"` // 作者主页URL
	Count     int    `json:"count"`                // 已报告漏洞数量
}

// Ranking 表示一个排行榜页面
type Ranking struct {
	CurrentPage  int          `json:"current_page"` // 当前页码
	TotalPages   int          `json:"total_pages"`  // 总页数（best 页无分页脚本，恒为1）
	Researchers []Researcher `json:"researchers"`  // 研究员列表
}
