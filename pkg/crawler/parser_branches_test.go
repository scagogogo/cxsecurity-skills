package crawler

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// ===== dict_parser 分支 =====

func TestParseDictPage_VendorAndRelativeURL(t *testing.T) {
	// vendor 前缀 + 相对 URL（/cvevendor/）+ name 空跳过 + href 不存在跳过 + 绝对 URL 不补全
	html := `<html><body>
	<a href="/cvevendor/V1">Vendor One</a>
	<a href="/cvevendor/V2">Vendor Two</a>
	<a href="/cvevendor/V3"></a>
	<a>Empty href</a>
	<a href="https://other.com/cvevendor/V4">Abs</a>
	</body></html>`
	p := NewParser()
	r, err := p.ParseDictPage(html, "vendor", "V")
	assert.NoError(t, err)
	assert.Len(t, r.Entries, 3)
	assert.Equal(t, "https://cxsecurity.com/cvevendor/V1", r.Entries[0].URL) // 相对 → 补全
	assert.Equal(t, "https://other.com/cvevendor/V4", r.Entries[2].URL)     // 绝对 → 不改
	assert.Equal(t, "vendor", r.Entries[0].Type)
}

func TestParseDictPage_ProductPrefix(t *testing.T) {
	html := `<html><body><a href="/cveproduct/P1">Prod</a></body></html>`
	p := NewParser()
	r, err := p.ParseDictPage(html, "product", "P")
	assert.NoError(t, err)
	assert.Len(t, r.Entries, 1)
	assert.Equal(t, "Prod", r.Entries[0].Name)
}

func TestParseDictPage_Empty(t *testing.T) {
	_, err := NewParser().ParseDictPage("  ", "product", "A")
	assert.Error(t, err)
}

func TestParseDictPage_AbsoluteURL(t *testing.T) {
	html := `<html><body><a href="https://other.com/cveproduct/X">X</a></body></html>`
	p := NewParser()
	r, err := p.ParseDictPage(html, "product", "A")
	assert.NoError(t, err)
	assert.Equal(t, "https://other.com/cveproduct/X", r.Entries[0].URL)
}

// ===== cvemap_parser 分支 =====

func TestParseCveMapPage_NoPaginationScript(t *testing.T) {
	// 无 totalItems 脚本 → 跳过；currentPage<1 → 兜底 1；perPage=0 → totalPages=1
	html := `<html><body>
	<a href="/cveshow/CVE-2024-1">CVE-2024-1</a>
	<script>var x = 1;</script>
	</body></html>`
	p := NewParser()
	r, err := p.ParseCveMapPage(html)
	assert.NoError(t, err)
	assert.Len(t, r.Items, 1)
	assert.Equal(t, 1, r.CurrentPage) // 兜底
	assert.Equal(t, 1, r.TotalPages)  // perPage=0 → 1
}

func TestParseCveMapPage_Dedup(t *testing.T) {
	html := `<html><body>
	<a href="/cveshow/CVE-2024-1">A</a>
	<a href="/cveshow/CVE-2024-1">B</a>
	<a href="https://cxsecurity.com/cveshow/CVE-2024-2">C</a>
	<script>$scope.totalItems = 20; $scope.currentPage = 2; $scope.perPage = 10;</script>
	</body></html>`
	p := NewParser()
	r, err := p.ParseCveMapPage(html)
	assert.NoError(t, err)
	assert.Len(t, r.Items, 2) // 去重
	assert.Equal(t, 20, r.TotalItems)
	assert.Equal(t, 2, r.TotalPages)
}

// ===== cve_search_parser 分支 =====

func TestParseCveSearchPage_Empty(t *testing.T) {
	_, err := NewParser().ParseCveSearchPage("  ")
	assert.Error(t, err)
}

func TestParseCveSearchPage_NoHrefAndRelative(t *testing.T) {
	// href 不存在跳过 + 相对 URL（/cveshow/）补全 + 去重 + 绝对 URL 不改
	html := `<html><body>
	<a>cveshow no href</a>
	<a href="/cveshow/CVE-2024-1">One</a>
	<a href="/cveshow/CVE-2024-1">Dup</a>
	<a href="https://cxsecurity.com/cveshow/CVE-2024-2">Two</a>
	</body></html>`
	p := NewParser()
	r, err := p.ParseCveSearchPage(html)
	assert.NoError(t, err)
	assert.Len(t, r.Items, 2)
	assert.Equal(t, "https://cxsecurity.com/cveshow/CVE-2024-1", r.Items[0].URL)
	assert.Equal(t, "One", r.Items[0].Title)
}

// ===== cwe_dict_parser 分支 =====

func TestParseCweDictPage_TitleFallbackAndDedup(t *testing.T) {
	// title 为空回退 Text + 非 http 补全 + 去重
	html := `<html><body>
	<a href="/cwe/CWE-89">CWE-89</a>
	<a href="/cwe/CWE-89" title="SQL Injection">CWE-89 Title</a>
	<a href="https://cxsecurity.com/cwe/CWE-79" title="XSS">CWE-79</a>
	<a href="/cwe/NOTCWE">x</a>
	</body></html>`
	p := NewParser()
	r, err := p.ParseCweDictPage(html)
	assert.NoError(t, err)
	// CWE-89 出现两次，去重取第一次（无 title → 回退 Text "CWE-89"）
	assert.Len(t, r.Entries, 2)
	assert.Equal(t, "CWE-89", r.Entries[0].CweID)
	assert.Equal(t, "CWE-89", r.Entries[0].Title) // 回退 Text
	assert.Equal(t, "https://cxsecurity.com/cwe/CWE-79", r.Entries[1].URL)
	assert.Equal(t, "XSS", r.Entries[1].Title)
}
