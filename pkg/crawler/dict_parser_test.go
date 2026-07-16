package crawler

import "testing"

// dictProductHTMLFixture 模拟 /cveproducts/A/ 字典页结构：
// 多列表格，部分 td 含 /cveproduct/ 链接，部分为空
var dictProductHTMLFixture = `<html><body>
<table border="0">
<tr><th>Products</th><th></th><th>Products</th></tr>
<tr>
<td><a href="https://cxsecurity.com/cveproduct/15048/a_2b__php_scripts/">A+ php scripts news management system</a></td>
<td></td>
<td><a href="https://cxsecurity.com/cveproduct/8832/a_2b__store/">A+ store e-commerce</a></td>
<td></td>
<td><a href="/cveproduct/4186/a_2d_a_2d_s/">A-a-s application access server</a></td>
</tr>
</table>
</body></html>`

func TestParseDictPage_Product(t *testing.T) {
	p := NewParser()
	page, err := p.ParseDictPage(dictProductHTMLFixture, "product", "A")
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if page.Letter != "A" {
		t.Errorf("期望字母 A，实际 %s", page.Letter)
	}
	if page.Type != "product" {
		t.Errorf("期望类型 product，实际 %s", page.Type)
	}
	if len(page.Entries) != 3 {
		t.Fatalf("期望 3 个产品条目，实际 %d", len(page.Entries))
	}
	// 第三个是相对 URL，应被规范化为完整 URL
	if !startsWith(page.Entries[2].URL, "https://cxsecurity.com/cveproduct/4186") {
		t.Errorf("相对 URL 未规范化: %s", page.Entries[2].URL)
	}
	if page.Entries[0].Name != "A+ php scripts news management system" {
		t.Errorf("名称不匹配: %s", page.Entries[0].Name)
	}
}

// 辅助：strings.HasPrefix 的简写，避免引入额外 import
func startsWith(s, prefix string) bool {
	return len(s) >= len(prefix) && s[:len(prefix)] == prefix
}

// dictVendorHTMLFixture 模拟 /cvevendors/A/ 字典页
var dictVendorHTMLFixture = `<html><body>
<table border="0">
<tr>
<td><a href="https://cxsecurity.com/cvevendor/2502/a_2d_a_2d_s/">A-a-s application access server</a></td>
<td></td>
<td><a href="https://cxsecurity.com/cvevendor/5131/a_2d_blog/">A-blog</a></td>
</tr>
</table>
</body></html>`

func TestParseDictPage_Vendor(t *testing.T) {
	p := NewParser()
	page, err := p.ParseDictPage(dictVendorHTMLFixture, "vendor", "A")
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if len(page.Entries) != 2 {
		t.Fatalf("期望 2 个厂商条目，实际 %d", len(page.Entries))
	}
	// vendor 类型不应误匹配 product 链接
	for _, e := range page.Entries {
		if e.Type != "vendor" {
			t.Errorf("期望类型 vendor，实际 %s", e.Type)
		}
	}
}

func TestParseDictPage_EmptyHTML(t *testing.T) {
	p := NewParser()
	_, err := p.ParseDictPage("   ", "product", "A")
	if err == nil {
		t.Error("空 HTML 期望返回错误")
	}
}
