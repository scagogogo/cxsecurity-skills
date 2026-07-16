package crawler

import (
	"os"
	"strings"
	"testing"
)

func TestParseCveSearchPage_RealSample(t *testing.T) {
	html, err := os.ReadFile("/tmp/search_cve_real.html")
	if err != nil {
		t.Skipf("跳过：真实样本文件不存在 (%v)", err)
	}

	parser := &Parser{}
	result, err := parser.ParseCveSearchPage(string(html))
	if err != nil {
		t.Fatalf("ParseCveSearchPage()返回错误: %v", err)
	}

	if len(result.Items) == 0 {
		t.Fatal("真实样本解析出 0 条结果，期望至少 1 条")
	}

	// 所有条目都必须是合法 CVE 编号
	for _, item := range result.Items {
		if !strings.HasPrefix(item.CveID, "CVE-") {
			t.Errorf("CveID 不是合法 CVE 编号: %s", item.CveID)
		}
		if !strings.Contains(item.URL, "/cveshow/") {
			t.Errorf("URL 不包含 /cveshow/: %s", item.URL)
		}
	}

	// 验证去重：用 map 检查无重复 CveID
	seen := make(map[string]int)
	for _, item := range result.Items {
		seen[item.CveID]++
	}
	for cve, count := range seen {
		if count > 1 {
			t.Errorf("结果中存在重复的 CVE 编号: %s 出现 %d 次", cve, count)
		}
	}

	t.Logf("真实样本解析出 %d 条去重后的 CVE 结果", len(result.Items))
}

func TestParseCveSearchPage_Synthetic(t *testing.T) {
	html := `
<html><body>
<div>
  <a href="/cveshow/CVE-2024-10115/">CVE-2024-10115</a>
  <a href="/cveshow/CVE-2024-47779/">CVE-2024-47779</a>
  <a href="/cveshow/CVE-2023-45817/">Some Title Text</a>
  <!-- 重复链接，应被去重 -->
  <a href="/cveshow/CVE-2024-10115/">CVE-2024-10115</a>
  <!-- 非 CVE 链接，应忽略 -->
  <a href="/cveshow/not-a-cve/">invalid</a>
  <a href="/issue/WLB-2024-0001/">WLB entry</a>
</div>
</body></html>`

	parser := &Parser{}
	result, err := parser.ParseCveSearchPage(html)
	if err != nil {
		t.Fatalf("ParseCveSearchPage()返回错误: %v", err)
	}

	if len(result.Items) != 3 {
		t.Fatalf("条目数量不匹配: 期望 3, 实际 %d", len(result.Items))
	}

	// 第一条：相对路径补全为完整 URL
	first := result.Items[0]
	if first.CveID != "CVE-2024-10115" {
		t.Errorf("第1条 CveID 不匹配: 期望 CVE-2024-10115, 实际 %s", first.CveID)
	}
	if first.URL != "https://cxsecurity.com/cveshow/CVE-2024-10115/" {
		t.Errorf("第1条 URL 未补全: %s", first.URL)
	}
	if first.Title != "CVE-2024-10115" {
		t.Errorf("第1条 Title 不匹配: %s", first.Title)
	}

	// 第三条：Title 取链接文本
	third := result.Items[2]
	if third.CveID != "CVE-2023-45817" {
		t.Errorf("第3条 CveID 不匹配: %s", third.CveID)
	}
	if third.Title != "Some Title Text" {
		t.Errorf("第3条 Title 应为链接文本: 期望 'Some Title Text', 实际 %s", third.Title)
	}
}

func TestParseCveSearchPage_EmptyContent(t *testing.T) {
	parser := &Parser{}
	_, err := parser.ParseCveSearchPage("")
	if err == nil {
		t.Error("空 HTML 应返回错误，实际返回 nil")
	}

	_, err = parser.ParseCveSearchPage("   \n\t  ")
	if err == nil {
		t.Error("纯空白 HTML 应返回错误，实际返回 nil")
	}
}

func TestParseCveSearchPage_NoCveLinks(t *testing.T) {
	html := `<html><body><a href="/issue/WLB-2024-0001/">WLB</a><p>no cve here</p></body></html>`
	parser := &Parser{}
	result, err := parser.ParseCveSearchPage(html)
	if err != nil {
		t.Fatalf("无 CVE 链接的页面不应报错: %v", err)
	}
	if len(result.Items) != 0 {
		t.Errorf("无 CVE 链接应返回 0 条，实际 %d", len(result.Items))
	}
	// Items 应为非 nil 空切片，便于调用方 JSON 序列化为 []
	if result.Items == nil {
		t.Error("Items 不应为 nil（应初始化为空切片）")
	}
}
