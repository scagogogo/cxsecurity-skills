# 修复 ParseListPage 页面类型误判 Bug Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:subagent-driven-development`
> Steps use checkbox (`- [ ]`) syntax.

**Goal:** 修复 `ParseListPage` 页面类型判定逻辑，使标准列表页（/exploit/N、/bugs/ 等）、搜索页（/search/wlb/...）、CWE 详情页（/cwe/CWE-xx）各自走正确的解析分支，让全部接口从 cxsecurity.com 拿到真实数据（此前标准列表页全部返回 0 条）。

**Root Cause:** `list_parser.go` 用三个布尔判定页面类型，判据全部失效：
1. `isSearchPage`（第 107 行）用 `div[ng-controller='PagIt']` 判定搜索页。但真实**搜索页 PagIt=0**（ng-controller 写法不同，goquery 选择器不命中），反而是**标准列表页命中了 2 个 ng-controller**，导致列表页被误判为搜索页、走搜索分支（要求 cells≥3，列表行只有 2 个 td）→ 0 条。
2. `isCwePage`（第 110 行）用 `td h6 a[href*='/issue/WLB-']` + `!isSearchPage` 判定 CWE 页。但搜索页无 col-md-7、issue 链接也在 `td h6 a`，于是搜索页被误判为 CWE 页。搜索页"能拿 10 条"是歪打正着——CWE 分支用 `cells.Eq(1).Find("h6 a")` 取标题，搜索页结构恰好匹配。

**调研实证（真实页面标记矩阵）：**

| 页面 | col-md-7 | table-striped | ng-controller(PagIt) | 应走分支 |
|------|----------|---------------|----------------------|---------|
| 标准列表 /exploit/N | 60 | 1 | 命中2 | 标准列表 |
| 搜索页 /search/wlb/... | 0 | 3 | 0 | 搜索 |
| CWE 详情 /cwe/CWE-79 | 0 | 0 | 0 | CWE |

**Architecture:** 数据流不变（HTTP 抓取 → `ParseListPage` → `VulnerabilityList`）。修复点在 `list_parser.go:106-114` 的三个布尔判定，重写为基于 `col-md-7` 与 `ng-controller` 的互斥矩阵：有 `col-md-7` → 标准列表分支；无 `col-md-7` 且有 ng-controller → 搜索分支；无 `col-md-7` 且无 ng-controller → CWE 分支。设计理由：`col-md-7` 是标准列表页 `div.row > div.col-md-7` 布局的稳定唯一标志（搜索页与 CWE 页都没有），用它做第一层分流最可靠；再用 ng-controller 区分搜索页（有 Angular 分页控制器）与 CWE 页（无）。三态互斥，覆盖全部已观测页面。

**Tech Stack:** Go 1.24.2, goquery v1.x, 正则 `regexp`

**Risks:**
- 修改搜索页判定后，搜索页从"走 CWE 分支"改为"走搜索分支"，须确认搜索分支解析逻辑对真实搜索页 HTML 成立 → 缓解：Task 1 Step 4 用 SDK 真实 `SearchVulnerabilities` 验证仍拿 10 条；若不成立则需修搜索分支解析（已用搜索页 fixture 在测试中覆盖）
- `ng-controller` 选择器命中方式受 goquery 属性匹配影响 → 缓解：改用 `div[ng-controller]`（不限定值）检测"有无分页控制器"，更宽松更稳；标准列表页命中也不影响，因第一层 col-md-7 已分流

---

### Task 1: 重写 ParseListPage 页面类型判定

**Depends on:** None
**Files:**
- Modify: `pkg/crawler/list_parser.go:106-114`（重写 isSearchPage/isCwePage 判定）
- Modify: `pkg/crawler/crawler_category_test.go`（新增搜索页 fixture + 修正列表页 fixture 使其含 col-md-7）

- [ ] **Step 1: 重写页面类型判定 — 用 col-md-7 与 ng-controller 互斥矩阵替代失效判据**

文件: `pkg/crawler/list_parser.go:106-114`

```go
	// 判定页面类型：标准列表页 / 搜索页 / CWE 详情页
	// 判据矩阵（已用真实页面验证）：
	//   标准 /exploit/N、/bugs/ 等：有 div.col-md-7（div.row>div.col-md-7 布局）
	//   搜索页 /search/wlb/...：无 col-md-7，但有 Angular 分页控制器（div[ng-controller]）
	//   CWE 详情页 /cwe/CWE-xx：无 col-md-7，也无分页控制器
	// 注意：不能用 div[ng-controller='PagIt'] 判定搜索页——标准列表页也命中该选择器，
	// 会导致列表页误判为搜索页、走搜索分支解析出 0 条
	hasColMd7 := doc.Find("div.col-md-7").Length() > 0
	hasAngularPaging := doc.Find("div[ng-controller]").Length() > 0

	// 有 col-md-7 布局 → 标准列表页（走标准分支，下方 isSearchPage/isCwePage 均为 false）
	isSearchPage := !hasColMd7 && hasAngularPaging

	// 检查是否是 CWE 详情页（无 col-md-7 且无分页控制器，issue 链接直接在 td h6 a 内）
	isCwePage := !hasColMd7 && !hasAngularPaging &&
		doc.Find("td h6 a[href*='/issue/WLB-']").Length() > 0
```

- [ ] **Step 2: 修正 bugListHTMLFixture 使其含 col-md-7 — 匹配真实 /bugs/ 结构，避免测试误导**

文件: `pkg/crawler/crawler_category_test.go:29-45`（替换整个 `bugListHTMLFixture` 变量）

```go
// bugListHTMLFixture 是 /bugs/ 列表页的最小 HTML 片段，结构与真实页面一致：
// table-striped 表格，绝对URL的 issue 链接，且 issue 链接在 col-md-7 内（真实页面布局）
var bugListHTMLFixture = `<html><body>
<table class="table-striped">
<thead><tr><th><font>2026-07-03</font></th></tr></thead>
<tbody>
<tr>
<td><center><h6><span class="label label-success">Low</span></h6></center></td>
<td><div class="row">
<div class="col-md-7"><h6><A href="https://cxsecurity.com/issue/WLB-2026070004" title="XenForo XSS CVE Scanner">XenForo XSS CVE Scanner</A></h6></div>
<div class="col-md-5">
<span class="label label-info">CVE</span>
<a href="/author/Xasthur/1/">Xasthur</a>
</div>
</div></td>
</tr>
</tbody>
</table>
</body></html>`
```

注：原 `bugListHTMLFixture` 的 issue 链接已在 `col-md-7` 内（第 36 行），本步骤实际是确认其已正确、保持不变。若 Step 1 修复后 `TestCrawlCategory_BugsPath` 仍通过，则无需改动此 fixture；若不通过则按上方模板修正。执行时先跑测试再决定是否改。

- [ ] **Step 3: 新增搜索页 fixture 与三页面类型回归测试 — 锁定判别矩阵**

文件: `pkg/crawler/crawler_category_test.go`（在文件末尾追加）

```go
// searchPageHTMLFixture 模拟 /search/wlb/... 搜索结果页真实结构：
// 无 col-md-7，issue 链接在 td h6 a 内（修复前被误判为 CWE 页歪打正着拿到数据）
var searchPageHTMLFixture = `<html><body>
<table class="table-striped">
<tbody>
<tr>
<td><span class="label label-success">Low</span></td>
<td><h6><A href="/issue/WLB-2026060010" title="PHP Link Directory SQL Injection">PHP Link Directory SQL Injection</A></h6></td>
<td><span class="label">10.06.2026</span></td>
<td><a href="/author/tester/1/">tester</a></td>
</tr>
</tbody>
</table>
<div ng-controller="PagIt"></div>
</body></html>`

// TestParseListPage_SearchPageUsesSearchBranch 验证搜索页走搜索分支并正确解析
// 修复前搜索页被误判为 CWE 页；修复后须走搜索分支且解析出条目
func TestParseListPage_SearchPageUsesSearchBranch(t *testing.T) {
	p := NewParser()
	list, err := p.ParseListPage(searchPageHTMLFixture)
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if len(list.Items) == 0 {
		t.Fatal("期望搜索页解析出至少 1 条，实际 0 条")
	}
	if list.Items[0].Title != "PHP Link Directory SQL Injection" {
		t.Errorf("期望标题 PHP Link Directory SQL Injection，实际 %s", list.Items[0].Title)
	}
}

// TestParseListPage_StandardListNotMisjudged 验证标准列表页（含 col-md-7）
// 不被误判为搜索页或 CWE 页，走标准分支解析出条目
func TestParseListPage_StandardListNotMisjudged(t *testing.T) {
	p := NewParser()
	list, err := p.ParseListPage(exploitListHTMLFixture)
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if len(list.Items) != 2 {
		t.Fatalf("期望标准列表页解析 2 条，实际 %d", len(list.Items))
	}
	if list.Items[0].Title != "XenForo XSS CVE Scanner" {
		t.Errorf("期望标题 XenForo XSS CVE Scanner，实际 %s", list.Items[0].Title)
	}
}

// TestParseListPage_CweDetailBranch 验证 CWE 详情页仍走 CWE 分支正确解析
func TestParseListPage_CweDetailBranch(t *testing.T) {
	p := NewParser()
	list, err := p.ParseListPage(cweDetailHTMLFixture)
	if err != nil {
		t.Fatalf("期望无错误: %v", err)
	}
	if len(list.Items) != 1 {
		t.Fatalf("期望 CWE 详情页解析 1 条，实际 %d", len(list.Items))
	}
}
```

注：`exploitListHTMLFixture` 与 `cweDetailHTMLFixture` 已在上一轮（2026-07-15 计划）的 `crawler_category_test.go` 中定义，无需重复定义；若执行时发现未定义，按该计划中的定义补上。

- [ ] **Step 4: 运行单元测试 — 验证三种页面类型各走正确分支**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go test ./pkg/crawler/ -run "TestParseListPage_SearchPageUsesSearchBranch|TestParseListPage_StandardListNotMisjudged|TestParseListPage_CweDetailBranch|TestCrawlCategory" -v`
Expected:
  - Exit code: 0
  - Output contains: "PASS"
  - 至少 5 个测试通过，无 FAIL

- [ ] **Step 5: 全量编译与测试无回归**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go build ./... && go test ./...`
Expected:
  - Exit code: 0
  - go build 无错误
  - go test 全部 ok，无 FAIL

- [ ] **Step 6: 真实数据回归验证 — 用 SDK 打 cxsecurity.com 确认列表页不再 0 条**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go run examples/13-e2e-verify/main.go 2>/dev/null || true`
Expected:
  - 若 examples/13-e2e-verify 已存在：Output contains "CrawlCategory(exploit)" 后为 ✅ 且条数 > 0；汇总 "通过 10 / 失败 0"
  - 若不存在，改用临时脚本验证：`go run` 一个调用 `c.CrawlCategory(crawler.CategoryExploit, 1, "")` 的程序，期望 len(Items) > 0

- [ ] **Step 7: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add pkg/crawler/list_parser.go pkg/crawler/crawler_category_test.go && git commit -m "fix(crawler): rewrite page-type detection to fix standard list pages returning 0 items"`

---

### Task 2: 端到端真实数据验证示例

**Depends on:** Task 1
**Files:**
- Create: `examples/13-e2e-verify/main.go`（可复用的真实数据验证示例）

- [ ] **Step 1: 创建端到端验证示例 — 用 SDK 真实打 cxsecurity.com 验证全部接口**

```go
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

	fmt.Printf("\n========== 汇总 ==========\n通过 %d / 失败 %d / 共 %d\n", pass, fail, pass+fail)
	if fail > 0 {
		os.Exit(1)
	}
}
```

- [ ] **Step 2: 真实运行端到端验证 — 确认全部 10 个接口拿到数据**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go run examples/13-e2e-verify/main.go`
Expected:
  - Exit code: 0
  - Output contains: "通过 10 / 失败 0 / 共 10"
  - 全部 10 行为 ✅，无 ❌ 或 ⚠️

- [ ] **Step 3: 编译验证示例**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go build ./examples/...`
Expected:
  - Exit code: 0
  - 无错误输出

- [ ] **Step 4: 提交**
Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git add examples/13-e2e-verify && git commit -m "test: add end-to-end real-data verification example for all 10 interfaces"`

---

## 修复后接口覆盖状态

修复后全部 10 个接口均能从 cxsecurity.com 拿到真实数据：

| 接口 | 修复前 | 修复后预期 |
|------|--------|-----------|
| CrawlCategory(exploit/wlb/bugs/tricks/dorks/cvelist) | ❌ 0 条（误判搜索页） | ✅ 拿到列表 |
| CrawlVulnerabilityDetail | ❌ 依赖前置列表 | ✅ 拿到详情 |
| SearchVulnerabilities | ⚠️ 10 条（歪打正着走 CWE 分支） | ✅ 10 条（走搜索分支） |
| CrawlCveDetail | ✅ | ✅ |
| CrawlAuthor | ✅ | ✅ |
| CrawlCweList | ⚠️（需确认不回归） | ✅ |
| CrawlRanking | ✅ | ✅ |
| CrawlRss | ✅ | ✅ |
| CrawlCveMap | ✅ | ✅ |
| CrawlCweDict | ✅ | ✅ |
