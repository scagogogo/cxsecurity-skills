package cmd

import (
	"testing"
)

// 各子命令 Run 成功路径（httptest + newCrawler 替换）。
// 失败路径会 os.Exit，仅覆盖成功路径。HTML 用最小有效结构触发解析。

func TestBogusCmd_RunSuccess(t *testing.T) {
	html := `<html><body><div class="col-md-7"><h6><a href="/issue/WLB-2024-0001">Bogus One</a></h6></div><div ng-controller="PagIt"></div></body></html>`
	withTestServer(t, map[string]string{"/bogus": html}, func(_ string) {
		bogusPage = 1
		categoryOutput = ""
		assertNotPanics(t, func() { bogusCmd.Run(bogusCmd, nil) })
	})
}

func TestCveCmd_RunSuccess(t *testing.T) {
	// CrawlCveDetail 走 /cveshow/CVE-xxx；返回最小 CVE 详情 HTML
	html := `<html><body>
	<div class="panel-body"><h4><b>CVE Title</b></h4>
	<div class="well-sm">Risk: <span class="label">High</span></div>
	<div class="well-sm">CVE: <a href="/cveshow/CVE-2024-1">CVE-2024-1</a></div>
	</div></body></html>`
	withTestServer(t, map[string]string{"/cveshow/CVE-2024-1": html}, func(_ string) {
		cveID = "CVE-2024-1"
		cveOutputFile = ""
		assertNotPanics(t, func() { cveCmd.Run(cveCmd, nil) })
	})
}

func TestCveCmd_NoID(t *testing.T) {
	// cveID 为空 → cmd.PrintErr，不 panic 不 exit
	cveID = ""
	cveOutputFile = ""
	assertNotPanics(t, func() { cveCmd.Run(cveCmd, nil) })
}

func TestCweCmd_RunSuccess(t *testing.T) {
	html := `<html><body><table><tr><td h6><a href="/issue/WLB-2024-0001">Title CWE-79</a></td></tr></table></body></html>`
	withTestServer(t, map[string]string{"/cwe/CWE-79": html}, func(_ string) {
		cweID = "CWE-79"
		cweOutput = ""
		assertNotPanics(t, func() { cweCmd.Run(cweCmd, nil) })
	})
}

func TestCweDictCmd_RunSuccess(t *testing.T) {
	html := `<html><body><a href="/cwe/CWE-89" title="SQL Injection">CWE-89</a></body></html>`
	withTestServer(t, map[string]string{"/allcwe": html}, func(_ string) {
		cweDictOutput = ""
		assertNotPanics(t, func() { cweDictCmd.Run(cweDictCmd, nil) })
	})
}

func TestCvemapCmd_RunSuccess(t *testing.T) {
	html := `<html><body><a href="/cveshow/CVE-2024-1">CVE-2024-1</a>
	<script>$scope.totalItems = 25; $scope.currentPage = 1; $scope.perPage = 25;</script>
	</body></html>`
	withTestServer(t, map[string]string{"/cvemap/1/": html}, func(_ string) {
		cvemapPage = 1
		cvemapOutput = ""
		assertNotPanics(t, func() { cvemapCmd.Run(cvemapCmd, nil) })
	})
}

func TestCveproductsCmd_RunSuccess(t *testing.T) {
	html := `<html><body><a href="/cveproduct/P1">Product One</a></body></html>`
	withTestServer(t, map[string]string{"/cveproduct/A": html}, func(_ string) {
		productLetter = "A"
		categoryOutput = ""
		assertNotPanics(t, func() { cveproductsCmd.Run(cveproductsCmd, nil) })
	})
}

func TestCvevendorsCmd_RunSuccess(t *testing.T) {
	html := `<html><body><a href="/cvevendor/V1">Vendor One</a></body></html>`
	withTestServer(t, map[string]string{"/cvevendor/A": html}, func(_ string) {
		vendorLetter = "A"
		categoryOutput = ""
		assertNotPanics(t, func() { cvevendorsCmd.Run(cvevendorsCmd, nil) })
	})
}

func TestAuthorCmd_RunSuccess(t *testing.T) {
	html := `<html><body><h1>tester</h1><img src="/images/flags/us.png"><h4>Reported research: 5</h4></body></html>`
	withTestServer(t, map[string]string{"/author/tester/1/": html}, func(_ string) {
		authorID = "tester"
		authorOutputFile = ""
		authorSilent = true
		assertNotPanics(t, func() { authorCmd.Run(authorCmd, nil) })
	})
}

func TestAuthorCmd_NoID(t *testing.T) {
	authorID = ""
	assertNotPanics(t, func() { authorCmd.Run(authorCmd, nil) })
}

func TestExploitCmd_RunListSuccess(t *testing.T) {
	html := `<html><body><div class="col-md-7"><h6><a href="/issue/WLB-2024-0001">Exploit One</a></h6></div><div ng-controller="PagIt"></div></body></html>`
	withTestServer(t, map[string]string{"/exploit/1": html}, func(_ string) {
		exploitIds = nil
		exploitOutputFile = ""
		exploitFields = "all"
		exploitSilent = true
		assertNotPanics(t, func() { exploitCmd.Run(exploitCmd, nil) })
	})
}

func TestSearchCmd_RunSuccess(t *testing.T) {
	html := `<html><body><table width="100%" border="0" cellpadding="0" cellspacing="0"><tr><td>High</td><td><a href="/issue/WLB-2024-0001">Found</a></td><td>2024-01-01</td><td>auth</td></tr></table><div ng-controller="PagIt"></div></body></html>`
	withTestServer(t, map[string]string{"/search/": html}, func(_ string) {
		searchKeyword = "x"
		searchPerPage = 10
		searchSortOrder = "DESC"
		searchSilent = true
		assertNotPanics(t, func() { searchCmd.Run(searchCmd, nil) })
	})
}

func TestSearchCveCmd_RunSuccess(t *testing.T) {
	html := `<html><body><a href="/cveshow/CVE-2024-1">CVE-2024-1</a></body></html>`
	withTestServer(t, map[string]string{"/search/cve/": html}, func(_ string) {
		searchCveKeyword = "CVE-2024"
		searchCvePage = 1
		searchCvePerPage = 10
		searchCveSortOrder = "DESC"
		searchCveOutput = ""
		assertNotPanics(t, func() { searchCveCmd.Run(searchCveCmd, nil) })
	})
}
