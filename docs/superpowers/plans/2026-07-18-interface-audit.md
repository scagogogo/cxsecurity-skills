# cxsecurity.com 接口审计结论 (2026-07-18)

通过 robots.txt、首页导航、mapastrony、`*pl` 路径探测得出的接口覆盖审计。

## 已封装（14 个，真实可用）

| 接口 | 路径 | SDK 方法 |
|------|------|---------|
| 分类漏洞列表 | /bugs/ /tricks/ /dorks/ /exploit/ /cvelist/ /cwelist/ | CrawlCategory |
| 漏洞详情 | /issue/WLB-xxx | CrawlVulnerabilityDetail |
| CVE 详情 | /cveshow/CVE-xxx | CrawlCveDetail |
| 关键词搜索 | /search/wlb/... | SearchVulnerabilities |
| CVE 内容搜索 | /search/cve/... | SearchByCve |
| 作者档案 | /author/xxx | CrawlAuthor |
| CWE 列表 | /cwe/CWE-xxx | CrawlCweList |
| 研究员排行 | /best/N/ | CrawlRanking |
| RSS 订阅 | /wlb/rss/* | CrawlRss |
| CVEMAP | /cvemap/N/ | CrawlCveMap |
| CWE 字典 | /allcwe | CrawlCweDict |
| Bogus 假漏洞 | /bogus/N/ | CrawlCategory(bogus) |
| CVE 产品字典 | /cveproducts/X/ | CrawlCveProducts |
| CVE 厂商字典 | /cvevendors/X/ | CrawlCveVendors |

接入隐蔽性客户端后，14 接口 e2e 真实验证 100% 通过（examples/13-e2e-verify）。

## 探查后判定不封装的路径

| 路径 | 探查结论 | 不封装原因 |
|------|---------|-----------|
| /bugspl/ /trickspl/ /boguspl/ /cvemap/pl/ /allcwepl/ | 200，含 table-striped，链接指向 /blad/WLB-xxx | 波兰语本地化镜像，数据与 /bugs/ 等完全相同，仅 URL 前缀 /blad/ 不同，封装等于复制逻辑换前缀，收益极低 |
| /cveproducenci/A/ | 200，395KB | 波兰语版产品字典，等价于 /cveproducts/A/ |
| /cverss/fullmap/ | 200，10字节 "DEPRECATED" | 接口已废弃，返回 DEPRECATED 占位 |
| /ascii/ | 200，重定向首页 | 非 CVE/漏洞数据接口 |
| /search/author/ | 表单页（name="searchwlb"），提交后返回同尺寸页面或重定向首页 | 作者搜索接口不稳定，多次探查均被 IDS 拦截或无结果，不可靠封装（已在 2026-07-17 计划降级跳过）。注意：/author/{id}/ 作者档案接口本身可用且已封装 |
| /wlb/about/ /wlb/add/ /donate/ | 静态页 | 非数据接口，无结构化数据可抓 |

## robots.txt 关键线索

```
Disallow: /ascii/*      → 波兰语 ASCII 镜像，非数据
Disallow: /cverss/*     → CVE RSS（含已废弃的 fullmap）
Disallow: /allcwepl/* /trickspl/* /boguspl/* /bugspl/* /cvemap/pl/*  → 波兰语本地化镜像
Disallow: /cveproducenci/*  → 波兰语产品字典
Sitemap: /mapastrony    → 站点地图页（HTML，非 XML）
```

## 结论

cxsecurity.com 的结构化数据接口已 100% 覆盖，无遗漏的真实数据接口。
robots.txt 中的 Disallow 路径全部为本地化镜像（`*pl`）或已废弃（cverss），
不含未封装的新数据源。

隐蔽性客户端（UA 轮换 + 完整浏览器指纹头 + Cookie Jar + 可选抖动）已使
全部 14 接口突破 IDS 反爬虫，稳定可用。
