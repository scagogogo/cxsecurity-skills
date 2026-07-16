# cxsecurity CLI 参考

`cxcrawler` 基于 Cobra 封装，所有子命令支持 `-o` 保存 JSON、表格化终端输出。

## 全局说明
- 编译：`go build -o cxcrawler .`
- 帮助：`cxcrawler --help` 或 `cxcrawler <子命令> --help`
- 通用 flag：`-o, --output` 结果保存为 JSON

## 子命令清单

### category — 按分类爬取漏洞列表
```bash
cxcrawler category -t <type> -p <page> -o out.json
```
`-t` 可选：wlb/bugs/tricks/dorks/cvelist/cwelist/exploit/bogus；`-p` 页码（exploit/bogus 生效）。

### exploit — 爬取 exploit 漏洞列表
```bash
cxcrawler exploit -p 1
```

### bogus — 爬取 Fake Notes 假漏洞列表
```bash
cxcrawler bogus -p 1
```

### cve — 查询 CVE 详情
```bash
cxcrawler cve -i CVE-2024-3094
```

### search — 关键词搜索漏洞
```bash
cxcrawler search -k "sql injection" -p 1
```

### search-cve — 按 CVE 内容搜索
```bash
cxcrawler search-cve -k CVE-2024 -p 0 -n 10 -s DESC -o out.json
```
走 `/search/cve/...` 端点，返回去重后的 cveshow CVE 链接列表，与 `search`（按标题搜索 WLB）互补。`-p` 页码从 0 开始。

### author — 查询作者档案
```bash
cxcrawler author -i KingSkrupellos
```

### cwe — 按 CWE 检索漏洞列表
```bash
cxcrawler cwe -i CWE-79
```

### ranking — 研究员排行
```bash
cxcrawler ranking -p 1
```

### rss — RSS 订阅
```bash
cxcrawler rss -t all
```
`-t` 可选：all/vulnerabilities/exploit/dorks。

### cvemap — CVEMAP 列表
```bash
cxcrawler cvemap -p 1
```

### cwe-dict — CWE 字典
```bash
cxcrawler cwe-dict
```

### cveproducts — CVE 受影响产品字典
```bash
cxcrawler cveproducts -l A
```
`-l` 字母分页 A-Z。

### cvevendors — CVE 厂商字典
```bash
cxcrawler cvevendors -l A
```

### api — 启动 HTTP API 服务
```bash
cxcrawler api
```

### test-parser — 解析器测试
```bash
cxcrawler test-parser
```
