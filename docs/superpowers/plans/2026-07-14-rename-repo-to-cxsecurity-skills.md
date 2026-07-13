# 仓库重命名 cxsecurity-crawler → cxsecurity-skills 实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: `superpowers:subagent-driven-development`
> Steps use checkbox (`- [ ]`) syntax.

**Goal:** 将仓库从 `cxsecurity-crawler` 重命名为 `cxsecurity-skills`，包括 Go module 路径、所有 import 引用、文档、CI 配置、.gitignore、GitHub 远程仓库名以及本地文件夹名。

**Architecture:** 重命名分三层推进 — 代码层（go.mod 的 module 路径 + 全部 .go 文件的 import 链）→ 文档层（README badges、clone/cd/go get 示例、.gitignore 编译产物条目）→ 基础设施层（GitHub 远程仓库 rename、本地文件夹 mv、git remote set-url）。每层独立验证：代码层用 `go build ./...` + `go vet` 全量编译验证，文档层用 grep 确认无残留旧名，基础设施层用 `gh repo view` + `git remote -v` 确认新名生效。这样分层是因为 Go 的 module 路径是全局标识符，必须先让代码层编译通过，才能确认重命名无遗漏；而 GitHub rename 与本地 mv 会改变工作目录路径，必须放最后以免中途失效。

**Tech Stack:** Go 1.24.2（go.mod 声明）/ 本地 go1.25.0, Git 2.x, GitHub CLI (gh) 2.x, cobra v1.9.1, goquery v1.10.3

**Risks:**
- 改 module 路径后若遗漏任何 import → `go build` 失败 → 缓解：Task 1 用 `go build ./...` 与 `go vet ./...` 全量验证，并用 `grep -rn "scagogogo/cxsecurity-crawler"` 确认零残留
- `cxsecurity.com` 是外部网站域名（README.md:476、docs/TODO.md:8 出现），绝不能误改 → 缓解：所有替换字符串严格锁定 `scagogogo/cxsecurity-crawler`（module 路径片段）与独立单词 `cxsecurity-crawler`，均不含 `cxsecurity.com`
- `./cxsecurity`（CLI 二进制名，README 多处）不含 `-crawler` 后缀，是独立 CLI 名，保留不改以保护用户已发布的 CLI 使用习惯 → 缓解：grep 仅匹配 `cxsecurity-crawler` 全词，不匹配裸 `cxsecurity`
- 本地文件夹重命名后当前会话工作目录路径失效 → 缓解：Task 3 最后执行，mv 后立即用新路径 `cd` 重置 CWD，并重新设置 git remote URL
- GitHub 远程 rename 需 `gh` CLI 已认证 → 缓解：Task 3 Step 1 先 `gh auth status` 验证，失败则回退为手动提示用户在网页操作

---

### Task 1: 修改 Go module 路径与所有 import 引用

**Depends on:** None
**Files:**
- Modify: `go.mod:1`
- Modify: `main.go:3`
- Modify: `cmd/root.go`、`cmd/cve.go`、`cmd/api.go`、`cmd/author.go`、`cmd/search.go`、`cmd/exploit.go`、`cmd/test_parser.go`（各文件 import 区，1-2 行）
- Modify: `pkg/crawler/parser.go`、`pkg/crawler/crawler.go`、`pkg/crawler/cve_parser.go`、`pkg/crawler/author_parser.go`、`pkg/crawler/detail_parser.go`、`pkg/crawler/list_parser.go`、`pkg/crawler/crawler_test.go`（各文件 import 区，1 行）

- [ ] **Step 1: 修改 go.mod 的 module 路径 — 将 module 声明从旧名改为新名**

```text
文件: go.mod:1（module 声明行，文件首行）

module github.com/scagogogo/cxsecurity-skills
```

- [ ] **Step 2: 修改 main.go 的 import 路径 — 指向新 module 名的 cmd 包**

```go
package main

import "github.com/scagogogo/cxsecurity-skills/cmd"

func main() {
	cmd.Execute()
}
```

- [ ] **Step 3: 批量替换所有 .go 文件中的 import 路径 — 用 sed 统一把 scagogogo/cxsecurity-crawler 改为 scagogogo/cxsecurity-skills**

当前所有 .go 文件中引用旧 module 路径的 import 共两类，去重后为：

```go
"github.com/scagogogo/cxsecurity-crawler/cmd"
"github.com/scagogogo/cxsecurity-crawler/pkg/crawler"
"github.com/scagogogo/cxsecurity-crawler/pkg/model"
```

涉及文件：`cmd/root.go`、`cmd/cve.go`、`cmd/api.go`、`cmd/author.go`、`cmd/search.go`、`cmd/exploit.go`、`cmd/test_parser.go`、`pkg/crawler/parser.go`、`pkg/crawler/crawler.go`、`pkg/crawler/cve_parser.go`、`pkg/crawler/author_parser.go`、`pkg/crawler/detail_parser.go`、`pkg/crawler/list_parser.go`、`pkg/crawler/crawler_test.go`。

Run: `find . -name "*.go" -not -path "./.git/*" -exec sed -i 's#scagogogo/cxsecurity-crawler#scagogogo/cxsecurity-skills#g' {} +`
Expected:
  - Exit code: 0
  - 无报错输出

- [ ] **Step 4: 验证无残留旧名 — grep 全仓库确认 scagogogo/cxsecurity-crawler 已清零**

Run: `grep -rn "scagogogo/cxsecurity-crawler" . --include="*.go" --include="*.mod" --include="*.sum" || echo "ZERO_RESIDUAL"`
Expected:
  - Exit code: 0
  - Output contains: "ZERO_RESIDUAL"（表示 grep 无任何匹配，旧名已全部清除）

- [ ] **Step 5: 验证编译与静态检查通过 — go build 与 go vet 全量通过**

Run: `go build ./... && go vet ./...`
Expected:
  - Exit code: 0
  - Output does NOT contain: "error" 或 "cannot find module" 或 "package github.com/scagogogo/cxsecurity-crawler"

- [ ] **Step 6: 运行单元测试 — 确认重命名未破坏现有测试**

Run: `go test ./pkg/model/... ./pkg/crawler/...`
Expected:
  - Exit code: 0
  - Output contains: "ok" 且 does NOT contain: "FAIL"

- [ ] **Step 7: 提交**
Run: `git add -A && git commit -m "refactor: rename go module from cxsecurity-crawler to cxsecurity-skills"`

---

### Task 2: 更新文档与配置文件中的仓库名引用

**Depends on:** Task 1
**Files:**
- Modify: `README.md`（badge URL 第 3-5 行、clone 第 89 行、cd 第 90 行、go get 第 102 行、import 示例第 200/219/220 行）
- Modify: `.gitignore`（`/cxsecurity-crawler` 条目）

- [ ] **Step 1: 批量替换 README.md 中的仓库引用 — 用 sed 替换 scagogogo/cxsecurity-crawler 与独立词 cxsecurity-crawler**

README.md 中需替换的引用（调研记录的精确行）：

```text
3: [![Go Tests](https://github.com/scagogogo/cxsecurity-skills/actions/workflows/go-test.yml/badge.svg)](https://github.com/scagogogo/cxsecurity-skills/actions/workflows/go-test.yml)
4: [![codecov](https://codecov.io/gh/scagogogo/cxsecurity-skills/branch/main/graph/badge.svg)](https://codecov.io/gh/scagogogo/cxsecurity-skills)
5: [![Example Tests](https://github.com/scagogogo/cxsecurity-skills/actions/workflows/test-examples.yml/badge.svg)](https://github.com/scagogogo/cxsecurity-skills/actions/workflows/test-examples.yml)
89: git clone https://github.com/scagogogo/cxsecurity-skills.git
90: cd cxsecurity-skills
102: go get github.com/scagogogo/cxsecurity-skills
200: import "github.com/scagogogo/cxsecurity-skills/pkg/crawler"
219:     "github.com/scagogogo/cxsecurity-skills/pkg/crawler"
220:     "github.com/scagogogo/cxsecurity-skills/pkg/model"
```

注意：README 中 `./cxsecurity`（如第 93、113、116 行）是 CLI 二进制名，不含 `-crawler` 后缀，**保留不改**；第 476 行 `https://cxsecurity.com/...` 是外部域名，**保留不改**。

Run: `sed -i 's#scagogogo/cxsecurity-crawler#scagogogo/cxsecurity-skills#g; s#cd cxsecurity-crawler#cd cxsecurity-skills#g' README.md`
Expected:
  - Exit code: 0
  - 无报错输出

- [ ] **Step 2: 更新 .gitignore 的编译产物条目 — 将 /cxsecurity-crawler 改为 /cxsecurity-skills**

```text
文件: .gitignore（编译生成文件区块，原 /cxsecurity-crawler 行）

# 编译生成的文件
/crawler
/cve_crawler
/cve_test
/cxsecurity
/cxsecurity-skills
*.exe
```

说明：保留 `/cxsecurity`（CLI 二进制名）与新增 `/cxsecurity-skills`（新仓库名下的潜在编译产物）；移除原 `/cxsecurity-crawler` 条目。

Run: `sed -i 's#^/cxsecurity-crawler$#/cxsecurity-skills#' .gitignore`
Expected:
  - Exit code: 0
  - 无报错输出

- [ ] **Step 3: 验证文档中无残留旧仓库名 — grep 确认 cxsecurity-crawler 词已清除（cxsecurity.com 域名除外）**

Run: `grep -rn "cxsecurity-crawler" README.md .gitignore || echo "ZERO_RESIDUAL"`
Expected:
  - Exit code: 0
  - Output contains: "ZERO_RESIDUAL"

- [ ] **Step 4: 确认 cxsecurity.com 域名未被误改 — grep 验证外部域名仍完整**

Run: `grep -n "cxsecurity.com" README.md docs/TODO.md`
Expected:
  - Exit code: 0
  - Output contains: "cxsecurity.com"（第 476 行与 TODO.md 第 8 行应仍存在）

- [ ] **Step 5: 提交**
Run: `git add README.md .gitignore && git commit -m "docs: update repo references from cxsecurity-crawler to cxsecurity-skills"`

---

### Task 3: 重命名 GitHub 远程仓库与本地文件夹

**Depends on:** Task 1, Task 2
**Files:**
- 无文件修改（基础设施层操作）

- [ ] **Step 1: 验证 gh CLI 已认证 — 确认可执行仓库 rename 操作**

Run: `gh auth status`
Expected:
  - Exit code: 0
  - Output contains: "Logged in to github.com"
  - 若失败：回退为提示用户在 https://github.com/scagogogo/cxsecurity-crawler/settings 手动 rename，然后继续 Step 3

- [ ] **Step 2: 重命名 GitHub 远程仓库 — 用 gh repo rename 将远程仓库名改为 cxsecurity-skills**

Run: `gh repo rename cxsecurity-skills --repo scagogogo/cxsecurity-crawler --yes`
Expected:
  - Exit code: 0
  - Output contains: "cxsecurity-skills"（确认重命名成功）

- [ ] **Step 3: 提交并推送所有本地变更 — 在重命名本地文件夹前确保代码与文档变更已入库**

Run: `git push origin main`
Expected:
  - Exit code: 0
  - Output contains: "main -> main"（或已是最新）

- [ ] **Step 4: 重命名本地文件夹 — 将 cxsecurity-crawler 目录改名为 cxsecurity-skills**

Run: `mv /home/cc11001100/github/scagogogo/cxsecurity-crawler /home/cc11001100/github/scagogogo/cxsecurity-skills`
Expected:
  - Exit code: 0
  - 无报错输出

- [ ] **Step 5: 切换到新路径并更新 git remote URL — 让本地仓库指向新远程地址**

Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git remote set-url origin git@github.com:scagogogo/cxsecurity-skills.git && git remote -v`
Expected:
  - Exit code: 0
  - Output contains: "scagogogo/cxsecurity-skills.git"（origin fetch 与 push 均显示新地址）

- [ ] **Step 6: 验证远程连接正常 — fetch 确认新 remote URL 可达**

Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git fetch origin`
Expected:
  - Exit code: 0
  - Output does NOT contain: "could not find Repository" 或 "fatal"

- [ ] **Step 7: 验证仓库在新路径下完整可用 — build + test 全量通过**

Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && go build ./... && go test ./pkg/model/... ./pkg/crawler/...`
Expected:
  - Exit code: 0
  - Output contains: "ok" 且 does NOT contain: "FAIL"

- [ ] **Step 8: 提交最终状态确认 — 无未提交变更，工作区干净**

Run: `cd /home/cc11001100/github/scagogogo/cxsecurity-skills && git status --short`
Expected:
  - Exit code: 0
  - 无输出（工作区干净，重命名全部完成）
