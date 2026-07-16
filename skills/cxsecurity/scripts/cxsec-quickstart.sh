#!/usr/bin/env bash
# cxsecurity 快速验证脚本：编译并运行端到端验证，确认全部 13 个接口真实可用
# 用法: bash skills/cxsecurity/scripts/cxsec-quickstart.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$REPO_ROOT"

echo "=== 1. 编译项目 ==="
go build -o /tmp/cxcrawler . && echo "✅ 编译成功"

echo ""
echo "=== 2. 运行端到端验证（13 个接口）==="
go run examples/13-e2e-verify/main.go

echo ""
echo "=== 3. CLI 冒烟测试 ==="
echo "-- category(exploit) --"
/tmp/cxcrawler category -t exploit -p 1 | head -3
echo "-- cveproducts(A) --"
/tmp/cxcrawler cveproducts -l A | head -3
echo "-- cvevendors(A) --"
/tmp/cxcrawler cvevendors -l A | head -3

echo ""
echo "=== 完成 ==="
