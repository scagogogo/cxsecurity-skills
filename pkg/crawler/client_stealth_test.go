package crawler

import (
	"testing"
	"time"
)

func TestNewClient_DefaultStealthEnabled(t *testing.T) {
	c := NewClient()
	if c.profile.UserAgent == "" {
		t.Error("NewClient 未选定浏览器指纹（profile.UserAgent 为空）")
	}
	if c.rand == nil {
		t.Error("NewClient 未初始化随机源")
	}
	if c.cookieJar == nil {
		t.Error("NewClient 未启用 Cookie Jar")
	}
	if c.client.Jar == nil {
		t.Error("http.Client 未挂载 Cookie Jar")
	}
	if c.jitterMin != 0 || c.jitterMax != 0 {
		t.Errorf("默认抖动范围应为 0（关闭），实际: min=%v max=%v", c.jitterMin, c.jitterMax)
	}
}

func TestNewClient_ProfileFixedAcrossInstance(t *testing.T) {
	// 同一实例多次取 profile 应相同（生命周期内固定）
	// browserProfile 含 slice 字段不可直接 !=，按 UA 比对
	c := NewClient()
	firstUA := c.profile.UserAgent
	for i := 0; i < 10; i++ {
		if c.profile.UserAgent != firstUA {
			t.Fatal("同一 Client 实例的 profile 不应变化")
		}
	}
}

func TestWithJitter_CustomRange(t *testing.T) {
	c := NewClient(WithJitter(100*time.Millisecond, 200*time.Millisecond))
	if c.jitterMin != 100*time.Millisecond || c.jitterMax != 200*time.Millisecond {
		t.Errorf("自定义抖动范围错误: min=%v max=%v", c.jitterMin, c.jitterMax)
	}
}

func TestWithJitter_DisableJitter(t *testing.T) {
	c := NewClient(WithJitter(0, 0))
	if c.jitterMin != 0 || c.jitterMax != 0 {
		t.Errorf("关闭抖动后范围非零: min=%v max=%v", c.jitterMin, c.jitterMax)
	}
}

func TestNewClient_RandomUADiversity(t *testing.T) {
	// 多次创建实例应能覆盖池中不同 UA（统计性验证，允许少数未命中）
	seen := make(map[string]bool)
	for i := 0; i < 50; i++ {
		c := NewClient()
		seen[c.profile.UserAgent] = true
	}
	// 池有 7 个，50 次创建至少应命中 3 个不同 UA
	if len(seen) < 3 {
		t.Errorf("UA 轮换多样性不足: 50 次创建仅命中 %d 个不同 UA", len(seen))
	}
}

func TestNewClient_CheckRedirectSet(t *testing.T) {
	c := NewClient()
	if c.client.CheckRedirect == nil {
		t.Error("未设置 CheckRedirect 策略")
	}
}
