package crawler

import (
	"testing"
	"time"
)

func TestWithProxy_ValidURL(t *testing.T) {
	c := NewClient(WithProxy("http://proxy.example.com:8080"))
	if c.client.Transport == nil {
		t.Error("WithProxy 有效 URL 应设置 Transport")
	}
}

func TestWithProxy_InvalidURL(t *testing.T) {
	c := NewClient(WithProxy("://bad-url"))
	if c.client.Transport != nil {
		t.Error("无效 URL 不应设置 Transport")
	}
	if c == nil {
		t.Fatal("client 为 nil")
	}
}

func TestWithProxy_Empty(t *testing.T) {
	c := NewClient(WithProxy(""))
	if c.client.Transport != nil {
		t.Error("空字符串不应设置 Transport")
	}
}

func TestWithCustomParser(t *testing.T) {
	c := NewCrawler(WithCustomParser(NewParser()))
	if c.parser == nil {
		t.Error("WithCustomParser 未设置 parser")
	}
}

func TestClient_DumpHeaders(t *testing.T) {
	c := NewClient()
	m := c.DumpHeaders()
	if len(m) == 0 {
		t.Fatal("DumpHeaders 返回空 map")
	}
	if m["User-Agent"] == "" {
		t.Error("DumpHeaders 缺 User-Agent")
	}
	if m["Accept"] == "" {
		t.Error("DumpHeaders 缺 Accept")
	}
	if m["Accept-Language"] == "" {
		t.Error("DumpHeaders 缺 Accept-Language")
	}
}

func TestNewClient_AllOptions(t *testing.T) {
	c := NewClient(
		WithTimeout(7*time.Second),
		WithRetry(5, 200*time.Millisecond),
		WithHeader("X-Test", "v"),
		WithJitter(1*time.Second, 2*time.Second),
	)
	if c.client.Timeout != 7*time.Second {
		t.Errorf("Timeout 错误: %v", c.client.Timeout)
	}
	if c.maxRetries != 5 {
		t.Errorf("maxRetries 错误: %d", c.maxRetries)
	}
	if c.retryDelay != 200*time.Millisecond {
		t.Errorf("retryDelay 错误: %v", c.retryDelay)
	}
	if c.customHeaders["X-Test"] != "v" {
		t.Error("WithHeader 未生效")
	}
	if c.jitterMin != 1*time.Second || c.jitterMax != 2*time.Second {
		t.Errorf("Jitter 错误: %v-%v", c.jitterMin, c.jitterMax)
	}
}

func TestNewClient_RetryZeroIgnored(t *testing.T) {
	c := NewClient(WithRetry(0, 0))
	if c.maxRetries != 3 {
		t.Errorf("WithRetry(0,0) 不应改 maxRetries，默认应为 3，实际 %d", c.maxRetries)
	}
	if c.retryDelay != 500*time.Millisecond {
		t.Errorf("WithRetry(0,0) 不应改 retryDelay，默认应为 500ms，实际 %v", c.retryDelay)
	}
}
