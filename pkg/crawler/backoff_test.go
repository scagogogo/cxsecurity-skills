package crawler

import (
	"errors"
	"math"
	"math/rand"
	"net/http"
	"net/url"
	"testing"
	"time"
)

func TestBackoffPolicy_NextDelayExponential(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	b := newBackoffPolicy(3, 100*time.Millisecond, 10*time.Second, r)
	// attempt 1: ~100ms，attempt 2: ~200ms，attempt 3: ~400ms（含抖动）
	d1 := b.nextDelay(1)
	d2 := b.nextDelay(2)
	d3 := b.nextDelay(3)
	if d1 >= d2 || d2 >= d3 {
		t.Errorf("退避应递增: d1=%v d2=%v d3=%v", d1, d2, d3)
	}
	// 不应超过 maxDelay * 1.2（抖动上限）
	if d3 > 12*time.Second {
		t.Errorf("退避 %v 超过上限", d3)
	}
}

func TestBackoffPolicy_CappedAtMaxDelay(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	b := newBackoffPolicy(10, time.Second, 2*time.Second, r)
	// attempt 20 远超 cap
	d := b.nextDelay(20)
	if d > 3*time.Second {
		t.Errorf("应被 maxDelay 截断，实际 %v", d)
	}
}

func TestBackoffPolicy_DefaultsOnZero(t *testing.T) {
	b := newBackoffPolicy(0, 0, 0, nil)
	if b.maxAttempts != 3 {
		t.Errorf("默认 maxAttempts 应为 3，实际 %d", b.maxAttempts)
	}
	if b.baseDelay != 500*time.Millisecond {
		t.Errorf("默认 baseDelay 应为 500ms，实际 %v", b.baseDelay)
	}
	if b.maxDelay != 10*time.Second {
		t.Errorf("默认 maxDelay 应为 10s，实际 %v", b.maxDelay)
	}
	if b.r == nil {
		t.Error("nil r 应兜底创建随机源")
	}
}

func TestBackoffPolicy_NextDelayZeroOnNonPositive(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	b := newBackoffPolicy(3, 100*time.Millisecond, 10*time.Second, r)
	if d := b.nextDelay(0); d != 0 {
		t.Errorf("attempt<=0 应返回 0，实际 %v", d)
	}
	if d := b.nextDelay(-1); d != 0 {
		t.Errorf("attempt<0 应返回 0，实际 %v", d)
	}
}

func TestShouldRetry_ServerError(t *testing.T) {
	resp := &http.Response{StatusCode: 503, Request: &http.Request{URL: &url.URL{Path: "/wlb/"}}}
	if !shouldRetry(resp, nil, nil) {
		t.Error("5xx 应重试")
	}
}

func TestShouldRetry_IDSBlockNotRetried(t *testing.T) {
	body := []byte("<title>Security check</title>recaptcha")
	resp := &http.Response{StatusCode: 200, Request: &http.Request{URL: &url.URL{Path: "/ids/block/x"}}}
	if shouldRetry(resp, body, nil) {
		t.Error("IDS 拦截页不应重试（退避无效）")
	}
}

func TestShouldRetry_OKNotRetried(t *testing.T) {
	body := make([]byte, 58000)
	resp := &http.Response{StatusCode: 200, Request: &http.Request{URL: &url.URL{Path: "/wlb/"}}}
	if shouldRetry(resp, body, nil) {
		t.Error("正常 200 不应重试")
	}
}

func TestShouldRetry_NetworkError(t *testing.T) {
	if !shouldRetry(nil, nil, errors.New("connection reset")) {
		t.Error("网络错误应重试")
	}
}

func TestRandFloat_NilSafe(t *testing.T) {
	if got := randFloat(nil); math.IsNaN(got) {
		t.Error("nil r 不应返回 NaN")
	}
	if got := randFloat(nil); got != 0.5 {
		t.Errorf("nil r 应返回 0.5，实际 %v", got)
	}
}
