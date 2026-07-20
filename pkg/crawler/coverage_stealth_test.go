package crawler

import (
	"errors"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWithStealthJitter(t *testing.T) {
	s := NewStealthClient(WithStealthJitter(1*time.Second, 2*time.Second))
	if s.jitterMin != 1*time.Second || s.jitterMax != 2*time.Second {
		t.Errorf("WithStealthJitter 未生效: %v-%v", s.jitterMin, s.jitterMax)
	}
}

func TestWithStealthHeader(t *testing.T) {
	s := NewStealthClient(WithStealthHeader("X-Test", "v"))
	if s.customHeaders["X-Test"] != "v" {
		t.Error("WithStealthHeader 未生效")
	}
}

func TestStealthClient_GetPage_EmptyBaseURL(t *testing.T) {
	s := NewStealthClient()
	s.baseURL = ""
	s.warmed = true // 跳过预热，直接命中空 baseURL 校验
	_, err := s.GetPage("/x")
	if err == nil {
		t.Error("空 baseURL 应返回错误")
	}
}

// 用 httptest hijack 断连制造网络错误；设 s.warmed=true 跳过预热；jitter=0 加速；backoff 用 1ms 级退避
func TestStealthClient_GetPage_NetErrorExhausted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, _ := w.(http.Hijacker)
		if hj != nil {
			conn, _, _ := hj.Hijack()
			if conn != nil {
				conn.Close()
			}
		}
	}))
	defer srv.Close()
	s := NewStealthClient()
	s.baseURL = srv.URL
	s.warmed = true
	s.jitterMin, s.jitterMax = 0, 0
	s.backoff = newBackoffPolicy(3, time.Millisecond, 10*time.Millisecond, rand.New(rand.NewSource(1)))
	_, err := s.GetPage("/x")
	if err == nil {
		t.Error("网络错误耗尽应返回错误")
	}
}

func TestStealthClient_DumpHeaders_Covered(t *testing.T) {
	s := NewStealthClient()
	m := s.DumpHeaders()
	if m["User-Agent"] == "" {
		t.Error("DumpHeaders 缺 UA")
	}
}

func TestNewCooldownPolicy_Defaults(t *testing.T) {
	p := newCooldownPolicy(0, 0, nil, nil)
	if p.circuitThreshold != 3 {
		t.Errorf("默认 circuitThreshold 应为 3，实际 %d", p.circuitThreshold)
	}
	if p.circuitCooldown != 5*time.Minute {
		t.Errorf("默认 circuitCooldown 应为 5min，实际 %v", p.circuitCooldown)
	}
	if len(p.cooldowns) != 3 {
		t.Errorf("默认 cooldowns 应有 3 档，实际 %d", len(p.cooldowns))
	}
	if p.r == nil {
		t.Error("nil r 应兜底为 newSeededRand()")
	}
}

func TestCooldownPolicy_RecordHit_Escalating(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	p := newCooldownPolicy(3, time.Minute, []time.Duration{10 * time.Millisecond, 20 * time.Millisecond}, r)
	d1, err1 := p.RecordHit()
	d2, err2 := p.RecordHit()
	if err1 != nil || err2 != nil {
		t.Fatalf("未达阈值不应返回 error: err1=%v err2=%v", err1, err2)
	}
	if d1 <= 0 {
		t.Error("首次命中应返回冷却时长 > 0")
	}
	if d2 < d1 {
		t.Errorf("升级冷却应递增: d1=%v d2=%v", d1, d2)
	}
}

func TestCooldownPolicy_RecordHit_CircuitOpen(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	p := newCooldownPolicy(3, time.Minute, []time.Duration{10 * time.Millisecond, 20 * time.Millisecond}, r)
	p.RecordHit()
	p.RecordHit()
	delay, err := p.RecordHit()
	if err != ErrCooldownCircuitOpen {
		t.Errorf("达阈值应返回 ErrCooldownCircuitOpen，实际 err=%v delay=%v", err, delay)
	}
	if delay != 0 {
		t.Errorf("熔断返回 delay 应为 0，实际 %v", delay)
	}
	if p.Allow() {
		t.Error("熔断期间 Allow 应返回 false")
	}
}

func TestCooldownPolicy_RecordSuccessResets(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	p := newCooldownPolicy(3, time.Minute, []time.Duration{10 * time.Millisecond, 20 * time.Millisecond, 30 * time.Millisecond}, r)
	p.RecordHit()
	p.RecordHit()
	p.RecordSuccess()
	d, err := p.RecordHit()
	if err != nil {
		t.Fatalf("重置后单次命中不应熔断: %v", err)
	}
	if d > 12*time.Millisecond {
		t.Errorf("重置后应回到第1档冷却，实际 %v", d)
	}
}

func TestShouldRetry_NilRespNoErr(t *testing.T) {
	if shouldRetry(nil, nil, nil) {
		t.Error("nil resp 无 err 不应重试")
	}
}

func TestShouldRetry_ErrWithBody(t *testing.T) {
	if !shouldRetry(nil, []byte("x"), errors.New("net")) {
		t.Error("有 err 应重试")
	}
}

func TestBackoffPolicy_NextDelayZeroArg(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	b := newBackoffPolicy(3, 100*time.Millisecond, 1*time.Second, r)
	if d := b.nextDelay(0); d != 0 {
		t.Errorf("nextDelay(0) 应返回 0，实际 %v", d)
	}
	if d := b.nextDelay(-1); d != 0 {
		t.Errorf("nextDelay(-1) 应返回 0，实际 %v", d)
	}
}

func TestNewCookieWarmer_NilDoerFallback(t *testing.T) {
	jar := ensureJarCreated(nil)
	w := newCookieWarmer(jar, "https://example.com", nil)
	if w == nil {
		t.Fatal("newCookieWarmer nil doer 应兜底 http.DefaultClient")
	}
}

func TestWarmupOnce_NilJarNoRequest(t *testing.T) {
	w := newCookieWarmer(nil, "https://example.com", func(method, u string) (*http.Response, error) {
		return http.DefaultClient.Get(u)
	})
	if err := w.warmupOnce("UA"); err != nil {
		t.Fatalf("nil jar 不应报错: %v", err)
	}
}

func TestJitterSleep_NilRand(t *testing.T) {
	start := time.Now()
	jitterSleep(nil, 10*time.Millisecond, 20*time.Millisecond)
	elapsed := time.Since(start)
	if elapsed < 10*time.Millisecond {
		t.Errorf("nil rand 抖动 %v 短于下限", elapsed)
	}
	if elapsed > 200*time.Millisecond {
		t.Errorf("nil rand 抖动 %v 远超上限", elapsed)
	}
}

func TestJitterSleep_InvalidRangeReturns(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	start := time.Now()
	jitterSleep(r, 100*time.Millisecond, 50*time.Millisecond)
	if elapsed := time.Since(start); elapsed > 50*time.Millisecond {
		t.Errorf("非法区间应立即返回，实际 %v", elapsed)
	}
}
