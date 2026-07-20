package crawler

import (
	"errors"
	"testing"
	"time"
)

func TestCooldownPolicy_SingleHitReturnsCooldown(t *testing.T) {
	c := newCooldownPolicy(3, time.Minute, []time.Duration{time.Second, 2 * time.Second, 3 * time.Second}, nil)
	delay, err := c.RecordHit()
	if err != nil {
		t.Fatalf("首次命中不应熔断: %v", err)
	}
	if delay <= 0 || delay > 2*time.Second {
		t.Errorf("首次冷却应在 [0, 2s) 区间（1s ±20%%），实际: %v", delay)
	}
}

func TestCooldownPolicy_EscalatingCooldown(t *testing.T) {
	c := newCooldownPolicy(5, time.Minute, []time.Duration{time.Second, 2 * time.Second, 3 * time.Second}, nil)
	d1, _ := c.RecordHit()
	d2, _ := c.RecordHit()
	if d2 <= d1 {
		t.Errorf("冷却应升级: 第1次 %v, 第2次 %v", d1, d2)
	}
}

func TestCooldownPolicy_CircuitOpensAtThreshold(t *testing.T) {
	c := newCooldownPolicy(3, time.Minute, []time.Duration{time.Second, 2 * time.Second, 3 * time.Second}, nil)
	_, _ = c.RecordHit()
	_, _ = c.RecordHit()
	delay, err := c.RecordHit()
	if !errors.Is(err, ErrCooldownCircuitOpen) {
		t.Fatalf("第3次命中应触发熔断，实际 err: %v, delay: %v", err, delay)
	}
	if c.Allow() {
		t.Error("熔断刚开启时 Allow 应为 false")
	}
}

func TestCooldownPolicy_CircuitRecoversAfterCooldown(t *testing.T) {
	c := newCooldownPolicy(1, 10*time.Millisecond, []time.Duration{time.Second}, nil)
	_, err := c.RecordHit()
	if !errors.Is(err, ErrCooldownCircuitOpen) {
		t.Fatalf("阈值1应立即熔断: %v", err)
	}
	time.Sleep(15 * time.Millisecond)
	if !c.Allow() {
		t.Error("熔断冷却过后 Allow 应恢复 true")
	}
}

func TestCooldownPolicy_SuccessResetsHits(t *testing.T) {
	c := newCooldownPolicy(3, time.Minute, []time.Duration{time.Second, 2 * time.Second, 3 * time.Second}, nil)
	_, _ = c.RecordHit()
	_, _ = c.RecordHit()
	c.RecordSuccess()
	// 重置后连续 2 次命中不应熔断
	_, err := c.RecordHit()
	_, err2 := c.RecordHit()
	if err != nil || err2 != nil {
		t.Errorf("成功重置后 2 次命中不应熔断: %v, %v", err, err2)
	}
}

func TestCooldownPolicy_AllowBeforeAnyHit(t *testing.T) {
	c := newCooldownPolicy(3, time.Minute, nil, nil)
	if !c.Allow() {
		t.Error("未命中过 Allow 应为 true")
	}
}
