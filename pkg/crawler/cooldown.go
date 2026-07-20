package crawler

import (
	"errors"
	"math/rand"
	"sync"
	"time"
)

// ErrCooldownCircuitOpen 熔断开启：连续 IDS 命中达阈值，请求被拒绝
var ErrCooldownCircuitOpen = errors.New("cooldown circuit open: 连续 IDS 命中达阈值，进入熔断冷却")

// cooldownPolicy 自适应 IDS 冷却策略
//
// 状态机：
//
//	命中 IDS → consecutiveHits++ → 若达 circuitThreshold 触发熔断（circuitUntil = now + circuitCooldown）
//	                         否则返回升级冷却时长（按 steps 递增，封顶 cooldowns 末位）
//	请求成功 → consecutiveHits = 0
//	熔断期间 → Allow() 返回 false，请求被拒绝
//
// 所有方法线程安全（StealthClient 单线程使用，但保留锁以防并发扩展）
type cooldownPolicy struct {
	mu               sync.Mutex
	consecutiveHits  int             // 连续 IDS 命中次数
	circuitThreshold int             // 连续命中多少次触发熔断
	circuitUntil     time.Time       // 熔断截止时刻（零值表示未熔断）
	circuitCooldown  time.Duration   // 熔断冷却时长
	cooldowns        []time.Duration // 逐级升级冷却（命中第 n 次用 cooldowns[n-1]，超出取末位）
	r                *rand.Rand      // 抖动随机源（±20%）
}

// newCooldownPolicy 创建冷却策略
// circuitThreshold <=0 默认 3；circuitCooldown <=0 默认 5 分钟
// cooldowns 为空时默认 [30s, 60s, 120s]
func newCooldownPolicy(circuitThreshold int, circuitCooldown time.Duration, cooldowns []time.Duration, r *rand.Rand) cooldownPolicy {
	if circuitThreshold <= 0 {
		circuitThreshold = 3
	}
	if circuitCooldown <= 0 {
		circuitCooldown = 5 * time.Minute
	}
	if len(cooldowns) == 0 {
		cooldowns = []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second}
	}
	if r == nil {
		r = newSeededRand()
	}
	return cooldownPolicy{
		circuitThreshold: circuitThreshold,
		circuitCooldown:  circuitCooldown,
		cooldowns:        cooldowns,
		r:                r,
	}
}

// RecordHit 记录一次 IDS 命中，返回应等待的冷却时长
// 返回的 delay > 0 表示冷却后可重试；返回 ErrCooldownCircuitOpen 表示已熔断，不应重试
func (c *cooldownPolicy) RecordHit() (delay time.Duration, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.consecutiveHits++
	if c.consecutiveHits >= c.circuitThreshold {
		c.circuitUntil = time.Now().Add(c.circuitCooldown)
		return 0, ErrCooldownCircuitOpen
	}
	// 命中第 n 次用 cooldowns[n-1]，超出取末位
	idx := c.consecutiveHits - 1
	if idx >= len(c.cooldowns) {
		idx = len(c.cooldowns) - 1
	}
	base := c.cooldowns[idx]
	jitter := applyJitter(base, c.r)
	return jitter, nil
}

// RecordSuccess 请求成功时调用，重置连续命中计数
func (c *cooldownPolicy) RecordSuccess() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.consecutiveHits = 0
}

// Allow 判定当前是否允许发请求（熔断未开启返回 true）
func (c *cooldownPolicy) Allow() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.circuitUntil.IsZero() {
		return true
	}
	if time.Now().After(c.circuitUntil) {
		// 熔断冷却已过，自动恢复并重置计数
		c.circuitUntil = time.Time{}
		c.consecutiveHits = 0
		return true
	}
	return false
}
