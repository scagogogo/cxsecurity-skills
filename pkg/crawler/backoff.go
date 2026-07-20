package crawler

import (
	"math"
	"math/rand"
	"net/http"
	"time"
)

// backoffPolicy 指数退避策略
type backoffPolicy struct {
	maxAttempts int           // 最大尝试次数（含首次）
	baseDelay   time.Duration // 基础延迟
	maxDelay    time.Duration // 单次退避上限
	r           *rand.Rand    // 抖动随机源
}

// newBackoffPolicy 创建退避策略。maxAttempts <=0 时默认 3
func newBackoffPolicy(maxAttempts int, baseDelay, maxDelay time.Duration, r *rand.Rand) backoffPolicy {
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	if baseDelay <= 0 {
		baseDelay = 500 * time.Millisecond
	}
	if maxDelay <= 0 {
		maxDelay = 10 * time.Second
	}
	if r == nil {
		r = newSeededRand()
	}
	return backoffPolicy{maxAttempts: maxAttempts, baseDelay: baseDelay, maxDelay: maxDelay, r: r}
}

// nextDelay 计算第 attempt 次（从 1 开始）失败后的等待时长
// delay = min(maxDelay, baseDelay * 2^(attempt-1)) * (0.8 + 0.4*rand)
func (b backoffPolicy) nextDelay(attempt int) time.Duration {
	if attempt <= 0 {
		return 0
	}
	d := time.Duration(float64(b.baseDelay) * math.Pow(2, float64(attempt-1)))
	if d > b.maxDelay {
		d = b.maxDelay
	}
	// 抖动 ±20%（0.8 ~ 1.2 倍）
	jitter := applyJitter(d, b.r)
	return jitter
}

// randFloat 返回 [0,1)，nil r 返回 0.5
func randFloat(r *rand.Rand) float64 {
	if r == nil {
		return 0.5
	}
	return r.Float64()
}

// applyJitter 对 base 施加 ±20% 抖动，r 为 nil 时取中值 1.0x
func applyJitter(base time.Duration, r *rand.Rand) time.Duration {
	return time.Duration(float64(base) * (0.8 + 0.4*randFloat(r)))
}

// shouldRetry 判定某次响应是否应重试
// IDS 拦截页不重试（重试只会加重封锁），5xx 与网络错误重试
func shouldRetry(resp *http.Response, body []byte, err error) bool {
	if err != nil {
		return true // 网络错误重试
	}
	if resp == nil {
		return false
	}
	// IDS 拦截不重试：退避也无效，应直接返回让上层降速
	if detectIDSBlock(resp, body) {
		return false
	}
	return resp.StatusCode >= 500 && resp.StatusCode < 600
}
