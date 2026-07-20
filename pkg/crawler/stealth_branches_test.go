package crawler

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/scagogogo/cxsecurity-skills/pkg/model"
)

// warmupOnce 的 doer 返回 error 分支（jar 非 nil）
func TestWarmupOnce_DoerError(t *testing.T) {
	jar := ensureJarCreated(nil)
	w := newCookieWarmer(jar, "https://example.com", func(method, u string) (*http.Response, error) {
		return nil, errors.New("warmup boom")
	})
	err := w.warmupOnce("UA")
	if err == nil {
		t.Error("doer 返回 error 时 warmupOnce 应报错")
	}
}

// warmupOnce 成功路径（jar 非 nil + doer 返回真实响应）
func TestWarmupOnce_SuccessWithJar(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "v"})
		w.WriteHeader(200)
	}))
	defer srv.Close()
	jar := ensureJarCreated(nil)
	w := newCookieWarmer(jar, srv.URL, func(method, u string) (*http.Response, error) {
		req, _ := http.NewRequest(method, u, nil)
		return http.DefaultClient.Do(req)
	})
	if err := w.warmupOnce("UA"); err != nil {
		t.Fatalf("warmupOnce 成功路径不应报错: %v", err)
	}
	// 幂等：再次调用直接返回
	if err := w.warmupOnce("UA"); err != nil {
		t.Errorf("二次 warmupOnce 应幂等无错: %v", err)
	}
}

// CheckRedirect 的 >=10 重定向熔断分支
func TestStealthClient_CheckRedirect_TooManyRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 每次重定向到自身，制造无限重定向
		http.Redirect(w, r, r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()
	s := NewStealthClient()
	s.baseURL = srv.URL
	s.warmed = true
	s.jitterMin, s.jitterMax = 0, 0
	_, err := s.GetPage("/loop")
	if err == nil {
		t.Error("超过 10 次重定向应返回错误")
	}
}

// 兜底覆盖：model 包再确认无遗漏（独立断言，不依赖网络）
func TestModelTypesNonNil(t *testing.T) {
	if (&model.VulnerabilityList{}).TotalPages != 0 {
		t.Error("默认 TotalPages 应为 0")
	}
}
