package crawler

import (
	"testing"

	utls "github.com/refraction-networking/utls"
)

func TestUtlsClientHelloID_Mapping(t *testing.T) {
	cases := []struct {
		profileID string
		expected  utls.ClientHelloID
	}{
		{"HelloChrome_120", utls.HelloChrome_120},
		{"HelloFirefox_120", utls.HelloFirefox_120},
		{"HelloIOS_14", utls.HelloIOS_14},
		{"unknown", utls.HelloChrome_120}, // 兜底
		{"", utls.HelloChrome_120},
	}
	for _, c := range cases {
		got := utlsClientHelloID(c.profileID)
		if got.Client != c.expected.Client {
			t.Errorf("profileID=%s 期望 Client=%s 实际=%s", c.profileID, c.expected.Client, got.Client)
		}
	}
}

func TestNewStealthTransport_NotNil(t *testing.T) {
	rt := newStealthTransport("HelloChrome_120")
	if rt == nil {
		t.Fatal("newStealthTransport 返回 nil")
	}
}
