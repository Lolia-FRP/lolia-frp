package vhost

import (
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHTTPSRedirectorRedirect(t *testing.T) {
	r := NewHTTPSRedirector(443)
	r.Add("a.example.com")

	// registered domain, port stripped from host, path and query preserved
	req := httptest.NewRequest("GET", "http://a.example.com:8080/foo?x=1", nil)
	rw := httptest.NewRecorder()
	require.True(t, r.Redirect(rw, req))
	require.Equal(t, 301, rw.Code)
	require.Equal(t, "https://a.example.com/foo?x=1", rw.Header().Get("Location"))

	// unknown domain is not handled
	req = httptest.NewRequest("GET", "http://b.example.com/", nil)
	require.False(t, r.Redirect(httptest.NewRecorder(), req))
}

func TestHTTPSRedirectBeforeUnmatchedRoute404(t *testing.T) {
	r := NewHTTPSRedirector(8443)
	r.Add("a.example.com")
	rp := NewHTTPReverseProxy(HTTPReverseProxyOptions{HTTPSRedirector: r}, NewRouters())
	request := func(host string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/path?q=1", nil)
		req.Host = host
		rw := httptest.NewRecorder()
		rp.ServeHTTP(rw, req)
		return rw
	}
	require.Equal(t, "https://a.example.com:8443/path?q=1", request("a.example.com").Header().Get("Location"))
	require.Equal(t, 404, request("b.example.com").Code)
	require.NoError(t, rp.Register(RouteConfig{Domain: "a.example.com", Username: "user"}))
	require.Equal(t, 401, request("a.example.com").Code)
}

func TestHTTPSRedirectorNonDefaultPort(t *testing.T) {
	r := NewHTTPSRedirector(8443)
	r.Add("a.example.com")

	req := httptest.NewRequest("GET", "http://a.example.com/", nil)
	rw := httptest.NewRecorder()
	require.True(t, r.Redirect(rw, req))
	require.Equal(t, "https://a.example.com:8443/", rw.Header().Get("Location"))
}

func TestHTTPSRedirectorRefCount(t *testing.T) {
	r := NewHTTPSRedirector(443)
	r.Add("a.example.com")
	r.Add("a.example.com")

	r.Remove("a.example.com")
	require.True(t, r.match("a.example.com"), "domain removed while another proxy still references it")

	r.Remove("a.example.com")
	require.False(t, r.match("a.example.com"))
}
