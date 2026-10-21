package webbridge

import (
	"net"
	"net/http"
	"strconv"
)

func tlsAuthority(host string, port int) string {
	if port != 443 {
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return "[" + host + "]"
	}
	return host
}

func (s *Server) expectedOrigin(r *http.Request) string {
	if !s.tlsEnabled {
		return s.origin
	}
	authority := r.Host
	if host, port, err := net.SplitHostPort(authority); err == nil && port == "443" {
		authority = tlsAuthority(host, 443)
	}
	return "https://" + authority
}
