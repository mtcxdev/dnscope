package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strconv"
	"time"
)

type TLSResult struct {
	Address string `json:"address"`
	Status string `json:"status"`
	Subject string `json:"subject,omitempty"`
	Issuer string `json:"issuer,omitempty"`
	NotBefore string `json:"not_before,omitempty"`
	NotAfter string `json:"not_after,omitempty"`
	DaysRemaining int `json:"days_remaining"`
	HostnameValid bool `json:"hostname_valid"`
	Trusted bool `json:"trusted"`
	Error string `json:"error,omitempty"`
}

// This is a certificate inspection connection, not a trusted application
// transport. No application data is transmitted. Verification is performed
// explicitly to allow reporting expired or otherwise untrusted certificates.
func inspectTLS(ctx context.Context, target string, port int, timeout time.Duration) TLSResult {
	address := net.JoinHostPort(target, strconv.Itoa(port))
	r := TLSResult{Address: address, Status: "error"}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config: &tls.Config{ServerName: target, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true},
	}
	c, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil { r.Error = err.Error(); return r }
	defer c.Close()
	state := c.(*tls.Conn).ConnectionState()
	if len(state.PeerCertificates) == 0 { r.Error = "No peer certificate"; return r }
	leaf := state.PeerCertificates[0]
	now := time.Now()
	r.Subject = leaf.Subject.String()
	r.Issuer = leaf.Issuer.String()
	r.NotBefore = leaf.NotBefore.UTC().Format(time.RFC3339)
	r.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
	r.DaysRemaining = int(leaf.NotAfter.Sub(now).Hours()/24)
	r.HostnameValid = leaf.VerifyHostname(target) == nil
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] { intermediates.AddCert(cert) }
	// Verify trust and validity independently from the hostname.
	_, err = leaf.Verify(x509.VerifyOptions{Intermediates: intermediates, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	r.Trusted = err == nil
	if err != nil { r.Error = err.Error() }
	r.Status = "valid"
	if !r.HostnameValid || !r.Trusted {
		r.Status = "invalid"
		if r.Error == "" { r.Error = "Hostname verification failed" }
	}
	return r
}
