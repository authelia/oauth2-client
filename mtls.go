// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"context"
	"crypto/tls"
	"fmt"
	"net/http"
	"slices"
)

type tlsClientAuth struct {
	method string
}

// TLSClientAuth returns the 'tls_client_auth' method of RFC 8705 Section 2.1, with which the client authenticates with
// a certificate which a certificate authority issued, and which the server knows by its subject.
//
// Only the client ID is sent. The certificate is the one which Config.HTTPClient presents in the TLS connection, see
// [HTTPClientWithCertificate], so Config.HTTPClient is required. It turns [Config.MutualTLS] on.
func TLSClientAuth() ClientAuth {
	return tlsClientAuth{method: methodTLSClientAuth}
}

// SelfSignedTLSClientAuth returns the 'self_signed_tls_client_auth' method of RFC 8705 Section 2.2, with which the
// client authenticates with a certificate whose public key was registered with the server, and whose issuer does not
// matter.
//
// Only the client ID is sent. The certificate is the one which Config.HTTPClient presents in the TLS connection, see
// [HTTPClientWithCertificate], so Config.HTTPClient is required. It turns [Config.MutualTLS] on.
func SelfSignedTLSClientAuth() ClientAuth {
	return tlsClientAuth{method: methodSelfSignedTLSClientAuth}
}

// Methods implements [ClientAuth].
func (a tlsClientAuth) Methods() []string {
	return []string{a.method}
}

// SigningAlg implements [ClientAuth].
func (a tlsClientAuth) SigningAlg() SigningAlg {
	return ""
}

// Authenticate implements [ClientAuth].
func (a tlsClientAuth) Authenticate(_ context.Context, req *AuthRequest) error {
	req.Form.Set(paramClientID, req.ClientID)

	return nil
}

// HTTPClientWithCertificate returns a copy of base which presents certificate in every TLS connection, for
// Config.HTTPClient and for a client of an API which needs the certificate to which a token is bound. A nil base is a
// client with a timeout of 10 seconds. The settings of base and its transport are not changed, though net/http prepares
// the transport as it does before its first request. The copy has a transport of its own, with its own connections, and
// when base has a TLS session cache the copy has a new one of its own, so that neither resumes a session of the other.
// What else the copy shares with base, such as its Jar of cookies, its Proxy and its callbacks, is shared by design: a
// Jar whose cookies identify the client does so for both.
//
// With another method than [TLSClientAuth] or [SelfSignedTLSClientAuth], which turn it on, also set [Config.MutualTLS].
// Without it the requests go to the ordinary endpoints of the metadata and not to its aliases for mutual TLS, where the
// server may not ask for the certificate. There is then no error, and the tokens may not be bound to the certificate.
//
// The certificate is presented to every server which asks for one, whichever certificate authorities it names, and also
// for discovery and the keys, unless [Config.FetchClient] makes those requests. It replaces any
// certificate which the transport of base had. A caller whose certificate rotates, or which wants to present it to some
// servers only, sets the GetClientCertificate of a transport of its own instead. A proxy which is reached with 'https'
// and asks for a certificate gets it too.
//
// The transport of base must be an [http.Transport] without a DialTLSContext or DialTLS, which ignore the TLS
// configuration, or nil, which is [http.DefaultTransport]. Anything else is [ErrConfigInvalid], and so is a certificate
// without a certificate chain or private key.
func HTTPClientWithCertificate(base *http.Client, certificate tls.Certificate) (*http.Client, error) {
	if len(certificate.Certificate) == 0 || certificate.PrivateKey == nil {
		return nil, fmt.Errorf("%w: the certificate needs a certificate chain and a private key", ErrConfigInvalid)
	}

	client := http.Client{Timeout: defaultHTTPTimeout}
	if base != nil {
		client = *base
	}

	roundTripper := client.Transport
	if roundTripper == nil {
		roundTripper = http.DefaultTransport
	}

	original, ok := roundTripper.(*http.Transport)

	switch {
	case !ok || original == nil:
		return nil, fmt.Errorf("%w: the transport of the http client must be an *http.Transport", ErrConfigInvalid)
	case original.DialTLSContext != nil || original.DialTLS != nil: //nolint:staticcheck // DialTLS is deprecated and still used.
		return nil, fmt.Errorf("%w: the transport of the http client dials TLS itself, which ignores the certificate", ErrConfigInvalid)
	}

	transport := original.Clone()

	if transport.TLSClientConfig == nil {
		// ASVS v5.0.0-12.1.1: TLS 1.2 is the oldest version.
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	// A resumed session keeps the identity of the handshake which started it, without asking for a certificate again,
	// so the copy must not share the sessions of base, which tls.Config.Clone does.
	if transport.TLSClientConfig.ClientSessionCache != nil {
		transport.TLSClientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(0)
	}

	// Certificates is not used, as none is sent when the server names authorities which did not issue it, which is
	// usual for a self-signed certificate.
	transport.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &certificate, nil
	}

	// An HTTP/2 which was installed on the transport, such as by http2.ConfigureTransport of golang.org/x/net, may give
	// the connections of the copy to the transport of base, which would then send requests with the certificate. The
	// copy uses the HTTP/2 of net/http instead.
	if transport.TLSNextProto[protocolHTTP2] != nil {
		transport.TLSNextProto = nil
	}

	// net/http does not turn HTTP/2 on by itself for a transport which has a TLS configuration. A copy which offers it,
	// as that of a transport which had it without one does, could not speak it otherwise.
	if slices.Contains(transport.TLSClientConfig.NextProtos, protocolHTTP2) {
		transport.ForceAttemptHTTP2 = true
	}

	client.Transport = transport

	return &client, nil
}

// EndpointAliases are the URLs of endpoints which a client uses instead of the ordinary ones when it uses mutual TLS,
// the 'mtls_endpoint_aliases' of RFC 8705 Section 5. A server has them when only some of its host names or ports ask
// for a client certificate. An empty URL is absent.
type EndpointAliases struct {
	// TokenEndpoint is the alias of [Metadata.TokenEndpoint].
	TokenEndpoint string `json:"token_endpoint,omitzero"`

	// PushedAuthorizationRequestEndpoint is the alias of [Metadata.PushedAuthorizationRequestEndpoint].
	PushedAuthorizationRequestEndpoint string `json:"pushed_authorization_request_endpoint,omitzero"`

	// DeviceAuthorizationEndpoint is the alias of [Metadata.DeviceAuthorizationEndpoint].
	DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint,omitzero"`

	// RevocationEndpoint is the alias of [Metadata.RevocationEndpoint].
	RevocationEndpoint string `json:"revocation_endpoint,omitzero"`

	// IntrospectionEndpoint is the alias of [Metadata.IntrospectionEndpoint].
	IntrospectionEndpoint string `json:"introspection_endpoint,omitzero"`

	// UserInfoEndpoint is the alias of [Metadata.UserInfoEndpoint].
	UserInfoEndpoint string `json:"userinfo_endpoint,omitzero"`
}

func (a EndpointAliases) checkURLs(allowLoopback bool) error {
	return checkMetadataURLs(allowLoopback, a.urls()...)
}

func (a EndpointAliases) urls() []metadataURL {
	return []metadataURL{
		{metadataMTLSEndpointAliases + "." + metadataTokenEndpoint, a.TokenEndpoint},
		{metadataMTLSEndpointAliases + "." + metadataUserInfoEndpoint, a.UserInfoEndpoint},
		{metadataMTLSEndpointAliases + "." + metadataPAREndpoint, a.PushedAuthorizationRequestEndpoint},
	}
}

func (a EndpointAliases) checkOperationURLs(allowLoopback bool) error {
	return checkMetadataURLs(allowLoopback, a.operationURLs()...)
}

func (a EndpointAliases) operationURLs() []metadataURL {
	return []metadataURL{
		{metadataMTLSEndpointAliases + "." + metadataDeviceAuthorizationEndpoint, a.DeviceAuthorizationEndpoint},
		{metadataMTLSEndpointAliases + "." + metadataRevocationEndpoint, a.RevocationEndpoint},
		{metadataMTLSEndpointAliases + "." + metadataIntrospectionEndpoint, a.IntrospectionEndpoint},
	}
}
