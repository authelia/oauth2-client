// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package provider_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"authelia.com/provider/jose"
	"authelia.com/provider/oauth2"
	"authelia.com/provider/oauth2/compose"
	"authelia.com/provider/oauth2/handler/openid"
	"authelia.com/provider/oauth2/handler/rfc7591"
	"authelia.com/provider/oauth2/storage"
	"authelia.com/provider/oauth2/token/jwt"

	"authelia.com/client/oauth2/test/interop/internal/interop"
)

type registration = oauth2.DefaultRegisteredClient

type testProvider struct {
	server   *httptest.Server
	config   *oauth2.Config
	provider oauth2.Provider
	store    *storage.MemoryStore

	key         *rsa.PrivateKey
	userInfoKey *rsa.PrivateKey

	encryptionKey *ecdsa.PrivateKey

	metadata map[string]any

	providerUserInfo bool
	userInfoStepUp   bool

	advertiseIssuer bool

	omitSessionID bool

	acr string
	amr []string

	mu       sync.Mutex
	requests []received
	logouts  []oauth2.BackChannelLogoutResult
}

type received struct {
	path          string
	authorization string
	form          url.Values
	status        int
	errorCode     string

	query       url.Values
	header      http.Header
	certificate string

	responseHeader http.Header
	response       []byte
}

func (r received) authentication() []string {
	var methods []string

	if strings.HasPrefix(r.authorization, "Basic ") {
		methods = append(methods, methodClientSecretBasic)
	} else if r.authorization != "" {
		methods = append(methods, "unknown")
	}

	if r.form.Has(paramClientSecret) {
		methods = append(methods, methodClientSecretPost)
	}

	if r.form.Has(paramClientAssertion) {
		methods = append(methods, paramClientAssertion)
	}

	if len(methods) == 0 {
		methods = append(methods, methodNone)
	}

	return methods
}

func (r received) assertionAlg(t *testing.T) string {
	t.Helper()

	if !r.form.Has(paramClientAssertion) {
		return ""
	}

	signed, err := jose.ParseSignedCompact(r.form.Get(paramClientAssertion), []jose.SignatureAlgorithm{jose.HS256, jose.ES256})
	require.NoError(t, err)

	return signed.Signatures[0].Protected.Algorithm
}

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	return key
}

func newECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return key
}

func signingKeys(public crypto.PublicKey) *jose.JSONWebKeySet {
	return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: public, KeyID: clientSigningKeyID, Algorithm: algES256, Use: "sig"}}}
}

func encryptionKeys(key any, alg string) *jose.JSONWebKeySet {
	return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key, KeyID: clientEncryptionKeyID, Algorithm: alg, Use: "enc"}}}
}

func certificateKeys(certificate *x509.Certificate) *jose.JSONWebKeySet {
	return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{
		Key: certificate.PublicKey, KeyID: "certificate", Use: "sig", Certificates: []*x509.Certificate{certificate},
	}}}
}

func requireJWE[A, E ~string](t *testing.T, compact string, alg A, enc E, key any) string {
	t.Helper()

	require.Len(t, strings.Split(compact, "."), 5, "not a JWE: %s", compact)

	object, err := jose.ParseEncryptedCompact(compact,
		[]jose.KeyAlgorithm{jose.KeyAlgorithm(alg)}, []jose.ContentEncryption{jose.ContentEncryption(enc)})
	require.NoError(t, err)

	inside, err := object.Decrypt(key)
	require.NoError(t, err)

	return string(inside)
}

func keyThumbprint(t *testing.T, encoded []byte) string {
	t.Helper()

	public := jose.JSONWebKey{}
	require.NoError(t, public.UnmarshalJSON(encoded))

	digest, err := public.Thumbprint(crypto.SHA256)
	require.NoError(t, err)

	return base64.RawURLEncoding.EncodeToString(digest)
}

func certificateThumbprint(certificate *x509.Certificate) string {
	return oauth2.X509CertificateSHA256Thumbprint(certificate)
}

func setSecret(client *registration, secret string) {
	client.ClientSecret = oauth2.NewPlainTextClientSecret(secret)
}

func (p *testProvider) enableMutualTLS() {
	alias := func(path string) string { return p.server.URL + pathAlias + path }

	p.config.MTLSEnabled = true
	p.config.EndpointURLs.MutualTLSAliases = oauth2.RFC8705MutualTLSEndpointAliases{
		Token:                      alias(pathToken),
		PushedAuthorizationRequest: alias(pathPAR),
		DeviceAuthorization:        alias(pathDeviceAuthorization),
		Revocation:                 alias(pathRevoke),
		Introspection:              alias(pathIntrospect),
		UserInfo:                   alias(pathUserInfo),
	}
	p.metadata[metadataMTLSEndpointAliases] = p.config.EndpointURLs.MutualTLSAliases
	p.metadata["tls_client_certificate_bound_access_tokens"] = true
	p.metadata[metadataTokenEndpointAuthMethodsSupported] = []string{methodClientSecretBasic, methodTLSClientAuth, methodSelfSignedTLSClientAuth}
}

func boundCertificate(t *testing.T, p *testProvider, accessToken string) string {
	t.Helper()

	requester, err := p.introspect(accessToken)
	require.NoError(t, err)

	session, ok := requester.GetSession().(oauth2.MTLSBoundSession)
	require.True(t, ok)

	return session.GetClientCertificateSHA256Thumbprint()
}

func (p *testProvider) enableDPoP() {
	p.config.DPoPEnabled = true
	p.config.DPoPNonceRequired = true
	p.metadata[metadataDPoPSigningAlgValuesSupported] = []string{algES256}
}

func boundKey(t *testing.T, p *testProvider, accessToken string) string {
	t.Helper()

	requester, err := p.introspect(accessToken)
	require.NoError(t, err)

	session, ok := requester.GetSession().(oauth2.DPoPBoundSession)
	require.True(t, ok)

	return session.GetDPoPJWKThumbprint()
}

func newRegistration(secret, method string) *registration {
	return &registration{
		DefaultClient: &oauth2.DefaultClient{
			ID:           clientID,
			ClientSecret: oauth2.NewPlainTextClientSecret(secret),
			RedirectURIs: []string{redirectURI},
			GrantTypes: []string{
				grantTypeAuthorizationCode, grantTypeRefreshToken, grantTypeClientCredentials, grantTypePassword,
				grantTypeDeviceCode, grantTypeJWTBearer,
			},
			ResponseTypes: []string{responseTypeCode},
			Scopes:        []string{scopeOpenID, scopeOfflineAccess, apiScope},
			Resource:      []string{resourceURI},
		},
		TokenEndpointAuthMethod: method,
	}
}

func newPublicRegistration() *registration {
	client := newRegistration("", methodNone)
	client.ClientSecret, client.Public = nil, true

	return client
}

func newSecretJWTRegistration(secret string) *registration {
	client := newRegistration(secret, methodClientSecretJWT)
	client.TokenEndpointAuthSigningAlg = algHS256

	return client
}

func newPrivateKeyJWTRegistration(public crypto.PublicKey, kid string) *registration {
	client := newRegistration("", methodPrivateKeyJWT)
	client.ClientSecret = nil
	client.TokenEndpointAuthSigningAlg = algES256
	client.JSONWebKeys = &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: public, KeyID: kid, Algorithm: algES256, Use: "sig"},
	}}

	return client
}

func newProvider(t *testing.T, clients ...*registration) *testProvider {
	t.Helper()

	p := &testProvider{key: newRSAKey(t), encryptionKey: newECKey(t), metadata: map[string]any{}, advertiseIssuer: true}
	p.userInfoKey = p.key

	p.store = storage.NewMemoryStore()
	p.store.Users[subject] = storage.MemoryUserRelation{Username: subject, Password: password}

	for _, client := range clients {
		p.store.Clients[client.GetID()] = client
	}

	mux := http.NewServeMux()
	mux.HandleFunc(pathDiscovery, p.discovery(t))
	mux.HandleFunc(pathJWKS, p.jwks(t))
	mux.HandleFunc(pathAuthorize, p.record(t, p.authorize(t)))
	mux.HandleFunc(pathDevice, p.device(t))

	for path, handler := range map[string]http.HandlerFunc{
		pathToken:               p.token(t),
		pathPAR:                 p.par(t),
		pathRegister:            p.register(t),
		pathUserInfo:            p.userInfo(t),
		pathDeviceAuthorization: p.deviceAuthorization(t),
		pathRevoke:              p.revoke(t),
		pathIntrospect:          p.introspection(t),
		pathEndSession:          p.endSession(t),
	} {
		mux.HandleFunc(path, p.record(t, handler))
		mux.HandleFunc(pathAlias+path, p.record(t, handler))
	}

	p.server = httptest.NewUnstartedServer(mux)
	p.server.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	p.server.StartTLS()
	t.Cleanup(p.server.Close)

	p.config = &oauth2.Config{
		GlobalSecret: []byte(interop.RandomSecret(t)),
		Issuer:       p.server.URL,
		EnforcePKCE:  true,

		RFC8628UserVerificationURL:  p.server.URL + pathDevice,
		RFC8628TokenPollingInterval: time.Second,

		RFC7591ClientRegistrationGlobalSecret: []byte(interop.RandomSecret(t)),
		RFC7591ClientRegistrationStrategy:     &rfc7591.DefaultClientRegistrationStrategy{},
		RFC7591ClientRegistrationScopes:       []string{registrationScope},
		EndpointURLs:                          oauth2.EndpointURLs{Registration: p.server.URL + pathRegister},

		DisableSpecialUseAddressGuard: true,
	}

	strategy := &jwt.DefaultStrategy{
		Config: p.config,
		Issuer: jwt.NewDefaultIssuerUnverifiedFromJWKS(&jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: p.key, KeyID: "default", Algorithm: algRS256, Use: "sig"},
			{Key: p.encryptionKey, KeyID: serverEncryptionKeyID, Algorithm: serverEncryptionAlg, Use: "enc"},
		}}),
	}

	p.config.IntrospectionJWTResponseStrategy = strategy
	p.config.BackChannelLogoutTokenStrategy = compose.NewOpenIDConnectStrategy(nil, strategy, p.config)
	p.config.IDTokenValidationStrategy = &openid.DefaultIDTokenValidationStrategy{Strategy: strategy}
	p.config.JWTStrategy = strategy
	p.config.JWTSecuredAuthorizeResponseModeStrategy = strategy

	core := compose.NewOAuth2HMACStrategy(p.config)
	p.config.RFC7591ClientRegistrationEndpointAuthStrategy = rfc7591.NewDefaultEndpointAuthStrategy(p.config, p.store, core, core)

	p.provider = compose.Compose(
		p.config,
		p.store,
		&compose.CommonStrategy{
			CoreStrategy:               core,
			OpenIDConnectTokenStrategy: compose.NewOpenIDConnectStrategy(nil, strategy, p.config),
			Strategy:                   strategy,
		},
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		compose.OpenIDConnectExplicitFactory,
		compose.OAuth2AuthorizeImplicitFactory,
		compose.OpenIDConnectImplicitFactory,
		compose.OpenIDConnectHybridFactory,
		compose.OpenIDConnectRefreshFactory,
		compose.OAuth2TokenIntrospectionFactory,
		compose.OAuth2PKCEFactory,
		compose.PushedAuthorizeHandlerFactory,
		compose.OAuth2ClientCredentialsGrantFactory,
		compose.OAuth2ResourceOwnerPasswordCredentialsFactory, //nolint:staticcheck
		compose.RFC7523AssertionGrantFactory,
		compose.OAuth2TokenRevocationFactory,
		compose.RFC8628DeviceAuthorizeFactory,
		compose.RFC8628DeviceAuthorizeTokenFactory,
		compose.OpenIDConnectDeviceAuthorizeFactory,
		compose.RFC8628UserAuthorizeFactory,
		compose.DPoPAuthorizeFactory,
		compose.DPoPDeviceAuthorizeFactory,
		compose.DPoPTokenFactory,
		compose.RFC8705Factory,
		compose.RFC7591ClientRegistrationFactory,
	)

	return p
}

func (p *testProvider) trustAssertions(public crypto.PublicKey, external string) {
	p.store.RFC7523TrustedIssuers[clientID] = oauth2.RFC7523TrustedIssuer{
		Issuer:      clientID,
		JSONWebKeys: &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: public, KeyID: "assertion", Algorithm: algES256, Use: "sig"}}},
		SigningAlgs: []string{algES256},
		Scopes:      []string{scopeOpenID, apiScope},
	}
	p.store.RFC7523Subjects[storage.RFC7523SubjectKey{Issuer: clientID, Subject: external}] = subject
}

func (p *testProvider) received(path string) []received {
	p.mu.Lock()
	defer p.mu.Unlock()

	return slices.DeleteFunc(slices.Clone(p.requests), func(r received) bool { return r.path != path })
}

func (p *testProvider) record(t *testing.T, next http.HandlerFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, req *http.Request) {
		assert.NoError(t, req.ParseForm(), "the form of a request cannot be parsed")

		var certificate string

		if req.TLS != nil && len(req.TLS.PeerCertificates) != 0 {
			certificate = oauth2.X509CertificateSHA256Thumbprint(req.TLS.PeerCertificates[0])
		}

		header := req.Header.Clone()
		response := httptest.NewRecorder()

		next(response, req)

		body := struct {
			Error string `json:"error"`
		}{}
		_ = json.Unmarshal(response.Body.Bytes(), &body)

		p.mu.Lock()
		p.requests = append(p.requests, received{
			path:           req.URL.Path,
			authorization:  header.Get(headerAuthorization),
			form:           req.PostForm,
			status:         response.Code,
			errorCode:      body.Error,
			query:          req.URL.Query(),
			header:         header,
			certificate:    certificate,
			responseHeader: response.Header().Clone(),
			response:       slices.Clone(response.Body.Bytes()),
		})
		p.mu.Unlock()

		maps.Copy(rw.Header(), response.Header())
		rw.WriteHeader(response.Code)
		_, _ = rw.Write(response.Body.Bytes())
	}
}

func writeJSON(t *testing.T, rw http.ResponseWriter, value any) {
	rw.Header().Set(headerContentType, contentTypeJSON)

	assert.NoError(t, json.NewEncoder(rw).Encode(value), "a response cannot be written")
}

func (p *testProvider) discovery(t *testing.T) http.HandlerFunc {
	return func(rw http.ResponseWriter, _ *http.Request) {
		document := map[string]any{
			metadataIssuer:                                     p.server.URL,
			metadataAuthorizationEndpoint:                      p.server.URL + pathAuthorize,
			metadataTokenEndpoint:                              p.server.URL + pathToken,
			metadataPAREndpoint:                                p.server.URL + pathPAR,
			metadataUserInfoEndpoint:                           p.server.URL + pathUserInfo,
			metadataDeviceAuthorizationEndpoint:                p.server.URL + pathDeviceAuthorization,
			metadataRevocationEndpoint:                         p.server.URL + pathRevoke,
			metadataIntrospectionEndpoint:                      p.server.URL + pathIntrospect,
			metadataEndSessionEndpoint:                         p.server.URL + pathEndSession,
			metadataIntrospectionSigningAlgValuesSupported:     []string{algRS256},
			metadataJWKSURI:                                    p.server.URL + pathJWKS,
			metadataAuthorizationResponseIssParameterSupported: p.advertiseIssuer,
			metadataResponseModesSupported:                     []string{responseModeQuery, responseModeFormPost, responseModeFragment},
			metadataCodeChallengeMethodsSupported:              []string{challengeMethodS256},
			metadataTokenEndpointAuthMethodsSupported: []string{
				methodNone, methodClientSecretBasic, methodClientSecretPost, methodClientSecretJWT, methodPrivateKeyJWT,
			},
			metadataTokenEndpointAuthSigningAlgValuesSupported: []string{algHS256, algES256},
			metadataIDTokenSigningAlgValuesSupported:           []string{algRS256},
			metadataUserInfoSigningAlgValuesSupported:          []string{algRS256},
		}
		maps.Copy(document, p.metadata)

		writeJSON(t, rw, document)
	}
}

func (p *testProvider) jwks(t *testing.T) http.HandlerFunc {
	return func(rw http.ResponseWriter, _ *http.Request) {
		writeJSON(t, rw, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: p.key.Public(), KeyID: "default", Algorithm: algRS256, Use: "sig"},
			{Key: p.encryptionKey.Public(), KeyID: serverEncryptionKeyID, Algorithm: serverEncryptionAlg, Use: "enc"},
		}})
	}
}

func newSession() *openid.DefaultSession {
	now := time.Now().UTC()

	session := openid.NewDefaultSession()
	session.Subject = subject
	session.Claims = &jwt.IDTokenClaims{Subject: subject, AuthTime: jwt.NewNumericDate(now), SessionID: rand.Text()}

	return session
}

func (p *testProvider) authenticated() *openid.DefaultSession {
	session := newSession()
	session.Claims.AuthenticationContextClassReference = p.acr
	session.Claims.AuthenticationMethodsReferences = p.amr

	return session
}

func (p *testProvider) stepUpChallenge(t *testing.T, scheme string, maxAge int, acrValues ...string) string {
	t.Helper()

	return oauth2.BearerAuthorizationChallenge(t.Context(), p.config, "api", stepUpFailure(maxAge, acrValues...), scheme)
}

func stepUpFailure(maxAge int, acrValues ...string) error {
	return oauth2.ErrInsufficientUserAuthentication.WithExtra(paramACRValues, acrValues).WithExtra(paramMaxAge, maxAge)
}

func (p *testProvider) registration(t *testing.T) *registration {
	t.Helper()

	client, ok := p.store.Clients[clientID].(*registration)
	require.True(t, ok)

	return client
}

func (p *testProvider) enableAuthorizationDetails(client *registration) {
	client.AuthorizationDetailsTypes = []string{detailType}
	p.config.AuthorizationDetailsTypeHandlers = []oauth2.AuthorizationDetailsTypeHandler{&oauth2.DefaultAuthorizationDetailsTypeHandler{Name: detailType}}
	p.metadata[metadataAuthorizationDetailsTypesSupported] = []string{detailType}
}

func enriched(details oauth2.AuthorizationDetails) oauth2.AuthorizationDetails {
	details = details.Clone()
	for i := range details {
		details[i].Extra = map[string]any{"account": json.Number(detailAccount)}
	}

	return details
}

func (p *testProvider) authorize(t *testing.T) http.HandlerFunc {
	return func(rw http.ResponseWriter, req *http.Request) {
		ctx := oauth2.NewContext()

		ar, err := p.provider.NewAuthorizeRequest(ctx, req)
		if err != nil {
			t.Logf("authorization request failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))
			p.provider.WriteAuthorizeError(ctx, rw, ar, err)

			return
		}

		for _, scope := range ar.GetRequestedScopes() {
			ar.GrantScope(scope)
		}

		for _, resource := range ar.GetRequestedResource() {
			ar.GrantResource(resource)
		}

		for _, audience := range ar.GetRequestedAudience() {
			ar.GrantAudience(audience)
		}

		ar.SetGrantedAuthorizationDetails(enriched(ar.GetRequestedAuthorizationDetails()))

		session := p.authenticated()
		if p.omitSessionID {
			session.Claims.SessionID = ""
		}

		response, err := p.provider.NewAuthorizeResponse(ctx, ar, session)
		if err != nil {
			t.Logf("authorization response failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))
			p.provider.WriteAuthorizeError(ctx, rw, ar, err)

			return
		}

		p.provider.WriteAuthorizeResponse(ctx, rw, ar, response)
	}
}

func (p *testProvider) token(t *testing.T) http.HandlerFunc {
	return func(rw http.ResponseWriter, req *http.Request) {
		ctx := oauth2.NewContext()

		requester, err := p.provider.NewAccessRequest(ctx, req, openid.NewDefaultSession())
		if err != nil {
			t.Logf("access request failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))
			p.provider.WriteAccessError(ctx, rw, requester, err)

			return
		}

		if requester.GetGrantTypes().ExactOne(grantTypeClientCredentials) || requester.GetGrantTypes().ExactOne(grantTypePassword) {
			for _, scope := range requester.GetRequestedScopes() {
				requester.GrantScope(scope)
			}

			for _, resource := range requester.GetRequestedResource() {
				requester.GrantResource(resource)
			}

			requester.SetGrantedAuthorizationDetails(requester.GetRequestedAuthorizationDetails())
		}

		if session, ok := requester.GetSession().(*openid.DefaultSession); ok && requester.GetGrantTypes().ExactOne(grantTypePassword) {
			session.Claims.Subject = session.Subject
		}

		response, err := p.provider.NewAccessResponse(ctx, requester)
		if err != nil {
			t.Logf("access response failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))
			p.provider.WriteAccessError(ctx, rw, requester, err)

			return
		}

		p.provider.WriteAccessResponse(ctx, rw, requester, response)
	}
}

func (p *testProvider) par(t *testing.T) http.HandlerFunc {
	return func(rw http.ResponseWriter, req *http.Request) {
		ctx := oauth2.NewContext()

		ar, err := p.provider.NewPushedAuthorizeRequest(ctx, req)
		if err != nil {
			t.Logf("pushed authorization request failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))
			p.provider.WritePushedAuthorizeError(ctx, rw, ar, err)

			return
		}

		response, err := p.provider.NewPushedAuthorizeResponse(ctx, ar, newSession())
		if err != nil {
			t.Logf("pushed authorization response failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))
			p.provider.WritePushedAuthorizeError(ctx, rw, ar, err)

			return
		}

		p.provider.WritePushedAuthorizeResponse(ctx, rw, ar, response)
	}
}

func (p *testProvider) register(t *testing.T) http.HandlerFunc {
	return func(rw http.ResponseWriter, req *http.Request) {
		ctx := oauth2.NewContext()

		request, err := p.provider.NewRFC7591ClientRegistrationRequest(ctx, req)
		if err != nil {
			t.Logf("registration request failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))
			p.provider.WriteRFC7591ClientRegistrationError(ctx, rw, req, request, err)

			return
		}

		response, err := p.provider.NewRFC7591ClientRegistrationResponse(ctx, request)
		if err != nil {
			t.Logf("registration response failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))
			p.provider.WriteRFC7591ClientRegistrationError(ctx, rw, req, request, err)

			return
		}

		p.provider.WriteRFC7591ClientRegistrationResponse(ctx, rw, request, response)
	}
}

func (p *testProvider) deviceAuthorization(t *testing.T) http.HandlerFunc {
	return func(rw http.ResponseWriter, req *http.Request) {
		ctx := oauth2.NewContext()

		dar, err := p.provider.NewRFC862DeviceAuthorizeRequest(ctx, req)
		if err != nil {
			t.Logf("device authorization request failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))
			p.provider.WriteAccessError(ctx, rw, nil, err)

			return
		}

		response, err := p.provider.NewRFC862DeviceAuthorizeResponse(ctx, dar, openid.NewDefaultSession())
		if err != nil {
			t.Logf("device authorization response failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))
			p.provider.WriteAccessError(ctx, rw, nil, err)

			return
		}

		p.provider.WriteRFC862DeviceAuthorizeResponse(ctx, rw, dar, response)
	}
}

func (p *testProvider) device(t *testing.T) http.HandlerFunc {
	return func(rw http.ResponseWriter, req *http.Request) {
		ctx := oauth2.NewContext()

		presenting := newSession()
		presenting.UserCodeBindingSubject = subject

		dar, err := p.provider.NewRFC8628UserAuthorizeRequest(ctx, req, presenting)
		if err != nil {
			t.Logf("user authorization request failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))
			p.provider.WriteRFC8628UserAuthorizeError(ctx, rw, dar, err)

			return
		}

		switch decision := req.PostFormValue(formDecision); decision {
		case decisionApprove:
			for _, scope := range dar.GetRequestedScopes() {
				dar.GrantScope(scope)
			}

			dar.SetGrantedAuthorizationDetails(enriched(dar.GetRequestedAuthorizationDetails()))
			dar.SetStatus(oauth2.DeviceAuthorizeStatusApproved)
		case decisionDeny:
			dar.SetStatus(oauth2.DeviceAuthorizeStatusDenied)
		default:
			assert.Failf(t, "unknown decision", "%q", decision)
		}

		session := p.authenticated()
		session.UserCodeBindingSubject = subject

		response, err := p.provider.NewRFC8628UserAuthorizeResponse(ctx, dar, session)
		if err != nil {
			t.Logf("user authorization response failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))
			p.provider.WriteRFC8628UserAuthorizeError(ctx, rw, dar, err)

			return
		}

		p.provider.WriteRFC8628UserAuthorizeResponse(ctx, rw, dar, response)
	}
}

func (p *testProvider) revoke(t *testing.T) http.HandlerFunc {
	return func(rw http.ResponseWriter, req *http.Request) {
		ctx := oauth2.NewContext()

		err := p.provider.NewRevocationRequest(ctx, req)
		if err != nil {
			t.Logf("revocation request failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))
		}

		p.provider.WriteRevocationResponse(ctx, rw, err)
	}
}

func (p *testProvider) introspection(t *testing.T) http.HandlerFunc {
	return func(rw http.ResponseWriter, req *http.Request) {
		ctx := oauth2.NewContext()

		response, err := p.provider.NewIntrospectionRequest(ctx, req, openid.NewDefaultSession())
		if err != nil {
			t.Logf("introspection request failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))
			p.provider.WriteIntrospectionError(ctx, rw, req, err)

			return
		}

		p.provider.WriteIntrospectionResponse(ctx, rw, response)
	}
}

func (p *testProvider) endSession(t *testing.T) http.HandlerFunc {
	return func(rw http.ResponseWriter, req *http.Request) {
		ctx := oauth2.NewContext()

		requester, err := p.provider.NewRPInitiatedLogoutRequest(ctx, req)
		if err != nil {
			t.Logf("logout request failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))

			rfc := oauth2.ErrorToRFC6749Error(err)

			rw.Header().Set(headerContentType, contentTypeJSON)
			rw.WriteHeader(rfc.CodeField)
			writeJSON(t, rw, map[string]string{paramError: rfc.ErrorField})

			return
		}

		if requester.GetSubject() != "" {
			p.sendLogout(ctx, t, requester.GetSubject(), requester.GetSessionID())
		}

		redirect := requester.GetPostLogoutRedirectURI()
		if redirect == nil {
			_, _ = io.WriteString(rw, "logged out")

			return
		}

		if state := requester.GetState(); state != "" {
			query := redirect.Query()
			query.Set(paramState, state)
			redirect.RawQuery = query.Encode()
		}

		http.Redirect(rw, req, redirect.String(), http.StatusSeeOther)
	}
}

func (p *testProvider) sendLogout(ctx context.Context, t *testing.T, subject, sid string) {
	clients := make([]oauth2.Client, 0, len(p.store.Clients))

	for _, client := range p.store.Clients {
		clients = append(clients, client)
	}

	results, err := p.provider.SendBackChannelLogout(ctx, oauth2.NewBackChannelLogoutRequest(subject, sid, clients))
	if err != nil {
		assert.Failf(t, "the logout tokens cannot be sent", "%+v", oauth2.ErrorToDebugRFC6749Error(err))

		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	for _, result := range results {
		if !result.Skipped {
			p.logouts = append(p.logouts, result)
		}
	}
}

func (p *testProvider) sent() []oauth2.BackChannelLogoutResult {
	p.mu.Lock()
	defer p.mu.Unlock()

	return slices.Clone(p.logouts)
}

func (p *testProvider) introspect(accessToken string) (oauth2.AccessRequester, error) {
	use, requester, err := p.provider.IntrospectToken(oauth2.NewContext(), accessToken, oauth2.AccessToken, openid.NewDefaultSession())
	if err != nil {
		return nil, err
	}

	if use != oauth2.AccessToken {
		return nil, fmt.Errorf("the token is not an access token: %s", use)
	}

	return requester, nil
}

func (p *testProvider) audience(t *testing.T, accessToken string) []string {
	t.Helper()

	token, err := p.introspect(accessToken)
	require.NoError(t, err)

	return oauth2.JoinGrantedAudienceAndResource(token.GetGrantedAudience(), token.GetGrantedResource())
}

func (p *testProvider) userInfo(t *testing.T) http.HandlerFunc {
	return func(rw http.ResponseWriter, req *http.Request) {
		if p.userInfoStepUp {
			failure := p.provider.WriteBearerAuthorizationChallenge(req.Context(), rw, req, stepUpFailure(5, "gold", "silver"))
			rw.WriteHeader(failure.StatusCode())

			return
		}

		if p.providerUserInfo {
			p.standardUserInfo(t, rw, req)

			return
		}

		requester, err := p.introspect(oauth2.AccessTokenFromRequest(req))
		if err != nil {
			t.Logf("userinfo request failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))
			rw.WriteHeader(http.StatusUnauthorized)

			return
		}

		claims := map[string]any{claimSubject: requester.GetSession().GetSubject()}

		client, ok := requester.GetClient().(*oauth2.DefaultRegisteredClient)
		if !ok || client.UserinfoSignedResponseAlg == "" {
			writeJSON(t, rw, claims)

			return
		}

		claims[claimIssuer] = p.server.URL
		claims[claimAudience] = client.GetID()

		signed, err := signJWT(p.userInfoKey, claims)
		if err != nil {
			assert.Failf(t, "the userinfo response cannot be signed", "%v", err)
			rw.WriteHeader(http.StatusInternalServerError)

			return
		}

		rw.Header().Set(headerContentType, contentTypeJWT)
		_, _ = rw.Write([]byte(signed))
	}
}

func (p *testProvider) standardUserInfo(t *testing.T, rw http.ResponseWriter, req *http.Request) {
	ctx := oauth2.NewContext()

	requester, err := p.provider.NewUserinfoRequest(ctx, req, openid.NewDefaultSession())
	if err != nil {
		t.Logf("userinfo request failed: %+v", oauth2.ErrorToDebugRFC6749Error(err))
		p.provider.WriteUserinfoError(ctx, rw, requester, err)

		return
	}

	p.provider.WriteUserinfoResponse(ctx, rw, requester, &oauth2.UserinfoClaims{Subject: requester.GetAccessRequester().GetSession().GetSubject()})
}

func signJWT(key *rsa.PrivateKey, claims map[string]any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}

	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "default"}}, nil)
	if err != nil {
		return "", err
	}

	signed, err := signer.Sign(payload)
	if err != nil {
		return "", err
	}

	return signed.CompactSerialize()
}

type userAgentState string

func (s userAgentState) GetUserAgentState(context.Context, oauth2.AuthorizeRequester) (string, bool) {
	return string(s), s != ""
}

func (p *testProvider) manageSessions(state userAgentState) {
	p.config.SessionStateStrategy = state
	p.config.ResponseModeParameterHandlers = append(p.config.ResponseModeParameterHandlers,
		&oauth2.SessionStateResponseModeParameterHandler{Config: p.config})
	p.metadata[metadataCheckSessionIframe] = p.server.URL + pathCheckSession
}

func verifySessionState(id, origin, agentState, sessionState string) bool {
	return oauth2.VerifySessionState(id, origin, agentState, sessionState)
}

var (
	_ oauth2.SessionStateStrategy = userAgentState("")
)
