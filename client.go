// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"authelia.com/provider/jose"
)

// DiscoveryMode selects how the metadata of the authorization server is obtained.
type DiscoveryMode int

const (
	// DiscoveryAuto uses OpenID Connect Discovery when [Config.Scopes] includes 'openid', and RFC 8414 otherwise. The scopes
	// of an option, such as [WithScopes], do not count. A client without 'openid', such as that of a service or a
	// resource server, needs [DiscoveryOpenID] when its server only has '/.well-known/openid-configuration'.
	DiscoveryAuto DiscoveryMode = iota

	// DiscoveryOpenID uses OpenID Connect Discovery 1.0.
	DiscoveryOpenID

	// DiscoveryOAuth2 uses OAuth 2.0 Authorization Server Metadata, RFC 8414.
	DiscoveryOAuth2

	// DiscoveryDisabled makes no discovery request, and uses only the configured metadata.
	DiscoveryDisabled
)

// ResponseMode is the way the authorization response is delivered to the redirect URI.
type ResponseMode string

const (
	// ResponseModeQuery delivers the response in the query of the redirect URI.
	ResponseModeQuery ResponseMode = "query"

	// ResponseModeFormPost delivers the response in the body of a POST to the redirect URI.
	ResponseModeFormPost ResponseMode = "form_post"

	// ResponseModeFragment delivers the response in the fragment of the redirect URI, which the browser does not send to the
	// application: a page of the application has to send it, and [CallbackFragment] reads it. It is the default of servers
	// for [WithImplicitFlow] and [WithHybridFlow], which here use it only when it is chosen.
	ResponseModeFragment ResponseMode = "fragment"

	// ResponseModeJWT delivers a signed response, as JWT Secured Authorization Response Mode for OAuth 2.0 (JARM)
	// defines, in the way which is the default for the response type, which for the code flow is the query of the
	// redirect URI.
	ResponseModeJWT ResponseMode = "jwt"

	// ResponseModeQueryJWT delivers a signed response of JARM in the query of the redirect URI.
	ResponseModeQueryJWT ResponseMode = "query.jwt"

	// ResponseModeFormPostJWT delivers a signed response of JARM in the body of a POST to the redirect URI.
	ResponseModeFormPostJWT ResponseMode = "form_post.jwt"
)

// SigningAlg is an algorithm which signs a JSON Web Signature, its 'alg'. Only the constants of this package are supported,
// each where it says.
type SigningAlg string

// The signing algorithms. The 'HS' ones use the client secret, and are only for [ClientSecretJWT] and [NewIDTokenMAC]. The
// others are for all else: what the client signs, with [PrivateKeyJWT], [NewDPoPKey], [NewRequestObjects] and [Client.SignAssertion], and what
// it verifies, with those of the [Config].
const (
	// SigningAlgRS256 is RSASSA-PKCS1-v1_5 with SHA-256, RFC 7518 Section 3.3. It is what most servers use by default.
	SigningAlgRS256 SigningAlg = "RS256"

	// SigningAlgRS384 is RSASSA-PKCS1-v1_5 with SHA-384.
	SigningAlgRS384 SigningAlg = "RS384"

	// SigningAlgRS512 is RSASSA-PKCS1-v1_5 with SHA-512.
	SigningAlgRS512 SigningAlg = "RS512"

	// SigningAlgPS256 is RSASSA-PSS with SHA-256, RFC 7518 Section 3.5.
	SigningAlgPS256 SigningAlg = "PS256"

	// SigningAlgPS384 is RSASSA-PSS with SHA-384.
	SigningAlgPS384 SigningAlg = "PS384"

	// SigningAlgPS512 is RSASSA-PSS with SHA-512.
	SigningAlgPS512 SigningAlg = "PS512"

	// SigningAlgES256 is ECDSA with P-256 and SHA-256, RFC 7518 Section 3.4.
	SigningAlgES256 SigningAlg = "ES256"

	// SigningAlgES384 is ECDSA with P-384 and SHA-384.
	SigningAlgES384 SigningAlg = "ES384"

	// SigningAlgES512 is ECDSA with P-521 and SHA-512.
	SigningAlgES512 SigningAlg = "ES512"

	// SigningAlgEdDSA is EdDSA with Ed25519, RFC 8037. RFC 9864 deprecates the name in favor of [SigningAlgEd25519], which
	// fewer servers know.
	SigningAlgEdDSA SigningAlg = "EdDSA"

	// SigningAlgEd25519 is EdDSA with Ed25519, by the name of RFC 9864.
	SigningAlgEd25519 SigningAlg = "Ed25519"

	// SigningAlgMLDSA44 is ML-DSA-44, RFC 9964. It resists quantum computers.
	SigningAlgMLDSA44 SigningAlg = "ML-DSA-44"

	// SigningAlgMLDSA65 is ML-DSA-65.
	SigningAlgMLDSA65 SigningAlg = "ML-DSA-65"

	// SigningAlgMLDSA87 is ML-DSA-87.
	SigningAlgMLDSA87 SigningAlg = "ML-DSA-87"

	// SigningAlgHS256 is HMAC with SHA-256, RFC 7518 Section 3.2.
	SigningAlgHS256 SigningAlg = "HS256"

	// SigningAlgHS384 is HMAC with SHA-384.
	SigningAlgHS384 SigningAlg = "HS384"

	// SigningAlgHS512 is HMAC with SHA-512.
	SigningAlgHS512 SigningAlg = "HS512"
)

// KeySource provides the keys of an authorization server, which verify its signatures and, when request objects are
// configured to be encrypted with [WithRequestEncryption], encrypt them. The set then has those keys too.
type KeySource interface {
	// Keys returns the key set at uri. With fresh the caller has reason to believe the set it was last given is out of
	// date. The set may be shared with other callers, and must not be modified.
	//
	// The uri is the 'jwks_uri' of the metadata. It is empty when the metadata has none, which is only allowed when the
	// source is that of [Config.Keys].
	//
	// An application which accepts Logout Tokens, see [Client.BackChannelLogout], lets anyone cause a call with fresh, so
	// an implementation must limit its own requests. A fresh call which cannot fetch returns an error or the old set. Its
	// errors must not wrap [ErrLogoutTokenInvalid], which would refuse a token that was not checked.
	Keys(ctx context.Context, uri string, fresh bool) (*jose.JSONWebKeySet, error)
}

// Config is the configuration of a [Client].
type Config struct {
	// Issuer is the issuer identifier of the authorization server.
	Issuer string

	// ClientID is the identifier of the client.
	ClientID string

	// Auth is the client authentication method. It is required, and a public client uses [NoClientSecret].
	Auth ClientAuth

	// MutualTLS says that Config.HTTPClient presents a client certificate, as [HTTPClientWithCertificate] makes it do,
	// so that the endpoints in [Metadata.MTLSEndpointAliases] are used, and a server can bind the tokens to the
	// certificate (RFC 8705). Set it when the client authenticates in another way and wants bound tokens.
	// [TLSClientAuth] and [SelfSignedTLSClientAuth] turn it on by themselves, but a [ClientAuth] of the caller which
	// relies on the certificate must set it. It needs Config.HTTPClient, as the default client has no certificate.
	//
	// The library cannot see whether a token is bound, and does not check what the server says about binding them. A
	// bound token only works over a connection with the same certificate, so a client of an API, such as
	// [NewHTTPClient] with [WithBaseHTTPClient], must present it too.
	MutualTLS bool

	// Scopes are the scopes which are requested. Each value may be a space delimited list.
	Scopes []string

	// HTTPClient makes the requests. A client with a timeout of 10 seconds is used when it is nil. It should not be one of
	// [NewHTTPClient], which is for requests to an API: a failure of its DPoP keys would end a device login.
	HTTPClient *http.Client

	// FetchClient makes the requests which have no credentials: those for the metadata, and those for the key set unless
	// Keys is set. When it is nil HTTPClient makes them. Every other request is always made by HTTPClient.
	//
	// It can be a client which retries, and one with a private cache which revalidates, as that of
	// github.com/go-resilient/resilient does with its WithETagCache option: every request asks for that, so a server
	// which supports it only sends a document which has changed. The redirects of an [http.Client] must lead to secure
	// URLs. Another client follows its own rules, and only the last URL is checked.
	FetchClient HTTPDoer

	// Discovery selects how the metadata is obtained.
	Discovery DiscoveryMode

	// Metadata overrides the discovered values, or provides every value when discovery is disabled. An empty string or a nil
	// list overrides nothing.
	//
	// A list which is empty but not nil removes the discovered one, and with it the check that the server supports what is
	// configured. A boolean which is not nil replaces what the server advertises, so that new(false) corrects a server which
	// advertises a requirement it does not have.
	//
	// Warning: with new(false) for AuthorizationResponseIssParameterSupported a response without the 'iss' parameter is
	// accepted, which gives up the protection of RFC 9207 against a response of another server.
	Metadata Metadata

	// MetadataLifetime is the longest time for which discovered metadata is used before it is obtained again. The default
	// is 24 hours, and a negative lifetime is without end, until [Client.RefreshMetadata] is called. It has no effect when
	// discovery is disabled.
	//
	// The Cache-Control or Expires header of the server can shorten it, but not to less than 5 minutes, as many operations
	// need the metadata. The first operation after it has passed obtains the metadata again in the background, and uses
	// the metadata which is known without waiting. When that fails it is tried again a minute later.
	MetadataLifetime time.Duration

	// ResponseMode is the response mode which is requested. The default is [ResponseModeQuery]. With [ResponseModeJWT],
	// [ResponseModeQueryJWT] or [ResponseModeFormPostJWT] the response must be signed, and [Client.Callback] and
	// [AuthorizationResponse.Exchange] refuse one which is not. [WithImplicitFlow] and [WithHybridFlow] use the form post
	// mode of the same kind instead of one which uses the query, and keep [ResponseModeFragment].
	ResponseMode ResponseMode

	// RequirePAR sends every authorization request as a pushed authorization request.
	RequirePAR bool

	// AllowUndeclaredPKCE permits a login which gets a code when the metadata has no list of code challenge methods. When it
	// is false that is [ErrMetadataUnsupported] from [Client.Authorize]. The library always uses PKCE, but a server which
	// does not know it ignores it, and RFC 8414 says that metadata without the list means so. Set this for a server which
	// does not support PKCE: the State and Nonce then still protect the login. For one which does and does not say so, set
	// Config.Metadata.CodeChallengeMethodsSupported instead. A list without 'S256' is always refused.
	AllowUndeclaredPKCE bool

	// DisableNonce sends no 'nonce' in an OpenID Connect authentication request, for a server which does not support it. It
	// is what binds the ID Token to the login, so without it only PKCE stops a stolen code from being used in another one.
	// So NewClient refuses it with AllowUndeclaredPKCE, as [ErrConfigInvalid], and [Client.Authorize] refuses it with
	// [WithImplicitFlow] and [WithHybridFlow], as [ErrOptionInvalid]: all of their response types but 'code token' must have
	// a nonce.
	//
	// State.NonceDisabled records it for the callback, which refuses a State without a nonce that does not say so, one
	// that does when this is false, and an ID Token which has a nonce although none was sent.
	DisableNonce bool

	// RequireStateHash requires an 's_hash' claim, the hash of the State, in every ID Token of an authorization response, as
	// FAPI 1.0 Part 2: Advanced does of the response type 'code id_token'. When it is false the claim may be absent there, as
	// OpenID Connect Core 1.0 does not have it. One which is present must match regardless, also in an ID Token of the token
	// endpoint, which never has to have it. It has no effect on a response without an ID Token, such as those of the
	// Authorization Code Flow and [HybridCodeToken].
	RequireStateHash bool

	// RequestObjects, from [NewRequestObjects], signs the parameters of every authorization request into a request object,
	// as defined by RFC 9101, so that they cannot be changed on the way to the server. Only the configuration turns this on:
	// a server which requires it while this is nil is an error from [Client.Authorize]. Those of [NewUnsignedRequestObjects] are
	// not signed, and protect nothing.
	RequestObjects *RequestObjects

	// AllowMissingIssuerParameter accepts an authorization response without the 'iss' parameter of RFC 9207, from a server
	// which does not support it. When it is false that is [ErrIssuerMissing] from [Client.Callback], unless the ResponseMode
	// is a signed one, whose response always names its issuer. A server whose metadata says that it sends the parameter
	// must always do so, and one which names another issuer is always refused.
	//
	// Each issuer then needs a redirect URI of its own, and the caller must check that the response arrived at the one in
	// State.RedirectURI before it calls Callback, or choose the client which reads the response by the URI at which it
	// arrived. See SharedRedirectURI for clients which share one.
	AllowMissingIssuerParameter bool

	// SharedRedirectURI says that clients for other issuers use the same redirect URI, so that a response must name its
	// issuer. NewClient then refuses AllowMissingIssuerParameter with [ErrConfigInvalid], unless ResponseMode is a signed
	// one, and [Client.Authorize] refuses a request for a response which is not signed with [ErrOptionInvalid]. The library
	// cannot see that a redirect URI is shared, so set it for each client which does.
	SharedRedirectURI bool

	// IDTokenSigningAlg is the algorithm which must sign ID Tokens and Logout Tokens with a key of the authorization
	// server. When empty it is selected from the metadata. For the client secret set IDTokenMAC instead.
	IDTokenSigningAlg SigningAlg

	// IDTokenMAC accepts only ID Tokens and Logout Tokens which are signed with the client secret, by one of the 'HS'
	// algorithms, instead of a key of the authorization server. It is made by [NewIDTokenMAC], and nothing else accepts
	// them: neither the metadata nor IDTokenSigningAlg can choose such an algorithm. The client must be registered with
	// the algorithm at the server, as its 'id_token_signed_response_alg'.
	//
	// These are [ErrConfigInvalid] with it: an IDTokenSigningAlg, as it has its own algorithm; a public client, such as
	// one with [NoClientSecret], as OpenID Connect Core 1.0 Section 10.1 forbids it; and TrustedAudiences, as Section
	// 3.1.3.7 does not say which secret signs a token with several audiences. Such a token is refused.
	IDTokenMAC *IDTokenMAC

	// TrustedAudiences are the audiences which an ID Token or a Logout Token may have besides the client ID. One with any
	// other audience is refused, as OpenID Connect Core 1.0 Section 3.1.3.7 requires. An ID Token with several audiences
	// must also have an 'azp' claim which names the client.
	TrustedAudiences []string

	// AllowUntypedLogoutTokens accepts a Logout Token without a 'typ' header, or with that of any JWT, 'JWT'. When it is
	// false only 'logout+jwt' is accepted, so that no other token of the server can be taken for one. OpenID Connect
	// Back-Channel Logout 1.0 Section 2.4 only recommends that a server sends it, so set this for a server which does not:
	// its logouts are otherwise refused with [ErrLogoutTokenInvalid], and the sessions stay. The other checks of
	// [Client.BackChannelLogout] are made regardless.
	AllowUntypedLogoutTokens bool

	// AllowIgnoredLoginPrompt accepts an ID Token whose 'auth_time' claim is from before a request with [PromptLogin], for a
	// server which does not authenticate the end user again when it is asked to, or which does and still sends the time of
	// the first login. When it is false that is [ErrAuthenticationTooOld]. With it the login may be that of an old session,
	// and Result.AuthTime is the only sign of that. A [WithMaxAge] is checked regardless.
	AllowIgnoredLoginPrompt bool

	// AllowInvalidAuthTime accepts an ID Token whose 'auth_time' claim is not a number or is in the future, for a server
	// which sends such a value. When it is false that is [ErrClaimInvalid]. With it Result.AuthTime is nil for a value
	// which is not a number, and may be in the future, so a caller which uses it must check that. A claim which is
	// required must still be a number, and with [WithMaxAge] it must also not be in the future.
	AllowInvalidAuthTime bool

	// AuthorizationSigningAlg is the algorithm which must sign authorization responses in a signed response mode. When
	// empty it is selected from the metadata. It has no effect in the other modes.
	AuthorizationSigningAlg SigningAlg

	// UserInfoSigningAlg is the algorithm which must sign UserInfo responses. When empty they are plain JSON.
	UserInfoSigningAlg SigningAlg

	// AllowInsecureRedirectURI lets the authorization code flow use a redirect URI with the 'http' scheme and a host which
	// is not a loopback one, for an application which cannot be reached with 'https'. Anyone on the network can then read
	// the code and the state, or change the answer, and take over the login. When it is false, [Client.Authorize] refuses
	// such a URI as [ErrOptionInvalid]. A loopback host and a private-use scheme are always accepted, and the Implicit and
	// Hybrid Flows never use such a URI. It also lets a client with [NoClientSecret] use one in [WithPostLogoutRedirect],
	// which a client that authenticates always can.
	AllowInsecureRedirectURI bool

	// AllowMissingTokenType takes a token response without a 'token_type', which OAuth 2.0 Section 5.1 requires, to be
	// for a 'Bearer' token. With a DPoP proof it then needs AllowUnboundTokens too. When it is false such an answer is
	// [ErrResponseInvalid], after the code or refresh token was used, so its tokens are lost. Another type is always
	// refused.
	AllowMissingTokenType bool

	// AllowUngrantedScopes lets [Client.Refresh] ask with [WithScopes] for a scope which is not in Result.GrantedScopes. It
	// is for a server whose token response names fewer scopes than the end user granted, such as Microsoft Entra ID, which
	// only names those of the one API which the access token is for. The server then decides. When it is false such a
	// scope is [ErrOptionInvalid] before the refresh token is sent. Nothing is checked when GrantedScopes is nil.
	AllowUngrantedScopes bool

	// AllowIncompleteUserInfo accepts a signed UserInfo response without an 'iss' or 'aud' claim, which OpenID Connect
	// Core 1.0 Section 5.3.2 requires. They are still checked when they are present. Without 'aud' nothing shows that the
	// response was made for this client.
	AllowIncompleteUserInfo bool

	// IntrospectionSigningAlg is the algorithm which must sign introspection responses, as RFC 9701 describes. When empty
	// they are plain JSON.
	IntrospectionSigningAlg SigningAlg

	// IntrospectionAudience is what the 'aud' claim of a signed introspection response must contain. When empty it is the
	// client ID.
	IntrospectionAudience string

	// DecryptionKeys provides the private keys which decrypt what is encrypted for the client. It is required when one of
	// the encryptions below is set, unless [NewClientSecretEncryption] made it.
	DecryptionKeys DecryptionKeys

	// IDTokenEncryption is how ID Tokens and Logout Tokens must be encrypted. When it is zero they must not be.
	IDTokenEncryption Encryption

	// AuthorizationEncryption is how authorization responses in a signed response mode must be encrypted, after they
	// have been signed. When it is zero they must not be. Only a signed response can be encrypted, so with it
	// [Client.Authorize] refuses a request in another mode with [ErrOptionInvalid]: set ResponseMode to a signed one, such
	// as [ResponseModeQueryJWT], or give [WithResponseMode] to each request. [Client.Callback] goes by the mode of the
	// [State], so a login which began in another mode before this was set is completed without encryption.
	AuthorizationEncryption Encryption

	// UserInfoEncryption is how UserInfo responses must be encrypted, after they have been signed. When it is zero they
	// must not be. It needs UserInfoSigningAlg.
	UserInfoEncryption Encryption

	// IntrospectionEncryption is how introspection responses must be encrypted, after they have been signed. When it is
	// zero they must not be. It needs IntrospectionSigningAlg, and cannot be one of [NewClientSecretEncryption].
	IntrospectionEncryption Encryption

	// DPoP provides the keys of DPoP, RFC 9449, with which tokens are bound to the client, see [StaticDPoPKey]. With it
	// each login and grant has a key: [Client.Authorize], [Client.DeviceAuthorize] and the grants ask for a new one with
	// the NewKey method, and every token request has a proof of it. The answer must be a token of type 'DPoP', see
	// AllowUnboundTokens, else it is [ErrResponseInvalid]. That is found once the answer has arrived, so the code, refresh
	// token or other grant has been used and the tokens of the answer are lost: the end user may have to sign in again,
	// and with a server which ignores DPoP that is every login. A stored [State], [DeviceAuthorization] or [Result] has the
	// thumbprint of its key, and only that key is used with it, which the Key method returns.
	//
	// What is stored decides, not this field, so it can be turned on, changed or turned off while logins are stored:
	//
	//   - Turned on: a value which was stored before has no thumbprint. It is used without a proof, and stays a Bearer one
	//     also when it is refreshed. Only a new login is bound. A server which requires DPoP of this client refuses the
	//     older ones.
	//   - Given another key: a stored value still needs the key of its thumbprint, else it is [ErrDPoPKeyMissing] and
	//     nothing is sent. So [DPoPKeys] must keep the earlier keys as long as their logins are used, which
	//     [StaticDPoPKey] does not: with it, those end users have to sign in again.
	//   - Turned off: a stored value with a thumbprint is [ErrDPoPKeyMissing], and those end users have to sign in again.
	//     It is never used without its proof.
	//
	// [Client.UserInfo] sends a token of type 'DPoP' with a proof of its key, which this field provides.
	// [NewHTTPClient] has no Config, so it is given the same keys with [WithDPoPKeys].
	DPoP DPoPKeys

	// AllowUnboundTokens accepts a 'Bearer' token in answer to a request with a DPoP proof, from a server which does not
	// bind it. Such a token can be used by whoever has it. It keeps the thumbprint, as the refresh token may be bound, so a
	// refresh still has a proof. Without DPoP it has no effect.
	//
	// When it is false such an answer is [ErrResponseInvalid], after the code or refresh token was used, so its tokens are lost
	// and the end user may have to sign in again. So turning it off does this to each stored Bearer login with a
	// thumbprint at its next refresh, unless the server then answers with a DPoP token.
	AllowUnboundTokens bool

	// PermittedSigningAlgs are the algorithms which may be selected from the metadata, for ID Tokens and authorization
	// responses. The default is every supported algorithm, or those of the profile with RequireFAPI1Advanced or
	// RequireFAPI2.
	PermittedSigningAlgs []SigningAlg

	// Keys provides the keys of the authorization server: those which verify its signatures and, when request objects are
	// encrypted, see [WithRequestEncryption], those which encrypt them. When it is nil they are fetched from the 'jwks_uri'
	// of the metadata with [NewRemoteKeys], using FetchClient, or else HTTPClient, and Clock.
	Keys KeySource

	// KeysMinimumFreshInterval is the time which must pass after the keys were fetched before a token with an unknown key
	// makes the client fetch them again. The default is 10 seconds, so a token which is signed with a new key within that
	// time is refused. There is no limit when it is negative, nor ever for what the server itself gives in answer to a
	// request, such as the ID Token of the token endpoint, as nobody else can cause that. An application which accepts Logout Tokens, or which uses
	// [Client.ReadCallback] or [Client.ReadCallbackValues], needs the limit, as anyone can send a signed token to it, also
	// when it asks for no signed responses. It has no effect when Keys is set.
	KeysMinimumFreshInterval time.Duration

	// LogoutReplay remembers which Logout Tokens were used, see [Client.BackChannelLogout]. When it is nil they are
	// remembered in the memory of this Client, which protects one process until it ends. Share a store only between
	// processes which share their sessions, or whose function reaches the sessions of all of them. A process which ends
	// only its own sessions, and is given each token itself, keeps a store of its own, see [LogoutReplay].
	LogoutReplay LogoutReplay

	// StateLifetime is how long the state of an authorization flow, and that of a logout, is valid. The default is 10
	// minutes.
	StateLifetime time.Duration

	// Leeway is the clock difference which is tolerated. The default, for zero, is 1 minute. A negative leeway is zero:
	// no difference is tolerated.
	Leeway time.Duration

	// TokenAgeLimit is how long ago an ID Token or a Logout Token may have been issued, by its 'iat' claim, when it is
	// validated. The Leeway is added. An older one is [ErrClaimInvalid], also when it has not expired. The default, for zero,
	// is 10 minutes, as OpenID Connect Core 1.0 Section 3.1.3.7 leaves the range to the client. Set a longer one for a server
	// which sends a token some time after it was issued, such as one whose refresh response repeats the first ID Token, or
	// to validate a stored token with [Client.ValidateIDToken]. A negative limit is none, and then only 'exp' ends a token.
	TokenAgeLimit time.Duration

	// RequireFAPI1Baseline refuses what does not meet FAPI 1.0 Part 1: Baseline. [NewClient] then returns [ErrConfigInvalid]
	// with every setting which is wrong, and [Client.Authorize] and [Client.Password] return [ErrOptionInvalid] for what the
	// profile does not allow. It does not restrict the signing algorithms. The section "FAPI 1.0" of the package
	// documentation has the settings, and what this cannot check. RequireFAPI1Advanced is the stricter profile, and requires
	// all of this too.
	RequireFAPI1Baseline bool

	// RequireFAPI1Advanced refuses what does not meet FAPI 1.0 Part 2: Advanced. [NewClient] then returns [ErrConfigInvalid]
	// with every setting which is wrong, and [Client.Authorize] and [Client.Password] return [ErrOptionInvalid] for what the
	// profile does not allow. It sets RequireStateHash, and PermittedSigningAlgs are those of the profile by default. The
	// section "FAPI 1.0" of the package documentation has the settings, and what this cannot check. With RequireFAPI2 too,
	// both profiles must be met.
	RequireFAPI1Advanced bool

	// RequireFAPI2 refuses what does not meet the FAPI 2.0 Security Profile. [NewClient] then returns [ErrConfigInvalid] with
	// every setting which is wrong, and [Client.Authorize] and [Client.Password] return [ErrOptionInvalid] for what the
	// profile does not allow. PermittedSigningAlgs are those of the profile by default. The section "FAPI 2.0" of the package
	// documentation has the settings, and what this cannot check.
	RequireFAPI2 bool

	// AllowInsecureLoopback permits 'http' URLs whose host is a loopback address, for development and tests.
	AllowInsecureLoopback bool

	// Clock returns the current time. It is called from several goroutines, so it must be safe for concurrent use. The
	// default is [time.Now].
	Clock func() time.Time

	// Rand is the source of randomness. It is read from several goroutines, so it must be safe for concurrent use. The
	// default is [rand.Reader].
	Rand io.Reader
}

// Client is an OAuth 2.0 client and OpenID Connect relying party of one authorization server. It is safe for concurrent
// use. An application which has several can find the one to use with [Clients].
type Client struct {
	config Config
	http   httpClients

	keys KeySource

	replay LogoutReplay

	resolved  atomic.Pointer[knownMetadata]
	discovery flight[*knownMetadata]

	fetching HTTPDoer

	method              atomic.Pointer[ClientAuth]
	revocationMethod    atomic.Pointer[ClientAuth]
	introspectionMethod atomic.Pointer[ClientAuth]

	tokenNonces *dpopNonces

	userInfoNonces *dpopNonces
}

// ClientOption changes the [Config] of [NewClient], such as [WithRequireFAPI2].
type ClientOption func(*Config)

// NewClient returns a [Client] after applying the options to config and validating it. It makes no request, so that an unavailable authorization server
// does not stop an application from starting.
func NewClient(config Config, opts ...ClientOption) (*Client, error) {
	for _, opt := range opts {
		opt(&config)
	}

	config = withDefaults(config)

	if err := validateConfig(config); err != nil {
		return nil, err
	}

	fetching := config.FetchClient
	if fetching == nil {
		fetching = config.HTTPClient
	}

	keys := config.Keys
	if keys == nil {
		keys = NewRemoteKeys(RemoteKeysConfig{
			HTTPClient:            fetching,
			MinimumFreshInterval:  config.KeysMinimumFreshInterval,
			AllowInsecureLoopback: config.AllowInsecureLoopback,
			Clock:                 config.Clock,
		})
	}

	replay := config.LogoutReplay
	if replay == nil {
		replay = newMemoryReplay(config.Clock)
	}

	return &Client{
		config:         config,
		http:           newHTTPClients(config.HTTPClient, config.AllowInsecureLoopback),
		keys:           keys,
		replay:         replay,
		fetching:       newFetchingClient(fetching, config.AllowInsecureLoopback),
		tokenNonces:    &dpopNonces{},
		userInfoNonces: &dpopNonces{},
	}, nil
}

func withDefaults(config Config) Config {
	config.Scopes = splitScopes(config.Scopes)
	config.Metadata = config.Metadata.clone()

	if _, ok := config.Auth.(tlsClientAuth); ok {
		config.MutualTLS = true
	}

	// ASVS v5.0.0-11.6.1: the 'RS' algorithms are not approved. They are allowed by default as OpenID Connect servers must
	// support 'RS256' and many have no other, so a caller which must meet this sets PermittedSigningAlgs without them.
	if len(config.PermittedSigningAlgs) == 0 {
		// ASVS v5.0.0-9.1.2: only these algorithms are accepted, and 'none' is not one.
		config.PermittedSigningAlgs = supportedSigningAlgs

		switch {
		// Those of FAPI 1.0 Part 2: Advanced are also of FAPI 2.0.
		case config.RequireFAPI1Advanced:
			config.PermittedSigningAlgs = fapi1AdvancedSigningAlgs
		case config.RequireFAPI2:
			config.PermittedSigningAlgs = fapiSigningAlgs
		}
	}

	config.RequireStateHash = config.RequireStateHash || config.RequireFAPI1Advanced

	config.PermittedSigningAlgs = slices.Clone(config.PermittedSigningAlgs)
	config.TrustedAudiences = slices.Clone(config.TrustedAudiences)

	if config.MetadataLifetime == 0 {
		config.MetadataLifetime = defaultMetadataLifetime
	}

	config.IDTokenEncryption = defaultEncryption(config.IDTokenEncryption)
	config.AuthorizationEncryption = defaultEncryption(config.AuthorizationEncryption)
	config.UserInfoEncryption = defaultEncryption(config.UserInfoEncryption)
	config.IntrospectionEncryption = defaultEncryption(config.IntrospectionEncryption)

	if config.ResponseMode == "" {
		config.ResponseMode = ResponseModeQuery
	}

	if config.StateLifetime <= 0 {
		config.StateLifetime = defaultStateLifetime
	}

	if config.Leeway == 0 {
		config.Leeway = defaultLeeway
	}

	if config.TokenAgeLimit == 0 {
		config.TokenAgeLimit = defaultTokenAgeLimit
	}

	config.Leeway = max(config.Leeway, 0)

	if config.Clock == nil {
		config.Clock = time.Now
	}

	if config.Rand == nil {
		// ASVS v5.0.0-11.5.1: the random values are from a cryptographically secure source.
		config.Rand = rand.Reader
	}

	return config
}

func validateConfig(config Config) error {
	switch {
	case config.Issuer == "":
		return fmt.Errorf("%w: the issuer is required", ErrConfigInvalid)
	case config.ClientID == "":
		return fmt.Errorf("%w: the client id is required", ErrConfigInvalid)
	case config.Auth == nil:
		return fmt.Errorf("%w: the client authentication method is required", ErrConfigInvalid)
	case config.MutualTLS && config.HTTPClient == nil:
		return fmt.Errorf("%w: mutual TLS needs Config.HTTPClient to present a certificate, such as one from HTTPClientWithCertificate", ErrConfigInvalid)
	case config.Discovery < DiscoveryAuto || config.Discovery > DiscoveryDisabled:
		return fmt.Errorf("%w: the discovery mode is unknown", ErrConfigInvalid)
	case !config.ResponseMode.supported():
		return fmt.Errorf("%w: the response mode is unknown", ErrConfigInvalid)
	case config.RequestObjects != nil && config.RequestObjects.alg == "":
		return fmt.Errorf("%w: the request objects were not made by NewRequestObjects or NewUnsignedRequestObjects", ErrConfigInvalid)
	}

	if err := cmp.Or(validateIDTokenMAC(config), validateSigningAlgs(config)); err != nil {
		return err
	}

	if err := cmp.Or(validateReplacedProtections(config), validateEncryption(config), validateFAPI(config)); err != nil {
		return err
	}

	return validateURLs(config)
}

func validateReplacedProtections(config Config) error {
	switch {
	// ASVS v5.0.0-10.2.2: a response at a shared redirect URI must name its issuer, against a mix-up attack.
	// RFC 9700 Section 4.4.2, OAuth 2.1 Section 2.3.4: issuers can only share a redirect URI when each response names
	// its issuer.
	case config.SharedRedirectURI && !checksIssuer(config, config.ResponseMode):
		return fmt.Errorf("%w: Config.SharedRedirectURI needs a signed response mode with Config.AllowMissingIssuerParameter", ErrConfigInvalid)
	// ASVS v5.0.0-10.5.1: without a nonce it is PKCE which prevents the replay, so one of them must be there.
	case config.DisableNonce && config.AllowUndeclaredPKCE:
		return fmt.Errorf("%w: Config.DisableNonce needs PKCE, so it cannot be used with Config.AllowUndeclaredPKCE", ErrConfigInvalid)
	default:
		return nil
	}
}

func validateSigningAlgs(config Config) error {
	algs := slices.Clone(config.PermittedSigningAlgs)

	for _, alg := range []SigningAlg{
		config.IDTokenSigningAlg, config.AuthorizationSigningAlg, config.UserInfoSigningAlg, config.IntrospectionSigningAlg,
	} {
		if alg != "" {
			algs = append(algs, alg)
		}
	}

	for _, alg := range algs {
		if !slices.Contains(supportedSigningAlgs, alg) {
			return fmt.Errorf("%w: a signing algorithm is not supported", ErrConfigInvalid)
		}
	}

	return nil
}

func validateURLs(config Config) error {
	// ASVS v5.0.0-12.2.1: every URL of the server must use TLS.
	if err := checkURL("issuer", config.Issuer, config.AllowInsecureLoopback); err != nil {
		return fmt.Errorf("%w: %w", ErrConfigInvalid, err)
	}

	// The characters are searched for because parsing does not keep an empty fragment.
	// OpenID Connect Core 1.0 Section 2: an issuer has no query or fragment.
	// OpenID Connect Discovery 1.0 Section 3: the issuer must not have a query or fragment.
	// RFC 9207 Section 2: an issuer identifier has no query or fragment.
	if strings.ContainsAny(config.Issuer, "?#") {
		return fmt.Errorf("%w: the issuer must not have a query or fragment", ErrConfigInvalid)
	}

	if config.Metadata.Issuer != "" && config.Metadata.Issuer != config.Issuer {
		return fmt.Errorf("%w: the metadata issuer is not the issuer", ErrConfigInvalid)
	}

	if err := checkExtra("Config.Metadata", config.Metadata.Extra, memberNames[Metadata]()); err != nil {
		return err
	}

	// Resolution does not check the URLs of single operations, so a configured one is refused here.
	err := cmp.Or(config.Metadata.checkURLs(config.AllowInsecureLoopback), config.Metadata.checkOperationURLs(config.AllowInsecureLoopback))

	// Without mutual TLS the aliases are ignored.
	if err == nil && config.MutualTLS {
		aliases := config.Metadata.MTLSEndpointAliases
		err = cmp.Or(aliases.checkURLs(config.AllowInsecureLoopback), aliases.checkOperationURLs(config.AllowInsecureLoopback))
	}

	if err != nil {
		return fmt.Errorf("%w: %w", ErrConfigInvalid, err)
	}

	return nil
}
