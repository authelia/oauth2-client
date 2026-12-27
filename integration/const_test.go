// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package integration_test

const (
	responseModeFormPost = "form_post"
	responseModeFragment = "fragment"
	responseModeQuery    = "query"
)

const (
	paramClientAssertion       = "client_assertion"
	paramClientAssertionType   = "client_assertion_type"
	paramAudience              = "audience"
	paramClientID              = "client_id"
	paramClientSecret          = "client_secret"
	paramCode                  = "code"
	paramCodeChallenge         = "code_challenge"
	paramDPoPJKT               = "dpop_jkt"
	paramError                 = "error"
	paramErrorDescription      = "error_description"
	paramGrantType             = "grant_type"
	paramIDToken               = "id_token"
	paramIDTokenHint           = "id_token_hint"
	paramIssuer                = "iss"
	paramLoginHint             = "login_hint"
	paramLogoutToken           = "logout_token"
	paramNonce                 = "nonce"
	paramPostLogoutRedirectURI = "post_logout_redirect_uri"
	paramRedirectURI           = "redirect_uri"
	paramRequest               = "request"
	paramRequestURI            = "request_uri"
	paramResource              = "resource"
	paramResponse              = "response"
	paramResponseMode          = "response_mode"
	paramResponseType          = "response_type"
	paramScope                 = "scope"
	paramState                 = "state"
	paramTargetLinkURI         = "target_link_uri"
	paramToken                 = "token"
	paramTokenType             = "token_type"
	paramTokenTypeHint         = "token_type_hint"
	paramUserCode              = "user_code"
)

const (
	paramAuthorizationDetails = "authorization_details"
	paramACRValues            = "acr_values"
	paramClaims               = "claims"
	paramMaxAge               = "max_age"
)

const (
	claimAudience            = "aud"
	claimDPoPAccessTokenHash = "ath"
	claimExpiry              = "exp"
	claimHTTPURI             = "htu"
	claimID                  = "jti"
	claimIssuedAt            = "iat"
	claimIssuer              = "iss"
	claimNonce               = "nonce"
	claimSessionID           = "sid"
	claimSubject             = "sub"
	claimTokenIntrospection  = "token_introspection"
)

const (
	headerAuthorization   = "Authorization"
	headerCacheControl    = "Cache-Control"
	headerWWWAuthenticate = "WWW-Authenticate"
	headerETag            = "ETag"
	headerIfNoneMatch     = "If-None-Match"
	headerContentType     = "Content-Type"
	headerDPoP            = "DPoP"
	headerDPoPNonce       = "DPoP-Nonce"
)

const (
	methodClientSecretBasic       = "client_secret_basic"
	methodClientSecretJWT         = "client_secret_jwt"
	methodClientSecretPost        = "client_secret_post"
	methodNone                    = "none"
	methodPrivateKeyJWT           = "private_key_jwt"
	methodSelfSignedTLSClientAuth = "self_signed_tls_client_auth"
	methodTLSClientAuth           = "tls_client_auth"
)

const (
	grantTypeAuthorizationCode = "authorization_code"
	grantTypeClientCredentials = "client_credentials"
	grantTypeDeviceCode        = "urn:ietf:params:oauth:grant-type:device_code"
	grantTypeJWTBearer         = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	grantTypePassword          = "password"
	grantTypeRefreshToken      = "refresh_token"
)

const (
	responseTypeCode = "code"
)

const (
	tokenTypeBearer = "Bearer"
	tokenTypeDPoP   = "DPoP"
)

const (
	errorAccessDenied         = "access_denied"
	errorAuthorizationPending = "authorization_pending"
	errorInvalidClient        = "invalid_client"
	errorInvalidDPoPProof     = "invalid_dpop_proof"
	errorInvalidGrant         = "invalid_grant"
	errorInvalidRequest       = "invalid_request"
	errorInvalidRequestObject = "invalid_request_object"
	errorInvalidTarget        = "invalid_target"
	errorUseDPoPNonce         = "use_dpop_nonce"
)

const (
	contentTypeForm = "application/x-www-form-urlencoded"
	contentTypeJSON = "application/json"
	contentTypeJWT  = "application/jwt"
)

const (
	jwtTypeLogout = "logout+jwt"
)

const (
	scopeOfflineAccess = "offline_access"
	scopeOpenID        = "openid"
)

const (
	challengeMethodS256 = "S256"
)

const (
	algECDHES       = "ECDH-ES"
	algECDHESA256KW = "ECDH-ES+A256KW"
	algA128KW       = "A128KW"
	algA192KW       = "A192KW"
	algA256KW       = "A256KW"
	algA128GCMKW    = "A128GCMKW"
	algA192GCMKW    = "A192GCMKW"
	algA256GCMKW    = "A256GCMKW"
	algDirect       = "dir"
	algES256        = "ES256"
	algHS256        = "HS256"
	algHS384        = "HS384"
	algHS512        = "HS512"
	algRS256        = "RS256"
	algRSAOAEP256   = "RSA-OAEP-256"
)

const (
	encA128CBCHS256 = "A128CBC-HS256"
	encA256GCM      = "A256GCM"
	encA192CBCHS384 = "A192CBC-HS384"
	encA256CBCHS512 = "A256CBC-HS512"
	encA128GCM      = "A128GCM"
	encA192GCM      = "A192GCM"
)

const (
	metadataAuthorizationEncryptionAlgValuesSupported  = "authorization_encryption_alg_values_supported"
	metadataAuthorizationEncryptionEncValuesSupported  = "authorization_encryption_enc_values_supported"
	metadataAuthorizationEndpoint                      = "authorization_endpoint"
	metadataAuthorizationResponseIssParameterSupported = "authorization_response_iss_parameter_supported"
	metadataAuthorizationSigningAlgValuesSupported     = "authorization_signing_alg_values_supported"
	metadataCodeChallengeMethodsSupported              = "code_challenge_methods_supported"
	metadataDPoPSigningAlgValuesSupported              = "dpop_signing_alg_values_supported"
	metadataDeviceAuthorizationEndpoint                = "device_authorization_endpoint"
	metadataEndSessionEndpoint                         = "end_session_endpoint"
	metadataCheckSessionIframe                         = "check_session_iframe"
	metadataIDTokenEncryptionAlgValuesSupported        = "id_token_encryption_alg_values_supported"
	metadataIDTokenEncryptionEncValuesSupported        = "id_token_encryption_enc_values_supported"
	metadataIDTokenSigningAlgValuesSupported           = "id_token_signing_alg_values_supported"
	metadataIntrospectionEndpoint                      = "introspection_endpoint"
	metadataIntrospectionSigningAlgValuesSupported     = "introspection_signing_alg_values_supported"
	metadataIssuer                                     = "issuer"
	metadataAuthorizationDetailsTypesSupported         = "authorization_details_types_supported"
	metadataClaimsParameterSupported                   = "claims_parameter_supported"
	metadataJWKSURI                                    = "jwks_uri"
	metadataMTLSEndpointAliases                        = "mtls_endpoint_aliases"
	metadataPAREndpoint                                = "pushed_authorization_request_endpoint"
	metadataRequestObjectEncryptionAlgValuesSupported  = "request_object_encryption_alg_values_supported"
	metadataRequestObjectEncryptionEncValuesSupported  = "request_object_encryption_enc_values_supported"
	metadataRequestObjectSigningAlgValuesSupported     = "request_object_signing_alg_values_supported"
	metadataRequirePushedAuthorizationRequests         = "require_pushed_authorization_requests"
	metadataRequireSignedRequestObject                 = "require_signed_request_object"
	metadataResponseModesSupported                     = "response_modes_supported"
	metadataRevocationEndpoint                         = "revocation_endpoint"
	metadataTokenEndpoint                              = "token_endpoint"
	metadataTokenEndpointAuthMethodsSupported          = "token_endpoint_auth_methods_supported"
	metadataTokenEndpointAuthSigningAlgValuesSupported = "token_endpoint_auth_signing_alg_values_supported"
	metadataUserInfoEndpoint                           = "userinfo_endpoint"
	metadataUserInfoSigningAlgValuesSupported          = "userinfo_signing_alg_values_supported"
)

const (
	clientID                = "my-client"
	sessionCookie           = "__Host-session"
	logoutCookie            = "__Host-logout"
	pathHome                = "/"
	pathLogout              = "/logout"
	pathLoggedOut           = "/logged-out"
	pathBackChannelLogout   = "/backchannel-logout"
	pathFrontChannelLogout  = "/frontchannel-logout"
	pathWatched             = "/watched"
	pathCheckSession        = "/check_session"
	logoutAlg               = algECDHESA256KW
	logoutEnc               = encA256GCM
	subject                 = "peter"
	redirectURI             = "https://client.example.test/callback"
	resourceURI             = "https://api.example.test"
	apiScope                = "things.read"
	password                = "a-password-of-the-end-user"
	pathDiscovery           = "/.well-known/openid-configuration"
	pathJWKS                = "/jwks.json"
	pathAuthorize           = "/auth"
	pathToken               = "/token"
	pathPAR                 = "/par"
	pathUserInfo            = "/userinfo"
	pathDeviceAuthorization = "/device_authorization"
	pathDevice              = "/device"
	pathRevoke              = "/revoke"
	pathIntrospect          = "/introspect"
	pathEndSession          = "/end_session"
	pathAlias               = "/mtls"
	clientSigningKeyID      = "client-sig"
	clientEncryptionKeyID   = "client-enc"
	serverEncryptionKeyID   = "server-enc"
	serverEncryptionAlg     = algECDHESA256KW
	formDecision            = "decision"
	decisionApprove         = "approve"
	decisionDeny            = "deny"
	certificateName         = "client.example.test"
)

const (
	detailType    = "account_information"
	detailAccount = "12345678901234567890"
)

const (
	paramAccessToken  = "access_token"
	responseTypeToken = "token"
	grantTypeImplicit = "implicit"
)

const (
	conformanceVariable = "CONFORMANCE_PLANS"
	conformanceAll      = "all"
	conformanceURL      = "https://localhost.emobix.co.uk:8443"
	conformanceHost     = "rp.test"
	conformanceBrowsers = 8

	pathLogin            = "/login"
	pathInitiate         = "/initiate"
	pathCallback         = "/callback"
	pathCallbackFragment = "/callback/fragment"
	pathLeave            = "/leave"
	pathAgain            = "/again"
	pathSession          = "/session"
)

const (
	moduleDiscovery         = "discovery-openid-config"
	moduleDiscoveryKeys     = "discovery-jwks-uri-keys"
	moduleInitiation        = "3rd-party-init-login"
	moduleKeyRotation       = "signing-key-rotation"
	moduleSessionManagement = "session-management"
)

const (
	eventInitiated      = "initiated"
	eventResolved       = "resolved"
	eventSignedIn       = "signed in"
	eventRefreshed      = "refreshed"
	eventRefused        = "refused"
	eventLogoutAccepted = "logout accepted"
	eventLogoutRefused  = "logout refused"
	eventReturned       = "returned"
	eventReturnRefused  = "return refused"

	eventUnchanged = "unchanged"
	eventChanged   = "changed"
)

const (
	pageFragment = `<script type="module">
const fragment = location.hash;
history.replaceState(null, "", location.pathname);
const response = await fetch("/callback/fragment", { method: "POST", body: fragment });
if (response.ok) location.replace(await response.text());
</script>`

	pageLeave = `<form method="post" action="/logout"></form><script>document.forms[0].submit()</script>`

	pageAgain = `<script>setTimeout(() => location.replace("/login"), 10500)</script>`

	pageReportSession = `<script>
let last = "";
window.addEventListener("message", (event) => {
	if (event.data === last) return;
	last = event.data;
	fetch("/session?" + last, { method: "POST", keepalive: true });
	if (last === "unchanged") window.open("/leave");
});
</script>`
)
