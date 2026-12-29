// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"slices"
	"time"
)

// The scopes which OpenID Connect Core 1.0 defines, for [Config.Scopes] and [WithScopes]. A server and its APIs define others.
const (
	// ScopeOpenID requests an ID Token, and makes the request one of OpenID Connect.
	ScopeOpenID = "openid"

	// ScopeProfile requests the claims about the end user which neither another scope nor their authentication gives, such as
	// [ClaimName] and [ClaimPreferredUsername].
	ScopeProfile = "profile"

	// ScopeEmail requests [ClaimEmail] and [ClaimEmailVerified].
	ScopeEmail = "email"

	// ScopeAddress requests [ClaimAddress].
	ScopeAddress = "address"

	// ScopePhone requests [ClaimPhoneNumber] and [ClaimPhoneNumberVerified].
	ScopePhone = "phone"

	// ScopeOfflineAccess requests a refresh token which works when the end user is not present. Section 11 has the server
	// ignore it without [PromptConsent], unless other conditions permit it.
	ScopeOfflineAccess = "offline_access"
)

// The claims which OpenID Connect Core 1.0 defines about the end user and their authentication, for [ClaimsRequest] and
// [Claims]. A server may have others.
const (
	// ClaimSubject identifies the end user at the issuer.
	ClaimSubject = "sub"

	// ClaimName is the full name.
	ClaimName = "name"

	// ClaimGivenName is the given or first names.
	ClaimGivenName = "given_name"

	// ClaimFamilyName is the surnames or last names.
	ClaimFamilyName = "family_name"

	// ClaimMiddleName is the middle names.
	ClaimMiddleName = "middle_name"

	// ClaimNickname is the casual name.
	ClaimNickname = "nickname"

	// ClaimPreferredUsername is the name by which the end user wishes to be referred to. It is not unique and may change, so
	// it must not identify them.
	ClaimPreferredUsername = "preferred_username"

	// ClaimProfile is the URL of the profile page.
	ClaimProfile = "profile"

	// ClaimPicture is the URL of the profile picture.
	ClaimPicture = "picture"

	// ClaimWebsite is the URL of the web page or blog.
	ClaimWebsite = "website"

	// ClaimEmail is the preferred email address. It is not unique and may change, so it must not identify the end user.
	ClaimEmail = "email"

	// ClaimEmailVerified is whether the server has verified the email address, a boolean.
	ClaimEmailVerified = "email_verified"

	// ClaimGender is the gender.
	ClaimGender = "gender"

	// ClaimBirthdate is the birthday, as YYYY-MM-DD or YYYY.
	ClaimBirthdate = "birthdate"

	// ClaimZoneInfo is the time zone, such as 'Europe/Paris'.
	ClaimZoneInfo = "zoneinfo"

	// ClaimLocale is the locale, a language tag such as 'en-US'.
	ClaimLocale = "locale"

	// ClaimPhoneNumber is the preferred telephone number.
	ClaimPhoneNumber = "phone_number"

	// ClaimPhoneNumberVerified is whether the server has verified the telephone number, a boolean.
	ClaimPhoneNumberVerified = "phone_number_verified"

	// ClaimAddress is the preferred postal address, a JSON object.
	ClaimAddress = "address"

	// ClaimUpdatedAt is when the information was last updated, a number of seconds.
	ClaimUpdatedAt = "updated_at"

	// ClaimAuthTime is when the end user was authenticated.
	ClaimAuthTime = "auth_time"

	// ClaimACR is the Authentication Context Class Reference.
	ClaimACR = "acr"

	// ClaimAMR is the Authentication Methods References.
	ClaimAMR = "amr"
)

// The claims which OpenID Connect for Identity Assurance Claims Registration 1.0 defines about the end user, for
// [ClaimsRequest] and [Claims].
const (
	// ClaimPlaceOfBirth is the place of birth, a JSON object.
	ClaimPlaceOfBirth = "place_of_birth"

	// ClaimNationalities are the nationalities, as ICAO country codes.
	ClaimNationalities = "nationalities"

	// ClaimBirthFamilyName is the family names at birth.
	ClaimBirthFamilyName = "birth_family_name"

	// ClaimBirthGivenName is the given names at birth.
	ClaimBirthGivenName = "birth_given_name"

	// ClaimBirthMiddleName is the middle names at birth.
	ClaimBirthMiddleName = "birth_middle_name"

	// ClaimSalutation is the salutation, such as 'Mr'.
	ClaimSalutation = "salutation"

	// ClaimTitle is the title, such as 'Dr'.
	ClaimTitle = "title"

	// ClaimMSISDN is the mobile phone number, in the format of ITU-T E.164.
	ClaimMSISDN = "msisdn"

	// ClaimAlsoKnownAs is a stage name, religious name or other alias.
	ClaimAlsoKnownAs = "also_known_as"
)

// The Authentication Context Class References of OpenID Connect Extended Authentication Profile (EAP) ACR Values 1.0, for
// [WithRequiredACR] and [WithACRValues]. Others are agreed with the server.
const (
	// ACRPhishingResistant is an authentication which a party that imitates the server cannot use to sign in as the end user.
	ACRPhishingResistant = "phr"

	// ACRPhishingResistantHardware is [ACRPhishingResistant] with a secret which hardware protects.
	ACRPhishingResistantHardware = "phrh"
)

var flows = map[string]flow{
	"":                             {code: true},
	string(ImplicitIDToken):        {idToken: true},
	string(ImplicitIDTokenToken):   {idToken: true, token: true},
	string(HybridCodeIDToken):      {code: true, idToken: true},
	string(HybridCodeToken):        {code: true, token: true},
	string(HybridCodeIDTokenToken): {code: true, idToken: true, token: true},
}

var prompts = []Prompt{PromptNone, PromptLogin, PromptConsent, PromptSelectAccount, PromptCreate}

const (
	settingConfigDPoP   = "Config.DPoP"
	settingWithDPoPKeys = "WithDPoPKeys"
)

const (
	limitDiscovery int64 = 512 << 10
	limitJWKS      int64 = 512 << 10
	limitUserInfo  int64 = 512 << 10
	limitToken     int64 = 1 << 20
	limitPAR       int64 = 64 << 10

	limitDeviceAuthorization int64 = 64 << 10
	limitRevocation          int64 = 64 << 10
	limitIntrospection       int64 = 512 << 10
	limitRegistration        int64 = 512 << 10
)

const (
	reasonVersion = "the version is not supported"
	reasonIssuer  = "it is of another issuer"
	reasonClient  = "it is of another client"
	reasonNone    = "there is none"
	reasonTime    = "a time is missing"
	reasonValue   = "a value is missing"
	reasonMaxAge  = "the max_age is out of range"

	reasonNoOpenID = "it needs an id token but does not have the openid scope"
)

const (
	paramACRValues               = "acr_values"
	paramAccessToken             = "access_token"
	paramAssertion               = "assertion"
	paramAuthorizationDetails    = "authorization_details"
	paramClaims                  = "claims"
	paramClientAssertion         = "client_assertion"
	paramClientAssertionType     = "client_assertion_type"
	paramClientID                = "client_id"
	paramClientSecret            = "client_secret"
	paramCode                    = "code"
	paramCodeChallenge           = "code_challenge"
	paramCodeChallengeMethod     = "code_challenge_method"
	paramCodeVerifier            = "code_verifier"
	paramDPoPJKT                 = "dpop_jkt"
	paramDeviceCode              = "device_code"
	paramError                   = "error"
	paramErrorDescription        = "error_description"
	paramErrorHint               = "error_hint"
	paramErrorURI                = "error_uri"
	paramExpiresIn               = "expires_in"
	paramAuthorizationExpiresIn  = "authorization_expires_in"
	paramGrantType               = "grant_type"
	paramIDTokenHint             = "id_token_hint"
	paramIDToken                 = "id_token"
	paramInterval                = "interval"
	paramIssuer                  = "iss"
	paramLoginHint               = "login_hint"
	paramMaxAge                  = "max_age"
	paramNonce                   = "nonce"
	paramPassword                = "password"
	paramPostLogoutRedirectURI   = "post_logout_redirect_uri"
	paramPrompt                  = "prompt"
	paramRedirectURI             = "redirect_uri"
	paramRefreshToken            = "refresh_token"
	paramRefreshTokenTimeout     = "refresh_token_timeout"
	paramRequest                 = "request"
	paramRequestURI              = "request_uri"
	paramResource                = "resource"
	paramResponse                = "response"
	paramResponseMode            = "response_mode"
	paramResponseType            = "response_type"
	paramScope                   = "scope"
	paramState                   = "state"
	paramToken                   = "token"
	paramTokenTypeHint           = "token_type_hint"
	paramTokenType               = "token_type"
	paramUILocales               = "ui_locales"
	paramUsername                = "username"
	paramUserCode                = "user_code"
	paramVerificationURI         = "verification_uri"
	paramVerificationURIComplete = "verification_uri_complete"

	paramVerificationURL = "verification_url"

	paramTargetLinkURI = "target_link_uri"

	paramLogoutToken = "logout_token"

	paramSessionID = "sid"

	paramSessionState = "session_state"

	paramClientIDIssuedAt        = "client_id_issued_at"
	paramClientSecretExpiresAt   = "client_secret_expires_at"
	paramRegistrationAccessToken = "registration_access_token"
	paramRegistrationClientURI   = "registration_client_uri"
)

const (
	clientMetadataAuthMethod                 = "token_endpoint_auth_method"
	clientMetadataAuthSigningAlg             = "token_endpoint_auth_signing_alg"
	clientMetadataAuthorizationDetailsTypes  = "authorization_details_types"
	clientMetadataAuthorizationEncryptionAlg = "authorization_encrypted_response_alg"
	clientMetadataAuthorizationSigningAlg    = "authorization_signed_response_alg"
	clientMetadataContacts                   = "contacts"
	clientMetadataDPoPBoundTokens            = "dpop_bound_access_tokens" //nolint:gosec // A member name, not a credential.
	clientMetadataGrantTypes                 = "grant_types"
	clientMetadataIDTokenEncryptionAlg       = "id_token_encrypted_response_alg" //nolint:gosec // A member name, not a credential.
	clientMetadataIDTokenSigningAlg          = "id_token_signed_response_alg"
	clientMetadataInitiateLoginURI           = "initiate_login_uri"
	clientMetadataIntrospectionEncryptionAlg = "introspection_encrypted_response_alg"
	clientMetadataIntrospectionSigningAlg    = "introspection_signed_response_alg"
	clientMetadataJWKS                       = "jwks"
	clientMetadataPostLogoutRedirectURIs     = "post_logout_redirect_uris"
	clientMetadataRedirectURIs               = "redirect_uris"
	clientMetadataRequestObjectEncryptionAlg = "request_object_encryption_alg"
	clientMetadataRequestObjectSigningAlg    = "request_object_signing_alg"
	clientMetadataRequestURIs                = "request_uris"
	clientMetadataResponseTypes              = "response_types"
	clientMetadataSectorIdentifierURI        = "sector_identifier_uri"
	clientMetadataTLSBoundTokens             = "tls_client_certificate_bound_access_tokens" //nolint:gosec // A member name, not a credential.
	clientMetadataUserInfoEncryptionAlg      = "userinfo_encrypted_response_alg"
	clientMetadataUserInfoSigningAlg         = "userinfo_signed_response_alg"
)

var clientMetadataUnordered = []string{
	clientMetadataAuthorizationDetailsTypes, clientMetadataContacts, clientMetadataGrantTypes, clientMetadataPostLogoutRedirectURIs,
	clientMetadataRedirectURIs, clientMetadataRequestURIs, clientMetadataResponseTypes,
}

var clientMetadataProtections = []string{
	clientMetadataDPoPBoundTokens, metadataRequirePushedAuthorizationRequests, metadataRequireSignedRequestObject, clientMetadataTLSBoundTokens,
}

var clientMetadataDefaults = map[string]string{
	// OpenID Connect Dynamic Client Registration 1.0 Section 2, JARM Section 3, RFC 9701 Section 6: what each is when it is absent,
	// where empty is no encryption. The 'RS256' of an introspection response is not used, as a server which does not know the
	// member answers with plain JSON.
	clientMetadataAuthMethod:                 methodClientSecretBasic,
	clientMetadataIDTokenSigningAlg:          string(SigningAlgRS256),
	clientMetadataAuthorizationSigningAlg:    string(SigningAlgRS256),
	clientMetadataUserInfoSigningAlg:         algNone,
	clientMetadataIntrospectionSigningAlg:    algNone,
	clientMetadataIDTokenEncryptionAlg:       "",
	clientMetadataAuthorizationEncryptionAlg: "",
	clientMetadataUserInfoEncryptionAlg:      "",
	clientMetadataIntrospectionEncryptionAlg: "",

	encryptionEncName(clientMetadataIDTokenEncryptionAlg):       string(defaultContentEncryption),
	encryptionEncName(clientMetadataAuthorizationEncryptionAlg): string(defaultContentEncryption),
	encryptionEncName(clientMetadataUserInfoEncryptionAlg):      string(defaultContentEncryption),
	encryptionEncName(clientMetadataIntrospectionEncryptionAlg): string(defaultContentEncryption),
}

var registrationMembers = []string{
	paramClientID, paramClientSecret, paramClientIDIssuedAt, paramClientSecretExpiresAt, paramRegistrationAccessToken, paramRegistrationClientURI,
}

const (
	claimDPoPAccessTokenHash = "ath"
	claimAccessTokenHash     = "at_hash"
	claimCodeHash            = "c_hash"
	claimActive              = "active"
	claimAudience            = "aud"
	claimAuthorizedParty     = "azp"
	claimEvents              = "events"
	claimExpiry              = "exp"
	claimHTTPMethod          = "htm"
	claimHTTPURI             = "htu"
	claimID                  = "jti"
	claimIssuedAt            = "iat"
	claimIssuer              = "iss"
	claimNonce               = "nonce"
	claimNotBefore           = "nbf"
	claimSessionID           = "sid"
	claimStateHash           = "s_hash"
	claimTokenIntrospection  = "token_introspection"
)

const (
	headerAccept          = "Accept"
	headerAge             = "Age"
	headerAuthorization   = "Authorization"
	headerCacheControl    = "Cache-Control"
	headerContentType     = "Content-Type"
	headerDPoP            = "DPoP"
	headerDPoPNonce       = "DPoP-Nonce"
	headerDate            = "Date"
	headerExpires         = "Expires"
	headerWWWAuthenticate = "WWW-Authenticate"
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
	grantTypeJWTBearer         = "urn:ietf:params:oauth:grant-type:jwt-bearer" //nolint:gosec // A grant type, not a credential.
	grantTypePassword          = "password"
	grantTypeRefreshToken      = "refresh_token"
)

const (
	algNone = "none"
)

const (
	tokenTypeBearer = "Bearer"
	tokenTypeDPoP   = "DPoP"

	authSchemeBasic = "Basic"
)

const (
	errorInvalidGrant  = "invalid_grant"
	errorInvalidClient = "invalid_client"

	errorAuthorizationPending = "authorization_pending"
	errorSlowDown             = "slow_down"

	errorAccessDenied = "access_denied"
	errorExpiredToken = "expired_token"

	errorUseDPoPNonce = "use_dpop_nonce"

	errorInsufficientUserAuthentication = "insufficient_user_authentication"

	errorUnmetAuthenticationRequirements = "unmet_authentication_requirements"
)

const (
	contentTypeForm = "application/x-www-form-urlencoded"
	contentTypeJSON = "application/json"
	contentTypeJRD  = "application/jrd+json"
	contentTypeJWKS = "application/jwk-set+json"
	contentTypeJWT  = "application/jwt"
	contentTypeText = "text/plain"

	contentTypeIntrospectionJWT = "application/token-introspection+jwt"
)

const (
	jwtTypeAccessToken   = "at+jwt"
	jwtTypeIntrospection = "token-introspection+jwt"
	jwtTypeJWT           = "jwt"
	jwtTypeLogout        = "logout+jwt"
	jwtTypeSecurityEvent = "secevent+jwt"
)

const (
	metadataAuthorizationResponseIssParameterSupported = "authorization_response_iss_parameter_supported"
	metadataRequirePushedAuthorizationRequests         = "require_pushed_authorization_requests"
	metadataRequireSignedRequestObject                 = "require_signed_request_object"
	metadataAuthorizationEndpoint                      = "authorization_endpoint"
	metadataDeviceAuthorizationEndpoint                = "device_authorization_endpoint"
	metadataEndSessionEndpoint                         = "end_session_endpoint"
	metadataCheckSessionIframe                         = "check_session_iframe"
	metadataIntrospectionEndpoint                      = "introspection_endpoint"
	metadataJWKSURI                                    = "jwks_uri"
	metadataMTLSEndpointAliases                        = "mtls_endpoint_aliases"
	metadataRegistrationEndpoint                       = "registration_endpoint"
	metadataPAREndpoint                                = "pushed_authorization_request_endpoint"
	metadataRevocationEndpoint                         = "revocation_endpoint"
	metadataTokenEndpoint                              = "token_endpoint"
	metadataUserInfoEndpoint                           = "userinfo_endpoint"
)

const (
	limitCallback int64 = 64 << 10
)

const (
	reasonChanged = "is not that of the original authentication"
)

const (
	wellKnownOAuth2 = "/.well-known/oauth-authorization-server"
	wellKnownOpenID = "/.well-known/openid-configuration"

	wellKnownWebFinger = "/.well-known/webfinger"

	relIssuer = "http://openid.net/specs/connect/1.0/issuer"

	paramRel = "rel"

	schemeAccount = "acct"
)

const (
	assertionGrantHeaderType = "JWT"

	defaultAssertionGrantLifetime = 5 * time.Minute

	redactedText = "[REDACTED]"

	assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

	assertionHeaderType       = "client-authentication+jwt"
	assertionHeaderTypeLegacy = "JWT"

	assertionLifetime = time.Minute
	assertionIDBytes  = 32

	responseTypeCode = "code"

	logoutTokenVersion = 1

	maxNumericDate = 1 << 62

	defaultStateLifetime = 10 * time.Minute
	defaultLeeway        = time.Minute
	defaultTokenAgeLimit = 10 * time.Minute

	defaultDeviceInterval = 5

	slowDownIncrease = 5

	maxDeviceFailures = 5

	dpopProofType = "dpop+jwt"

	maxDPoPNonceLength = 1024
	maxDPoPOrigins     = 100

	maxDrain int64 = 64 << 10

	maxServerTextRunes = 256

	flightTimeout = 30 * time.Second

	defaultHTTPTimeout = 10 * time.Second

	maxRedirects = 10

	schemeHTTP = "http"

	schemeHTTPS = "https"

	maxSubjectBytes = 255

	eventBackChannelLogout = "http://schemas.openid.net/event/backchannel-logout"

	keyUseEncryption = "enc"

	reasonPublicClientSecret = "must not use the client secret with a public client"

	defaultContentEncryption = ContentEncryptionAlgA128CBCHS256

	keyUseSignature = "sig"

	joseKeyID = "kid"

	mediaTypePrefix = "application/"

	cacheMaxAge  = "max-age"
	cacheNoCache = "no-cache"
	cacheNoStore = "no-store"

	defaultMetadataLifetime = 24 * time.Hour

	minimumMetadataLifetime = 5 * time.Minute

	metadataRetryInterval = time.Minute

	malformedValue = "<malformed>"

	defaultKeysLifetime             = time.Hour
	defaultKeysMinimumFreshInterval = 10 * time.Second

	maxDeadlineSeconds = 9e9

	logoutStateVersion = 1

	protocolHTTP2 = "h2"

	replaySweepInterval = time.Minute

	requestObjectHeaderType = "oauth-authz-req+jwt"

	requestObjectContentType = "JWT"

	requestObjectMaximumLifetime = time.Hour

	challengeMethodS256 = "S256"

	noValue = "none"

	randomBytes = 32

	defaultRefreshMargin = 10 * time.Second

	tokenSourceTimeout = 3*flightTimeout + 10*time.Second
)

const tokenHashSHAKE256Size = 64

var registeredAssertionClaims = []string{claimIssuer, ClaimSubject, claimAudience, claimExpiry, claimIssuedAt, claimID}

var reservedParameters = []string{
	paramClientAssertion, paramClientAssertionType, paramClientID, paramClientSecret, paramCodeChallenge,
	paramCodeChallengeMethod, paramDPoPJKT, paramNonce, paramRedirectURI, paramRequest, paramRequestURI,
	paramResponseType, paramScope, paramState,
}

var requestObjectParameterNames = []string{claimIssuer, ClaimSubject, claimAudience, claimExpiry, claimNotBefore, claimIssuedAt, claimID}

var lastReplayExpiry = time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)

var singleParameters = []string{
	paramCode, paramState, paramIssuer, paramError, paramErrorDescription, paramErrorURI, paramErrorHint, paramResponse,
}

var answerParameters = []string{paramAccessToken, paramTokenType, paramExpiresIn, paramScope, paramIDToken}

var supportedSigningAlgs = []SigningAlg{
	SigningAlgES256, SigningAlgES384, SigningAlgES512,
	SigningAlgPS256, SigningAlgPS384, SigningAlgPS512,
	SigningAlgRS256, SigningAlgRS384, SigningAlgRS512,
	SigningAlgEdDSA, SigningAlgEd25519,
	SigningAlgMLDSA44, SigningAlgMLDSA65, SigningAlgMLDSA87,
}

var fapi1AdvancedSigningAlgs = []SigningAlg{SigningAlgPS256, SigningAlgES256}

var fapiSigningAlgs = []SigningAlg{SigningAlgPS256, SigningAlgES256, SigningAlgEdDSA, SigningAlgEd25519}

var fapi1BaselineAuthMethods = []string{
	methodPrivateKeyJWT, methodClientSecretJWT, methodTLSClientAuth, methodSelfSignedTLSClientAuth, methodNone,
}

var fapiAuthMethods = []string{methodPrivateKeyJWT, methodTLSClientAuth, methodSelfSignedTLSClientAuth}

var hmacSigningAlgs = []SigningAlg{SigningAlgHS256, SigningAlgHS384, SigningAlgHS512}

var hmacSecretBytes = map[SigningAlg]int{SigningAlgHS256: 32, SigningAlgHS384: 48, SigningAlgHS512: 64}

var reservedGrantParameters = []string{
	paramAssertion, paramClientAssertion, paramClientAssertionType, paramClientID,
	paramClientSecret, paramCode, paramCodeChallenge, paramCodeChallengeMethod, paramCodeVerifier, paramDeviceCode,
	paramDPoPJKT, paramGrantType, paramNonce, paramPassword, paramRedirectURI, paramRefreshToken, paramRequest,
	paramRequestURI, paramScope, paramToken, paramTokenTypeHint, paramUsername,
}

const (
	memberUserInfo  = "userinfo"
	memberEssential = "essential"
	memberValue     = "value"
	memberValues    = "values"
)

var (
	// ASVS v5.0.0-11.3.1: 'RSA1_5' is left out, as its padding is weak.
	rsaEncryptionAlgs = []KeyManagementAlg{
		KeyManagementAlgRSAOAEP, KeyManagementAlgRSAOAEP256, KeyManagementAlgRSAOAEP384, KeyManagementAlgRSAOAEP512,
	}
	ecEncryptionAlgs = []KeyManagementAlg{
		KeyManagementAlgECDHES, KeyManagementAlgECDHESA128KW, KeyManagementAlgECDHESA192KW, KeyManagementAlgECDHESA256KW,
		KeyManagementAlgHPKE0KE, KeyManagementAlgHPKE1KE, KeyManagementAlgHPKE2KE, KeyManagementAlgHPKE7KE,
		KeyManagementAlgHPKE0, KeyManagementAlgHPKE1, KeyManagementAlgHPKE2, KeyManagementAlgHPKE7,
	}
	x25519EncryptionAlgs = []KeyManagementAlg{
		KeyManagementAlgECDHES, KeyManagementAlgECDHESA128KW, KeyManagementAlgECDHESA192KW, KeyManagementAlgECDHESA256KW,
		KeyManagementAlgHPKE3KE, KeyManagementAlgHPKE3, KeyManagementAlgHPKE4,
	}
	mlkemEncryptionAlgs = []KeyManagementAlg{
		KeyManagementAlgHPKE8KE, KeyManagementAlgHPKE9KE, KeyManagementAlgHPKE10KE, KeyManagementAlgHPKE12KE,
		KeyManagementAlgHPKE13KE,
	}

	clientSecretEncryptionAlgs = []KeyManagementAlg{
		KeyManagementAlgA128KW, KeyManagementAlgA192KW, KeyManagementAlgA256KW,
		KeyManagementAlgA128GCMKW, KeyManagementAlgA192GCMKW, KeyManagementAlgA256GCMKW,
		KeyManagementAlgDirect,
	}

	clientSecretKeyBytes = map[KeyManagementAlg]int{
		KeyManagementAlgA128KW: 16, KeyManagementAlgA192KW: 24, KeyManagementAlgA256KW: 32,
		KeyManagementAlgA128GCMKW: 16, KeyManagementAlgA192GCMKW: 24, KeyManagementAlgA256GCMKW: 32,
	}

	contentEncryptionKeyBytes = map[ContentEncryptionAlg]int{
		ContentEncryptionAlgA128CBCHS256: 32, ContentEncryptionAlgA192CBCHS384: 48, ContentEncryptionAlgA256CBCHS512: 64,
		ContentEncryptionAlgA128GCM: 16, ContentEncryptionAlgA192GCM: 24, ContentEncryptionAlgA256GCM: 32,
	}

	supportedEncryptionAlgs = slices.Concat(rsaEncryptionAlgs, ecEncryptionAlgs, x25519EncryptionAlgs, mlkemEncryptionAlgs)

	integratedEncryptionAlgs = []KeyManagementAlg{
		KeyManagementAlgHPKE0, KeyManagementAlgHPKE1, KeyManagementAlgHPKE2, KeyManagementAlgHPKE3, KeyManagementAlgHPKE4,
		KeyManagementAlgHPKE7,
	}

	// ASVS v5.0.0-11.3.3: each of these is authenticated.
	contentEncryptions = []ContentEncryptionAlg{
		ContentEncryptionAlgA128CBCHS256, ContentEncryptionAlgA192CBCHS384, ContentEncryptionAlgA256CBCHS512,
		ContentEncryptionAlgA128GCM, ContentEncryptionAlgA192GCM, ContentEncryptionAlgA256GCM,
	}
)

var loginInitiationParameters = []string{paramIssuer, paramLoginHint, paramTargetLinkURI}

var frontChannelLogoutParameters = []string{paramIssuer, paramSessionID}

var reservedLogoutParameters = []string{paramClientID, paramPostLogoutRedirectURI, paramState}

var (
	scopeClaims = map[string][]string{
		ScopeProfile: {
			ClaimName, ClaimFamilyName, ClaimGivenName, ClaimMiddleName, ClaimNickname, ClaimPreferredUsername, ClaimProfile,
			ClaimPicture, ClaimWebsite, ClaimGender, ClaimBirthdate, ClaimZoneInfo, ClaimLocale, ClaimUpdatedAt,
		},
		ScopeEmail:   {ClaimEmail, ClaimEmailVerified},
		ScopeAddress: {ClaimAddress},
		ScopePhone:   {ClaimPhoneNumber, ClaimPhoneNumberVerified},
	}

	idTokenOwnClaims = []string{
		claimIssuer, ClaimSubject, claimAudience, claimExpiry, claimIssuedAt, ClaimAuthTime, claimNonce, ClaimACR, ClaimAMR,
		claimAuthorizedParty, claimAccessTokenHash, claimCodeHash, claimStateHash, claimSessionID,
	}
)
