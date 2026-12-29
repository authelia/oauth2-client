// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json/v2"
	"fmt"
	"slices"
	"strings"
)

// Metadata is the metadata of an authorization server, as defined by RFC 8414 and OpenID Connect Discovery 1.0. The members
// which this package does not use are in Extra, and [Metadata.Decode] reads them into a type of the caller. Its JSON form
// has only the values which are present and the issuer, so that it can be stored and used as [Config.Metadata].
//
// The exception is a DeviceAuthorizationEndpoint, RevocationEndpoint, IntrospectionEndpoint, EndSessionEndpoint,
// CheckSessionIframe or RegistrationEndpoint which is not secure, or, with mutual TLS, an alias of one of the first three in MTLSEndpointAliases. Resolution lets it
// through and [NewClient] refuses it, so it must be cleared before the metadata is reused. Without mutual TLS the
// aliases are not checked at all.
type Metadata struct {
	// Issuer is the issuer identifier of the authorization server. A discovery document which does not have exactly
	// [Config.Issuer] is refused, so in resolved metadata this is always that value.
	Issuer string `json:"issuer"`

	// AuthorizationEndpoint is the URL which the end user is sent to for authorization. Resolution succeeds without it, but
	// an authorization request cannot be made.
	AuthorizationEndpoint string `json:"authorization_endpoint,omitzero"`

	// TokenEndpoint is the URL which exchanges a grant for tokens. Resolution succeeds without it, but no operation which
	// needs tokens can be performed.
	TokenEndpoint string `json:"token_endpoint,omitzero"`

	// UserInfoEndpoint is the URL of the OpenID Connect UserInfo endpoint. Resolution succeeds without it, but claims
	// cannot be requested from it.
	UserInfoEndpoint string `json:"userinfo_endpoint,omitzero"`

	// JWKSURI is the URL of the JSON Web Key Set which verifies the signatures of the authorization server. When the scopes
	// include 'openid' it is required unless [Config.Keys] is set.
	JWKSURI string `json:"jwks_uri,omitzero"`

	// PushedAuthorizationRequestEndpoint is the URL which accepts pushed authorization requests, as defined by RFC 9126.
	// Resolution fails without it when pushed requests are required.
	PushedAuthorizationRequestEndpoint string `json:"pushed_authorization_request_endpoint,omitzero"`

	// DeviceAuthorizationEndpoint is the URL which starts the device authorization flow, as defined by RFC 8628.
	// Resolution does not check the URL, so that one which is not secure does not stop a login.
	DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint,omitzero"`

	// RevocationEndpoint is the URL which revokes tokens, as defined by RFC 7009. Resolution does not check the URL, so
	// that one which is not secure does not stop a login.
	RevocationEndpoint string `json:"revocation_endpoint,omitzero"`

	// IntrospectionEndpoint is the URL which says whether a token is active, as defined by RFC 7662. Resolution does not
	// check the URL, so that one which is not secure does not stop a login.
	IntrospectionEndpoint string `json:"introspection_endpoint,omitzero"`

	// EndSessionEndpoint is the URL which the end user is sent to for logout, as defined by OpenID Connect RP-Initiated
	// Logout 1.0, so it has no mutual TLS alias. Resolution does not check the URL, so that one which is not secure does
	// not stop a login.
	EndSessionEndpoint string `json:"end_session_endpoint,omitzero"`

	// CheckSessionIframe is the URL of the page of the server which says, in a frame of the application, whether the end user
	// is still signed in there, as defined by OpenID Connect Session Management 1.0. Resolution does not check the URL, so
	// that one which is not secure does not stop a login.
	CheckSessionIframe string `json:"check_session_iframe,omitzero"`

	// RegistrationEndpoint is the URL which registers clients, as defined by RFC 7591, for [Register]. Resolution does not
	// check the URL, so that one which is not secure does not stop a login.
	RegistrationEndpoint string `json:"registration_endpoint,omitzero"`

	// MTLSEndpointAliases are the endpoints which a client which uses mutual TLS, see [Config.MutualTLS], uses instead
	// of those above with the same name, as RFC 8705 Section 5 requires. An alias is enough when there is no ordinary
	// endpoint. Without mutual TLS they are ignored.
	//
	// Each alias in [Config.Metadata] overrides the discovered one by itself. A configured ordinary endpoint does not
	// remove a discovered alias, which mutual TLS then prefers, so a caller which overrides an endpoint for mutual TLS
	// sets its alias.
	//
	// Resolution checks the aliases of the token, pushed authorization request and UserInfo endpoints when mutual TLS
	// is used, and the others are checked by the operations which use them.
	MTLSEndpointAliases EndpointAliases `json:"mtls_endpoint_aliases,omitzero"`

	// RequirePushedAuthorizationRequests reports that the authorization server only accepts pushed authorization requests,
	// as defined by RFC 9126. Nil means false. [Config.RequirePAR] requires them whatever this is.
	RequirePushedAuthorizationRequests *bool `json:"require_pushed_authorization_requests,omitzero"`

	// AuthorizationResponseIssParameterSupported reports that the authorization server includes the 'iss' parameter in
	// authorization responses, as defined by RFC 9207, so that a response without it is to be refused. Nil means false.
	// The parameter is required whatever this is, unless [Config.AllowMissingIssuerParameter] is set.
	AuthorizationResponseIssParameterSupported *bool `json:"authorization_response_iss_parameter_supported,omitzero"`

	// RequireSignedRequestObject reports that the authorization server only accepts authorization requests which are
	// request objects, as defined by RFC 9101. Nil means false. [Client.Authorize] fails when it is true and
	// [Config.RequestObjects] is nil. It never turns request objects on. Resolution does not check it.
	RequireSignedRequestObject *bool `json:"require_signed_request_object,omitzero"`

	// RequestObjectSigningAlgValuesSupported lists the algorithms which can sign request objects. It must include that
	// of [Config.RequestObjects], which [Client.Authorize] checks when this is not absent or empty. Resolution does not
	// check it.
	RequestObjectSigningAlgValuesSupported []string `json:"request_object_signing_alg_values_supported,omitzero"`

	// RequestObjectEncryptionAlgValuesSupported lists the 'alg' values with which request objects can be encrypted. It
	// must include that of [WithRequestEncryption] when that is used, which [Client.Authorize] checks when this is not
	// absent or empty. Resolution does not check it.
	RequestObjectEncryptionAlgValuesSupported []string `json:"request_object_encryption_alg_values_supported,omitzero"`

	// RequestObjectEncryptionEncValuesSupported is RequestObjectEncryptionAlgValuesSupported for the 'enc' values.
	// Resolution does not check it.
	RequestObjectEncryptionEncValuesSupported []string `json:"request_object_encryption_enc_values_supported,omitzero"`

	// RequestURIParameterSupported reports that the authorization server supports the 'request_uri' parameter, as defined by
	// OpenID Connect Core 1.0 Section 6.2. Nil means true. When it is false [Client.Authorize] refuses a request of
	// [WithRequestReference] which is not pushed. Resolution does not check it.
	RequestURIParameterSupported *bool `json:"request_uri_parameter_supported,omitzero"`

	// ScopesSupported lists scopes which the authorization server supports, though it need not list all of them. This
	// package does not check the requested scopes against it.
	ScopesSupported []string `json:"scopes_supported,omitzero"`

	// ResponseTypesSupported lists the supported 'response_type' values. That of [WithImplicitFlow] or [WithHybridFlow] must be
	// in it, in any order, unless it is absent or empty, which [Client.Authorize] checks.
	ResponseTypesSupported []string `json:"response_types_supported,omitzero"`

	// ResponseModesSupported lists the supported response modes. A response mode other than the default of the flow, which is
	// [ResponseModeQuery], or [ResponseModeFragment] with [WithImplicitFlow] and [WithHybridFlow], must be in it, as must one
	// of [Config.ResponseMode] other than [ResponseModeQuery]. When it is absent or empty this package does not check the response mode, although RFC 8414 gives an absent list
	// the default of 'query' and 'fragment'.
	ResponseModesSupported []string `json:"response_modes_supported,omitzero"`

	// CodeChallengeMethodsSupported lists the supported PKCE code challenge methods, which must include 'S256'. When it is
	// absent or empty a login which gets a code is refused, unless [Config.AllowUndeclaredPKCE] is set, as RFC 8414 says that
	// an absent list means PKCE is not supported.
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported,omitzero"`

	// TokenEndpointAuthMethodsSupported lists the client authentication methods of the token endpoint, which must include
	// one of those of [Config.Auth]. It never selects the method. When it is absent or empty this package does not check
	// the method, although RFC 8414 gives an absent list the default of 'client_secret_basic'.
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitzero"`

	// TokenEndpointAuthSigningAlgValuesSupported lists the algorithms which the token endpoint accepts for a client
	// authentication assertion. It must include that of [Config.Auth] when the method signs one. When it is absent or
	// empty this package does not check the algorithm.
	TokenEndpointAuthSigningAlgValuesSupported []string `json:"token_endpoint_auth_signing_alg_values_supported,omitzero"`

	// RevocationEndpointAuthMethodsSupported lists the client authentication methods of the revocation endpoint, which must
	// include one of those of [Config.Auth], which [Client.Revoke] checks. When it is absent or empty this package uses the
	// list of the token endpoint, although RFC 8414 gives an absent list the default of 'client_secret_basic'.
	RevocationEndpointAuthMethodsSupported []string `json:"revocation_endpoint_auth_methods_supported,omitzero"`

	// RevocationEndpointAuthSigningAlgValuesSupported is TokenEndpointAuthSigningAlgValuesSupported for the revocation
	// endpoint. It is only used with RevocationEndpointAuthMethodsSupported.
	RevocationEndpointAuthSigningAlgValuesSupported []string `json:"revocation_endpoint_auth_signing_alg_values_supported,omitzero"`

	// IntrospectionEndpointAuthMethodsSupported is RevocationEndpointAuthMethodsSupported for the introspection endpoint,
	// which [Client.Introspect] checks.
	IntrospectionEndpointAuthMethodsSupported []string `json:"introspection_endpoint_auth_methods_supported,omitzero"`

	// IntrospectionEndpointAuthSigningAlgValuesSupported is RevocationEndpointAuthSigningAlgValuesSupported for the
	// introspection endpoint.
	IntrospectionEndpointAuthSigningAlgValuesSupported []string `json:"introspection_endpoint_auth_signing_alg_values_supported,omitzero"`

	// IDTokenSigningAlgValuesSupported lists the algorithms which can sign ID Tokens. It selects the expected algorithm, or
	// must include [Config.IDTokenSigningAlg], or the algorithm of [Config.IDTokenMAC], when that is set. It never selects
	// one which uses the client secret. When it is absent or empty the configured algorithm is used, else 'RS256' when it
	// is permitted. Resolution only fails for it when the scopes include 'openid'.
	IDTokenSigningAlgValuesSupported []string `json:"id_token_signing_alg_values_supported,omitzero"`

	// IDTokenEncryptionAlgValuesSupported lists the 'alg' values with which ID Tokens can be encrypted. It must include
	// that of [Config.IDTokenEncryption] when that is set, which the operations that can return an ID Token check when
	// this is not absent or empty. Resolution does not check it.
	IDTokenEncryptionAlgValuesSupported []string `json:"id_token_encryption_alg_values_supported,omitzero"`

	// IDTokenEncryptionEncValuesSupported is IDTokenEncryptionAlgValuesSupported for the 'enc' values. Resolution does
	// not check it.
	IDTokenEncryptionEncValuesSupported []string `json:"id_token_encryption_enc_values_supported,omitzero"`

	// UserInfoEncryptionAlgValuesSupported lists the 'alg' values with which UserInfo responses can be encrypted. It
	// must include that of [Config.UserInfoEncryption] when that is set, which [Client.UserInfo] checks when this is
	// not absent or empty. Resolution does not check it.
	UserInfoEncryptionAlgValuesSupported []string `json:"userinfo_encryption_alg_values_supported,omitzero"`

	// UserInfoEncryptionEncValuesSupported is UserInfoEncryptionAlgValuesSupported for the 'enc' values. Resolution
	// does not check it.
	UserInfoEncryptionEncValuesSupported []string `json:"userinfo_encryption_enc_values_supported,omitzero"`

	// IntrospectionEncryptionAlgValuesSupported lists the 'alg' values with which introspection responses can be
	// encrypted, as defined by RFC 9701. It must include that of [Config.IntrospectionEncryption] when that is set,
	// which [Client.Introspect] checks when this is not absent or empty. Resolution does not check it.
	IntrospectionEncryptionAlgValuesSupported []string `json:"introspection_encryption_alg_values_supported,omitzero"`

	// IntrospectionEncryptionEncValuesSupported is IntrospectionEncryptionAlgValuesSupported for the 'enc' values.
	// Resolution does not check it.
	IntrospectionEncryptionEncValuesSupported []string `json:"introspection_encryption_enc_values_supported,omitzero"`

	// AuthorizationSigningAlgValuesSupported lists the algorithms which can sign authorization responses, as defined by
	// JARM. In a signed response mode it selects the expected algorithm, or must include
	// [Config.AuthorizationSigningAlg] when that is set, as IDTokenSigningAlgValuesSupported does for ID Tokens.
	// Resolution does not check it.
	AuthorizationSigningAlgValuesSupported []string `json:"authorization_signing_alg_values_supported,omitzero"`

	// AuthorizationEncryptionAlgValuesSupported lists the 'alg' values with which authorization responses can be
	// encrypted, as defined by JARM. It must include that of [Config.AuthorizationEncryption] when that is set, which
	// [Client.Authorize] checks in a signed response mode when this is not absent or empty. Resolution does not check
	// it.
	AuthorizationEncryptionAlgValuesSupported []string `json:"authorization_encryption_alg_values_supported,omitzero"`

	// AuthorizationEncryptionEncValuesSupported is AuthorizationEncryptionAlgValuesSupported for the 'enc' values.
	// Resolution does not check it.
	AuthorizationEncryptionEncValuesSupported []string `json:"authorization_encryption_enc_values_supported,omitzero"`

	// UserInfoSigningAlgValuesSupported lists the algorithms which can sign UserInfo responses. It must include
	// [Config.UserInfoSigningAlg] when that is set. When it is absent or empty this package does not check the algorithm.
	UserInfoSigningAlgValuesSupported []string `json:"userinfo_signing_alg_values_supported,omitzero"`

	// IntrospectionSigningAlgValuesSupported lists the algorithms which can sign introspection responses, as defined by
	// RFC 9701. It must include [Config.IntrospectionSigningAlg] when that is set, which [Client.Introspect] checks when this
	// is not absent or empty. Resolution does not check it.
	IntrospectionSigningAlgValuesSupported []string `json:"introspection_signing_alg_values_supported,omitzero"`

	// DPoPSigningAlgValuesSupported lists the algorithms which can sign DPoP proofs, as defined by RFC 9449. It must
	// include that of the key which [Config.DPoP] gives, which the operations which use a key check when this is not
	// absent or empty. Resolution does not check it.
	DPoPSigningAlgValuesSupported []string `json:"dpop_signing_alg_values_supported,omitzero"`

	// RefreshTokenExpirationTypesSupported lists which times the authorization server gives with a refresh token, as defined
	// by draft-ietf-oauth-refresh-token-expiration-03: 'token_timeout' for [Token.RefreshTokenExpiry] and 'authorization'
	// for [Token.AuthorizationExpiry]. Neither needs it, and this package does not check it.
	RefreshTokenExpirationTypesSupported []string `json:"refresh_token_expiration_types_supported,omitzero"`

	// ClaimsParameterSupported reports that the authorization server supports the 'claims' parameter, as defined by OpenID
	// Connect Core 1.0 Section 5.5. Nil means false. It decides how [WithRequiredACR] is requested. The
	// claims of [WithClaims] are requested whatever this is.
	ClaimsParameterSupported *bool `json:"claims_parameter_supported,omitzero"`

	// PromptValuesSupported lists the 'prompt' values which the authorization server supports, as defined by Initiating User
	// Registration via OpenID Connect 1.0. It must include those which are requested, which [Client.Authorize] checks when this
	// is not absent or empty. Resolution does not check it. A server which supports [PromptCreate] must have it.
	PromptValuesSupported []string `json:"prompt_values_supported,omitzero"`

	// AuthorizationDetailsTypesSupported lists the types of authorization details which the authorization server supports,
	// as defined by RFC 9396. It must include those which are requested, which the operations which take them check when this
	// is not absent or empty. Resolution does not check it.
	AuthorizationDetailsTypesSupported []string `json:"authorization_details_types_supported,omitzero"`

	// ACRValuesSupported lists the Authentication Context Class References which the authorization server supports. This
	// package does not check requested values against it.
	ACRValuesSupported []string `json:"acr_values_supported,omitzero"`

	// Extra are the members which this package does not use, such as 'service_documentation', with numbers as float64. A
	// member with a number which is too large for that is left out. This package checks none of them, including the URLs and
	// the signature of 'signed_metadata'. Those of [Config.Metadata] override the discovered ones one by one, and cannot have
	// a member which another field is for.
	Extra map[string]any `json:"-"`
}

type plainMetadata Metadata

// MarshalJSON implements [json.Marshaler]. The members of Extra are beside the others.
func (m Metadata) MarshalJSON() ([]byte, error) {
	return marshalWithExtra(plainMetadata(m), m.Extra)
}

// UnmarshalJSON implements [json.Unmarshaler]. The members which another field is not for are in Extra.
func (m *Metadata) UnmarshalJSON(data []byte) error {
	plain, extra, err := unmarshalWithExtra[plainMetadata](data)
	if err != nil {
		return err
	}

	plain.Extra = extra
	*m = Metadata(plain)

	return nil
}

// Decode stores the metadata, with the members of Extra, in the value pointed to by dest, following the rules of
// [json.Unmarshal] of encoding/json/v2, which match member names exactly. A failure is [ErrResponseInvalid].
func (m Metadata) Decode(dest any) error {
	return decodeInto(m, dest, "server metadata")
}

func (m Metadata) clone() Metadata {
	m.ScopesSupported = slices.Clone(m.ScopesSupported)
	m.ResponseTypesSupported = slices.Clone(m.ResponseTypesSupported)
	m.ResponseModesSupported = slices.Clone(m.ResponseModesSupported)
	m.CodeChallengeMethodsSupported = slices.Clone(m.CodeChallengeMethodsSupported)
	m.TokenEndpointAuthMethodsSupported = slices.Clone(m.TokenEndpointAuthMethodsSupported)
	m.TokenEndpointAuthSigningAlgValuesSupported = slices.Clone(m.TokenEndpointAuthSigningAlgValuesSupported)
	m.RevocationEndpointAuthMethodsSupported = slices.Clone(m.RevocationEndpointAuthMethodsSupported)
	m.RevocationEndpointAuthSigningAlgValuesSupported = slices.Clone(m.RevocationEndpointAuthSigningAlgValuesSupported)
	m.IntrospectionEndpointAuthMethodsSupported = slices.Clone(m.IntrospectionEndpointAuthMethodsSupported)
	m.IntrospectionEndpointAuthSigningAlgValuesSupported = slices.Clone(m.IntrospectionEndpointAuthSigningAlgValuesSupported)
	m.IDTokenSigningAlgValuesSupported = slices.Clone(m.IDTokenSigningAlgValuesSupported)
	m.UserInfoSigningAlgValuesSupported = slices.Clone(m.UserInfoSigningAlgValuesSupported)
	m.IntrospectionSigningAlgValuesSupported = slices.Clone(m.IntrospectionSigningAlgValuesSupported)
	m.IDTokenEncryptionAlgValuesSupported = slices.Clone(m.IDTokenEncryptionAlgValuesSupported)
	m.IDTokenEncryptionEncValuesSupported = slices.Clone(m.IDTokenEncryptionEncValuesSupported)
	m.UserInfoEncryptionAlgValuesSupported = slices.Clone(m.UserInfoEncryptionAlgValuesSupported)
	m.UserInfoEncryptionEncValuesSupported = slices.Clone(m.UserInfoEncryptionEncValuesSupported)
	m.IntrospectionEncryptionAlgValuesSupported = slices.Clone(m.IntrospectionEncryptionAlgValuesSupported)
	m.IntrospectionEncryptionEncValuesSupported = slices.Clone(m.IntrospectionEncryptionEncValuesSupported)
	m.PromptValuesSupported = slices.Clone(m.PromptValuesSupported)
	m.AuthorizationDetailsTypesSupported = slices.Clone(m.AuthorizationDetailsTypesSupported)
	m.ACRValuesSupported = slices.Clone(m.ACRValuesSupported)
	m.DPoPSigningAlgValuesSupported = slices.Clone(m.DPoPSigningAlgValuesSupported)
	m.RefreshTokenExpirationTypesSupported = slices.Clone(m.RefreshTokenExpirationTypesSupported)
	m.RequestObjectSigningAlgValuesSupported = slices.Clone(m.RequestObjectSigningAlgValuesSupported)
	m.RequestObjectEncryptionAlgValuesSupported = slices.Clone(m.RequestObjectEncryptionAlgValuesSupported)
	m.RequestObjectEncryptionEncValuesSupported = slices.Clone(m.RequestObjectEncryptionEncValuesSupported)
	m.AuthorizationSigningAlgValuesSupported = slices.Clone(m.AuthorizationSigningAlgValuesSupported)
	m.AuthorizationEncryptionAlgValuesSupported = slices.Clone(m.AuthorizationEncryptionAlgValuesSupported)
	m.AuthorizationEncryptionEncValuesSupported = slices.Clone(m.AuthorizationEncryptionEncValuesSupported)

	m.RequirePushedAuthorizationRequests = cloneBool(m.RequirePushedAuthorizationRequests)
	m.AuthorizationResponseIssParameterSupported = cloneBool(m.AuthorizationResponseIssParameterSupported)
	m.RequireSignedRequestObject = cloneBool(m.RequireSignedRequestObject)
	m.ClaimsParameterSupported = cloneBool(m.ClaimsParameterSupported)
	m.RequestURIParameterSupported = cloneBool(m.RequestURIParameterSupported)

	if m.Extra != nil {
		m.Extra, _ = cloneValue(m.Extra).(map[string]any)
	}

	return m
}

func cloneBool(value *bool) *bool {
	if value == nil {
		return nil
	}

	return new(*value)
}

func isTrue(value *bool) bool {
	return value != nil && *value
}

type metadataURL struct{ name, value string }

func (m Metadata) checkURLs(allowLoopback bool) error {
	return checkMetadataURLs(allowLoopback, m.urls()...)
}

func (m Metadata) urls() []metadataURL {
	return []metadataURL{
		{metadataAuthorizationEndpoint, m.AuthorizationEndpoint},
		{metadataTokenEndpoint, m.TokenEndpoint},
		{metadataUserInfoEndpoint, m.UserInfoEndpoint},
		{metadataJWKSURI, m.JWKSURI},
		{metadataPAREndpoint, m.PushedAuthorizationRequestEndpoint},
	}
}

func (m Metadata) checkOperationURLs(allowLoopback bool) error {
	return checkMetadataURLs(allowLoopback, m.operationURLs()...)
}

func (m Metadata) operationURLs() []metadataURL {
	return []metadataURL{
		{metadataDeviceAuthorizationEndpoint, m.DeviceAuthorizationEndpoint},
		{metadataRevocationEndpoint, m.RevocationEndpoint},
		{metadataIntrospectionEndpoint, m.IntrospectionEndpoint},
		{metadataEndSessionEndpoint, m.EndSessionEndpoint},
		{metadataCheckSessionIframe, m.CheckSessionIframe},
		{metadataRegistrationEndpoint, m.RegistrationEndpoint},
	}
}

func checkMetadataURLs(allowLoopback bool, urls ...metadataURL) error {
	for _, endpoint := range urls {
		if endpoint.value == "" {
			continue
		}

		if err := checkURL(endpoint.name, endpoint.value, allowLoopback); err != nil {
			return err
		}

		// OAuth 2.0 Section 3.1, OAuth 2.1 Section 3.1: the authorization endpoint has no fragment.
		// OAuth 2.0 Section 3.2, OAuth 2.1 Section 3.2: the token endpoint has no fragment.
		if (endpoint.name == metadataAuthorizationEndpoint || endpoint.name == metadataTokenEndpoint) && strings.Contains(endpoint.value, "#") {
			return fmt.Errorf("%w: the %s must not have a fragment", ErrMetadataUnsupported, endpoint.name)
		}
	}

	return nil
}

var (
	_ json.Marshaler   = Metadata{}
	_ json.Unmarshaler = (*Metadata)(nil)
)
