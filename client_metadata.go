// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"encoding/json/v2"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"authelia.com/provider/jose"
)

// ClientMetadata is the metadata of a client, as defined by RFC 7591 and OpenID Connect Dynamic Client Registration 1.0,
// and by the specifications which add to them. In a request a value which is empty is not sent, and the server then uses its
// default. In a [Registration] it is what the server registered.
//
// Members which this package does not know are in Extra, and [ClientMetadata.Decode] reads them into a type of the caller.
type ClientMetadata struct {
	// RedirectURIs are the redirect URIs. A client which signs end users in must have at least one.
	RedirectURIs []string `json:"redirect_uris,omitempty"`

	// ResponseTypes are the response types which the client uses. The default is 'code'.
	ResponseTypes []string `json:"response_types,omitempty"`

	// GrantTypes are the grant types which the client uses. The default is 'authorization_code', so a client which refreshes
	// its tokens must also have 'refresh_token'.
	GrantTypes []string `json:"grant_types,omitempty"`

	// ApplicationType is 'web', which is the default, or 'native'.
	ApplicationType string `json:"application_type,omitempty"`

	// Contacts are the e-mail addresses of who is responsible for the client.
	Contacts []string `json:"contacts,omitempty"`

	// ClientName is the name which the end user sees. That in a language is in Extra, such as 'client_name#ja-Jpan-JP', and so
	// are the URLs below.
	ClientName string `json:"client_name,omitempty"`

	// ClientURI is the URL of the home page.
	ClientURI string `json:"client_uri,omitempty"`

	// LogoURI is the URL of the logo.
	LogoURI string `json:"logo_uri,omitempty"`

	// PolicyURI is the URL which says how the data of the end user is used.
	PolicyURI string `json:"policy_uri,omitempty"`

	// TermsOfServiceURI is the URL of the terms of service.
	TermsOfServiceURI string `json:"tos_uri,omitempty"`

	// Scope is the space delimited scopes which the client may request.
	Scope string `json:"scope,omitempty"`

	// TokenEndpointAuthMethod is how the client authenticates, such as 'private_key_jwt'. The default is
	// 'client_secret_basic', and a public client has 'none'.
	TokenEndpointAuthMethod string `json:"token_endpoint_auth_method,omitempty"`

	// TokenEndpointAuthSigningAlg is the algorithm of [PrivateKeyJWT] or [ClientSecretJWT].
	TokenEndpointAuthSigningAlg SigningAlg `json:"token_endpoint_auth_signing_alg,omitempty"`

	// JWKSURI is the URL of the public keys of the client. Prefer it to JWKS, as the keys can then be changed. They cannot
	// both be set.
	JWKSURI string `json:"jwks_uri,omitempty"`

	// JWKS are the public keys of the client. A key which is private or symmetric is refused, and not sent.
	JWKS *jose.JSONWebKeySet `json:"jwks,omitzero"`

	// SubjectType is 'public' or 'pairwise', which gives each client another subject for the same end user.
	SubjectType string `json:"subject_type,omitempty"`

	// SectorIdentifierURI is the URL of a list of redirect URIs, whose clients have the same 'pairwise' subject.
	SectorIdentifierURI string `json:"sector_identifier_uri,omitempty"`

	// IDTokenSignedResponseAlg is the algorithm which signs ID Tokens. The default is [SigningAlgRS256].
	IDTokenSignedResponseAlg SigningAlg `json:"id_token_signed_response_alg,omitempty"`

	// IDTokenEncryptedResponseAlg and IDTokenEncryptedResponseEnc encrypt ID Tokens.
	IDTokenEncryptedResponseAlg KeyManagementAlg     `json:"id_token_encrypted_response_alg,omitempty"`
	IDTokenEncryptedResponseEnc ContentEncryptionAlg `json:"id_token_encrypted_response_enc,omitempty"`

	// UserInfoSignedResponseAlg is the algorithm which signs UserInfo responses, which are otherwise plain JSON.
	UserInfoSignedResponseAlg SigningAlg `json:"userinfo_signed_response_alg,omitempty"`

	// UserInfoEncryptedResponseAlg and UserInfoEncryptedResponseEnc encrypt UserInfo responses.
	UserInfoEncryptedResponseAlg KeyManagementAlg     `json:"userinfo_encrypted_response_alg,omitempty"`
	UserInfoEncryptedResponseEnc ContentEncryptionAlg `json:"userinfo_encrypted_response_enc,omitempty"`

	// AuthorizationSignedResponseAlg is the algorithm which signs the responses of [ResponseModeJWT], as defined by JARM.
	AuthorizationSignedResponseAlg SigningAlg `json:"authorization_signed_response_alg,omitempty"`

	// AuthorizationEncryptedResponseAlg and AuthorizationEncryptedResponseEnc encrypt these responses.
	AuthorizationEncryptedResponseAlg KeyManagementAlg     `json:"authorization_encrypted_response_alg,omitempty"`
	AuthorizationEncryptedResponseEnc ContentEncryptionAlg `json:"authorization_encrypted_response_enc,omitempty"`

	// IntrospectionSignedResponseAlg is the algorithm which signs introspection responses, as defined by RFC 9701.
	IntrospectionSignedResponseAlg SigningAlg `json:"introspection_signed_response_alg,omitempty"`

	// IntrospectionEncryptedResponseAlg and IntrospectionEncryptedResponseEnc encrypt introspection responses.
	IntrospectionEncryptedResponseAlg KeyManagementAlg     `json:"introspection_encrypted_response_alg,omitempty"`
	IntrospectionEncryptedResponseEnc ContentEncryptionAlg `json:"introspection_encrypted_response_enc,omitempty"`

	// RequestObjectSigningAlg is the algorithm of [NewRequestObjects].
	RequestObjectSigningAlg SigningAlg `json:"request_object_signing_alg,omitempty"`

	// RequestObjectEncryptionAlg and RequestObjectEncryptionEnc are those of [WithRequestEncryption].
	RequestObjectEncryptionAlg KeyManagementAlg     `json:"request_object_encryption_alg,omitempty"`
	RequestObjectEncryptionEnc ContentEncryptionAlg `json:"request_object_encryption_enc,omitempty"`

	// RequireSignedRequestObject has the server refuse a request of the client which is not signed, RFC 9101.
	RequireSignedRequestObject bool `json:"require_signed_request_object,omitzero"`

	// RequirePushedAuthorizationRequests has the server refuse a request of the client which was not pushed, RFC 9126.
	RequirePushedAuthorizationRequests bool `json:"require_pushed_authorization_requests,omitzero"`

	// DPoPBoundAccessTokens has the server refuse a token request of the client without a proof, RFC 9449.
	DPoPBoundAccessTokens bool `json:"dpop_bound_access_tokens,omitzero"`

	// TLSClientCertificateBoundAccessTokens has the server bind the tokens to the certificate of the client, RFC 8705.
	TLSClientCertificateBoundAccessTokens bool `json:"tls_client_certificate_bound_access_tokens,omitzero"`

	// TLSClientAuthSubjectDN, or one of the four after it, is what the certificate of [TLSClientAuth] has, RFC 8705.
	TLSClientAuthSubjectDN string `json:"tls_client_auth_subject_dn,omitempty"`
	TLSClientAuthSANDNS    string `json:"tls_client_auth_san_dns,omitempty"`
	TLSClientAuthSANURI    string `json:"tls_client_auth_san_uri,omitempty"`
	TLSClientAuthSANIP     string `json:"tls_client_auth_san_ip,omitempty"`
	TLSClientAuthSANEmail  string `json:"tls_client_auth_san_email,omitempty"`

	// DefaultMaxAge is the 'max_age' in seconds of a request without one. Zero asks for a new login each time.
	DefaultMaxAge *int64 `json:"default_max_age,omitzero"`

	// RequireAuthTime has the server send the 'auth_time' claim in every ID Token.
	RequireAuthTime bool `json:"require_auth_time,omitzero"`

	// DefaultACRValues are the 'acr_values' of a request without them.
	DefaultACRValues []string `json:"default_acr_values,omitempty"`

	// InitiateLoginURI is the URL at which a third party starts a login, see [LoginInitiationFromRequest].
	InitiateLoginURI string `json:"initiate_login_uri,omitempty"`

	// PostLogoutRedirectURIs are the URLs which the end user may return to after a logout, see [Client.EndSession].
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris,omitempty"`

	// BackChannelLogoutURI is the URL of the back-channel logout, see [Client.BackChannelLogout].
	BackChannelLogoutURI string `json:"backchannel_logout_uri,omitempty"`

	// BackChannelLogoutSessionRequired has the server send the 'sid' claim in each Logout Token.
	BackChannelLogoutSessionRequired bool `json:"backchannel_logout_session_required,omitzero"`

	// FrontChannelLogoutURI is the URL of the front-channel logout, see [FrontChannelLogoutFromRequest].
	FrontChannelLogoutURI string `json:"frontchannel_logout_uri,omitempty"`

	// FrontChannelLogoutSessionRequired has the server send the 'iss' and 'sid' parameters to it.
	FrontChannelLogoutSessionRequired bool `json:"frontchannel_logout_session_required,omitzero"`

	// AuthorizationDetailsTypes are the types of [WithAuthorizationDetails] which the client uses, RFC 9396.
	AuthorizationDetailsTypes []string `json:"authorization_details_types,omitempty"`

	// SoftwareID identifies the software of the client, and is the same for each of its clients.
	SoftwareID string `json:"software_id,omitempty"`

	// SoftwareVersion is the version of that software.
	SoftwareVersion string `json:"software_version,omitempty"`

	// SoftwareStatement is a signed JWT which says the metadata of the software, RFC 7591 Section 2.3.
	SoftwareStatement string `json:"software_statement,omitempty"`

	// Extra are the members which this package does not know, with numbers as float64. In a request it cannot have a member
	// which another field is for, nor one which only the server sets, such as 'client_id'.
	Extra map[string]any `json:"-"`
}

type plainClientMetadata ClientMetadata

// MarshalJSON implements [json.Marshaler]. The members of Extra are beside the others.
func (m ClientMetadata) MarshalJSON() ([]byte, error) {
	data, err := json.Marshal(plainClientMetadata(m))
	if err != nil || len(m.Extra) == 0 {
		return data, err
	}

	var members map[string]any

	if err = json.Unmarshal(data, &members); err != nil {
		return nil, err
	}

	for name, value := range m.Extra {
		if slices.Contains(clientMetadataNames(), name) {
			return nil, fmt.Errorf("%w: the client metadata has a field for a member of Extra", ErrConfigInvalid)
		}

		members[name] = value
	}

	return json.Marshal(members, json.Deterministic(true))
}

// UnmarshalJSON implements [json.Unmarshaler]. The members which are not known are in Extra.
func (m *ClientMetadata) UnmarshalJSON(data []byte) error {
	var (
		plain   plainClientMetadata
		members map[string]any
	)

	if err := json.Unmarshal(data, &plain); err != nil {
		return err
	}

	if err := json.Unmarshal(data, &members); err != nil {
		return err
	}

	for _, name := range clientMetadataNames() {
		delete(members, name)
	}

	if len(members) > 0 {
		plain.Extra = members
	}

	*m = ClientMetadata(plain)

	return nil
}

// Decode stores the metadata, with the members of Extra, in the value pointed to by dest, following the rules of
// [json.Unmarshal] of encoding/json/v2, which match member names exactly. A failure is [ErrResponseInvalid].
func (m ClientMetadata) Decode(dest any) error {
	data, err := json.Marshal(m)
	if err == nil {
		err = json.Unmarshal(data, dest)
	}

	// The reason is not included as it may quote a value.
	if err != nil {
		return fmt.Errorf("%w: the client metadata cannot be decoded into the destination", ErrResponseInvalid)
	}

	return nil
}

func clientMetadataNames() (names []string) {
	for _, field := range reflect.VisibleFields(reflect.TypeFor[ClientMetadata]()) {
		if name, _, _ := strings.Cut(field.Tag.Get("json"), ","); name != "-" {
			names = append(names, name)
		}
	}

	return names
}

func (m ClientMetadata) check(config RegistrationConfig) error {
	for name := range m.Extra {
		if slices.Contains(registrationMembers, name) || slices.Contains(clientMetadataNames(), name) {
			return fmt.Errorf("%w: ClientMetadata.Extra must not have the member %s", ErrConfigInvalid, name)
		}
	}

	for _, redirectURI := range m.RedirectURIs {
		if err := checkRedirectURI(redirectURI); err != nil {
			return fmt.Errorf("%w: %w", ErrConfigInvalid, err)
		}

		if !config.AllowInsecureRedirectURI && !isProtectedRedirect(redirectURI) {
			return fmt.Errorf("%w: a redirect uri must not use the http scheme, except with a loopback host, without RegistrationConfig.AllowInsecureRedirectURI", ErrConfigInvalid)
		}
	}

	// OpenID Connect Dynamic Client Registration 1.0 Section 2: these URLs must use the https scheme.
	for name, value := range map[string]string{
		metadataJWKSURI: m.JWKSURI, clientMetadataSectorIdentifierURI: m.SectorIdentifierURI, clientMetadataInitiateLoginURI: m.InitiateLoginURI,
	} {
		if value == "" {
			continue
		}

		if err := checkURL(name, value, config.AllowInsecureLoopback); err != nil {
			return fmt.Errorf("%w: %w", ErrConfigInvalid, err)
		}
	}

	if err := m.checkKeys(); err != nil {
		return err
	}

	return m.checkAlgs()
}

func (m ClientMetadata) checkKeys() error {
	if m.JWKS == nil {
		return nil
	}

	// OpenID Connect Dynamic Client Registration 1.0 Section 2, RFC 7591 Section 2: 'jwks_uri' and 'jwks' must not be used
	// together.
	if m.JWKSURI != "" {
		return fmt.Errorf("%w: ClientMetadata.JWKS and ClientMetadata.JWKSURI cannot both be set", ErrConfigInvalid)
	}

	for _, key := range m.JWKS.Keys {
		// ASVS v5.0.0-13.3.1: a private key is never sent to the server.
		// OpenID Connect Dynamic Client Registration 1.0 Section 2: the keys must not be private or symmetric.
		if !key.Valid() || !key.IsPublic() {
			return fmt.Errorf("%w: ClientMetadata.JWKS must only have valid public keys", ErrConfigInvalid)
		}
	}

	return nil
}

func (m ClientMetadata) checkAlgs() error {
	for name, alg := range map[string]SigningAlg{
		clientMetadataAuthSigningAlg: m.TokenEndpointAuthSigningAlg, clientMetadataIDTokenSigningAlg: m.IDTokenSignedResponseAlg,
		clientMetadataUserInfoSigningAlg: m.UserInfoSignedResponseAlg, clientMetadataAuthorizationSigningAlg: m.AuthorizationSignedResponseAlg,
		clientMetadataIntrospectionSigningAlg: m.IntrospectionSignedResponseAlg, clientMetadataRequestObjectSigningAlg: m.RequestObjectSigningAlg,
	} {
		// ASVS v5.0.0-9.1.2: 'none' is not an algorithm which this package accepts or uses.
		if alg == algNone {
			return fmt.Errorf("%w: the %s must not be none", ErrConfigInvalid, name)
		}
	}

	for name, encryption := range map[string]Encryption{
		clientMetadataIDTokenEncryptionAlg:       {Alg: m.IDTokenEncryptedResponseAlg, Enc: m.IDTokenEncryptedResponseEnc},
		clientMetadataUserInfoEncryptionAlg:      {Alg: m.UserInfoEncryptedResponseAlg, Enc: m.UserInfoEncryptedResponseEnc},
		clientMetadataAuthorizationEncryptionAlg: {Alg: m.AuthorizationEncryptedResponseAlg, Enc: m.AuthorizationEncryptedResponseEnc},
		clientMetadataIntrospectionEncryptionAlg: {Alg: m.IntrospectionEncryptedResponseAlg, Enc: m.IntrospectionEncryptedResponseEnc},
		clientMetadataRequestObjectEncryptionAlg: {Alg: m.RequestObjectEncryptionAlg, Enc: m.RequestObjectEncryptionEnc},
	} {
		// OpenID Connect Dynamic Client Registration 1.0 Section 2: an 'enc' is not sent without an 'alg'.
		if encryption.Alg == "" && encryption.Enc != "" {
			return fmt.Errorf("%w: the %s is required with its enc", ErrConfigInvalid, name)
		}
	}

	return nil
}

func encryptionEncName(name string) string {
	return strings.TrimSuffix(name, "alg") + "enc"
}

var (
	_ json.Marshaler   = ClientMetadata{}
	_ json.Unmarshaler = (*ClientMetadata)(nil)
)
