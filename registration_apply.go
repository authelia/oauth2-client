// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"cmp"
	"fmt"
	"slices"
	"time"
)

type registeredAlg struct {
	name       string
	setting    string
	registered SigningAlg
	configured *SigningAlg
	optional   bool
}

type registeredEncryption struct {
	name       string
	setting    string
	alg        KeyManagementAlg
	enc        ContentEncryptionAlg
	configured *Encryption
}

// Apply returns config with what the server registered, for [NewClient]. It sets the Issuer and the ClientID, and each of
// these which config leaves empty:
//
//   - Auth, for the methods 'client_secret_basic', 'client_secret_post', 'client_secret_jwt', 'none', 'tls_client_auth' and
//     'self_signed_tls_client_auth'. Set it for [PrivateKeyJWT], which needs the key;
//   - the signing algorithms and encryption of ID Tokens and of authorization, UserInfo and introspection responses;
//   - MutualTLS and RequirePAR, when the server requires them of the client.
//
// The result is [ErrConfigInvalid] when a setting of config is not what the server registered, when the server requires what
// config does not have, such as [Config.DPoP], and when the server weakened the client, see Registration.Replaced. An
// algorithm which config leaves empty must also be one of [Config.PermittedSigningAlgs], when that is set. A secret which has
// expired is refused.
//
// Any other member which the server did not send changes nothing, as the server may not know it.
func (r *Registration) Apply(config Config) (Config, error) {
	switch {
	case r.Issuer == "" || r.ClientID == "":
		return config, fmt.Errorf("%w: the registration has no issuer or client id", ErrConfigInvalid)
	case config.Issuer != "" && config.Issuer != r.Issuer:
		return config, fmt.Errorf("%w: the registration is for another issuer", ErrConfigInvalid)
	case config.ClientID != "" && config.ClientID != r.ClientID:
		return config, fmt.Errorf("%w: the registration is for another client id", ErrConfigInvalid)
	}

	config.Issuer, config.ClientID = r.Issuer, r.ClientID

	for _, apply := range []func(*Config) error{
		r.applySecret, r.applyAuth, r.applySigningAlgs, r.applyEncryption, r.applyProtections,
	} {
		if err := apply(&config); err != nil {
			return config, err
		}
	}

	return config, nil
}

func (r *Registration) applySecret(config *Config) error {
	now := time.Now
	if config.Clock != nil {
		now = config.Clock
	}

	if r.ClientSecret != "" && !r.ClientSecretExpiresAt.IsZero() && !now().Before(r.ClientSecretExpiresAt) {
		return fmt.Errorf("%w: the client secret of the registration has expired", ErrConfigInvalid)
	}

	return nil
}

func (r *Registration) applyAuth(config *Config) error {
	method, alg := r.Metadata.TokenEndpointAuthMethod, r.Metadata.TokenEndpointAuthSigningAlg

	if config.Auth != nil {
		if methods := config.Auth.Methods(); method != "" && len(methods) > 0 && !slices.Contains(methods, method) {
			return r.mismatch(clientMetadataAuthMethod, method, "Config.Auth")
		}

		if configured := config.Auth.SigningAlg(); alg != "" && configured != "" && configured != alg {
			return r.mismatch(clientMetadataAuthSigningAlg, string(alg), "Config.Auth")
		}

		return nil
	}

	if err := cmp.Or(r.checkReplaced(clientMetadataAuthMethod), r.checkReplaced(clientMetadataAuthSigningAlg)); err != nil {
		return err
	}

	// OpenID Connect Dynamic Client Registration 1.0 Section 2: 'client_secret_basic' is the default method.
	return r.setAuth(config, cmp.Or(method, methodClientSecretBasic), cmp.Or(alg, SigningAlgHS256))
}

func (r *Registration) setAuth(config *Config, method string, alg SigningAlg) (err error) {
	switch method {
	case methodNone:
		config.Auth = NoClientSecret()

		return nil
	case methodTLSClientAuth:
		config.Auth = TLSClientAuth()

		return nil
	case methodSelfSignedTLSClientAuth:
		config.Auth = SelfSignedTLSClientAuth()

		return nil
	case methodClientSecretBasic, methodClientSecretPost, methodClientSecretJWT:
	default:
		return fmt.Errorf("%w: the client is registered with the authentication method %s, which Config.Auth must have", ErrConfigInvalid, SanitizeServerText(method))
	}

	if r.ClientSecret == "" {
		return fmt.Errorf("%w: the client is registered with the authentication method %s, but has no secret", ErrConfigInvalid, method)
	}

	switch method {
	case methodClientSecretPost:
		config.Auth = ClientSecretPost(r.ClientSecret)
	case methodClientSecretJWT:
		config.Auth, err = ClientSecretJWT(r.ClientSecret, alg)
	default:
		config.Auth = ClientSecretBasic(r.ClientSecret)
	}

	return err
}

func (r *Registration) applySigningAlgs(config *Config) error {
	m := r.Metadata

	for _, response := range []registeredAlg{
		{clientMetadataIDTokenSigningAlg, "Config.IDTokenSigningAlg", m.IDTokenSignedResponseAlg, &config.IDTokenSigningAlg, false},
		{clientMetadataAuthorizationSigningAlg, "Config.AuthorizationSigningAlg", m.AuthorizationSignedResponseAlg, &config.AuthorizationSigningAlg, false},
		{clientMetadataUserInfoSigningAlg, "Config.UserInfoSigningAlg", m.UserInfoSignedResponseAlg, &config.UserInfoSigningAlg, true},
		{clientMetadataIntrospectionSigningAlg, "Config.IntrospectionSigningAlg", m.IntrospectionSignedResponseAlg, &config.IntrospectionSigningAlg, true},
	} {
		if err := r.applySigningAlg(config, response); err != nil {
			return err
		}
	}

	return nil
}

func (r *Registration) applySigningAlg(config *Config, response registeredAlg) error {
	alg := response.registered

	switch {
	case alg == "":
		// RFC 7591 Section 3.2.1: the server may replace a value, and an empty one removes the signature.
		return r.checkReplaced(response.name)
	case *response.configured != "":
		if alg != *response.configured {
			return r.mismatch(response.name, string(alg), response.setting)
		}

		return nil
	case response.name == clientMetadataIDTokenSigningAlg && (isHMAC(alg) || config.IDTokenMAC != nil):
		return r.checkMAC(config.IDTokenMAC, alg)
	}

	if err := r.checkReplaced(response.name); err != nil {
		return err
	}

	// Without a signature these are plain JSON.
	if response.optional && alg == algNone {
		return nil
	}

	// ASVS v5.0.0-9.1.2: an algorithm which the server chose must be one which is accepted, and 'none' is not one.
	if !isAsymmetric(alg) || len(config.PermittedSigningAlgs) > 0 && !slices.Contains(config.PermittedSigningAlgs, alg) {
		return fmt.Errorf("%w: the client is registered with the %s %s, which is not permitted", ErrConfigInvalid, response.name, SanitizeServerText(string(alg)))
	}

	*response.configured = alg

	return nil
}

func (r *Registration) checkMAC(mac *IDTokenMAC, alg SigningAlg) error {
	switch {
	case mac == nil:
		// OpenID Connect Core 1.0 Section 3.1.3.7: an ID Token with a MAC algorithm is verified with the client secret.
		return fmt.Errorf("%w: the client is registered with the %s %s, which Config.IDTokenMAC must have", ErrConfigInvalid, clientMetadataIDTokenSigningAlg, alg)
	case mac.alg != alg:
		return r.mismatch(clientMetadataIDTokenSigningAlg, string(alg), "Config.IDTokenMAC")
	default:
		return nil
	}
}

func (r *Registration) applyEncryption(config *Config) error {
	m := r.Metadata

	for _, response := range []registeredEncryption{
		{clientMetadataIDTokenEncryptionAlg, "Config.IDTokenEncryption", m.IDTokenEncryptedResponseAlg, m.IDTokenEncryptedResponseEnc, &config.IDTokenEncryption},
		{clientMetadataAuthorizationEncryptionAlg, "Config.AuthorizationEncryption", m.AuthorizationEncryptedResponseAlg, m.AuthorizationEncryptedResponseEnc, &config.AuthorizationEncryption},
		{clientMetadataUserInfoEncryptionAlg, "Config.UserInfoEncryption", m.UserInfoEncryptedResponseAlg, m.UserInfoEncryptedResponseEnc, &config.UserInfoEncryption},
		{clientMetadataIntrospectionEncryptionAlg, "Config.IntrospectionEncryption", m.IntrospectionEncryptedResponseAlg, m.IntrospectionEncryptedResponseEnc, &config.IntrospectionEncryption},
	} {
		if response.alg == "" {
			if err := r.checkReplaced(response.name); err != nil {
				return err
			}

			continue
		}

		registered := defaultEncryption(Encryption{Alg: response.alg, Enc: response.enc})

		if response.configured.Alg != "" {
			if configured := defaultEncryption(*response.configured); configured.Alg != registered.Alg || configured.Enc != registered.Enc {
				return r.mismatch(response.name, string(registered.Alg)+" "+string(registered.Enc), response.setting)
			}

			continue
		}

		if err := cmp.Or(r.checkReplaced(response.name), r.checkReplaced(encryptionEncName(response.name))); err != nil {
			return err
		}

		*response.configured = registered
	}

	return nil
}

func (r *Registration) applyProtections(config *Config) error {
	for _, name := range clientMetadataProtections {
		if err := r.checkReplaced(name); err != nil {
			return err
		}
	}

	config.MutualTLS = config.MutualTLS || r.Metadata.TLSClientCertificateBoundAccessTokens
	config.RequirePAR = config.RequirePAR || r.Metadata.RequirePushedAuthorizationRequests

	switch alg := r.Metadata.RequestObjectSigningAlg; {
	case r.Metadata.DPoPBoundAccessTokens && config.DPoP == nil:
		return fmt.Errorf("%w: the client is registered for tokens which are bound with DPoP, which needs Config.DPoP", ErrConfigInvalid)
	case r.Metadata.RequireSignedRequestObject && !config.RequestObjects.signed():
		return fmt.Errorf("%w: the client is registered for signed requests, which need Config.RequestObjects", ErrConfigInvalid)
	// OpenID Connect Dynamic Client Registration 1.0 Section 2: the server refuses a request object which is signed with
	// another algorithm.
	case alg != "" && config.RequestObjects != nil && config.RequestObjects.alg != alg:
		return r.mismatch(clientMetadataRequestObjectSigningAlg, string(alg), "Config.RequestObjects")
	default:
		return nil
	}
}

func (r *Registration) checkReplaced(name string) error {
	if !slices.Contains(r.Replaced, name) {
		return nil
	}

	return fmt.Errorf("%w: the server did not register the %s which was requested, see Registration.Replaced", ErrConfigInvalid, name)
}

func (r *Registration) mismatch(name, value, setting string) error {
	return fmt.Errorf("%w: the client is registered with the %s %s, which is not that of %s", ErrConfigInvalid, name, SanitizeServerText(value), setting)
}
