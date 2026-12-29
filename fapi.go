// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// WithRequireFAPI1Baseline sets [Config.RequireFAPI1Baseline].
func WithRequireFAPI1Baseline() ClientOption {
	return func(config *Config) {
		config.RequireFAPI1Baseline = true
	}
}

// WithRequireFAPI1Advanced sets [Config.RequireFAPI1Advanced].
func WithRequireFAPI1Advanced() ClientOption {
	return func(config *Config) {
		config.RequireFAPI1Advanced = true
	}
}

// WithRequireFAPI2 sets [Config.RequireFAPI2].
func WithRequireFAPI2() ClientOption {
	return func(config *Config) {
		config.RequireFAPI2 = true
	}
}

type fapiRequirement struct {
	met    bool
	reason string
}

func validateFAPI(config Config) error {
	if config.RequireFAPI1Advanced {
		if err := unmetFAPI("FAPI 1.0 Part 2: Advanced", fapi1AdvancedRequirements(config)); err != nil {
			return err
		}
	}

	if config.RequireFAPI1Baseline {
		if err := unmetFAPI("FAPI 1.0 Part 1: Baseline", fapi1BaselineRequirements(config)); err != nil {
			return err
		}
	}

	if config.RequireFAPI2 {
		return unmetFAPI("the FAPI 2.0 Security Profile", fapi2Requirements(config))
	}

	return nil
}

func unmetFAPI(profile string, requirements []fapiRequirement) error {
	var reasons []string

	for _, requirement := range requirements {
		if !requirement.met {
			reasons = append(reasons, requirement.reason)
		}
	}

	if len(reasons) > 0 {
		return fmt.Errorf("%w: it does not meet %s: %s", ErrConfigInvalid, profile, strings.Join(reasons, "; "))
	}

	return nil
}

func fapi1BaselineRequirements(config Config) []fapiRequirement {
	return append([]fapiRequirement{
		{hasMethodsOf(config.Auth, fapi1BaselineAuthMethods),
			"Config.Auth must be private_key_jwt, client_secret_jwt, mutual TLS or that of a public client (Part 1 Section 5.2.2)"},
	}, fapi1Requirements(config)...)
}

func fapi1AdvancedRequirements(config Config) []fapiRequirement {
	return append([]fapiRequirement{
		{hasMethodsOf(config.Auth, fapiAuthMethods), "Config.Auth must be private_key_jwt or mutual TLS (Part 2 Section 5.2.2)"},
		{config.MutualTLS, "Config.MutualTLS must bind the tokens (Part 2 Section 5.2.3)"},
		{config.RequestObjects.signed(), "Config.RequestObjects must sign the requests (Part 2 Section 5.2.3)"},
		{!slices.ContainsFunc(configuredSigningAlgs(config), isNotFAPI1AdvancedAlg), "every signing algorithm must be PS256 or ES256 (Part 2 Section 8.6)"},
	}, fapi1Requirements(config)...)
}

func fapi1Requirements(config Config) []fapiRequirement {
	return []fapiRequirement{
		{usesDiscoveredURLs(config), "the URLs must be those of the discovered metadata, not of Config.Metadata (Part 1 Section 5.2.3)"},
		{!config.SharedRedirectURI, "Config.SharedRedirectURI must not be set (Part 1 Section 5.2.3)"},
		{!config.DisableNonce, "Config.DisableNonce must not be set (Part 1 Section 5.2.3)"},
		{!config.AllowInsecureRedirectURI, "Config.AllowInsecureRedirectURI must not be set (Part 1 Section 5.2.2)"},
	}
}

func fapi2Requirements(config Config) []fapiRequirement {
	return []fapiRequirement{
		{isFAPIAuth(config.Auth), "Config.Auth must be private_key_jwt with the issuer as its audience, or mutual TLS (Section 5.3.3.1)"},
		{config.MutualTLS || (config.DPoP != nil && !config.AllowUnboundTokens),
			"Config.DPoP without Config.AllowUnboundTokens, or Config.MutualTLS, must bind the tokens (Section 5.3.3.1)"},
		{usesDiscoveredURLs(config), "the URLs must be those of the discovered metadata, not of Config.Metadata (Section 5.3.3.1)"},
		{config.RequirePAR, "Config.RequirePAR must be set (Section 5.3.3.2)"},
		{checksIssuer(config, config.ResponseMode), "Config.AllowMissingIssuerParameter must not be set, or Config.ResponseMode must be a signed one (Section 5.3.3.2)"},
		{!config.AllowInsecureRedirectURI, "Config.AllowInsecureRedirectURI must not be set (Section 5.3.2.2)"},
		{!slices.ContainsFunc(configuredSigningAlgs(config), isNotFAPIAlg), "every signing algorithm must be PS256, ES256 or EdDSA (Section 5.4.1)"},
	}
}

func (c *Client) checkFAPIRequest(redirectURI string, options *authorizeOptions) error {
	if err := c.checkFAPI1Request(redirectURI, options); err != nil {
		return err
	}

	switch {
	case !c.config.RequireFAPI2:
		return nil
	case !flows[options.responseType].codeOnly():
		return fmt.Errorf("%w: Config.RequireFAPI2 only allows the authorization code flow (Section 5.3.2.2)", ErrOptionInvalid)
	case !checksIssuer(c.config, options.responseMode):
		return fmt.Errorf("%w: Config.RequireFAPI2 needs a signed response mode with Config.AllowMissingIssuerParameter (Section 5.3.3.2)", ErrOptionInvalid)
	default:
		return nil
	}
}

func (c *Client) checkFAPI1Request(redirectURI string, options *authorizeOptions) error {
	if !c.config.RequireFAPI1Baseline && !c.config.RequireFAPI1Advanced {
		return nil
	}

	flow := flows[options.responseType]
	signed := flow.codeOnly() && options.responseMode == ResponseModeJWT

	switch {
	case c.config.RequireFAPI1Advanced && options.responseType != string(HybridCodeIDToken) && !signed:
		return fmt.Errorf("%w: Config.RequireFAPI1Advanced needs WithHybridFlow with HybridCodeIDToken, or the authorization code flow with the %s response mode (Part 2 Section 5.2.2)",
			ErrOptionInvalid, ResponseModeJWT)
	case !flow.code:
		return fmt.Errorf("%w: Config.RequireFAPI1Baseline needs a flow with a code, as only that has PKCE (Part 1 Section 5.2.2)", ErrOptionInvalid)
	case !c.isFAPI1Redirect(redirectURI):
		return fmt.Errorf("%w: Config.RequireFAPI1Baseline and Config.RequireFAPI1Advanced need a redirect uri with the https scheme (Part 1 Section 5.2.2)", ErrOptionInvalid)
	default:
		return nil
	}
}

func (c *Client) isFAPI1Redirect(redirectURI string) bool {
	parsed, err := url.Parse(redirectURI)

	return err == nil && (parsed.Scheme == schemeHTTPS || (c.config.AllowInsecureLoopback && parsed.Scheme == schemeHTTP && isLoopbackHost(parsed.Hostname())))
}

func (c *Client) checkFAPIPassword() error {
	switch {
	case c.config.RequireFAPI1Advanced:
		return fmt.Errorf("%w: Config.RequireFAPI1Advanced does not allow the password grant (Part 2 Section 5.2.2)", ErrOptionInvalid)
	case c.config.RequireFAPI1Baseline:
		return fmt.Errorf("%w: Config.RequireFAPI1Baseline does not allow the password grant (Part 1 Section 5.2.2)", ErrOptionInvalid)
	case c.config.RequireFAPI2:
		return fmt.Errorf("%w: Config.RequireFAPI2 does not allow the password grant (Section 5.3.2.1)", ErrOptionInvalid)
	default:
		return nil
	}
}

func (c *Client) checkFAPIKey(key *DPoPKey) error {
	switch {
	case c.config.RequireFAPI1Advanced && isNotFAPI1AdvancedAlg(key.material.alg):
		return fmt.Errorf("%w: Config.RequireFAPI1Advanced does not allow the signing algorithm of the dpop key (Part 2 Section 8.6)", ErrConfigInvalid)
	case c.config.RequireFAPI2 && isNotFAPIAlg(key.material.alg):
		return fmt.Errorf("%w: Config.RequireFAPI2 does not allow the signing algorithm of the dpop key (Section 5.4.1)", ErrConfigInvalid)
	default:
		return nil
	}
}

func isFAPIAuth(auth ClientAuth) bool {
	if assertion, ok := auth.(*assertionAuth); ok && assertion.tokenEndpointAudience {
		return false
	}

	return hasMethodsOf(auth, fapiAuthMethods)
}

func hasMethodsOf(auth ClientAuth, allowed []string) bool {
	methods := auth.Methods()

	return len(methods) > 0 && !slices.ContainsFunc(methods, func(method string) bool { return !slices.Contains(allowed, method) })
}

func usesDiscoveredURLs(config Config) bool {
	return config.Discovery != DiscoveryDisabled && len(configuredURLs(config.Metadata)) == 0
}

func checksIssuer(config Config, mode ResponseMode) bool {
	return !config.AllowMissingIssuerParameter || mode.signed()
}

func configuredURLs(metadata Metadata) []metadataURL {
	aliases := metadata.MTLSEndpointAliases

	return slices.DeleteFunc(slices.Concat(metadata.urls(), metadata.operationURLs(), aliases.urls(), aliases.operationURLs()),
		func(endpoint metadataURL) bool { return endpoint.value == "" })
}

func configuredSigningAlgs(config Config) []SigningAlg {
	algs := slices.Concat(config.PermittedSigningAlgs, []SigningAlg{
		config.idTokenAlg(), config.AuthorizationSigningAlg, config.UserInfoSigningAlg, config.IntrospectionSigningAlg, config.Auth.SigningAlg(),
	})

	if config.RequestObjects != nil {
		algs = append(algs, config.RequestObjects.alg)
	}

	return slices.DeleteFunc(algs, func(alg SigningAlg) bool { return alg == "" })
}

func isNotFAPIAlg(alg SigningAlg) bool {
	return !slices.Contains(fapiSigningAlgs, alg)
}

func isNotFAPI1AdvancedAlg(alg SigningAlg) bool {
	return !slices.Contains(fapi1AdvancedSigningAlgs, alg)
}
