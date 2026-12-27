// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"fmt"
	"slices"
	"strings"
)

func validateFAPI(config Config) error {
	if !config.RequireFAPI2 {
		return nil
	}

	var reasons []string

	for _, requirement := range []struct {
		met    bool
		reason string
	}{
		{isFAPIAuth(config.Auth), "Config.Auth must be private_key_jwt with the issuer as its audience, or mutual TLS (Section 5.3.3.1)"},
		{config.MutualTLS || (config.DPoP != nil && !config.AllowUnboundTokens),
			"Config.DPoP without Config.AllowUnboundTokens, or Config.MutualTLS, must bind the tokens (Section 5.3.3.1)"},
		{config.Discovery != DiscoveryDisabled && len(configuredURLs(config.Metadata)) == 0,
			"the URLs must be those of the discovered metadata, not of Config.Metadata (Section 5.3.3.1)"},
		{config.RequirePAR, "Config.RequirePAR must be set (Section 5.3.3.2)"},
		{checksIssuer(config, config.ResponseMode), "Config.AllowMissingIssuerParameter must not be set, or Config.ResponseMode must be a signed one (Section 5.3.3.2)"},
		{!config.AllowInsecureRedirectURI, "Config.AllowInsecureRedirectURI must not be set (Section 5.3.2.2)"},
		{!slices.ContainsFunc(configuredSigningAlgs(config), isNotFAPIAlg), "every signing algorithm must be PS256, ES256 or EdDSA (Section 5.4.1)"},
	} {
		if !requirement.met {
			reasons = append(reasons, requirement.reason)
		}
	}

	if len(reasons) > 0 {
		return fmt.Errorf("%w: it does not meet the FAPI 2.0 Security Profile: %s", ErrConfigInvalid, strings.Join(reasons, "; "))
	}

	return nil
}

func (c *Client) checkFAPIRequest(options *authorizeOptions) error {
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

func (c *Client) checkFAPIKey(key *DPoPKey) error {
	if c.config.RequireFAPI2 && isNotFAPIAlg(key.material.alg) {
		return fmt.Errorf("%w: Config.RequireFAPI2 does not allow the signing algorithm of the dpop key (Section 5.4.1)", ErrConfigInvalid)
	}

	return nil
}

func isFAPIAuth(auth ClientAuth) bool {
	if assertion, ok := auth.(*assertionAuth); ok && assertion.tokenEndpointAudience {
		return false
	}

	methods := auth.Methods()

	return len(methods) > 0 && !slices.ContainsFunc(methods, func(method string) bool { return !slices.Contains(fapiAuthMethods, method) })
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
