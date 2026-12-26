// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package oauth2

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOptionValues(t *testing.T) {
	assert.Equal(t, []string{"openid", "profile", "email", "address", "phone", "offline_access"},
		[]string{ScopeOpenID, ScopeProfile, ScopeEmail, ScopeAddress, ScopePhone, ScopeOfflineAccess})

	assert.Equal(t, []string{"phr", "phrh"}, []string{ACRPhishingResistant, ACRPhishingResistantHardware})

	assert.Equal(t, []Prompt{"none", "login", "consent", "select_account", "create"},
		[]Prompt{PromptNone, PromptLogin, PromptConsent, PromptSelectAccount, PromptCreate})

	assert.Equal(t, []KeyManagementAlg{algRSAOAEP, algRSAOAEP256, algRSAOAEP384, algRSAOAEP512, algECDHES, algECDHESA128KW, algECDHESA192KW, algECDHESA256KW},
		[]KeyManagementAlg{
			KeyManagementAlgRSAOAEP, KeyManagementAlgRSAOAEP256, KeyManagementAlgRSAOAEP384, KeyManagementAlgRSAOAEP512, KeyManagementAlgECDHES,
			KeyManagementAlgECDHESA128KW, KeyManagementAlgECDHESA192KW, KeyManagementAlgECDHESA256KW,
		})

	assert.Equal(t, []KeyManagementAlg{
		"HPKE-0-KE", "HPKE-1-KE", "HPKE-2-KE", "HPKE-3-KE", "HPKE-7-KE", "HPKE-8-KE", "HPKE-9-KE", "HPKE-10-KE", "HPKE-12-KE", "HPKE-13-KE", "HPKE-0", "HPKE-1", "HPKE-2", "HPKE-3", "HPKE-4", "HPKE-7",
	}, []KeyManagementAlg{
		KeyManagementAlgHPKE0KE, KeyManagementAlgHPKE1KE, KeyManagementAlgHPKE2KE, KeyManagementAlgHPKE3KE, KeyManagementAlgHPKE7KE, KeyManagementAlgHPKE8KE, KeyManagementAlgHPKE9KE, KeyManagementAlgHPKE10KE, KeyManagementAlgHPKE12KE, KeyManagementAlgHPKE13KE, KeyManagementAlgHPKE0, KeyManagementAlgHPKE1, KeyManagementAlgHPKE2, KeyManagementAlgHPKE3, KeyManagementAlgHPKE4, KeyManagementAlgHPKE7,
	})

	assert.Equal(t, []ContentEncryptionAlg{encA128CBCHS256, encA192CBCHS384, encA256CBCHS512, encA128GCM, encA192GCM, encA256GCM},
		[]ContentEncryptionAlg{
			ContentEncryptionAlgA128CBCHS256, ContentEncryptionAlgA192CBCHS384, ContentEncryptionAlgA256CBCHS512,
			ContentEncryptionAlgA128GCM, ContentEncryptionAlgA192GCM, ContentEncryptionAlgA256GCM,
		})

	assert.Equal(t,
		[]string{
			"sub", "name", "given_name", "family_name", "middle_name", "nickname", "preferred_username", "profile", "picture", "website",
			"email", "email_verified", "gender", "birthdate", "zoneinfo", "locale", "phone_number", "phone_number_verified", "address",
			"updated_at", "auth_time", "acr", "amr",
		},
		[]string{
			ClaimSubject, ClaimName, ClaimGivenName, ClaimFamilyName, ClaimMiddleName, ClaimNickname, ClaimPreferredUsername, ClaimProfile,
			ClaimPicture, ClaimWebsite, ClaimEmail, ClaimEmailVerified, ClaimGender, ClaimBirthdate, ClaimZoneInfo, ClaimLocale,
			ClaimPhoneNumber, ClaimPhoneNumberVerified, ClaimAddress, ClaimUpdatedAt, ClaimAuthTime, ClaimACR, ClaimAMR,
		})
}

func TestPromptCreateShouldRequireOpenID(t *testing.T) {
	testCases := []struct {
		name string
		have AuthenticationOption
	}{
		{name: "ShouldRefuseTheParameter", have: WithParameter(paramPrompt, "create")},
		{name: "ShouldRefuseTheParameterWithAnotherValue", have: WithParameter(paramPrompt, "login create")},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newAuthorizeTest(t, nil, nil)

			_, err := test.client.Authorize(t.Context(), testRedirectURI, WithScopes("api"), tc.have)
			require.ErrorIs(t, err, ErrOptionInvalid)
			assert.ErrorContains(t, err, ScopeOpenID)

			_, err = test.client.Authorize(t.Context(), testRedirectURI, tc.have)
			require.NoError(t, err)
		})
	}

	_, err := newAuthorizeTest(t, nil, nil).client.Authorize(t.Context(), testRedirectURI, WithScopes("api"), WithPrompt(PromptCreate))
	require.ErrorIs(t, err, ErrOptionInvalid)
}

func TestWithPrompt(t *testing.T) {
	testCases := []struct {
		name     string
		listed   []string
		opt      AuthorizeOption
		expected []string
		err      error
	}{
		{name: "ShouldSendOne", opt: WithPrompt(PromptNone), expected: []string{"none"}},
		{name: "ShouldSendSeveral", opt: WithPrompt(PromptLogin, PromptConsent, PromptSelectAccount), expected: []string{"login consent select_account"}},
		{name: "ShouldSendCreate", opt: WithPrompt(PromptCreate), expected: []string{"create"}},
		{name: "ShouldSendNothing", opt: WithPrompt()},
		{name: "ShouldSendWhatIsListed", listed: []string{"login", "create"}, opt: WithPrompt(PromptCreate), expected: []string{"create"}},
		{name: "ShouldSendAnotherValueWithTheParameter", opt: WithParameter(paramPrompt, "vendor login"), expected: []string{"vendor login"}},
		{name: "ShouldRefuseNoneWithAnother", opt: WithPrompt(PromptLogin, PromptNone), err: ErrOptionInvalid},
		{name: "ShouldRefuseAnotherValue", opt: WithPrompt("secret-value"), err: ErrOptionInvalid},
		{name: "ShouldRefuseTwoValuesInOne", opt: WithPrompt("login consent"), err: ErrOptionInvalid},
		{name: "ShouldRefuseWhatIsNotListed", listed: []string{"none", "login"}, opt: WithPrompt(PromptLogin, PromptCreate), err: ErrMetadataUnsupported},
		{name: "ShouldRefuseAParameterWhichIsNotListed", listed: []string{"none", "login"}, opt: WithParameter(paramPrompt, "login vendor"), err: ErrMetadataUnsupported},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			test := newAuthorizeTest(t, func(_ *testProvider, m map[string]any) {
				if tc.listed != nil {
					m[metadataPromptValuesSupported] = slices.Clone(tc.listed)
				}
			}, nil)

			if tc.err != nil {
				_, err := test.client.Authorize(t.Context(), testRedirectURI, tc.opt)
				require.ErrorIs(t, err, tc.err)
				assert.NotContains(t, err.Error(), "secret-value")

				return
			}

			_, query := test.authorize(t, tc.opt)
			assert.Equal(t, tc.expected, query[paramPrompt])
		})
	}
}
