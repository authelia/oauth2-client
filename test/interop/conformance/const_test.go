// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package conformance_test

const (
	responseModeFormPost = "form_post"
)

const (
	paramClientID              = "client_id"
	paramClientSecret          = "client_secret"
	paramCode                  = "code"
	paramPostLogoutRedirectURI = "post_logout_redirect_uri"
	paramRedirectURI           = "redirect_uri"
	paramInitiateLoginURI      = "initiate_login_uri"
	paramResponseMode          = "response_mode"
	paramResponseType          = "response_type"
)

const (
	headerContentType = "Content-Type"
)

const (
	methodClientSecretBasic = "client_secret_basic"
	methodPrivateKeyJWT     = "private_key_jwt"
)

const (
	contentTypeJSON = "application/json"
)

const (
	clientID               = "my-client"
	clientIDEncrypted      = "my-client-2"
	pathHome               = "/"
	pathLogout             = "/logout"
	pathLoggedOut          = "/logged-out"
	pathBackChannelLogout  = "/backchannel-logout"
	pathFrontChannelLogout = "/frontchannel-logout"
	pathWatched            = "/watched"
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
	pathRequests         = "/requests/"
)

const (
	planFAPI1        = "fapi1-advanced-final-client-test-plan"
	planDynamic      = "oidcc-client-dynamic-certification-test-plan"
	planFAPI2        = "fapi2-security-profile-final-client-test-plan"
	planFAPI2Signing = "fapi2-message-signing-final-client-test-plan"

	modulePrefixFAPI1 = "fapi1-advanced-final-client-test-"
	modulePrefixFAPI2 = "fapi2-security-profile-final-client-test-"

	keySigning    = "client-sig"
	keyEncryption = "client-enc"
)

const (
	variantAuth            = "client_auth_type"
	variantAuthRequest     = "fapi_auth_request_method"
	variantAuthorization   = "authorization_request_type"
	variantClientType      = "fapi_client_type"
	variantConstrain       = "sender_constrain"
	variantGrantManagement = "grant_management"
	variantProfile         = "fapi_profile"
	variantRegistration    = "client_registration"
	variantRequest         = "fapi_request_method"
	variantRequestType     = "request_type"
	variantResponse        = "fapi_response_mode"

	variantDPoP = "dpop"
	variantMTLS = "mtls"

	clientTypeOIDC      = "oidc"
	registrationDynamic = "dynamic_client"
	registrationStatic  = "static_client"
	requestReference    = "request_uri"
	profilePlain        = "plain_fapi"
	requestByValue      = "by_value"
	requestPushed       = "pushed"
	requestSigned       = "signed_non_repudiation"
	responseJARM        = "jarm"
	responsePlain       = "plain_response"
)

const (
	moduleDiscovery         = "discovery-openid-config"
	moduleDiscoveryKeys     = "discovery-jwks-uri-keys"
	moduleInitiation        = "3rd-party-init-login"
	moduleKeyRotation       = "signing-key-rotation"
	moduleSessionManagement = "session-management"
	moduleUnsigned          = "idtoken-sig-none"
	moduleRegistration      = "dynamic-registration"
	moduleUnsignedRequest   = "request-uri-signed-none"
	moduleUserInfoSigned    = "userinfo-signed"
	moduleWebFingerAccount  = "discovery-webfinger-acct"
	moduleWebFingerURL      = "discovery-webfinger-url"
)

const (
	eventInitiated      = "initiated"
	eventResolved       = "resolved"
	eventRegistered     = "registered"
	eventSignedIn       = "signed in"
	eventCalled         = "called the api"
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
