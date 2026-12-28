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
	paramResponseMode          = "response_mode"
	paramResponseType          = "response_type"
)

const (
	headerContentType = "Content-Type"
)

const (
	methodClientSecretBasic = "client_secret_basic"
)

const (
	contentTypeJSON = "application/json"
)

const (
	clientID               = "my-client"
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
