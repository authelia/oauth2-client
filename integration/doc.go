// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

// Package integration tests the client against authelia.com/provider/oauth2. It is a module of its own, so that the
// client never depends on the provider.
//
// # Conformance
//
// TestConformance runs the relying party plans of the OpenID Foundation conformance suite with a real browser. It is
// skipped unless CONFORMANCE_PLANS is set, as it needs Linux, Docker and Chromium, and takes several minutes. Run it before
// each release, from this directory:
//
//	docker compose -f conformance/compose.yml up -d
//	CONFORMANCE_PLANS=all go test -run TestConformance -timeout 30m .
//	docker compose -f conformance/compose.yml down
//
// The suite takes up to a minute to start. CONFORMANCE_PLANS can also name some of the plans, such as Basic,Config, which
// are the names of the subtests. The log of each module is at https://localhost.emobix.co.uk:8443 until the suite stops.
//
// It shows that the library behaves as the plans ask, and is not a certification: that is for an application, with its own
// pages.
package integration
