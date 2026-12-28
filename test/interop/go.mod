// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

module authelia.com/client/oauth2/test/interop

go 1.27.0

toolchain go1.27.5

replace authelia.com/client/oauth2 => ../../

require (
	authelia.com/client/oauth2 v0.0.0-00010101000000-000000000000
	authelia.com/provider/jose v0.3.0
	authelia.com/provider/oauth2 v0.4.9-0.20261227013009-cc75071574d8
	github.com/go-resilient/resilient v0.2.0
	github.com/stretchr/testify v1.12.1
	golang.org/x/net v0.65.0
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/dgraph-io/ristretto/v2 v2.4.2 // indirect
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/philhofer/fwd v1.2.0 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	github.com/tinylib/msgp v1.6.5 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)
