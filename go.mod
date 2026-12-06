module github.com/gloridust/prism

go 1.27.3

// DEPENDENCY TRADEOFF (production hardening, see README "依赖与取舍"):
// Prism started zero-third-party-dependency (pure Go stdlib). These two direct
// deps are the deliberate cost of real-network hardening and cannot be done in
// the stdlib:
//   - refraction-networking/utls: present a real-browser (Chrome) TLS
//     ClientHello; Go's crypto/tls ClientHello is fingerprintable.
//   - golang.org/x/crypto: ChaCha20-Poly1305 for routers without AES-NI, and
//     acme/autocert for automatic Let's Encrypt certificates.
//   - sagernet/quic-go: quic-go fork (as used by sing-box) that exposes
//     Conn.SetCongestionControl, needed for the optional Brutal congestion
//     control on the HTTP/3 carrier. Upstream quic-go/quic-go is only used by
//     the tests, as an independent HTTP/3 client.
// All of pkg/prism except the ChaCha cipher remains stdlib-only. Vendor these
// (go mod vendor) if your build host lacks module access.
require (
	github.com/flynn/noise v1.1.0
	github.com/quic-go/quic-go v0.65.0
	github.com/refraction-networking/utls v1.8.2
	github.com/sagernet/gvisor v0.0.0-20250811-sing-box-mod.1
	github.com/sagernet/quic-go v0.66.0-sing-box-mod.1
	golang.org/x/crypto v0.57.0
	golang.org/x/net v0.60.0
	golang.org/x/sys v0.48.0
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2
)

require (
	github.com/andybalholm/brotli v1.0.6 // indirect
	github.com/google/btree v1.1.2 // indirect
	github.com/klauspost/compress v1.17.9 // indirect
	github.com/metacubex/utls v1.8.7 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	golang.org/x/exp v0.0.0-20240904232852-e7e105dedf7e // indirect
	golang.org/x/text v0.42.0 // indirect
	golang.org/x/time v0.15.0 // indirect
)
