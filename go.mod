module nvelox

go 1.26.0

toolchain go1.27.5

require (
	github.com/andybalholm/brotli v1.3.0
	github.com/klauspost/compress v1.21.0
	github.com/nvelox/ngx v0.6.1-0.20261218101626-af9b87c73756
	github.com/pires/go-proxyproto v0.8.1
	github.com/quic-go/quic-go v0.59.1
	github.com/yookoala/gofast v0.8.0
	github.com/yuin/gopher-lua v1.1.2
	golang.org/x/crypto v0.59.0
	golang.org/x/net v0.62.0
	golang.org/x/sys v0.50.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/kr/text v0.2.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	golang.org/x/tools/godoc v0.1.0-deprecated // indirect
)

// The FastCGI client is built from a copy that carries fixes: third_party/README.md.
replace github.com/yookoala/gofast => ./third_party/gofast
