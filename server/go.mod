module github.com/leecorp-labs/PolyCipherLite/server

go 1.26.0

require (
	github.com/leecorp-labs/PolyCipherLite v0.0.0
	github.com/ncruces/go-sqlite3 v0.38.1
	golang.org/x/sys v0.50.0
	golang.org/x/term v0.48.0
)

require (
	github.com/ncruces/go-sqlite3-wasm/v6 v6.7.35401 // indirect
	github.com/ncruces/julianday v1.0.0 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	lukechampine.com/adiantum v1.1.1 // indirect
)

replace github.com/leecorp-labs/PolyCipherLite => ../
