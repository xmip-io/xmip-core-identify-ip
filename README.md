# xmip-core-identify-ip

Identify by ip: the peer address, read behind a trusted proxy from the one header that proxy writes; a transport-layer claim, passed. A technology of [xmip-core-identify](https://github.com/xmip-io/xmip-core-identify).

The trusted proxies are declared once, in the node's `[proxy]` table
(ADR-0079), each with the one way it tells whom a request is for; the node
lends them to its process and `IpIdentifier::new()` reads behind them
(`IpIdentifier::behind(front)` takes others). Behind a proxy that writes
`Forwarded` or `X-Forwarded-For` only that header is read; the other is the
client's own text, which the proxy passes untouched, and is ignored. Behind
one that writes the PROXY protocol the transport has already read the far
end, and no header is.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
