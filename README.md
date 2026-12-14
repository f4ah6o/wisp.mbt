# wisp.mbt

Pure MoonBit, Sans-I/O implementation of the [Wisp multiplexing WebSocket proxy protocol](https://github.com/MercuryWorkshop/wisp-protocol) (**v1** and **v2.1**).

## Features

- **Zero external dependencies** — built purely on `moonbitlang/core`, portable across Wasm, JS, and Native targets.
- **Complete wire codec (`codec.mbt`)** — little-endian binary encoding and decoding for all Wisp packet types:
  - `0x01` `CONNECT` (TCP & UDP)
  - `0x02` `DATA`
  - `0x03` `CONTINUE`
  - `0x04` `CLOSE` (all client, server, and extension close reason codes)
  - `0x05` `INFO` (Wisp v2.1 version & TLV protocol extensions)
- **All Wisp v2.1 protocol extensions (`types.mbt`)**:
  - `0x01` UDP support
  - `0x02` Password Authentication (server & client payloads)
  - `0x03` Public/Private Key Authentication (Ed25519 challenge/response, 32-byte SHA-256 key hash)
  - `0x04` Server MOTD
  - `0x05` Stream Open Confirmation
  - Lossless preservation of unknown extensions and close reason codes
- **Sans-I/O Client & Server sessions (`session.mbt`)**:
  - Automatic v1 / v2.1 handshake negotiation and rejection handling on stream ID `0`
  - Per-stream multiplexing, client-side TCP congestion control (`CONTINUE` buffer tracking), and server-side per-stream FIFO buffering
- **HTTP/WebSocket helpers (`url.mbt`)** — Wisp URL trailing-slash normalization/validation and `Sec-WebSocket-Protocol` v2 upgrade detection.

## Quick Example

```moonbit
// Server side (Wisp v2.1)
let server = @wisp.ServerSession::new(16U, is_v2=true)
let client = @wisp.ClientSession::new()

// Handshake: Server INFO -> Client INFO -> Server CONTINUE(0)
let _ = client.handle_bytes(server.start().encode())
let c_info = client.complete_handshake([@wisp.ProtocolExtension::Udp])
let _ = server.handle_bytes(c_info.encode())
let _ = client.handle_bytes(server.accept_handshake().encode())

// Open a multiplexed TCP stream and exchange DATA
let (sid, connect_pkt) = client.open_stream(@wisp.StreamType::Tcp, "example.com", 443)
let _ = server.handle_bytes(connect_pkt.encode())
let data_pkt = client.send_data(sid, b"hello")
let _ = server.handle_bytes(data_pkt.encode())
```

## Development

```bash
moon check
moon test
moon info && moon fmt
```
