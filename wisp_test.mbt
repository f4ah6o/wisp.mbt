///|
fn[T] capture_err(f : () -> T raise @wisp.WispError) -> @wisp.WispError? {
  try {
    let _ = f()
    None
  } catch {
    e => Some(e)
  }
}

///|
test "wire format: CONNECT TCP packet little-endian layout" {
  let pkt = @wisp.Packet::connect(
    0x01020304U,
    @wisp.StreamType::Tcp,
    "example.com",
    443,
  )
  let raw = pkt.encode()
  // Header: type=0x01, stream_id=04 03 02 01 (LE)
  // Payload: stream_type=0x01, port=443 (0x01bb -> bb 01 LE), "example.com"
  let expected : Bytes = b"\x01\x04\x03\x02\x01\x01\xbb\x01example.com"
  assert_eq(raw, expected)
  let decoded = @wisp.Packet::decode(raw)
  assert_eq(decoded, pkt)
}

///|
test "wire format: CONNECT UDP packet" {
  let pkt = @wisp.Packet::connect(7U, @wisp.StreamType::Udp, "1.1.1.1", 53)
  let raw = pkt.encode()
  let expected : Bytes = b"\x01\x07\x00\x00\x00\x02\x35\x001.1.1.1"
  assert_eq(raw, expected)
  assert_eq(@wisp.Packet::decode(raw), pkt)
}

///|
test "wire format: DATA, CONTINUE, CLOSE packets" {
  let data_pkt = @wisp.Packet::data(42U, b"hello wisp")
  let data_raw = data_pkt.encode()
  assert_eq(data_raw, b"\x02\x2a\x00\x00\x00hello wisp")
  assert_eq(@wisp.Packet::decode(data_raw), data_pkt)

  let cont_pkt = @wisp.Packet::continue_packet(0U, 128U)
  let cont_raw = cont_pkt.encode()
  assert_eq(cont_raw, b"\x03\x00\x00\x00\x00\x80\x00\x00\x00")
  assert_eq(@wisp.Packet::decode(cont_raw), cont_pkt)

  let close_pkt = @wisp.Packet::close(9U, @wisp.CloseReason::ConnectionRefused)
  let close_raw = close_pkt.encode()
  assert_eq(close_raw, b"\x04\x09\x00\x00\x00\x44")
  assert_eq(@wisp.Packet::decode(close_raw), close_pkt)
}

///|
test "close reasons round-trip" {
  let reasons : Array[@wisp.CloseReason] = [
    Unknown,
    Voluntary,
    NetworkError,
    IncompatibleExtensions,
    InvalidInfo,
    UnreachableHost,
    ConnectionTimeout,
    ConnectionRefused,
    TcpTransferTimeout,
    BlockedAddress,
    Throttled,
    ClientError,
    AuthInvalidCredentials,
    AuthInvalidSignature,
    AuthRequired,
    Other(b'\xfe'),
  ]
  for r in reasons {
    assert_eq(@wisp.CloseReason::from_byte(r.to_byte()), r)
  }
}

///|
test "INFO packet with server extensions round-trip" {
  let challenge : Bytes = b"\xde\xad\xbe\xef\x01\x02\x03\x04"
  let pkt = @wisp.Packet::info(@wisp.WispVersion::current(), [
    @wisp.ProtocolExtension::Udp,
    @wisp.ProtocolExtension::PasswordAuthServer(required=true),
    @wisp.ProtocolExtension::CertAuthServer(
      required=false,
      supported_algorithms=@wisp.SIG_ALG_ED25519,
      challenge~,
    ),
    @wisp.ProtocolExtension::Motd("Welcome to wisp.mbt!"),
    @wisp.ProtocolExtension::StreamOpenConfirmation,
    @wisp.ProtocolExtension::Unknown(id=b'\x7f', payload=b"\xaa\xbb"),
  ])
  let raw = pkt.encode()
  let decoded = @wisp.Packet::decode(raw, sender=@wisp.Role::Server)
  assert_eq(decoded, pkt)
}

///|
test "INFO packet with client auth extensions round-trip" {
  let pub_hash = Bytes::make(32, b'\x5a')
  let sig = Bytes::make(64, b'\xa5')
  let pkt = @wisp.Packet::info(@wisp.WispVersion::current(), [
    @wisp.ProtocolExtension::Udp,
    @wisp.ProtocolExtension::PasswordAuthClient(
      username="alice",
      password="secret-password",
    ),
    @wisp.ProtocolExtension::CertAuthClient(
      username="alice",
      selected_algorithm=@wisp.SIG_ALG_ED25519,
      public_key_hash=pub_hash,
      signature=sig,
    ),
    @wisp.ProtocolExtension::StreamOpenConfirmation,
  ])
  let raw = pkt.encode()
  let decoded = @wisp.Packet::decode(raw, sender=@wisp.Role::Client)
  assert_eq(decoded, pkt)
}

///|
test "codec validation errors" {
  // Too short (< 5 bytes)
  let short_res = capture_err(() => @wisp.Packet::decode(b"\x01\x00\x00"))
  assert_true(short_res is Some(@wisp.WispError::PacketTooShort(3)))

  // Unknown packet type
  let bad_type = capture_err(() => @wisp.Packet::decode(b"\x99\x01\x00\x00\x00"))
  assert_true(bad_type is Some(@wisp.WispError::UnknownPacketType(b'\x99')))

  // Unknown stream type in CONNECT
  let bad_stream = capture_err(() => {
    @wisp.Packet::decode(b"\x01\x01\x00\x00\x00\x09\x50\x00host")
  })
  assert_true(bad_stream is Some(@wisp.WispError::UnknownStreamType(b'\x09')))

  // Invalid CONTINUE length
  let bad_cont = capture_err(() => {
    @wisp.Packet::decode(b"\x03\x00\x00\x00\x00\x01\x02")
  })
  assert_true(bad_cont is Some(@wisp.WispError::InvalidPayload(_)))

  // Invalid CLOSE length
  let bad_close = capture_err(() => {
    @wisp.Packet::decode(b"\x04\x01\x00\x00\x00")
  })
  assert_true(bad_close is Some(@wisp.WispError::InvalidPayload(_)))

  // Invalid UTF-8 in CONNECT hostname
  let bad_utf8 = capture_err(() => {
    @wisp.Packet::decode(b"\x01\x01\x00\x00\x00\x01\x50\x00\xff\xfe")
  })
  assert_true(bad_utf8 is Some(@wisp.WispError::InvalidUtf8))

  // Invalid CertAuth public_key_hash length (!= 32)
  let bad_cert = @wisp.Packet::info(@wisp.WispVersion::current(), [
    @wisp.ProtocolExtension::CertAuthClient(
      username="bob",
      selected_algorithm=@wisp.SIG_ALG_ED25519,
      public_key_hash=b"\x01\x02\x03",
      signature=b"\x04\x05",
    ),
  ])
  let bad_cert_res = capture_err(() => bad_cert.encode())
  assert_true(bad_cert_res is Some(@wisp.WispError::ExtensionError(_)))
}

///|
test "end-to-end Wisp v1 handshake, TCP flow control, and UDP" {
  let server = @wisp.ServerSession::new(2U, is_v2=false)
  let client = @wisp.ClientSession::new()

  // Server sends initial CONTINUE(0, 2)
  let init_pkt = server.start()
  assert_eq(server.state(), @wisp.ServerState::Ready)
  let ev = client.handle_bytes(init_pkt.encode())
  assert_eq(ev, @wisp.ClientEvent::HandshakeV1Complete(initial_buffer_size=2U))
  assert_eq(client.state(), @wisp.ClientState::Ready)
  assert_eq(client.negotiated_version(), Some(@wisp.NegotiatedVersion::V1))

  // Client opens TCP stream
  let (sid, connect_pkt) = client.open_stream(
    @wisp.StreamType::Tcp,
    "example.com",
    80,
  )
  assert_eq(sid, 1U)
  assert_eq(client.stream_buffer_remaining(sid), Some(2U))

  let open_ev = server.handle_bytes(connect_pkt.encode())
  assert_eq(
    open_ev,
    @wisp.ServerEvent::StreamOpenRequested(
      stream_id=1U,
      stream_type=@wisp.StreamType::Tcp,
      hostname="example.com",
      port=80,
    ),
  )

  // Send 2 DATA packets (fills buffer of size 2)
  let d1 = client.send_data(sid, b"GET / ")
  let d2 = client.send_data(sid, b"HTTP/1.1\r\n\r\n")
  assert_eq(client.stream_buffer_remaining(sid), Some(0U))

  // 3rd DATA packet must fail with BufferExhausted until CONTINUE arrives
  let exhausted = capture_err(() => client.send_data(sid, b"blocked"))
  assert_true(exhausted is Some(@wisp.WispError::BufferExhausted(1U)))

  // Server buffers both packets in FIFO order
  assert_eq(
    server.handle_bytes(d1.encode()),
    @wisp.ServerEvent::StreamDataReceived(
      stream_id=1U,
      data=b"GET / ",
      buffered_count=1,
    ),
  )
  assert_eq(
    server.handle_bytes(d2.encode()),
    @wisp.ServerEvent::StreamDataReceived(
      stream_id=1U,
      data=b"HTTP/1.1\r\n\r\n",
      buffered_count=2,
    ),
  )

  // Server pops FIFO data and emits CONTINUE
  let (pop1, maybe_cont1) = server.pop_stream_data(sid)
  assert_eq(pop1, Some(b"GET / "))
  assert_true(maybe_cont1 is Some(_))
  let cont_pkt = maybe_cont1.unwrap()
  let cont_ev = client.handle_bytes(cont_pkt.encode())
  assert_eq(
    cont_ev,
    @wisp.ClientEvent::StreamContinue(
      stream_id=1U,
      buffer_remaining=1U,
      confirmed_open=false,
    ),
  )
  assert_eq(client.stream_buffer_remaining(sid), Some(1U))

  let (pop2, _) = server.pop_stream_data(sid)
  assert_eq(pop2, Some(b"HTTP/1.1\r\n\r\n"))

  // Server sends DATA back to client
  let resp = server.send_data(sid, b"HTTP/1.1 200 OK")
  assert_eq(
    client.handle_bytes(resp.encode()),
    @wisp.ClientEvent::StreamData(stream_id=1U, data=b"HTTP/1.1 200 OK"),
  )

  // UDP stream bypasses congestion buffer
  let (udp_id, udp_connect) = client.open_stream(
    @wisp.StreamType::Udp,
    "8.8.8.8",
    53,
  )
  let _ = server.handle_bytes(udp_connect.encode())
  let u1 = client.send_data(udp_id, b"dns-query-1")
  let u2 = client.send_data(udp_id, b"dns-query-2")
  let u3 = client.send_data(udp_id, b"dns-query-3")
  assert_eq(
    server.handle_bytes(u1.encode()),
    @wisp.ServerEvent::StreamDataReceived(
      stream_id=udp_id,
      data=b"dns-query-1",
      buffered_count=0,
    ),
  )
  let _ = server.handle_bytes(u2.encode())
  let _ = server.handle_bytes(u3.encode())

  // Client closes TCP stream
  let close_pkt = client.close_stream(sid, @wisp.CloseReason::Voluntary)
  assert_eq(
    server.handle_bytes(close_pkt.encode()),
    @wisp.ServerEvent::StreamClosed(
      stream_id=1U,
      reason=@wisp.CloseReason::Voluntary,
    ),
  )
  assert_eq(client.active_stream_count(), 1)
  assert_eq(server.active_stream_count(), 1)
}

///|
test "end-to-end Wisp v2.1 handshake with MOTD, PasswordAuth, and StreamOpenConfirmation" {
  let server = @wisp.ServerSession::new(16U, is_v2=true, extensions=[
    @wisp.ProtocolExtension::Udp,
    @wisp.ProtocolExtension::PasswordAuthServer(required=true),
    @wisp.ProtocolExtension::Motd("wisp.mbt v2.1"),
    @wisp.ProtocolExtension::StreamOpenConfirmation,
  ])
  let client = @wisp.ClientSession::new()

  // 1. Server -> Client INFO
  let server_info = server.start()
  let c_ev1 = client.handle_bytes(server_info.encode())
  assert_true(c_ev1 is @wisp.ClientEvent::ServerInfoReceived(..))
  assert_eq(client.state(), @wisp.ClientState::AwaitingClientInfo)

  // 2. Client -> Server INFO (with credentials & StreamOpenConfirmation, without UDP)
  let client_info = client.complete_handshake([
    @wisp.ProtocolExtension::PasswordAuthClient(
      username="admin",
      password="hunter2",
    ),
    @wisp.ProtocolExtension::StreamOpenConfirmation,
  ])
  assert_eq(client.state(), @wisp.ClientState::AwaitingServerContinue)

  // 3. Server validates credentials and accepts handshake
  let s_ev1 = server.handle_bytes(client_info.encode())
  assert_true(s_ev1 is @wisp.ServerEvent::ClientInfoReceived(..))
  let accept_pkt = server.accept_handshake()
  assert_eq(server.state(), @wisp.ServerState::Ready)

  // 4. Client receives CONTINUE(0, 16)
  let c_ev2 = client.handle_bytes(accept_pkt.encode())
  assert_eq(
    c_ev2,
    @wisp.ClientEvent::HandshakeV2Complete(initial_buffer_size=16U, negotiated={
      udp: false,
      stream_open_confirmation: true,
      motd: Some("wisp.mbt v2.1"),
    }),
  )

  // UDP was not negotiated by client, so opening UDP must fail
  let udp_err = capture_err(() => {
    client.open_stream(@wisp.StreamType::Udp, "1.1.1.1", 53)
  })
  assert_true(udp_err is Some(@wisp.WispError::ExtensionError(_)))

  // Open TCP stream and receive Stream Open Confirmation CONTINUE
  let (sid, conn) = client.open_stream(
    @wisp.StreamType::Tcp,
    "moonbitlang.com",
    443,
  )
  let _ = server.handle_bytes(conn.encode())
  let confirm = server.confirm_stream_open(sid)
  assert_true(confirm is Some(_))
  let c_confirm = client.handle_bytes(confirm.unwrap().encode())
  assert_eq(
    c_confirm,
    @wisp.ClientEvent::StreamContinue(
      stream_id=sid,
      buffer_remaining=16U,
      confirmed_open=true,
    ),
  )
}

///|
test "Wisp v2 handshake rejection flows" {
  // Server rejects invalid password with 0xc0
  let server = @wisp.ServerSession::new(8U, is_v2=true, extensions=[
    @wisp.ProtocolExtension::PasswordAuthServer(required=true),
  ])
  let client = @wisp.ClientSession::new()
  let _ = client.handle_bytes(server.start().encode())
  let c_info = client.complete_handshake([
    @wisp.ProtocolExtension::PasswordAuthClient(username="u", password="wrong"),
  ])
  let _ = server.handle_bytes(c_info.encode())
  let rej = server.reject_handshake(@wisp.CloseReason::AuthInvalidCredentials)
  assert_eq(
    client.handle_bytes(rej.encode()),
    @wisp.ClientEvent::HandshakeRejected(
      reason=@wisp.CloseReason::AuthInvalidCredentials,
    ),
  )
  assert_eq(
    client.state(),
    @wisp.ClientState::Closed(@wisp.CloseReason::AuthInvalidCredentials),
  )

  // Client rejects incompatible extensions with 0x04
  let server2 = @wisp.ServerSession::new(8U, is_v2=true, extensions=[])
  let client2 = @wisp.ClientSession::new()
  let _ = client2.handle_bytes(server2.start().encode())
  let c_rej = client2.reject_handshake(
    @wisp.CloseReason::IncompatibleExtensions,
  )
  assert_eq(
    server2.handle_bytes(c_rej.encode()),
    @wisp.ServerEvent::HandshakeRejected(
      reason=@wisp.CloseReason::IncompatibleExtensions,
    ),
  )
}

///|
test "Wisp URL normalization and WebSocket upgrade detection" {
  assert_eq(
    @wisp.normalize_wisp_url("wss://proxy.example.com/wisp"),
    "wss://proxy.example.com/wisp/",
  )
  assert_eq(
    @wisp.normalize_wisp_url("ws://localhost:8080/"),
    "ws://localhost:8080/",
  )
  assert_true(@wisp.is_valid_wisp_url("wss://proxy.example.com/wisp/"))
  assert_false(@wisp.is_valid_wisp_url("wss://proxy.example.com/wisp"))
  assert_false(@wisp.is_valid_wisp_url("https://proxy.example.com/wisp/"))
  assert_true(@wisp.is_wisp_v2_upgrade(Some("wisp-v2")))
  assert_false(@wisp.is_wisp_v2_upgrade(Some("")))
  assert_false(@wisp.is_wisp_v2_upgrade(None))
}
