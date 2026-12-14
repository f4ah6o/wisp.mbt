///|
/// Negotiated protocol version mode for a Wisp session.
#derive(Eq, Debug)
pub(all) enum NegotiatedVersion {
  V1
  V2(WispVersion)
}

///|
/// Negotiated capability summary agreed upon by both client and server.
#derive(Eq, Debug)
pub(all) struct NegotiatedExtensions {
  udp : Bool
  stream_open_confirmation : Bool
  motd : String?
}

///|
/// Lifecycle state of a Wisp client session.
#derive(Eq, Debug)
pub(all) enum ClientState {
  /// Waiting for the server's initial INFO (v2) or CONTINUE (v1) packet on stream 0.
  AwaitingServerHandshake
  /// Received server INFO (v2); waiting for caller to send client INFO or CLOSE.
  AwaitingClientInfo
  /// Sent client INFO (v2); waiting for server CONTINUE or CLOSE on stream 0.
  AwaitingServerContinue
  /// Handshake complete; streams can be opened and multiplexed.
  Ready
  /// Session closed (either rejected during handshake or closed explicitly).
  Closed(CloseReason)
}

///|
/// Lifecycle state of a Wisp server session.
#derive(Eq, Debug)
pub(all) enum ServerState {
  /// Session created; `start()` has not yet been called.
  Initial
  /// Sent server INFO (v2); waiting for client INFO or CLOSE on stream 0.
  AwaitingClientInfo
  /// Received client INFO (v2); waiting for caller to accept or reject handshake.
  AwaitingHandshakeDecision
  /// Handshake complete; streams can be accepted and multiplexed.
  Ready
  /// Session closed.
  Closed(CloseReason)
}

///|
/// Events emitted by `ClientSession::handle_packet` / `handle_bytes`.
#derive(Eq, Debug)
pub(all) enum ClientEvent {
  /// Server initiated Wisp v1 handshake with initial buffer size; session is now Ready.
  HandshakeV1Complete(initial_buffer_size~ : UInt32)
  /// Server sent v2 INFO; caller should inspect extensions and call `complete_handshake` or `reject_handshake`.
  ServerInfoReceived(
    version~ : WispVersion,
    extensions~ : Array[ProtocolExtension],
  )
  /// Server accepted v2 handshake with initial buffer size; session is now Ready.
  HandshakeV2Complete(
    initial_buffer_size~ : UInt32,
    negotiated~ : NegotiatedExtensions,
  )
  /// Handshake rejected by server with a CLOSE on stream 0.
  HandshakeRejected(reason~ : CloseReason)
  /// Incoming data for an active stream.
  StreamData(stream_id~ : UInt32, data~ : Bytes)
  /// Server sent CONTINUE for a TCP stream (also acts as open confirmation when extension 0x05 is enabled).
  StreamContinue(
    stream_id~ : UInt32,
    buffer_remaining~ : UInt32,
    confirmed_open~ : Bool,
  )
  /// Server closed a stream.
  StreamClosed(stream_id~ : UInt32, reason~ : CloseReason)
}

///|
/// Events emitted by `ServerSession::handle_packet` / `handle_bytes`.
#derive(Eq, Debug)
pub(all) enum ServerEvent {
  /// Client sent v2 INFO; caller should validate auth/extensions and call `accept_handshake` or `reject_handshake`.
  ClientInfoReceived(
    version~ : WispVersion,
    extensions~ : Array[ProtocolExtension],
  )
  /// Client rejected handshake with a CLOSE on stream 0.
  HandshakeRejected(reason~ : CloseReason)
  /// Client requested opening a new TCP/UDP stream.
  StreamOpenRequested(
    stream_id~ : UInt32,
    stream_type~ : StreamType,
    hostname~ : String,
    port~ : UInt16,
  )
  /// Client sent data for an active stream (buffered in the stream's FIFO queue for TCP).
  StreamDataReceived(
    stream_id~ : UInt32,
    data~ : Bytes,
    buffered_count~ : Int32,
  )
  /// Client closed a stream.
  StreamClosed(stream_id~ : UInt32, reason~ : CloseReason)
}

///|
/// Helper: check whether an extension list contains UDP support (0x01).
fn has_udp_extension(exts : Array[ProtocolExtension]) -> Bool {
  for ext in exts {
    if ext is Udp {
      return true
    }
  }
  false
}

///|
/// Helper: check whether an extension list contains StreamOpenConfirmation (0x05).
fn has_stream_open_confirmation(exts : Array[ProtocolExtension]) -> Bool {
  for ext in exts {
    if ext is StreamOpenConfirmation {
      return true
    }
  }
  false
}

///|
/// Helper: extract server MOTD string (0x04) if present.
fn find_motd(exts : Array[ProtocolExtension]) -> String? {
  for ext in exts {
    if ext is Motd(msg) {
      return Some(msg)
    }
  }
  None
}

///|
struct ClientStream {
  stream_type : StreamType
  mut buffer_remaining : UInt32
  mut open_confirmed : Bool
}

///|
/// Sans-I/O Wisp client session supporting both Wisp v1 and Wisp v2.1.
pub struct ClientSession {
  mut state : ClientState
  mut negotiated_version : NegotiatedVersion?
  mut initial_buffer_size : UInt32
  mut server_version : WispVersion?
  mut server_extensions : Array[ProtocolExtension]
  mut negotiated_extensions : NegotiatedExtensions
  streams : Map[UInt32, ClientStream]
  mut next_stream_id : UInt32
}

///|
/// Create a new Wisp `ClientSession` starting in `AwaitingServerHandshake`.
pub fn ClientSession::new() -> ClientSession {
  {
    state: AwaitingServerHandshake,
    negotiated_version: None,
    initial_buffer_size: 0U,
    server_version: None,
    server_extensions: [],
    negotiated_extensions: {
      udp: false,
      stream_open_confirmation: false,
      motd: None,
    },
    streams: {},
    next_stream_id: 1U,
  }
}

///|
pub fn ClientSession::state(self : ClientSession) -> ClientState {
  self.state
}

///|
pub fn ClientSession::negotiated_version(
  self : ClientSession,
) -> NegotiatedVersion? {
  self.negotiated_version
}

///|
pub fn ClientSession::negotiated_extensions(
  self : ClientSession,
) -> NegotiatedExtensions {
  self.negotiated_extensions
}

///|
pub fn ClientSession::initial_buffer_size(self : ClientSession) -> UInt32 {
  self.initial_buffer_size
}

///|
/// Return the remaining send buffer count for a TCP stream, if it exists.
pub fn ClientSession::stream_buffer_remaining(
  self : ClientSession,
  stream_id : UInt32,
) -> UInt32? {
  match self.streams.get(stream_id) {
    Some(s) => Some(s.buffer_remaining)
    None => None
  }
}

///|
/// Return the number of currently active streams.
pub fn ClientSession::active_stream_count(self : ClientSession) -> Int32 {
  self.streams.length()
}

///|
/// Allocate the next non-zero stream ID.
pub fn ClientSession::alloc_stream_id(self : ClientSession) -> UInt32 {
  let mut id = self.next_stream_id
  if id == HANDSHAKE_STREAM_ID {
    id = 1U
  }
  while self.streams.contains(id) {
    id = id + 1U
    if id == HANDSHAKE_STREAM_ID {
      id = 1U
    }
  }
  self.next_stream_id = id + 1U
  if self.next_stream_id == HANDSHAKE_STREAM_ID {
    self.next_stream_id = 1U
  }
  id
}

///|
/// Respond to the server's v2 INFO packet with the client's INFO packet.
/// Transitions the session from `AwaitingClientInfo` to `AwaitingServerContinue`.
pub fn ClientSession::complete_handshake(
  self : ClientSession,
  client_extensions : Array[ProtocolExtension],
  version~ : WispVersion = WispVersion::current(),
) -> Packet raise WispError {
  guard self.state is AwaitingClientInfo else {
    raise InvalidState("complete_handshake requires AwaitingClientInfo state")
  }
  let udp = has_udp_extension(self.server_extensions) &&
    has_udp_extension(client_extensions)
  let stream_open_confirmation = has_stream_open_confirmation(
      self.server_extensions,
    ) &&
    has_stream_open_confirmation(client_extensions)
  let motd = find_motd(self.server_extensions)
  self.negotiated_extensions = { udp, stream_open_confirmation, motd, }
  self.state = AwaitingServerContinue
  Packet::info(version, client_extensions)
}

///|
/// Reject the server's v2 handshake with a CLOSE packet on stream ID 0.
pub fn ClientSession::reject_handshake(
  self : ClientSession,
  reason : CloseReason,
) -> Packet raise WispError {
  guard self.state is AwaitingClientInfo else {
    raise InvalidState("reject_handshake requires AwaitingClientInfo state")
  }
  self.state = Closed(reason)
  Packet::close(HANDSHAKE_STREAM_ID, reason)
}

///|
/// Open a new TCP or UDP stream and return the CONNECT packet to transmit.
/// If `stream_id` is omitted, a fresh non-zero stream ID is allocated automatically.
pub fn ClientSession::open_stream(
  self : ClientSession,
  stream_type : StreamType,
  hostname : String,
  port : UInt16,
  stream_id? : UInt32,
) -> (UInt32, Packet) raise WispError {
  guard self.state is Ready else {
    raise InvalidState("open_stream requires Ready state")
  }
  if stream_type is Udp &&
    self.negotiated_version is Some(V2(_)) &&
    !self.negotiated_extensions.udp {
    raise ExtensionError("UDP extension was not negotiated in Wisp v2")
  }
  let id = match stream_id {
    Some(explicit_id) => {
      if explicit_id == HANDSHAKE_STREAM_ID {
        raise InvalidStreamId(explicit_id)
      }
      if self.streams.contains(explicit_id) {
        raise StreamAlreadyExists(explicit_id)
      }
      explicit_id
    }
    None => self.alloc_stream_id()
  }
  let initial_buf = match stream_type {
    Tcp => self.initial_buffer_size
    Udp => 0U
  }
  self.streams[id] = {
    stream_type,
    buffer_remaining: initial_buf,
    open_confirmed: !self.negotiated_extensions.stream_open_confirmation,
  }
  (id, Packet::connect(id, stream_type, hostname, port))
}

///|
/// Send a DATA packet on an open stream.
/// For TCP streams, decrements `buffer_remaining` by 1 and raises `BufferExhausted` if 0.
/// For UDP streams, congestion buffer tracking is not applied per spec.
pub fn ClientSession::send_data(
  self : ClientSession,
  stream_id : UInt32,
  data : Bytes,
) -> Packet raise WispError {
  guard self.state is Ready else {
    raise InvalidState("send_data requires Ready state")
  }
  let stream = match self.streams.get(stream_id) {
    Some(s) => s
    None => raise StreamNotFound(stream_id)
  }
  if stream.stream_type is Tcp {
    if stream.buffer_remaining == 0U {
      raise BufferExhausted(stream_id)
    }
    stream.buffer_remaining = stream.buffer_remaining - 1U
  }
  Packet::data(stream_id, data)
}

///|
/// Close a stream from the client side and return the CLOSE packet to transmit.
pub fn ClientSession::close_stream(
  self : ClientSession,
  stream_id : UInt32,
  reason : CloseReason,
) -> Packet raise WispError {
  guard self.state is Ready else {
    raise InvalidState("close_stream requires Ready state")
  }
  if !self.streams.contains(stream_id) {
    raise StreamNotFound(stream_id)
  }
  self.streams.remove(stream_id)
  Packet::close(stream_id, reason)
}

///|
/// Process an incoming decoded packet from the server.
pub fn ClientSession::handle_packet(
  self : ClientSession,
  packet : Packet,
) -> ClientEvent raise WispError {
  match self.state {
    AwaitingServerHandshake => {
      if packet.stream_id != HANDSHAKE_STREAM_ID {
        raise InvalidStreamId(packet.stream_id)
      }
      match packet.payload {
        Continue(buffer_remaining~) => {
          self.negotiated_version = Some(V1)
          self.initial_buffer_size = buffer_remaining
          self.negotiated_extensions = {
            udp: true,
            stream_open_confirmation: false,
            motd: None,
          }
          self.state = Ready
          HandshakeV1Complete(initial_buffer_size=buffer_remaining)
        }
        Info(version~, extensions~) => {
          self.negotiated_version = Some(V2(version))
          self.server_version = Some(version)
          self.server_extensions = extensions
          self.state = AwaitingClientInfo
          ServerInfoReceived(version~, extensions~)
        }
        Close(reason~) => {
          self.state = Closed(reason)
          HandshakeRejected(reason~)
        }
        _ =>
          raise InvalidState(
            "Expected INFO, CONTINUE, or CLOSE during initial handshake",
          )
      }
    }
    AwaitingClientInfo =>
      if packet.stream_id == HANDSHAKE_STREAM_ID &&
        packet.payload is Close(reason~) {
        self.state = Closed(reason)
        HandshakeRejected(reason~)
      } else {
        raise InvalidState(
          "Client must send INFO before processing further server packets",
        )
      }
    AwaitingServerContinue => {
      if packet.stream_id != HANDSHAKE_STREAM_ID {
        raise InvalidStreamId(packet.stream_id)
      }
      match packet.payload {
        Continue(buffer_remaining~) => {
          self.initial_buffer_size = buffer_remaining
          self.state = Ready
          HandshakeV2Complete(
            initial_buffer_size=buffer_remaining,
            negotiated=self.negotiated_extensions,
          )
        }
        Close(reason~) => {
          self.state = Closed(reason)
          HandshakeRejected(reason~)
        }
        _ =>
          raise InvalidState(
            "Expected CONTINUE or CLOSE on stream 0 after client INFO",
          )
      }
    }
    Ready => {
      if packet.stream_id == HANDSHAKE_STREAM_ID {
        raise InvalidStreamId(packet.stream_id)
      }
      match packet.payload {
        Data(data) => {
          if !self.streams.contains(packet.stream_id) {
            raise StreamNotFound(packet.stream_id)
          }
          StreamData(stream_id=packet.stream_id, data~)
        }
        Continue(buffer_remaining~) => {
          let stream = match self.streams.get(packet.stream_id) {
            Some(s) => s
            None => raise StreamNotFound(packet.stream_id)
          }
          if stream.stream_type is Udp {
            raise InvalidPayload(
              "CONTINUE packets must not be sent for UDP streams",
            )
          }
          stream.buffer_remaining = buffer_remaining
          let confirmed = if !stream.open_confirmed {
            stream.open_confirmed = true
            true
          } else {
            false
          }
          StreamContinue(
            stream_id=packet.stream_id,
            buffer_remaining~,
            confirmed_open=confirmed,
          )
        }
        Close(reason~) => {
          self.streams.remove(packet.stream_id)
          StreamClosed(stream_id=packet.stream_id, reason~)
        }
        _ =>
          raise InvalidState(
            "Unexpected CONNECT or INFO packet from server in Ready state",
          )
      }
    }
    Closed(_) => raise InvalidState("Session is already closed")
  }
}

///|
/// Decode raw wire bytes from the server and feed the packet into `handle_packet`.
pub fn ClientSession::handle_bytes(
  self : ClientSession,
  data : Bytes,
) -> ClientEvent raise WispError {
  let packet = Packet::decode(data, sender=Server)
  self.handle_packet(packet)
}

///|
/// Internal O(1)-amortized FIFO queue for server-side TCP stream buffering.
priv struct FifoQueue {
  mut items : Array[Bytes]
  mut head : Int32
}

///|
fn FifoQueue::new() -> FifoQueue {
  { items: [], head: 0, }
}

///|
fn FifoQueue::length(self : FifoQueue) -> Int32 {
  self.items.length() - self.head
}

///|
fn FifoQueue::push(self : FifoQueue, item : Bytes) -> Unit {
  self.items.push(item)
}

///|
fn FifoQueue::pop(self : FifoQueue) -> Bytes? {
  if self.head >= self.items.length() {
    return None
  }
  let item = self.items[self.head]
  self.head = self.head + 1
  if self.head > 16 && self.head * 2 >= self.items.length() {
    let remaining : Array[Bytes] = []
    for i = self.head; i < self.items.length(); i = i + 1 {
      remaining.push(self.items[i])
    }
    self.items = remaining
    self.head = 0
  }
  Some(item)
}

///|
struct ServerStream {
  stream_type : StreamType
  queue : FifoQueue
  mut packets_since_continue : UInt32
}

///|
/// Sans-I/O Wisp server session supporting both Wisp v1 and Wisp v2.1.
pub struct ServerSession {
  mut state : ServerState
  max_buffer_size : UInt32
  is_v2 : Bool
  version : WispVersion
  server_extensions : Array[ProtocolExtension]
  mut negotiated_extensions : NegotiatedExtensions
  streams : Map[UInt32, ServerStream]
}

///|
/// Create a new Wisp `ServerSession`.
/// Set `is_v2 = true` when the WebSocket upgrade included `Sec-WebSocket-Protocol`
/// (see `is_wisp_v2_upgrade`), or `false` for Wisp v1 compatibility.
pub fn ServerSession::new(
  max_buffer_size : UInt32,
  is_v2~ : Bool = true,
  version~ : WispVersion = WispVersion::current(),
  extensions~ : Array[ProtocolExtension] = [Udp, StreamOpenConfirmation],
) -> ServerSession {
  {
    state: Initial,
    max_buffer_size,
    is_v2,
    version,
    server_extensions: extensions,
    negotiated_extensions: {
      udp: !is_v2,
      stream_open_confirmation: false,
      motd: find_motd(extensions),
    },
    streams: {},
  }
}

///|
pub fn ServerSession::state(self : ServerSession) -> ServerState {
  self.state
}

///|
pub fn ServerSession::negotiated_extensions(
  self : ServerSession,
) -> NegotiatedExtensions {
  self.negotiated_extensions
}

///|
pub fn ServerSession::max_buffer_size(self : ServerSession) -> UInt32 {
  self.max_buffer_size
}

///|
pub fn ServerSession::active_stream_count(self : ServerSession) -> Int32 {
  self.streams.length()
}

///|
/// Begin the server-side handshake immediately after the WebSocket connection opens.
/// - In v2 mode, emits an `INFO` packet on stream 0 and transitions to `AwaitingClientInfo`.
/// - In v1 mode, emits a `CONTINUE` packet on stream 0 with `max_buffer_size` and transitions to `Ready`.
pub fn ServerSession::start(self : ServerSession) -> Packet raise WispError {
  guard self.state is Initial else {
    raise InvalidState("ServerSession::start can only be called once")
  }
  if self.is_v2 {
    self.state = AwaitingClientInfo
    Packet::info(self.version, self.server_extensions)
  } else {
    self.state = Ready
    Packet::continue_packet(HANDSHAKE_STREAM_ID, self.max_buffer_size)
  }
}

///|
/// Accept the client's v2 handshake, emitting `CONTINUE(0, max_buffer_size)` and transitioning to `Ready`.
pub fn ServerSession::accept_handshake(
  self : ServerSession,
) -> Packet raise WispError {
  guard self.state is AwaitingHandshakeDecision else {
    raise InvalidState(
      "accept_handshake requires AwaitingHandshakeDecision state",
    )
  }
  self.state = Ready
  Packet::continue_packet(HANDSHAKE_STREAM_ID, self.max_buffer_size)
}

///|
/// Reject the client's v2 handshake, emitting `CLOSE(0, reason)` and transitioning to `Closed`.
pub fn ServerSession::reject_handshake(
  self : ServerSession,
  reason : CloseReason,
) -> Packet raise WispError {
  guard self.state is AwaitingHandshakeDecision else {
    raise InvalidState(
      "reject_handshake requires AwaitingHandshakeDecision state",
    )
  }
  self.state = Closed(reason)
  Packet::close(HANDSHAKE_STREAM_ID, reason)
}

///|
/// Confirm that a TCP stream's underlying socket has connected (extension 0x05).
/// Returns `Some(CONTINUE)` when Stream Open Confirmation is negotiated, or `None` otherwise.
pub fn ServerSession::confirm_stream_open(
  self : ServerSession,
  stream_id : UInt32,
) -> Packet? raise WispError {
  guard self.state is Ready else {
    raise InvalidState("confirm_stream_open requires Ready state")
  }
  let stream = match self.streams.get(stream_id) {
    Some(s) => s
    None => raise StreamNotFound(stream_id)
  }
  if stream.stream_type is Tcp &&
    self.negotiated_extensions.stream_open_confirmation {
    let remaining = self.stream_buffer_remaining(stream_id)
    Some(Packet::continue_packet(stream_id, remaining))
  } else {
    None
  }
}

///|
/// Compute the server's currently available buffer slots for a TCP stream.
pub fn ServerSession::stream_buffer_remaining(
  self : ServerSession,
  stream_id : UInt32,
) -> UInt32 {
  match self.streams.get(stream_id) {
    Some(stream) => {
      let queued = stream.queue.length().reinterpret_as_uint()
      if queued >= self.max_buffer_size {
        0U
      } else {
        self.max_buffer_size - queued
      }
    }
    None => 0U
  }
}

///|
/// Pop the next FIFO-buffered client payload for a TCP stream to forward to the backend socket.
/// Also returns an optional `CONTINUE` packet when a flow-control update should be sent.
pub fn ServerSession::pop_stream_data(
  self : ServerSession,
  stream_id : UInt32,
) -> (Bytes?, Packet?) raise WispError {
  guard self.state is Ready else {
    raise InvalidState("pop_stream_data requires Ready state")
  }
  let stream = match self.streams.get(stream_id) {
    Some(s) => s
    None => raise StreamNotFound(stream_id)
  }
  let popped = stream.queue.pop()
  let cont = if popped is Some(_) && stream.stream_type is Tcp {
    let threshold = if self.max_buffer_size > 1U {
      self.max_buffer_size / 2U
    } else {
      1U
    }
    if stream.packets_since_continue >= threshold {
      stream.packets_since_continue = 0U
      let remaining = self.stream_buffer_remaining(stream_id)
      Some(Packet::continue_packet(stream_id, remaining))
    } else {
      None
    }
  } else {
    None
  }
  (popped, cont)
}

///|
/// Create a DATA packet from the server to the client for an active stream.
pub fn ServerSession::send_data(
  self : ServerSession,
  stream_id : UInt32,
  data : Bytes,
) -> Packet raise WispError {
  guard self.state is Ready else {
    raise InvalidState("send_data requires Ready state")
  }
  if !self.streams.contains(stream_id) {
    raise StreamNotFound(stream_id)
  }
  Packet::data(stream_id, data)
}

///|
/// Close a stream from the server side and return the CLOSE packet to transmit.
pub fn ServerSession::close_stream(
  self : ServerSession,
  stream_id : UInt32,
  reason : CloseReason,
) -> Packet raise WispError {
  guard self.state is Ready else {
    raise InvalidState("close_stream requires Ready state")
  }
  self.streams.remove(stream_id)
  Packet::close(stream_id, reason)
}

///|
/// Process an incoming decoded packet from the client.
pub fn ServerSession::handle_packet(
  self : ServerSession,
  packet : Packet,
) -> ServerEvent raise WispError {
  match self.state {
    Initial =>
      raise InvalidState(
        "ServerSession::start must be called before handling packets",
      )
    AwaitingClientInfo => {
      if packet.stream_id != HANDSHAKE_STREAM_ID {
        raise InvalidStreamId(packet.stream_id)
      }
      match packet.payload {
        Info(version~, extensions~) => {
          let udp = has_udp_extension(self.server_extensions) &&
            has_udp_extension(extensions)
          let stream_open_confirmation = has_stream_open_confirmation(
              self.server_extensions,
            ) &&
            has_stream_open_confirmation(extensions)
          self.negotiated_extensions = {
            udp,
            stream_open_confirmation,
            motd: find_motd(self.server_extensions),
          }
          self.state = AwaitingHandshakeDecision
          ClientInfoReceived(version~, extensions~)
        }
        Close(reason~) => {
          self.state = Closed(reason)
          HandshakeRejected(reason~)
        }
        _ =>
          raise InvalidState(
            "Expected client INFO or CLOSE on stream 0 during handshake",
          )
      }
    }
    AwaitingHandshakeDecision =>
      raise InvalidState(
        "Server must call accept_handshake or reject_handshake before processing further packets",
      )
    Ready => {
      if packet.stream_id == HANDSHAKE_STREAM_ID {
        raise InvalidStreamId(packet.stream_id)
      }
      match packet.payload {
        Connect(stream_type~, port~, hostname~) => {
          if self.streams.contains(packet.stream_id) {
            raise StreamAlreadyExists(packet.stream_id)
          }
          if stream_type is Udp && self.is_v2 && !self.negotiated_extensions.udp {
            raise ExtensionError("UDP extension was not negotiated")
          }
          self.streams[packet.stream_id] = {
            stream_type,
            queue: FifoQueue::new(),
            packets_since_continue: 0U,
          }
          StreamOpenRequested(
            stream_id=packet.stream_id,
            stream_type~,
            hostname~,
            port~,
          )
        }
        Data(data) => {
          let stream = match self.streams.get(packet.stream_id) {
            Some(s) => s
            None => raise StreamNotFound(packet.stream_id)
          }
          let buffered_count = match stream.stream_type {
            Tcp => {
              stream.queue.push(data)
              stream.packets_since_continue = stream.packets_since_continue + 1U
              stream.queue.length()
            }
            Udp => 0
          }
          StreamDataReceived(stream_id=packet.stream_id, data~, buffered_count~)
        }
        Close(reason~) => {
          self.streams.remove(packet.stream_id)
          StreamClosed(stream_id=packet.stream_id, reason~)
        }
        _ =>
          raise InvalidState(
            "Unexpected CONTINUE or INFO packet from client in Ready state",
          )
      }
    }
    Closed(_) => raise InvalidState("Session is already closed")
  }
}

///|
/// Decode raw wire bytes from the client and feed the packet into `handle_packet`.
pub fn ServerSession::handle_bytes(
  self : ServerSession,
  data : Bytes,
) -> ServerEvent raise WispError {
  let packet = Packet::decode(data, sender=Client)
  self.handle_packet(packet)
}
