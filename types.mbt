///|
/// Latest Wisp protocol major version supported by this implementation (2.1).
pub const WISP_VERSION_MAJOR : Byte = b'\x02'

///|
/// Latest Wisp protocol minor version supported by this implementation (2.1).
pub const WISP_VERSION_MINOR : Byte = b'\x01'

///|
/// Size in bytes of the common Wisp packet header (1 byte type + 4 byte stream ID).
pub const HEADER_SIZE : Int32 = 5

///|
/// Reserved stream ID used exclusively for the initial handshake.
pub const HANDSHAKE_STREAM_ID : UInt32 = 0U

///|
/// Signature algorithm bitmask for Ed25519 in extension 0x03.
pub const SIG_ALG_ED25519 : Byte = b'\x01'

///|
/// Packet type byte constants.
pub const PACKET_TYPE_CONNECT : Byte = b'\x01'

///|
pub const PACKET_TYPE_DATA : Byte = b'\x02'

///|
pub const PACKET_TYPE_CONTINUE : Byte = b'\x03'

///|
pub const PACKET_TYPE_CLOSE : Byte = b'\x04'

///|
pub const PACKET_TYPE_INFO : Byte = b'\x05'

///|
/// Protocol extension ID constants.
pub const EXT_UDP : Byte = b'\x01'

///|
pub const EXT_PASSWORD_AUTH : Byte = b'\x02'

///|
pub const EXT_CERT_AUTH : Byte = b'\x03'

///|
pub const EXT_MOTD : Byte = b'\x04'

///|
pub const EXT_STREAM_OPEN_CONFIRMATION : Byte = b'\x05'

///|
/// Errors raised by Wisp packet encoding, decoding, and session state transitions.
#derive(Eq, Debug)
pub(all) suberror WispError {
  PacketTooShort(Int32)
  UnknownPacketType(Byte)
  UnknownStreamType(Byte)
  InvalidPayload(String)
  InvalidUtf8
  InvalidStreamId(UInt32)
  StreamAlreadyExists(UInt32)
  StreamNotFound(UInt32)
  BufferExhausted(UInt32)
  InvalidState(String)
  ExtensionError(String)
}

///|
/// Role of a Wisp endpoint (client or server).
#derive(Eq, Debug)
pub(all) enum Role {
  Client
  Server
}

///|
/// Transport socket type for a Wisp stream.
#derive(Eq, Debug)
pub(all) enum StreamType {
  Tcp
  Udp
}

///|
/// Convert a `StreamType` to its wire byte representation.
pub fn StreamType::to_byte(self : StreamType) -> Byte {
  match self {
    Tcp => b'\x01'
    Udp => b'\x02'
  }
}

///|
/// Parse a `StreamType` from its wire byte representation.
pub fn StreamType::from_byte(b : Byte) -> StreamType raise WispError {
  match b {
    b'\x01' => Tcp
    b'\x02' => Udp
    _ => raise UnknownStreamType(b)
  }
}

///|
/// Wisp stream / connection close reason codes.
#derive(Eq, Debug)
pub(all) enum CloseReason {
  /// 0x01 - Reason unspecified or unknown.
  Unknown
  /// 0x02 - Voluntary stream closure.
  Voluntary
  /// 0x03 - Unexpected stream closure due to a network error.
  NetworkError
  /// 0x04 - Incompatible extensions (handshake only).
  IncompatibleExtensions
  /// 0x41 - Server only: Stream creation failed due to invalid information.
  InvalidInfo
  /// 0x42 - Server only: Stream creation failed due to unreachable destination host.
  UnreachableHost
  /// 0x43 - Server only: Stream creation timed out.
  ConnectionTimeout
  /// 0x44 - Server only: Destination server refused connection.
  ConnectionRefused
  /// 0x47 - Server only: TCP data transfer timed out.
  TcpTransferTimeout
  /// 0x48 - Server only: Destination address/domain is intentionally blocked.
  BlockedAddress
  /// 0x49 - Server only: Connection throttled by the server.
  Throttled
  /// 0x81 - Client only: Client encountered an unexpected error.
  ClientError
  /// 0xc0 - Extension: Authentication failed due to invalid username/password.
  AuthInvalidCredentials
  /// 0xc1 - Extension: Authentication failed due to invalid signature.
  AuthInvalidSignature
  /// 0xc2 - Extension: Authentication required but no credentials were provided.
  AuthRequired
  /// Any other unrecognized close reason byte preserved losslessly.
  Other(Byte)
}

///|
/// Convert a `CloseReason` to its wire byte representation.
pub fn CloseReason::to_byte(self : CloseReason) -> Byte {
  match self {
    Unknown => b'\x01'
    Voluntary => b'\x02'
    NetworkError => b'\x03'
    IncompatibleExtensions => b'\x04'
    InvalidInfo => b'\x41'
    UnreachableHost => b'\x42'
    ConnectionTimeout => b'\x43'
    ConnectionRefused => b'\x44'
    TcpTransferTimeout => b'\x47'
    BlockedAddress => b'\x48'
    Throttled => b'\x49'
    ClientError => b'\x81'
    AuthInvalidCredentials => b'\xc0'
    AuthInvalidSignature => b'\xc1'
    AuthRequired => b'\xc2'
    Other(b) => b
  }
}

///|
/// Parse a `CloseReason` from its wire byte representation.
pub fn CloseReason::from_byte(b : Byte) -> CloseReason {
  match b {
    b'\x01' => Unknown
    b'\x02' => Voluntary
    b'\x03' => NetworkError
    b'\x04' => IncompatibleExtensions
    b'\x41' => InvalidInfo
    b'\x42' => UnreachableHost
    b'\x43' => ConnectionTimeout
    b'\x44' => ConnectionRefused
    b'\x47' => TcpTransferTimeout
    b'\x48' => BlockedAddress
    b'\x49' => Throttled
    b'\x81' => ClientError
    b'\xc0' => AuthInvalidCredentials
    b'\xc1' => AuthInvalidSignature
    b'\xc2' => AuthRequired
    _ => Other(b)
  }
}

///|
/// Semantic version pair (major, minor) carried in Wisp v2 INFO packets.
#derive(Eq, Debug)
pub(all) struct WispVersion {
  major : Byte
  minor : Byte
}

///|
/// Default Wisp version supported by this library (2.1).
pub fn WispVersion::current() -> WispVersion {
  { major: WISP_VERSION_MAJOR, minor: WISP_VERSION_MINOR, }
}

///|
/// Protocol extensions carried in Wisp v2 INFO packets.
#derive(Eq, Debug)
pub(all) enum ProtocolExtension {
  /// 0x01 - UDP support (empty payload).
  Udp
  /// 0x02 - Password authentication (server announcement).
  PasswordAuthServer(required~ : Bool)
  /// 0x02 - Password authentication (client credentials).
  PasswordAuthClient(username~ : String, password~ : String)
  /// 0x03 - Public/private key authentication (server challenge).
  CertAuthServer(
    required~ : Bool,
    supported_algorithms~ : Byte,
    challenge~ : Bytes,
  )
  /// 0x03 - Public/private key authentication (client response).
  CertAuthClient(
    username~ : String,
    selected_algorithm~ : Byte,
    public_key_hash~ : Bytes,
    signature~ : Bytes,
  )
  /// 0x04 - Server Message of the Day (MOTD).
  Motd(String)
  /// 0x05 - Stream open confirmation (empty payload).
  StreamOpenConfirmation
  /// Any unrecognized extension ID preserved losslessly.
  Unknown(id~ : Byte, payload~ : Bytes)
}

///|
/// Return the wire extension ID byte for a `ProtocolExtension`.
pub fn ProtocolExtension::id(self : ProtocolExtension) -> Byte {
  match self {
    Udp => EXT_UDP
    PasswordAuthServer(..) | PasswordAuthClient(..) => EXT_PASSWORD_AUTH
    CertAuthServer(..) | CertAuthClient(..) => EXT_CERT_AUTH
    Motd(_) => EXT_MOTD
    StreamOpenConfirmation => EXT_STREAM_OPEN_CONFIRMATION
    Unknown(id~, ..) => id
  }
}

///|
/// Payload variants of a Wisp packet.
#derive(Eq, Debug)
pub(all) enum PacketPayload {
  /// 0x01 - Create a new TCP or UDP stream.
  Connect(stream_type~ : StreamType, port~ : UInt16, hostname~ : String)
  /// 0x02 - Raw stream data.
  Data(Bytes)
  /// 0x03 - Flow-control buffer update (or handshake completion on stream 0).
  Continue(buffer_remaining~ : UInt32)
  /// 0x04 - Close a stream (or reject handshake on stream 0).
  Close(reason~ : CloseReason)
  /// 0x05 - Wisp v2 handshake capability/extension advertisement.
  Info(version~ : WispVersion, extensions~ : Array[ProtocolExtension])
}

///|
/// A complete Wisp wire packet.
#derive(Eq, Debug)
pub(all) struct Packet {
  stream_id : UInt32
  payload : PacketPayload
}

///|
/// Convenience constructor for a CONNECT packet.
pub fn Packet::connect(
  stream_id : UInt32,
  stream_type : StreamType,
  hostname : String,
  port : UInt16,
) -> Packet {
  { stream_id, payload: Connect(stream_type~, port~, hostname~), }
}

///|
/// Convenience constructor for a DATA packet.
pub fn Packet::data(stream_id : UInt32, payload : Bytes) -> Packet {
  { stream_id, payload: Data(payload), }
}

///|
/// Convenience constructor for a CONTINUE packet.
pub fn Packet::continue_packet(
  stream_id : UInt32,
  buffer_remaining : UInt32,
) -> Packet {
  { stream_id, payload: Continue(buffer_remaining~), }
}

///|
/// Convenience constructor for a CLOSE packet.
pub fn Packet::close(stream_id : UInt32, reason : CloseReason) -> Packet {
  { stream_id, payload: Close(reason~), }
}

///|
/// Convenience constructor for an INFO packet (always uses stream ID 0).
pub fn Packet::info(
  version : WispVersion,
  extensions : Array[ProtocolExtension],
) -> Packet {
  { stream_id: HANDSHAKE_STREAM_ID, payload: Info(version~, extensions~), }
}
