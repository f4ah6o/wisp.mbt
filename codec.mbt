///|
fn write_u16_le(buf : Buffer, v : UInt16) -> Unit {
  let n = v.to_int()
  buf.write_byte((n & 0xff).to_byte())
  buf.write_byte(((n >> 8) & 0xff).to_byte())
}

///|
fn write_u32_le(buf : Buffer, v : UInt32) -> Unit {
  buf.write_byte((v & 0xffU).to_byte())
  buf.write_byte(((v >> 8) & 0xffU).to_byte())
  buf.write_byte(((v >> 16) & 0xffU).to_byte())
  buf.write_byte(((v >> 24) & 0xffU).to_byte())
}

///|
fn read_u16_le(data : BytesView, offset : Int32) -> UInt16 {
  let b0 = data[offset].to_int()
  let b1 = data[offset + 1].to_int()
  (b0 | (b1 << 8)).to_uint16()
}

///|
fn read_u32_le(data : BytesView, offset : Int32) -> UInt32 {
  let b0 = data[offset].to_uint()
  let b1 = data[offset + 1].to_uint()
  let b2 = data[offset + 2].to_uint()
  let b3 = data[offset + 3].to_uint()
  b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
}

///|
fn decode_utf8(view : BytesView) -> String raise WispError {
  @utf8.decode(view) catch {
    _ => raise InvalidUtf8
  }
}

///|
fn encode_extension(
  buf : Buffer,
  ext : ProtocolExtension,
) -> Unit raise WispError {
  match ext {
    Udp => {
      buf.write_byte(EXT_UDP)
      write_u32_le(buf, 0U)
    }
    PasswordAuthServer(required~) => {
      buf.write_byte(EXT_PASSWORD_AUTH)
      write_u32_le(buf, 1U)
      buf.write_byte(if required { b'\x01' } else { b'\x00' })
    }
    PasswordAuthClient(username~, password~) => {
      let user_bytes = @utf8.encode(username)
      if user_bytes.length() > 255 {
        raise ExtensionError("PasswordAuth username exceeds 255 UTF-8 bytes")
      }
      let pass_bytes = @utf8.encode(password)
      let payload_len = (1 + user_bytes.length() + pass_bytes.length()).reinterpret_as_uint()
      buf.write_byte(EXT_PASSWORD_AUTH)
      write_u32_le(buf, payload_len)
      buf.write_byte(user_bytes.length().to_byte())
      buf.write_bytesview(user_bytes)
      buf.write_bytesview(pass_bytes)
    }
    CertAuthServer(required~, supported_algorithms~, challenge~) => {
      let payload_len = (2 + challenge.length()).reinterpret_as_uint()
      buf.write_byte(EXT_CERT_AUTH)
      write_u32_le(buf, payload_len)
      buf.write_byte(if required { b'\x01' } else { b'\x00' })
      buf.write_byte(supported_algorithms)
      buf.write_bytesview(challenge)
    }
    CertAuthClient(username~, selected_algorithm~, public_key_hash~, signature~) => {
      let user_bytes = @utf8.encode(username)
      if user_bytes.length() > 255 {
        raise ExtensionError("CertAuth username exceeds 255 UTF-8 bytes")
      }
      if public_key_hash.length() != 32 {
        raise ExtensionError(
          "CertAuth public_key_hash must be exactly 32 bytes (SHA-256)",
        )
      }
      let payload_len = (1 + user_bytes.length() + 1 + 32 + signature.length()).reinterpret_as_uint()
      buf.write_byte(EXT_CERT_AUTH)
      write_u32_le(buf, payload_len)
      buf.write_byte(user_bytes.length().to_byte())
      buf.write_bytesview(user_bytes)
      buf.write_byte(selected_algorithm)
      buf.write_bytesview(public_key_hash)
      buf.write_bytesview(signature)
    }
    Motd(message) => {
      let msg_bytes = @utf8.encode(message)
      buf.write_byte(EXT_MOTD)
      write_u32_le(buf, msg_bytes.length().reinterpret_as_uint())
      buf.write_bytesview(msg_bytes)
    }
    StreamOpenConfirmation => {
      buf.write_byte(EXT_STREAM_OPEN_CONFIRMATION)
      write_u32_le(buf, 0U)
    }
    Unknown(id~, payload~) => {
      buf.write_byte(id)
      write_u32_le(buf, payload.length().reinterpret_as_uint())
      buf.write_bytesview(payload)
    }
  }
}

///|
fn decode_extension(
  id : Byte,
  payload : BytesView,
  sender : Role,
) -> ProtocolExtension raise WispError {
  match id {
    b'\x01' => {
      if payload.length() != 0 {
        raise ExtensionError("UDP extension must have an empty payload")
      }
      Udp
    }
    b'\x02' =>
      match sender {
        Server => {
          if payload.length() != 1 {
            raise ExtensionError(
              "Server PasswordAuth extension payload must be 1 byte",
            )
          }
          PasswordAuthServer(required=payload[0] != b'\x00')
        }
        Client => {
          if payload.length() < 1 {
            raise ExtensionError(
              "Client PasswordAuth extension payload too short",
            )
          }
          let user_len = payload[0].to_int()
          if 1 + user_len > payload.length() {
            raise ExtensionError(
              "Client PasswordAuth username length exceeds payload",
            )
          }
          let username = decode_utf8(payload[1:1 + user_len])
          let password = decode_utf8(payload[1 + user_len:])
          PasswordAuthClient(username~, password~)
        }
      }
    b'\x03' =>
      match sender {
        Server => {
          if payload.length() < 2 {
            raise ExtensionError("Server CertAuth extension payload too short")
          }
          let required = payload[0] != b'\x00'
          let supported_algorithms = payload[1]
          let challenge = payload[2:].to_owned()
          CertAuthServer(required~, supported_algorithms~, challenge~)
        }
        Client => {
          if payload.length() < 1 {
            raise ExtensionError("Client CertAuth extension payload too short")
          }
          let user_len = payload[0].to_int()
          let min_len = 1 + user_len + 1 + 32
          if payload.length() < min_len {
            raise ExtensionError(
              "Client CertAuth extension payload shorter than header + SHA-256 key hash",
            )
          }
          let username = decode_utf8(payload[1:1 + user_len])
          let selected_algorithm = payload[1 + user_len]
          let hash_start = 1 + user_len + 1
          let public_key_hash = payload[hash_start:hash_start + 32].to_owned()
          let signature = payload[hash_start + 32:].to_owned()
          CertAuthClient(
            username~,
            selected_algorithm~,
            public_key_hash~,
            signature~,
          )
        }
      }
    b'\x04' => {
      let msg = decode_utf8(payload)
      Motd(msg)
    }
    b'\x05' => {
      if payload.length() != 0 {
        raise ExtensionError(
          "StreamOpenConfirmation extension must have an empty payload",
        )
      }
      StreamOpenConfirmation
    }
    _ => Unknown(id~, payload=payload.to_owned())
  }
}

///|
/// Encode a Wisp `Packet` into its little-endian binary wire representation.
pub fn Packet::encode(self : Packet) -> Bytes raise WispError {
  let buf = Buffer()
  match self.payload {
    Connect(stream_type~, port~, hostname~) => {
      buf.write_byte(PACKET_TYPE_CONNECT)
      write_u32_le(buf, self.stream_id)
      buf.write_byte(stream_type.to_byte())
      write_u16_le(buf, port)
      buf.write_bytesview(@utf8.encode(hostname))
    }
    Data(data) => {
      buf.write_byte(PACKET_TYPE_DATA)
      write_u32_le(buf, self.stream_id)
      buf.write_bytesview(data)
    }
    Continue(buffer_remaining~) => {
      buf.write_byte(PACKET_TYPE_CONTINUE)
      write_u32_le(buf, self.stream_id)
      write_u32_le(buf, buffer_remaining)
    }
    Close(reason~) => {
      buf.write_byte(PACKET_TYPE_CLOSE)
      write_u32_le(buf, self.stream_id)
      buf.write_byte(reason.to_byte())
    }
    Info(version~, extensions~) => {
      buf.write_byte(PACKET_TYPE_INFO)
      write_u32_le(buf, self.stream_id)
      buf.write_byte(version.major)
      buf.write_byte(version.minor)
      for ext in extensions {
        encode_extension(buf, ext)
      }
    }
  }
  buf.to_bytes()
}

///|
/// Decode a Wisp `Packet` from a `BytesView`.
/// `sender` indicates who sent the packet (`Server` or `Client`), which determines
/// how directional v2 INFO extension payloads (0x02, 0x03) are parsed.
pub fn Packet::decode_view(
  data : BytesView,
  sender~ : Role = Server,
) -> Packet raise WispError {
  if data.length() < HEADER_SIZE {
    raise PacketTooShort(data.length())
  }
  let packet_type = data[0]
  let stream_id = read_u32_le(data, 1)
  let body = data[HEADER_SIZE:]
  let payload : PacketPayload = match packet_type {
    b'\x01' => {
      if body.length() < 3 {
        raise InvalidPayload("CONNECT payload must be at least 3 bytes")
      }
      let stream_type = StreamType::from_byte(body[0])
      let port = read_u16_le(body, 1)
      let hostname = decode_utf8(body[3:])
      Connect(stream_type~, port~, hostname~)
    }
    b'\x02' => Data(body.to_owned())
    b'\x03' => {
      if body.length() != 4 {
        raise InvalidPayload("CONTINUE payload must be exactly 4 bytes")
      }
      let buffer_remaining = read_u32_le(body, 0)
      Continue(buffer_remaining~)
    }
    b'\x04' => {
      if body.length() != 1 {
        raise InvalidPayload("CLOSE payload must be exactly 1 byte")
      }
      let reason = CloseReason::from_byte(body[0])
      Close(reason~)
    }
    b'\x05' => {
      if body.length() < 2 {
        raise InvalidPayload("INFO payload must be at least 2 bytes")
      }
      let version : WispVersion = { major: body[0], minor: body[1], }
      let extensions : Array[ProtocolExtension] = []
      let mut offset = 2
      while offset < body.length() {
        if offset + 5 > body.length() {
          raise ExtensionError("Truncated extension header in INFO packet")
        }
        let ext_id = body[offset]
        let ext_len_u32 = read_u32_le(body, offset + 1)
        let ext_len = ext_len_u32.reinterpret_as_int()
        offset = offset + 5
        if ext_len < 0 || offset + ext_len > body.length() {
          raise ExtensionError("Truncated extension payload in INFO packet")
        }
        let ext = decode_extension(
          ext_id,
          body[offset:offset + ext_len],
          sender,
        )
        extensions.push(ext)
        offset = offset + ext_len
      }
      Info(version~, extensions~)
    }
    _ => raise UnknownPacketType(packet_type)
  }
  { stream_id, payload, }
}

///|
/// Decode a Wisp `Packet` from `Bytes`.
pub fn Packet::decode(
  data : Bytes,
  sender~ : Role = Server,
) -> Packet raise WispError {
  Packet::decode_view(data[:], sender~)
}
