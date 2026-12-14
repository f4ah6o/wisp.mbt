///|
/// Normalize a Wisp WebSocket URL so it always ends with a trailing forward slash (`/`),
/// as required by the Wisp specification to distinguish Wisp from wsproxy endpoints.
pub fn normalize_wisp_url(url : String) -> String {
  if url.has_suffix("/") {
    url
  } else {
    url + "/"
  }
}

///|
/// Validate that a URL is a well-formed Wisp WebSocket URL (`ws://` or `wss://`)
/// ending with a trailing forward slash (`/`).
pub fn is_valid_wisp_url(url : String) -> Bool {
  (url.has_prefix("ws://") || url.has_prefix("wss://")) && url.has_suffix("/")
}

///|
/// Determine whether an incoming WebSocket HTTP upgrade request should use Wisp v2
/// based on the presence of the `Sec-WebSocket-Protocol` request header.
/// Per the Wisp v2 spec, the server must only use Wisp v2 if `Sec-WebSocket-Protocol`
/// is present; otherwise it must fall back to Wisp v1.
pub fn is_wisp_v2_upgrade(sec_websocket_protocol : String?) -> Bool {
  match sec_websocket_protocol {
    Some(value) => value.length() > 0
    None => false
  }
}
