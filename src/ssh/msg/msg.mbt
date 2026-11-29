///| ssh-agent protocol messages (draft-miller-ssh-agent).
///| Frames on the socket: `u32 length + body`, where body is
///| `byte type + type-specific payload`. The agent serves:
///|   SSH_AGENTC_REQUEST_IDENTITIES (11) -> SSH_AGENT_IDENTITIES_ANSWER (12)
///|   SSH_AGENTC_SIGN_REQUEST (13)       -> SSH_AGENT_SIGN_RESPONSE (14)
///| Anything else (or any error) -> SSH_AGENT_FAILURE (5).

///| Message type bytes.
pub const AGENT_FAILURE : Byte = 5
pub const REQUEST_IDENTITIES : Byte = 11
pub const IDENTITIES_ANSWER : Byte = 12
pub const SIGN_REQUEST : Byte = 13
pub const SIGN_RESPONSE : Byte = 14

pub suberror MsgError {
  ///| Frame too short, or length prefix runs past the buffer.
  Truncated
  ///| Unknown or unhandled message type.
  UnknownType(Byte)
  ///| Payload does not match the declared structure.
  Malformed
}

///| A parsed agent request.
pub enum AgentRequest {
  ///| SSH_AGENTC_REQUEST_IDENTITIES — no payload.
  RequestIdentities
  ///| SSH_AGENTC_SIGN_REQUEST: key blob, data to sign, flag bits.
  ///| (Flags: 2 = RSA_SHA2_256, 4 = RSA_SHA2_512 — see ssh/keys/sign.)
  SignRequest {
    key_blob : Bytes
    data : Bytes
    flags : UInt
  }
}

///| An agent response ready to encode.
pub enum AgentResponse {
  ///| SSH_AGENT_IDENTITIES_ANSWER: u32 n, then (string blob, string
  ///| comment) per key.
  IdentitiesAnswer {
    keys : Array[(Bytes, String)]
  }
  ///| SSH_AGENT_SIGN_RESPONSE: string signature (string algo + sig).
  SignResponse {
    signature : Bytes
  }
  ///| SSH_AGENT_FAILURE.
  Failure
}

///| Read one complete frame from `data` starting at `offset`.
///| Returns `(body, next_offset)` where body excludes the u32 length
///| prefix; `None` when the frame is incomplete (come back with more bytes).
pub fn read_frame(
  data : Bytes,
  offset : Int
) -> (Bytes, Int)? {
  if offset < 0 || offset + 4 > data.length() {
    return None
  }
  let len = ((data[offset].to_uint() << 24) |
    ((data[offset + 1].to_uint() << 16) & 0xFF0000U) |
    ((data[offset + 2].to_uint() << 8) & 0xFF00U) |
    (data[offset + 3].to_uint() & 0xFFU)).reinterpret_as_int()
  if len < 1 {
    return None // an empty body is never valid (type byte required)
  }
  let body_start = offset + 4
  if body_start + len > data.length() {
    return None
  }
  let body : Array[Byte] = []
  for i = 0; i < len; i = i + 1 {
    body.push(data[body_start + i])
  }
  Some((Bytes::from_array(body), body_start + len))
}

///| Parse a request body (type byte + payload).
pub fn parse_request(body : Bytes) -> AgentRequest raise MsgError {
  if body.length() < 1 {
    raise Truncated
  }
  let ty = body[0]
  let r = @wire.Reader::of(body, pos = 1)
  match ty {
    11 => RequestIdentities
    13 => {
      let key_blob = try r.read_string() catch { _ => raise Malformed }
      let data = try r.read_string() catch { _ => raise Malformed }
      let flags = try r.read_u32() catch { _ => raise Malformed }
      SignRequest({ key_blob, data, flags })
    }
    other => raise UnknownType(other)
  }
}

///| Encode a response into a full frame (u32 length + type + payload).
pub fn encode_response(resp : AgentResponse) -> Bytes {
  let w = @wire.WireBuf::new()
  match resp {
    Failure => w.write_byte(AGENT_FAILURE)
    IdentitiesAnswer({ keys }) => {
      w.write_byte(IDENTITIES_ANSWER)
      w.write_u32(keys.length().reinterpret_as_uint())
      for (blob, comment) in keys {
        w.write_string(blob)
        w.write_string(@utf8.encode(comment))
      }
    }
    SignResponse({ signature }) => {
      w.write_byte(SIGN_RESPONSE)
      w.write_string(signature)
    }
  }
  let body = w.bytes()
  let frame = @wire.WireBuf::new()
  frame.write_u32(body.length().reinterpret_as_uint())
  for i = 0; i < body.length(); i = i + 1 {
    frame.write_byte(body[i])
  }
  frame.bytes()
}

///| The whole message as bytes, for transcript tests.
pub fn AgentResponse::to_wire(self : AgentResponse) -> Bytes {
  encode_response(self)
}
