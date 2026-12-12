///| ssh-agent protocol messages (draft-miller-ssh-agent).

///| Frames on the socket: `u32 length + body`, where body is

///| `byte type + type-specific payload`. The agent serves:

///|   SSH_AGENTC_REQUEST_IDENTITIES (11) -> SSH_AGENT_IDENTITIES_ANSWER (12)

///|   SSH_AGENTC_SIGN_REQUEST (13)       -> SSH_AGENT_SIGN_RESPONSE (14)

///| Anything else (or any error) -> SSH_AGENT_FAILURE (5).

///|
/// Message type bytes.
pub const AGENT_FAILURE : Byte = 5

///|
pub const REQUEST_IDENTITIES : Byte = 11

///|
pub const IDENTITIES_ANSWER : Byte = 12

///|
pub const SIGN_REQUEST : Byte = 13

///|
pub const SIGN_RESPONSE : Byte = 14

///|
pub suberror MsgError {
  /// Frame too short, or length prefix runs past the buffer.
  Truncated
  /// Unknown or unhandled message type.
  UnknownType(Byte)
  /// Payload does not match the declared structure.
  Malformed
}

///|
/// A parsed agent request.
pub(all) enum AgentRequest {
  /// SSH_AGENTC_REQUEST_IDENTITIES — no payload.
  RequestIdentities
  /// SSH_AGENTC_SIGN_REQUEST: (key blob, data to sign, flag bits).
  ///| (Flags: 2 = RSA_SHA2_256, 4 = RSA_SHA2_512 — see ssh/keys/sign.)
  SignRequest(Bytes, Bytes, UInt32)
}

///|
/// An agent response ready to encode.
pub(all) enum AgentResponse {
  /// SSH_AGENT_IDENTITIES_ANSWER: (blob, comment) per key.
  IdentitiesAnswer(Array[(Bytes, String)])
  /// SSH_AGENT_SIGN_RESPONSE: signature blob (string algo + sig).
  SignResponse(Bytes)
  /// SSH_AGENT_FAILURE.
  Failure
}

///|
/// An agent frame is an SSH string with a mandatory message type byte.
pub fn read_frame(data : Bytes, offset : Int32) -> (Bytes, Int32)? {
  guard offset >= 0 && offset < data.length() else { return None }
  let reader = @wire.Reader::of(data, pos=offset)
  let body = reader.read_string() catch { _ => return None }
  guard !body.is_empty() else { return None }
  Some((body, reader.pos))
}

///|
/// Parse a request body (type byte + payload).
pub fn parse_request(body : Bytes) -> AgentRequest raise MsgError {
  if body.length() < 1 {
    raise Truncated
  }
  let ty = body[0]
  let r = @wire.Reader::of(body, pos=1)
  match ty {
    REQUEST_IDENTITIES => RequestIdentities
    SIGN_REQUEST => {
      let key_blob = r.read_string() catch { _ => raise Malformed }
      let data = r.read_string() catch { _ => raise Malformed }
      let flags = r.read_u32() catch { _ => raise Malformed }
      SignRequest(key_blob, data, flags)
    }
    other => raise UnknownType(other)
  }
}

///|
/// Encode a response into a full frame (u32 length + type + payload).
pub fn encode_response(resp : AgentResponse) -> Bytes {
  let w = @wire.WireBuf::new()
  match resp {
    Failure => w.write_byte(AGENT_FAILURE)
    IdentitiesAnswer(keys) => {
      w.write_byte(IDENTITIES_ANSWER)
      w.write_u32(keys.length().reinterpret_as_uint())
      for (blob, comment) in keys {
        w.write_string(blob)
        w.write_string(@utf8.encode(comment))
      }
    }
    SignResponse(signature) => {
      w.write_byte(SIGN_RESPONSE)
      w.write_string(signature)
    }
  }
  let frame = @wire.WireBuf::new()
  frame.write_string(w.bytes())
  frame.bytes()
}
