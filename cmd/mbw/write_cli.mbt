///|
#borrow(buffer, prompt)
extern "C" fn write_prompt(
  buffer : FixedArray[Byte],
  capacity : Int32,
  prompt : Bytes,
  prompt_len : Int32,
  multiline : Bool,
) -> Int32 = "mbw_write_prompt"

///|
suberror WriteInput {
  InvalidArgs
  Cancelled
}

///|
fn hidden(
  prompt : String,
  multiline~ : Bool = false,
) -> String raise WriteInput {
  let buffer = FixedArray::make(if multiline { 65536 } else { 4096 }, b'\x00')
  defer (for i in 0..<buffer.length() {
    buffer[i] = b'\x00'
  })
  let msg = @utf8.encode(prompt)
  let n = write_prompt(buffer, buffer.length(), msg, msg.length(), multiline)
  guard n >= 0 else { raise Cancelled }
  @utf8.decode(Bytes::from_array(buffer[:n])) catch {
    _ => raise Cancelled
  }
}

///|
fn write_args(
  args : Array[String],
) -> (Map[String, Json], Bool) raise WriteInput {
  let op = if args[0] == "rm" { "remove" } else { args[0] }
  let fields : Map[String, Json] = {
    "op": Json::string(op),
    "ignorecase": Json::boolean(false),
  }
  let uris : Array[String] = []
  let positional : Array[String] = []
  let mut note = false
  let mut yes = false
  let mut options = true
  let mut i = 1
  while i < args.length() {
    let arg = args[i]
    i += 1
    if !options || !arg.has_prefix("-") {
      positional.push(arg)
      continue
    }
    match arg {
      "--" => options = false
      "--folder" | "--uri" => {
        guard i < args.length() && !args[i].is_empty() else {
          raise InvalidArgs
        }
        if arg == "--folder" && !fields.contains("folder") {
          fields["folder"] = Json::string(args[i])
        } else if arg == "--uri" && op == "add" {
          uris.push(args[i])
        } else {
          raise InvalidArgs
        }
        i += 1
      }
      "--note" if op == "add" => note = true
      "--yes" if op == "remove" => yes = true
      "-i" | "--ignorecase" if op != "add" =>
        fields["ignorecase"] = Json::boolean(true)
      _ => raise InvalidArgs
    }
  }
  guard positional.length() >= 1 &&
    !positional[0].is_empty() &&
    positional.length() <= 2 else {
    raise InvalidArgs
  }
  fields["name"] = Json::string(positional[0])
  if positional.length() == 2 {
    fields["user"] = Json::string(positional[1])
  }
  if op == "add" {
    guard !note || (uris.is_empty() && positional.length() == 1) else {
      raise InvalidArgs
    }
    fields["type"] = Json::number(if note { 2 } else { 1 })
    fields["uris"] = ToJson::to_json(uris)
  }
  (fields, yes)
}

///|
fn enter_field(
  fields : Map[String, Json],
  key : String,
  edit : Bool,
) -> Unit raise WriteInput {
  if edit {
    match hidden("\{key}: [k]eep/[c]lear/[r]eplace (default keep): ") {
      "" | "k" => return
      "c" => {
        fields[key] = Json::string("")
        return
      }
      "r" => ()
      _ => raise Cancelled
    }
  }
  let text = if key == "notes" {
    hidden(
      "Notes (hidden; end with . on its own line; double a leading .):\n",
      multiline=true,
    )
  } else {
    hidden("Item password: ")
  }
  fields[key] = Json::string(text)
}

///|
async fn write_command(args : Array[String]) -> Int32 {
  let (fields, yes) = write_args(args) catch {
    _ => return fail_with("invalid vault write arguments; see mbw help")
  }
  let add = args[0] == "add"
  let edit = args[0] == "edit"
  if !add {
    guard send_control("WRITE_RESOLVE " + Json::object(fields).stringify())
      is Some(raw) else {
      return fail_with("agent unavailable")
    }
    if raw.has_prefix("ERROR write: ") {
      return fail_with(raw)
    }
    let resolved = @json.parse(raw, reject_duplicate_keys=true) catch {
      _ => return fail_with("could not resolve item")
    }
    guard resolved
      is {
        "id": String(id),
        "type": Number(kind, ..),
        "revisionDate": String(revision),
        ..
      } &&
      !revision.is_empty() &&
      !id.is_empty() else {
      return fail_with("invalid resolved item")
    }
    // Never put untrusted control characters in the confirmation prompt.
    for c in id {
      guard c is ('0'..<='9') ||
        c is ('A'..<='Z') ||
        c is ('a'..<='z') ||
        c == '-' else {
        return fail_with("invalid resolved ID")
      }
    }
    if edit && kind != 1 && kind != 2 {
      return fail_with("only logins and secure notes can be edited")
    }
    fields["id"] = Json::string(id)
    fields["revisionDate"] = Json::string(revision)
    fields["type"] = Json::number(kind)
    if !edit && !yes {
      let answer = hidden("Move \{id} to trash? Type yes: ") catch {
        _ => return fail_with("confirmation cancelled")
      }
      if answer != "yes" {
        return fail_with("not confirmed")
      }
    }
  }
  if add || edit {
    try {
      if fields["type"] is Number(1, ..) {
        enter_field(fields, "password", edit)
      }
      enter_field(fields, "notes", edit)
    } catch {
      _ => return fail_with("item input cancelled or unreadable")
    }
  }
  // Once submitted, a lost acknowledgement is not proof of failure. Never retry.
  match send_control("WRITE " + Json::object(fields).stringify()) {
    Some("ok") => {
      println(if add { "added" } else if edit { "edited" } else { "trashed" })
      0
    }
    Some(r) if r.has_prefix("ERROR write: ") => fail_with(r)
    _ => fail_with("write outcome unknown; sync and check before retrying")
  }
}
