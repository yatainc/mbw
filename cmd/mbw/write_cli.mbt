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
#borrow(buffer)
extern "C" fn read_note_stdin(
  buffer : FixedArray[Byte],
  capacity : Int32,
) -> Int32 = "mbw_read_note_stdin"

///|
fn stdin_note() -> String raise WriteInput {
  // One extra byte distinguishes an exactly full note from an oversized one.
  let buffer = FixedArray::make(65536 + 1, b'\x00')
  defer (for i in 0..<buffer.length() {
    buffer[i] = b'\x00'
  })
  let n = read_note_stdin(buffer, buffer.length())
  guard n >= 0 && n < buffer.length() else { raise Cancelled }
  @utf8.decode(Bytes::from_array(buffer[:n])) catch {
    _ => raise Cancelled
  }
}

///|
extern "C" fn stdin_is_tty() -> Bool = "mbw_stdin_is_tty"

///|
#derive(Eq, Debug)
enum NoteInput {
  Default
  Stdin
  Text(String)
}

///|
fn write_args(
  args : Array[String],
) -> (Map[String, Json], Bool, NoteInput) raise WriteInput {
  guard args.length() >= 2 && args[0] == "item" else { raise InvalidArgs }
  let op = match args[1] {
    "create" => "add"
    "edit" => "edit"
    "delete" => "remove"
    _ => raise InvalidArgs
  }
  let fields : Map[String, Json] = {
    "op": Json::string(op),
    "ignorecase": Json::boolean(false),
  }
  let uris : Array[String] = []
  let mut yes = false
  let mut note = Default
  let mut i = 2
  if op != "add" {
    guard i < args.length() && !args[i].is_empty() && !args[i].has_prefix("-") else {
      raise InvalidArgs
    }
    fields["name"] = Json::string(args[i])
    i += 1
  }
  while i < args.length() {
    let arg = args[i]
    i += 1
    match arg {
      "--yes" if op == "remove" && !yes => yes = true
      "--note" if op == "edit" && note is Default => {
        guard i < args.length() else { raise InvalidArgs }
        let value = args[i]
        i += 1
        note = if value == "-" {
          Stdin
        } else {
          guard !value.has_prefix("-") && @utf8.encode(value).length() <= 65536 else {
            raise InvalidArgs
          }
          Text(value)
        }
      }
      "-i" if op != "add" && fields["ignorecase"] is False =>
        fields["ignorecase"] = Json::boolean(true)
      _ => {
        guard i < args.length() && !args[i].is_empty() else {
          raise InvalidArgs
        }
        let value = args[i]
        i += 1
        match arg {
          "--folder" if !fields.contains("folder") =>
            fields["folder"] = Json::string(value)
          "--username" if !fields.contains("user") =>
            fields["user"] = Json::string(value)
          "--title" if op == "add" && !fields.contains("name") =>
            fields["name"] = Json::string(value)
          "--uri" if op == "add" => uris.push(value)
          "--category" if op == "add" && !fields.contains("type") =>
            fields["type"] = match value {
              "login" => Json::number(1)
              "note" => Json::number(2)
              "ssh-key" => Json::number(5)
              _ => raise InvalidArgs
            }
          _ => raise InvalidArgs
        }
      }
    }
  }
  if op == "add" {
    guard fields.contains("name") && fields.contains("type") else {
      raise InvalidArgs
    }
    if fields["type"] is Number(1, ..) {
      fields["uris"] = ToJson::to_json(uris)
    } else if !uris.is_empty() || fields.contains("user") {
      raise InvalidArgs
    }
  }
  (fields, yes, note)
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
fn create_receipt(receipt : String, ssh : Bool) -> Result[Json, String] {
  let json = @json.parse(receipt, reject_duplicate_keys=true) catch {
    _ => return Err("invalid creation receipt; sync before retrying")
  }
  guard json is { "id": String(id), .. } else {
    return Err("missing created item ID; sync before retrying")
  }
  let fields : Map[String, Json] = { "id": id }
  if ssh {
    guard json is { "publicKey": String(line), "fingerprint": String(fp), .. } else {
      return Err("missing public key; sync before retrying")
    }
    fields["publicKey"] = Json::string(line)
    fields["fingerprint"] = Json::string(fp)
  }
  if json is { "syncPending": True, .. } {
    fields["syncPending"] = Json::boolean(true)
  }
  Ok(Json::object(fields))
}

///|
async fn write_command(args : Array[String]) -> Int32 {
  let (fields, yes, note) = write_args(args) catch {
    _ => return fail_with("invalid vault write arguments; see mbw help")
  }
  let add = args[1] == "create"
  let edit = args[1] == "edit"
  let tty = stdin_is_tty()
  if edit && note is Default && !tty {
    return fail_with("redirected edit input requires --note -")
  }
  if note is Stdin && tty {
    return fail_with("--note - requires redirected stdin")
  }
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
  if note is Text(value) {
    fields["notes"] = Json::string(value)
  } else if note is Stdin || (add && fields["type"] is Number(2, ..) && !tty) {
    let note = stdin_note() catch {
      _ =>
        return fail_with("could not read a UTF-8 note of at most 65536 bytes")
    }
    fields["notes"] = Json::string(note)
  } else if (add || edit) && !(fields["type"] is Number(5, ..)) {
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
  let response = exchange_control("WRITE " + Json::object(fields).stringify()) catch {
    _ => return fail_with("agent not running")
  }
  match response {
    Some(receipt) if add && receipt.has_prefix("{") => {
      let output = match
        create_receipt(receipt, fields["type"] is Number(5, ..)) {
        Ok(output) => output
        Err(reason) => return fail_with(reason)
      }
      println(output.stringify())
      if output is { "syncPending": True, .. } {
        @stdio.stderr.text.write(
          "warning: item created; local sync pending. Run mbw sync; do not resend the create.\n",
        ) catch {
          _ => ()
        }
      }
      0
    }
    Some("ok") if !add => {
      println(if edit { "edited" } else { "trashed" })
      0
    }
    Some(r) if r.has_prefix("ERROR write: ") => fail_with(r)
    _ => fail_with("write outcome unknown; sync and check before retrying")
  }
}
