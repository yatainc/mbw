///|
fn read_args(args : Array[String]) -> Map[String, Json] raise WriteInput {
  guard args.length() >= 2 && args[0] == "item" && args[1] is ("list" | "get") else {
    raise InvalidArgs
  }
  let get = args[1] == "get"
  let req : Map[String, Json] = Map([])
  let mut i = 2
  if get {
    guard i < args.length() && !args[i].is_empty() && !args[i].has_prefix("-") else {
      raise InvalidArgs
    }
    req["name"] = Json::string(args[i])
    i += 1
  }
  while i < args.length() {
    let arg = args[i]
    i += 1
    let key = match arg {
      "--username" => "user"
      "--folder" => "folder"
      "--category" => "category"
      "--title" if !get => "name"
      "--fields" | "--otp" if get => "field"
      "--reveal" if get => "reveal"
      "-i" => "ignorecase"
      _ => raise InvalidArgs
    }
    guard !req.contains(key) else { raise InvalidArgs }
    req[key] = match arg {
      "--reveal" | "-i" => Json::boolean(true)
      "--otp" => Json::string("otp")
      _ => {
        guard i < args.length() && !args[i].is_empty() else {
          raise InvalidArgs
        }
        let value = args[i]
        i += 1
        if key == "field" &&
          !(value is ("username" | "public-key" | "password" | "note")) {
          raise InvalidArgs
        }
        Json::string(value)
      }
    }
  }
  if req.get("field") is Some(String("password" | "note")) &&
    !req.contains("reveal") {
    raise InvalidArgs
  }
  req
}

///|
/// Only the envelope determines success; field contents are opaque.
fn read_payload(response : String) -> Result[StringView, String] {
  match response.split_once("\n") {
    Some(("ok", value)) => Ok(value)
    _ if response.has_prefix("ERROR") => Err(response)
    _ => Err("unexpected agent response")
  }
}

///|
async fn read_command(args : Array[String]) -> Int32 {
  let req = read_args(args) catch {
    _ =>
      return fail_with(
        "invalid item read arguments; password/note require --reveal; see mbw help",
      )
  }
  let op = if args[1] == "list" { "ITEM_LIST" } else { "ITEM_GET" }
  match send_control(op + " " + Json::object(req).stringify()) {
    Some(response) =>
      match read_payload(response) {
        Ok(value) => {
          if req.contains("field") {
            @stdio.stdout.write(@utf8.encode(value)) catch {
              _ => return 1
            }
          } else {
            println(value)
          }
          0
        }
        Err(message) => fail_with(message)
      }
    None => fail_with("agent not running")
  }
}
