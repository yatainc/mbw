///|
fn reset_request_counter() -> Unit {
  request_counter.val = 0
}

///|
test "policy: exact match auto-approves" {
  reset_request_counter()
  let p = Policy::new()
  p.allow("SHA256:abc123", "sign")
  match p.check("SHA256:abc123", Sign) {
    AutoApprove => assert_eq(true, true)
    _ => fail("expected AutoApprove")
  }
  // different key: requires approval
  match p.check("SHA256:xyz789", Sign) {
    RequireApproval(id) => assert_eq(id, "req-1")
    _ => fail("expected RequireApproval")
  }
}

///|
test "policy: wildcard rules" {
  reset_request_counter()
  let p = Policy::new()
  p.allow("*", "list") // any key can list
  p.allow("SHA256:specific", "*") // this key can do anything
  match p.check("SHA256:anything", ListIdentities) {
    AutoApprove => ()
    _ => fail("list should auto-approve for any key")
  }
  match p.check("SHA256:specific", Sign) {
    AutoApprove => ()
    _ => fail("specific key should auto-approve for any op")
  }
  // neither matches
  match p.check("SHA256:other", Sign) {
    RequireApproval(id) => assert_eq(id, "req-1")
    _ => fail("expected RequireApproval")
  }
}

///|
test "policy: no rules means everything requires approval" {
  reset_request_counter()
  let p = Policy::new()
  match p.check("SHA256:abc", ListIdentities) {
    RequireApproval(id) => assert_eq(id, "req-1")
    _ => fail("expected RequireApproval")
  }
  match p.check("SHA256:abc", Sign) {
    RequireApproval(id) => assert_eq(id, "req-2")
    _ => fail("expected RequireApproval")
  }
}

///|
test "audit: events are sequential and formatted" {
  let log = AuditLog::new()
  let e1 = log.record("SHA256:abc", "sign", "auto", "ok")
  let e2 = log.record("-", "list", "auto", "ok")
  let e3 = log.record("SHA256:abc", "sign", "approved", "ok")
  assert_eq(e1.seq, 1)
  assert_eq(e2.seq, 2)
  assert_eq(e3.seq, 3)
  assert_eq(log.events.length(), 3)
  // line format: seq\ttimestamp\tkey\taction\tapproval\tresult
  let line = e1.to_line()
  assert_eq(line.contains("1\t"), true)
  assert_eq(line.contains("SHA256:abc"), true)
  assert_eq(line.contains("sign"), true)
  assert_eq(line.contains("auto"), true)
  assert_eq(line.contains("ok"), true)
  assert_eq(line.contains("\t"), true)
}

///|
test "audit: unlock and lock events" {
  let log = AuditLog::new()
  let e = log.record("-", "unlock", "system", "ok")
  assert_eq(e.action, "unlock")
  assert_eq(e.approval, "system")
  let e2 = log.record("-", "lock", "system", "ok")
  assert_eq(e2.action, "lock")
  assert_eq(log.events.length(), 2)
}
