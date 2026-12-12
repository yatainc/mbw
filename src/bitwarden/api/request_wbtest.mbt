///|
async test "a stalled response releases the request without replaying the write" {
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let mut posts = 0
  @async.with_timeout(3000) <| () => {
    @async.with_task_group() <| group => {
      group.spawn_bg(no_wait=true) <| () => {
        server.run_forever() <| ((req, conn) => {
          assert_true(req.meth == Post)
          ignore(conn.read_all())
          posts += 1
          if req.path == "/body" {
            conn.send_response(200, "Fixture")
            conn.write(b"{")
            conn.flush_partial_data()
          }
          @async.sleep(1500)
        })
      }
      for path in ["/headers", "/body"] {
        let before = posts
        let timed_out = try {
          ignore(
            request(
              Post,
              "http://127.0.0.1:\{server.addr.port}\{path}",
              {},
              body="{}",
              timeout_ms=250,
            ),
          )
          false
        } catch {
          RequestFailed("request timed out") => true
          _ => false
        }
        assert_eq(posts, before + 1)
        assert_true(timed_out)
      }
    }
  }
}
