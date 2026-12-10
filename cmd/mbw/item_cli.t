Public CLI contract (moon cram test -- cmd/mbw/item_cli.t).
Never contact a user's running agent.

  $ export HOME="$PWD"
  $ mbw.exe help | awk '/^  item / { print $2 }'
  list
  get
  create
  edit
  delete
  $ (for cmd in keys list get password username note totp create edit delete; do out=$(mbw.exe "$cmd" item); test "$?" = 1 && test "${out%%$'\n'*}" = "unknown command: $cmd" || exit 1; done)
  $ mbw.exe item get fixture --fields password
  error: invalid item read arguments; password/note require --reveal; see mbw help
  [1]
  $ printf 'fixture' | mbw.exe item edit fixture
  error: redirected edit input requires --note -
  [1]
  $ mbw.exe item list --title fixture
  error: agent not running
  [1]
