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
  $ for cmd in login unlock lock status sync stop-agent preflight; do mbw.exe "$cmd" --unexpected; done
  error: usage: mbw login
  error: usage: mbw unlock
  error: usage: mbw lock
  error: usage: mbw status
  error: usage: mbw sync
  error: usage: mbw stop-agent
  error: usage: mbw preflight
  [1]
  $ mbw.exe unlock --passwordfile /dev/null
  error: usage: mbw unlock
  [1]
  $ mbw.exe config set password not-a-setting
  error: could not update or read settings (check the value, config file, and stop-agent)
  [1]
  $ mbw.exe item get fixture --fields password
  error: invalid item read arguments; password/note require --reveal; see mbw help
  [1]
  $ printf 'fixture' | mbw.exe item edit fixture
  error: redirected edit input requires --note -
  [1]
  $ mbw.exe item list --title fixture
  error: agent not running
  [1]

No command was sent if the CLI could not connect to an agent.

  $ printf 'fixture' | mbw.exe item create --category note --title example
  error: agent not running
  [1]
  $ mbw.exe item create --category ssh-key --title example
  error: agent not running
  [1]

Redirected notes are limited by UTF-8 bytes, not characters. Only the first reaches the agent connection.

  $ printf '%*s文' 65533 '' | mbw.exe item create --category note --title example
  error: agent not running
  [1]
  $ printf '%*s文' 65534 '' | mbw.exe item create --category note --title example
  error: could not read a UTF-8 note of at most 65536 bytes
  [1]

Account settings from copy/paste or a manually edited JSON file.

  $ mbw.exe config set base_url https://vault.example.com
  $ mbw.exe config set email '  fixture@example.com  '
  $ mbw.exe config show | grep '^email:'
  email: fixture@example.com
  $ mbw.exe config set email '   '
  error: could not update or read settings (check the value, config file, and stop-agent)
  [1]
  $ printf '%s' '{"base_url":"https://vault.example.com","email":"  fixture@example.com  "}' > .config/mbw/config.json
  $ mbw.exe config show | grep '^email:'
  email: fixture@example.com
  $ printf '%s' '{"base_url":"https://vault.example.com","email":""}' > .config/mbw/config.json
  $ mbw.exe preflight
  error: missing field: email
  agent: not running
  config: error
  [1]
  $ printf '%s' '{"base_url":"https://vault.example.com","email":"first@example.com","email":"second@example.com"}' > .config/mbw/config.json
  $ mbw.exe preflight | grep '^config:'
  config: error
