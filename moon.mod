// Learn more about moon.mod configuration:
// https://docs.moonbitlang.com/en/latest/toolchain/moon/module.html
//
// Deps will be added with M0 (moonbitstack/mooncrypt, moonbitstack/moonseed).

name = "mbw/mbw"

version = "0.1.0"

readme = "README.md"

repository = ""

license = "Apache-2.0"

keywords = [ ]

description = "Bitwarden headless SSH agent — vault access, ssh-agent socket, Touch ID unlock (macOS)"

import {
  "moonbitstack/mooncrypt@0.5.2",
  "moonbitstack/moonurl@0.3.1",
  "moonbitstack/moonucd@0.2.1",
  "moonbitstack/moondate@0.2.1",
  "moonbitstack/moonseed@0.2.1",
}
