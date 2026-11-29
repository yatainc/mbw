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

description = "Bitwarden headless SSH agent — read-only vault, ssh-agent socket, Touch ID unlock (macOS)"

import {
  "moonbitstack/mooncrypt@0.5.2",
  "moonbitstack/moonseed@0.2.1",
}
