# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-09

The first release. The crate is `agent-tripwire`; the binary is `tripwire`.

### Added

- `tripwire plant` and `tripwire sandbox` write honeytoken `.env`, AWS, npm
  and SSH credential files into a directory you name or a new sandbox home.
  Every value carries a unique, checksummed id. Files are created
  exclusively, without following symlinks, and planting into the real home
  directory or its credential directories is refused.
- `tripwire remove` deletes only planted files that are unchanged, and the
  directories tripwire created once they are empty.
- `tripwire hook` handles Claude Code, Codex and Axio `PreToolUse` and
  `PostToolUse` events, reports reads, leaks and read attempts, and with
  `--block` denies tool calls that would send a token out.
  `tripwire hook config claude|codex` prints the settings snippet.
- `tripwire watch` reports planted files being read, changed or deleted
  (inotify on Linux, access-time arming on macOS) and tails live
  transcripts.
- `tripwire scan` classifies tokens found in session transcripts by where
  they appear.
- `tripwire listen` runs a local HTTP listener that planted AWS and npm
  configs point at, so a tool that uses a credential raises an alert.
- Token matching in raw text, JSON strings, percent-encoding, base64, hex,
  gzip inside base64 or hex, and leaks of a value's tail without its marker.
- `--notify` desktop notifications for `hook` and `watch`, and
  `tripwire alerts` to read the alert log. Alert details are redacted, so
  tripwire's own output never contains a token.
- Prebuilt binaries for macOS (arm64, x86_64) and Linux (x86_64, aarch64).

[0.1.0]: https://github.com/notzenco/agent-tripwire/releases/tag/v0.1.0
