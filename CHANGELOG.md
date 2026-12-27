# Changelog

All notable changes to kilotun are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and kilotun adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0](https://github.com/justin13888/kilotun/compare/v0.1.0...v0.2.0) - 2026-12-27

### Added

- *(nts)* Tell NTP replies that fail authentication from no response ([#26](https://github.com/justin13888/kilotun/pull/26))

### Fixed

- *(proto)* Try `unacked` again whenever an exchange is abandoned ([#45](https://github.com/justin13888/kilotun/pull/45))
- *(proto)* Never Ack an epoch the responder failed to install ([#39](https://github.com/justin13888/kilotun/pull/39))
- *(kilotun)* Wipe every WireGuard private key buffer ([#40](https://github.com/justin13888/kilotun/pull/40))
- *(config)* Refuse duplicate NTS hosts, and align the docs with the code ([#44](https://github.com/justin13888/kilotun/pull/44))
- *(kilotun)* End the WireGuard session when the daemon crashes ([#49](https://github.com/justin13888/kilotun/pull/49))
- *(kilotun)* Bind the in-tunnel socket to its device before its port ([#50](https://github.com/justin13888/kilotun/pull/50))
- *(kex)* Validate ML-KEM public keys before using them ([#53](https://github.com/justin13888/kilotun/pull/53))

### Changed

- *(nts)* Share one host:port split with the config check ([#52](https://github.com/justin13888/kilotun/pull/52))

## [0.1.0](https://github.com/justin13888/kilotun/releases/tag/v0.1.0) - 2026-12-14

The first version on crates.io, with the same code as 0.1.0-alpha.3. Still alpha quality and not independently reviewed, so not for production traffic.

### Documentation

- The maintainer's audit replaces the independent review, and 0.x releases stay alpha quality

## [0.1.0-alpha.3](https://github.com/justin13888/kilotun/releases/tag/v0.1.0-alpha.3) - 2026-12-14

### Added

- *(model)* Check the exchange in Tamarin, in every scenario ([#18](https://github.com/justin13888/kilotun/pull/18))

### Fixed

- *(wg)* Refuse to start on a WireGuard interface something else configured ([#21](https://github.com/justin13888/kilotun/pull/21))
- *(release)* Pin the toolchain before the first cargo call, so rustup downloads nothing ([#15](https://github.com/justin13888/kilotun/pull/15))
- *(release)* Mount the output directory, so release-build.sh can write anywhere ([#20](https://github.com/justin13888/kilotun/pull/20))

### Documentation

- The spec holds only the protocol, with each message in one place ([#13](https://github.com/justin13888/kilotun/pull/13))
- The 24-hour soak of v0.1.0-alpha.2 passed ([#19](https://github.com/justin13888/kilotun/pull/19))

## [0.1.0-alpha.2](https://github.com/justin13888/kilotun/releases/tag/v0.1.0-alpha.2) - 2026-12-12

### Fixed

- *(release)* Build in one pinned image, so anyone can reproduce a release ([#8](https://github.com/justin13888/kilotun/pull/8))
- *(release)* Collect the binaries in out/, not the checkout's dist/ ([#7](https://github.com/justin13888/kilotun/pull/7))
- *(release)* Build on the manual path, and approve CI on release PRs ([#6](https://github.com/justin13888/kilotun/pull/6))

## [0.1.0-alpha.1](https://github.com/justin13888/kilotun/releases/tag/v0.1.0-alpha.1) - 2026-12-12

### Added

- Spec, formal models, decisions, contracts and release pipeline ([#2](https://github.com/justin13888/kilotun/pull/2))
- The protocol, the daemon over kernel WireGuard, and end-to-end tests ([#4](https://github.com/justin13888/kilotun/pull/4))
- Alpha release readiness: the unit tested for real, deploy guide, 0.1.0-alpha.1 ([#5](https://github.com/justin13888/kilotun/pull/5))
