# Changelog

All notable changes to this project will be documented in this file.

## [0.2.1] - 2026-12-21

### 🐛 Bug Fixes

- Lints
- *(deps)* Update rust crate openssl to 0.10.78 [security] ([#60](https://github.com/Profiidev/tauri-plugin-webauthn/pull/60))
- *(deps)* Update rust crate tauri to 2.11.1 [security] ([#63](https://github.com/Profiidev/tauri-plugin-webauthn/pull/63))
- *(deps)* Update rust crate webauthn-authenticator-rs to 0.5.5 [security] ([#65](https://github.com/Profiidev/tauri-plugin-webauthn/pull/65))
- *(deps)* Update rust crate openssl to 0.10.79 [security] ([#64](https://github.com/Profiidev/tauri-plugin-webauthn/pull/64))
- *(deps)* Update rust crate openssl to 0.10.80 [security] ([#69](https://github.com/Profiidev/tauri-plugin-webauthn/pull/69))
- *(deps)* Update all non-major dependencies
- *(deps)* Update rust crate tokio to 1.54.1 [security] ([#91](https://github.com/Profiidev/tauri-plugin-webauthn/pull/91))
- *(deps)* Update all non-major dependencies ([#95](https://github.com/Profiidev/tauri-plugin-webauthn/pull/95))
- *(deps)* Update rust crate serde_json to 1.0.157 [security] ([#101](https://github.com/Profiidev/tauri-plugin-webauthn/pull/101))
- *(deps)* Update rust crate webauthn-authenticator-rs to 0.6.3 [security] ([#102](https://github.com/Profiidev/tauri-plugin-webauthn/pull/102))

### ⚙️ Miscellaneous Tasks

- Fix pipeline for fork prs
- Use pull_request_target instead of pull_request event
- Npm trusted publish
- Added devenv
- Fix fork prs
- Fix permissions
- Fix gh token
- Added oxlint
- Use github app
- Ignore deps
- Shared renovate config
- Fix code style issues with prettier
- Updated oxlint tsgo
- Fix lints
- Fix apt install
- Fix checks apt install
- Fix apt update
- Use normal pr event
- Use pr target event
- Renovate
- Fix renovate env
- Fix renovate env
- No more pr target trigger
- Remove envs
- *(ci)* Mint commit-bot tokens via gluon ([#99](https://github.com/Profiidev/tauri-plugin-webauthn/pull/99))
- Pin install-action and rust-toolchain to commit SHAs
- Remove schedule trigger from renovate workflow ([#103](https://github.com/Profiidev/tauri-plugin-webauthn/pull/103))
- Run one renovate at a time ([#105](https://github.com/Profiidev/tauri-plugin-webauthn/pull/105))



## [0.2.0] - 2025-05-16

### 🚀 Features

- Added cancelPin
- Added windows native webauthn
- Added option to set timeout

### 🐛 Bug Fixes

- Main thread blocking
- Added cmd permissions
- Cfg attributes incorrect

### 🚜 Refactor

- Switched to new authenticator lib for desktop
- Updated ts with new events
- Added back loggign
- Converted ctap to trait
- Removed feature and only depend on target
- Added back android

### 📚 Documentation

- Made example working again
- Add logging of expect message to example
- Fixed example on windows
- Added comments
- Updated readme

## [0.1.1] - 2025-05-13

### 🚀 Features

- Added android credential manager

### 🐛 Bug Fixes

- Rust mobile code errors
- Android compile
- Mobile cmd data transfer not working
- Made android passkey saving work

### 📚 Documentation

- Added assetslink in example
- Made android register working

### ⚙️ Miscellaneous Tasks

- Test npm publish
- Fixed scrripts
- Added node
- Removed test
- Init android in example

## [0.1.0] - 2025-05-12

### 🚀 Features

- Initial commit
- Added rust code for desktop fido2 auth
- Added js code for webauthn
- Added support for pin handling
- Added support for windows keys

### 🐛 Bug Fixes

- Removed workspace
- Wrong prettier config
- Disable release of example

### 🚜 Refactor

- Renamed from passkey to webauthn

### 📚 Documentation

- Fixed config files and added license
- Added example project
- Added registration to example
- Added authentication to example
- Made example working
- Made example work on windows

### 🎨 Styling

- Added prettier

### ⚙️ Miscellaneous Tasks

- Updated cmd permissions
- Added pipelines
- Updated cmd permissions
- Removed unused steps
- Added npm install
- Added missing apt dependencies
- Added release workflow
- Added missing tailwind prettier plugin
- Fix npm publish
- Test build
- Removed test
- _(tauri-plugin-webauthn)_ Release v0.1.0
- Added deps for release plz
- Removed changelog
