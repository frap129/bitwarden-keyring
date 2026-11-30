## 0.8.0 (2026-11-30)

- Bumped the Noctalia plugin to 1.0.1; it now clears a submitted password from shared state when the panel closes or encoding fails.
- Security: `GetSecret`, `GetSecrets` and item updates check the vault lock state on every call and never serve secrets from cache; reprompt items ask for the master password on each access.
- Security: Secret Service sessions and prompts are bound to their D-Bus caller and cleaned up on disconnect; decrypt errors are generic and key material is cleared after use.
- Security: the SSH agent purges cached keys when the vault locks, rejects key constraints it cannot enforce, and only sends RSA signature flags for `ssh-rsa` keys.
- Hardened `bw serve` lifecycle (no orphaned process on startup failure or SIGTERM), password prompts (exact password, minimal environment) and the session file (atomic write, ownership and permission checks).
- Startup failures are logged and exit with status 1 under systemd instead of being masked by the SIGTERM sent when the D-Bus name is released.
- Hardened the systemd unit (`UMask=0077`, private runtime and config directories, extra sandboxing) and added D-Bus `SystemdService=` activation; the session file now persists under the unit.
- PKGBUILD: `bitwarden-cli` is a hard dependency, the version is injected correctly, a `check()` runs the test suite, and the MIT `LICENSE` is installed.
- D-Bus calls return standard error names; `CreateItem` keeps custom attributes and `xdg:schema`; collection properties emit `PropertiesChanged`.
- Updated godbus to v5.2.4, x/crypto to v0.59.0 and x/sys to v0.50.0; Go 1.26 is now required.
- Breaking: attribute matching is exact; `server=github.com` no longer matches `notgithub.com` or `www.github.com`, and only text custom fields are matched.
- Breaking: `ssh-add -d` hides a key until the next vault lock or re-add instead of deleting it from the vault.
- Breaking: `CreateCollection` with an empty alias returns `NotSupported`, and `SearchItems` returns nothing while the vault is locked and auto-unlock is off.
- Breaking: the SSH agent refuses an existing socket directory with group or world permissions instead of changing them.

## 0.7.0 (2026-07-31)

- Bumped the Noctalia plugin to 1.0.0.
- Migrated the Noctalia integration to the v5 plugin API 16 catalog, service, and panel model.
- Replaced plugin transport with short-lived authenticated loopback HTTP and request-ID-only CLI IPC.
- Fixed backend timeout handling while retaining `--noctalia-timeout`.
- Breaking: removed v4 metadata and installation support, the legacy socket flag, and the old plugin timeout, panel display, reveal, and animation settings.

## 0.6.0 (2026-02-07)

- chore: Bump package and plugin versions ([b655ee4](https://github.com/frap129/bitwarden-keyring/commit/b655ee4))
- refactor: switch internal packages to structured logging ([459b19e](https://github.com/frap129/bitwarden-keyring/commit/459b19e))
- refactor(cmd): make config parsing and entrypoint testable ([882f0f7](https://github.com/frap129/bitwarden-keyring/commit/882f0f7))
- refactor(cmd): use structured logging ([aab8615](https://github.com/frap129/bitwarden-keyring/commit/aab8615))
- feat(logging): add slog-based logger ([3e820f7](https://github.com/frap129/bitwarden-keyring/commit/3e820f7))
- fix(bitwarden): mark truncated HTTP error bodies in debug details ([2cd76ce](https://github.com/frap129/bitwarden-keyring/commit/2cd76ce))
- fix(bitwarden): prevent symlink writes for session file ([f89dd63](https://github.com/frap129/bitwarden-keyring/commit/f89dd63))
- fix(bitwarden): use getPromptOrder for password prompt cascade ([959eb23](https://github.com/frap129/bitwarden-keyring/commit/959eb23))
- fix(dbus): log SetAlias calls instead of silently ignoring ([7c1a529](https://github.com/frap129/bitwarden-keyring/commit/7c1a529))
- fix(dbus): populate collection timestamps from LastSync ([8da2a65](https://github.com/frap129/bitwarden-keyring/commit/8da2a65))
- fix(ssh): harden /tmp socket fallback path ([42de82d](https://github.com/frap129/bitwarden-keyring/commit/42de82d))
- test(bitwarden): use t.Setenv for BW_SESSION ([87db3cf](https://github.com/frap129/bitwarden-keyring/commit/87db3cf))
- test(cmd): cover config parsing and startup errors ([848431a](https://github.com/frap129/bitwarden-keyring/commit/848431a))
- test(dbus): add unit tests for sessions and helpers ([705b2a2](https://github.com/frap129/bitwarden-keyring/commit/705b2a2))
- test(noctalia): cover password retry protocol ([3cff267](https://github.com/frap129/bitwarden-keyring/commit/3cff267))
- docs(crypto): explain DH 1024-bit choice ([f9e8c29](https://github.com/frap129/bitwarden-keyring/commit/f9e8c29))
- docs(ssh): clarify RemoveAll safety rationale ([6397484](https://github.com/frap129/bitwarden-keyring/commit/6397484))
- perf(dbus): avoid full vault scan on replace ([4291c43](https://github.com/frap129/bitwarden-keyring/commit/4291c43))

## 0.5.1 (2026-02-06)

- feat(ssh): export SSH_AUTH_SOCK via dbus-update-activation-environment ([13bdf19](https://github.com/frap129/bitwarden-keyring/commit/13bdf19))
- docs: Update Changelog ([038e560](https://github.com/frap129/bitwarden-keyring/commit/038e560))

## 0.5.0 (2026-02-01)

- chore: Bump package and plugin versions ([027a562](https://github.com/frap129/bitwarden-keyring/commit/027a562))
- fix: cancel dismissed prompts and strengthen tests ([6a3f4d0](https://github.com/frap129/bitwarden-keyring/commit/6a3f4d0))
- fix(bitwarden): keep bw serve running after startup ([4f5c809](https://github.com/frap129/bitwarden-keyring/commit/4f5c809))
- fix(noctalia): enable password retry with two-phase protocol ([cfc76e3](https://github.com/frap129/bitwarden-keyring/commit/cfc76e3))
- fix(session): prioritize GUI dialogs over systemd-ask-password ([81c23ab](https://github.com/frap129/bitwarden-keyring/commit/81c23ab))
- feat: add password retry with configurable max attempts ([7939f61](https://github.com/frap129/bitwarden-keyring/commit/7939f61))
- feat: auto-unlock vault for SSH agent and D-Bus ([25ada8b](https://github.com/frap129/bitwarden-keyring/commit/25ada8b))
- feat(noctalia): add socket security validation ([125c836](https://github.com/frap129/bitwarden-keyring/commit/125c836))
- feat(process): implement fail-closed startup and graceful shutdown ([9c31ef2](https://github.com/frap129/bitwarden-keyring/commit/9c31ef2))
- feat(security): add error sanitization with debug logging ([e7c6966](https://github.com/frap129/bitwarden-keyring/commit/e7c6966))
- feat(security): implement prompt hardening with dmenu opt-in and secure prompt priority ([fde9b1b](https://github.com/frap129/bitwarden-keyring/commit/fde9b1b))
- feat(security): implement session persistence controls with memory-only default ([642b22e](https://github.com/frap129/bitwarden-keyring/commit/642b22e))
- feat(ssh): add SSH agent component using Bitwarden as backend ([fd8cbb3](https://github.com/frap129/bitwarden-keyring/commit/fd8cbb3))
- feat(ssh): add write support to SSH agent ([33a61e0](https://github.com/frap129/bitwarden-keyring/commit/33a61e0))
- refactor: break main.go into single-purpose functions ([c36eba1](https://github.com/frap129/bitwarden-keyring/commit/c36eba1))
- refactor(crypto): consolidate PKCS7 implementation and remove duplication ([e873537](https://github.com/frap129/bitwarden-keyring/commit/e873537))
- refactor(dbus): reduce ItemManager lock hold time during export ([86ec9ad](https://github.com/frap129/bitwarden-keyring/commit/86ec9ad))
- docs: Add CHANGELOG.md ([01b6ba6](https://github.com/frap129/bitwarden-keyring/commit/01b6ba6))
- docs: Cleanup readme ([6e430cf](https://github.com/frap129/bitwarden-keyring/commit/6e430cf))

## 0.4.0 (2026-01-31)

- chore: bump PKGBUILD ([2ed7bf2](https://github.com/frap129/bitwarden-keyring/commit/2ed7bf2))
- fix: improve auto-unlock thread-safety, testability, and consistency ([b2b30cf](https://github.com/frap129/bitwarden-keyring/commit/b2b30cf))
- fix(ssh): address code review issues for SSH agent ([470790f](https://github.com/frap129/bitwarden-keyring/commit/470790f))
- fix(systemd): Assume bin is in path, fix ssh socket creation ([e86a59a](https://github.com/frap129/bitwarden-keyring/commit/e86a59a))
- feat(cli)!: replace --ssh-agent with --component ([de8d603](https://github.com/frap129/bitwarden-keyring/commit/de8d603))
- fix(cli)!: rename --component to --components ([c6f1875](https://github.com/frap129/bitwarden-keyring/commit/c6f1875))

### BREAKING CHANGE

- --component has been renamed to --components.
- --ssh-agent removed; default enables secrets and ssh (use --component=secrets to disable ssh).

## 0.3.0 (2026-01-27)

- refactor: improve D-Bus Secret Service correctness and safety ([34505da](https://github.com/frap129/bitwarden-keyring/commit/34505da))
- refactor: rename noctalia-plugin to noctalia-bitwarden-keyring ([a720a4b](https://github.com/frap129/bitwarden-keyring/commit/a720a4b))
- refactor(noctalia): replace polling with SocketServer for push-based IPC ([5046539](https://github.com/frap129/bitwarden-keyring/commit/5046539))
- chore: bump version to 0.2.0 ([e2c4f94](https://github.com/frap129/bitwarden-keyring/commit/e2c4f94))
- chore: Remove plans ([c15a6f1](https://github.com/frap129/bitwarden-keyring/commit/c15a6f1))
- docs: add custom PATH workaround for systemd service ([04eb0aa](https://github.com/frap129/bitwarden-keyring/commit/04eb0aa))
- docs: add Noctalia plugin source configuration instructions ([ff4394e](https://github.com/frap129/bitwarden-keyring/commit/ff4394e))
- docs: add noctalia systemd service configuration guide ([0624b82](https://github.com/frap129/bitwarden-keyring/commit/0624b82))
- docs: remove incorrect optional requirement and add plugin registry ([e3d1402](https://github.com/frap129/bitwarden-keyring/commit/e3d1402))
- docs(README): Add plugin under requirements ([fa2326c](https://github.com/frap129/bitwarden-keyring/commit/fa2326c))
- fix: fail gracefully if bitwarden-cli is not installed ([8bf5bc6](https://github.com/frap129/bitwarden-keyring/commit/8bf5bc6))
- fix: registry.json ([af5e3fa](https://github.com/frap129/bitwarden-keyring/commit/af5e3fa))
- fix(noctalia): manifest.json ([cfc5799](https://github.com/frap129/bitwarden-keyring/commit/cfc5799))
- fix(prompt): handle user cancellation correctly across all prompt types ([1d3eb12](https://github.com/frap129/bitwarden-keyring/commit/1d3eb12))
- fix(systemd): allow Bitwarden CLI write access to config directory ([f9e2df6](https://github.com/frap129/bitwarden-keyring/commit/f9e2df6))
- build(PKGBUILD): Don't require bw be installed through pacman ([1140798](https://github.com/frap129/bitwarden-keyring/commit/1140798))
- feat: add Noctalia UI integration for password prompts ([9604508](https://github.com/frap129/bitwarden-keyring/commit/9604508))
- feat: initial implementation of bitwarden-keyring ([9d80f4d](https://github.com/frap129/bitwarden-keyring/commit/9d80f4d))
