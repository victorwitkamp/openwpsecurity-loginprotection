# OpenWPSecurity Login Protection 0.5.0

## Highlights

- Updated for `openwpsecurity/core` 0.6.0.
- Reorganized admin-facing classes under `View` namespaces.
- Removed the login event logger and login activity lookup layers.
- Login attempts, lockouts, and permanent bans now follow direct entity-to-repository persistence.
- The combined activity report now owns its cross-entity projection query.

## Breaking Changes

- Removed `LoginEventLogger`.
- Removed `LoginActivityLookup`.
- Core UI imports must use `Core\View\*` namespaces.

## Release Requirement

Do not publish this plugin until `openwpsecurity/core` 0.6.0 is released and this
plugin's lock file has been regenerated against that version.
