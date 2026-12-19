# Vendored crates

## fmv-macos-events

MIT/Apache-2.0 version 0.1.0 from crates.io, preserving both upstream licenses.
Adds a bounded GURL (`kAEGetURL`) callback queue and matching registration and
unregistration to the existing main-thread Apple-event adapter, so the
`chieos-photo://auth/callback` sign-in redirect reaches the app. The separate
`drain_callbacks` API keeps the existing Open/Quit matches unchanged. Product code
remains safe Rust; callback destination and PKCE validation live in `crates/chieos-client`.
Same patch as chieOS PDF's vendored copy.
