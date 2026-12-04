# chieOS Photo release notes

## Unreleased

- Keep settings, recovery files, and portable data separate from PhotoCraft so both applications can coexist.
- Use `CHIEOS_PHOTO_CONFIG_DIR` for managed or custom settings locations. Existing PhotoCraft settings remain untouched.

- Prepare macOS packages with the chieOS Photo bundle identity and an Applications shortcut, retaining original format associations and attribution.
- Require Developer ID signing, Apple notarization, an approved product icon, and nonempty release notes for macOS packaging.

- Show the chieOS Photo name throughout the app (menus, window title, About, dialogs and messages) and use the Chibitek logo as the app icon.
- Turn off checking for updates. chieOS Photo has no release feed yet, and the upstream PhotoCraft feed would offer another product's builds.
- Point the Help menu's website link to chieos.com and remove the upstream Discord, GitHub and issue-reporting links.
- Add the chieOS native sign-in client library (Stiki sign-in, installation enrollment, the 14-day offline lease, and the Chibi request binding), shared in design with chieOS PDF. It is built and unit tested but not yet connected to the app's screens, so sign-in is not yet available to users.

Packaging scripts have been checked locally; no installer has been notarized from this increment.

This source increment does not include a working Stiki sign-in screen, Chibi integration in the app, a notarized installer, or an update feed.
