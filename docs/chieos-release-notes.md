# chieOS Photo release notes

## Unreleased

- Keep settings, recovery files, and portable data separate from PhotoCraft so both applications can coexist.
- Use `CHIEOS_PHOTO_CONFIG_DIR` for managed or custom settings locations. Existing PhotoCraft settings remain untouched.

- Prepare macOS packages with the chieOS Photo bundle identity and an Applications shortcut, retaining original format associations and attribution.
- Require Developer ID signing, Apple notarization, an approved product icon, and nonempty release notes for macOS packaging.

Packaging scripts have been checked locally; no installer has been built or signed from this increment.

This source increment does not include Stiki sign-in, Chibi integration, a signed installer, or an update feed.
