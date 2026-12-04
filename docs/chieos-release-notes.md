# chieOS Photo release notes

## Unreleased

- Keep settings, recovery files, and portable data separate from PhotoCraft so both applications can coexist.
- Use `CHIEOS_PHOTO_CONFIG_DIR` for managed or custom settings locations. Existing PhotoCraft settings remain untouched.

- Prepare macOS packages with the chieOS Photo bundle identity and an Applications shortcut, retaining original format associations and attribution.
- Require Developer ID signing, Apple notarization, an approved product icon, and nonempty release notes for macOS packaging.

- Show the chieOS Photo name throughout the app (menus, window title, About, dialogs and messages) and use the Chibitek logo as the app icon.
- Turn off checking for updates. chieOS Photo has no release feed yet, and the upstream PhotoCraft feed would offer another product's builds.
- Point the Help menu's website link to chieos.com and remove the upstream Discord, GitHub and issue-reporting links.
- Sign in with chieOS from Help > Chibi and Account (macOS). The window opens on first launch when this Mac has no valid offline access. Sign-in uses Google or Microsoft through Stiki in your browser, then returns to the app through the `chieos-photo://auth/callback` link. The app enrolls this installation with a key kept in the macOS Keychain and receives a lease that keeps editing available offline for up to 14 days.
- Editing needs verified access. Without it, new documents, edits, undo, redo and history steps are refused with "Sign in to verify editing access. Local save and export remain available." Opening, saving, exporting and recovering files always stay available, so unsaved work is never trapped. A selection move you made while access was verified, and have not placed yet, is placed and written to the file when you use Save, Save As, Save a Copy, Quick Export or File > Export, even if access has lapsed since, so the file holds what you see. No new move can be started without access. Crash-recovery autosaves do not include a move that has not been placed yet. The full access check is reused for up to 2 seconds so painting stays responsive, never past the lease's expiry. Signing out, a refusal, an account change or a clock set backward still takes effect on the very next edit. Editing stops as soon as you click Sign out, before the server has confirmed it. Access is rechecked at startup and about once a minute while the app is open. A clock set backward refuses editing until the clock passes the latest time the app has already seen. An installation that was revoked locks editing until you sign in again.
- Ask Chibi from the same window. Messages go to your own Chibi under your signed-in account. Recall searches your private memory, and "Save private note" writes a private note that is never promoted to shared memory. Document details are off by default. If you turn them on, Chibi receives only the document name, canvas size, color mode and up to 200 layer names, never image pixels. Signing in or out clears Chibi's answers, recalled memory, unsent drafts and the document-details choice, so nothing from one account shows for the next. This happens as soon as the change starts, and also when sign-in or sign-out fails partway. A message, memory search or note that was still waiting to go out when the change started is not sent, and a late answer for the previous account is dropped.
- Add the `chieos-photo` command-line name. `photocraft-cli` still works as an alias. The command line is not a signed-in client and has no Chibi access.
- Mochii tasks and direct Nexus connections are not part of this release. Chibi is the only connected service.

The macOS installer for this release is signed with Chibitek's Developer ID, notarized by Apple and stapled. A Windows build is not included because there is no Windows build and signing machine set up for chieOS Photo yet.

The chieOS Photo registration and its sign-in tables are in Stiki production (checked 2026-12-04); the registration is still listed as planned rather than live. Editing access follows your organization's roles. If sign-in reports that the application is unknown or not ready, contact Chibitek.

This release does not include an update feed. Updates are installed by downloading a new installer.
