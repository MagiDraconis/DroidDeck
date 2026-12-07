# Drop in DroidDeck

DroidDeck talks to a Drop server directly. Drop Desktop does not need to be installed, and no Drop
process or extra client app runs on the handheld. The integration implements the publicly
described Drop client and depot protocols independently; see
[development/drop-cleanroom.md](development/drop-cleanroom.md).

## Connect an account

1. Open **Stores > Drop > Sign in**.
2. Enter the server URL, for example `https://drop.example.com`. A reverse-proxy prefix such as
   `https://example.com/drop` is kept as part of the URL. HTTPS is required; user names, passwords,
   query strings and fragments in the URL are refused.
3. DroidDeck requests a device code and opens the server's authorization page in the browser. Sign
   in there, including MFA/SSO if the server asks for it, and approve the device.
4. Return to DroidDeck. The library syncs automatically.

The browser flow is the only extra Drop screen. The store selector, library, game page, install
dialog, download queue and uninstall flow are DroidDeck's ordinary store UI.

## Install and play

Owned Windows games appear in the Store page and in the Library filter. Install from the game page
like any other store game; the normal storage picker decides the target volume. Games are installed
under `Games/Drop/<title>` with the usual sidecar and launcher files.

Downloads appear in the normal Downloads UI and can be paused, resumed and cancelled. After a real
process restart, unfinished Drop jobs come back paused; resume them explicitly. Completed chunks
that still verify are not downloaded again. A failed or cancelled job can be retried; an installed
game is never updated in place in this MVP.

Cancel with delete removes the partial install and its scratch data. Uninstalling an installed game
removes the install record, sidecar and launch shortcut; the server account is not changed.

## Limitations

- Windows versions only. Linux, emulator and setup-based versions are rejected with a message.
- No game updates, purchases, cloud saves or achievements.
- A launch must be one relative `.exe` with literal arguments. Shell syntax, absolute paths and
  unrelated setup executables are refused.
- The account is bound to the server URL and user id. Installing under a different account or
  server does not reuse the old job.
- Credentials are sealed with Android Keystore. If the keystore is unavailable, sign-in fails
  instead of writing plaintext credentials.
- Revoke the device on the Drop server's web interface; DroidDeck has no separate revoke API.

## Troubleshooting

- **Session expired**: sign in again. Drop issues short-lived per-request tokens; if the device
  clock is wrong, requests can be refused even with the stored key, so correct the clock and sign
  in again.
- **No playable Windows version**: the game offers only unsupported platforms, emulator versions or
  launches that need a setup step.
- **Not enough space / missing storage**: free space or reconnect the volume and retry. A failed
  job keeps its verified chunks.
- **Store engine is not available**: this build has no native store library; install a normal
  DroidDeck build.
