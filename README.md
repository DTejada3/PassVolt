# PassVolt Secure System

A personal password vault that installs as an app on your phone or computer.

- **Front end:** GitHub Pages (`index.html`, `styles.css`, `app.js`, `manifest.webmanifest`, `sw.js`, `icons/`).
- **Back end:** Google Apps Script (`apps-script/`) saving to a private Google Sheet.

Live app: https://dtejada3.github.io/PassVolt/

## How your data is protected

1. Every login is encrypted on your device with a random **vault key** (AES-256-GCM). The sheet only holds `id`, `iv`, `ct` (ciphertext) and `updated`. Search runs on your device after unlocking.
2. The vault key is never stored in readable form. It's kept "wrapped" (encrypted) in up to three ways:
   - by your **master password**: PBKDF2-SHA256 with 600,000 rounds and a random salt, then HKDF;
   - by your **recovery key** (`PVRK-…`, 120 bits), shown once when you set up or upgrade;
   - by **fingerprint or face unlock** on each phone where you turn it on. This uses the WebAuthn PRF extension, so the phone's secure hardware produces the unwrapping secret. That copy stays on the phone.
3. Your master password also produces a separate **auth key**. Apps Script stores only a salted hash of it, and refuses requests without a valid key or session. After 5 wrong tries it locks for 15 minutes. Sessions last 30 minutes.
4. The app locks after 5 minutes idle. Copied passwords are cleared from the clipboard after 30 seconds where the browser allows it. The service worker caches only the app's own files, never vault data.

Because this repo is public, nothing secret is stored in the code. The Apps Script URL in `app.js` is safe to publish: every request still has to prove it knows your password, or comes from a phone you enrolled.

## Forgot your master password

1. On the lock screen, tap **Forgot master password?** A 6-digit code is emailed to the Google account that owns the script. The code is valid for 10 minutes and allows 5 tries. A new code can be sent once a minute, at most 5 an hour.
2. Enter the code, then unlock the vault key with your **recovery key** or **fingerprint** on an enrolled phone.
3. Choose a new master password. Only the password's wrapped copy of the vault key changes. Your logins aren't re-encrypted, and every other open session is signed out.

The email code alone can't open the vault. Without the recovery key or an enrolled phone, a forgotten password means the logins can't be decrypted.

## First-time setup

1. Push the back end and deploy it (see below).
2. In the [Apps Script editor](https://script.google.com/home/projects/1HFBCMwhkYlkNWEb6yCHboXRPgYUCvwWbOuZv-VB_-HB2FPOdq3WXj7tZ/edit), choose `createSetupCode` and click **Run**. Approve the permission prompt. The log shows a code like `ABCD-1234-EF56`, valid for 1 hour.
3. Open the app, enter the setup code, choose a master password of at least 12 characters, and save the recovery key it shows you.

A vault created with v1 upgrades itself on the first unlock. Its logins move to a new vault key in one all-or-nothing step, and you get a recovery key.

Other helpers you can run from the editor:

- `showStatus`: vault state, sheet link, enrolled phones, lockout state, and where reset codes go.
- `clearFailedAttemptLock`: lift the 15-minute lock after too many wrong tries.
- `removeAllBiometricDevices`: turn off fingerprint unlock on every phone.

## Deploying

The web app URL must never change, so always deploy a **new version of the existing deployment**:

```sh
clasp push
clasp deploy -i AKfycbzFG3LfGKax-aQ6PfOWEUB5TTMOS9L5eoP_Dw7CpuhnjJjJAQEyXbFS8oyNNREWZ9Uj -d "Describe the change"
```

If a change adds a permission to `appsscript.json`, run any function once in the editor to approve it. Until then, Google refuses calls to the web app.

The front end is served by GitHub Pages from the `main` branch, root folder. When you change front-end files, bump `CACHE` in `sw.js` so installed apps pick up the new files.

## Testing locally

```sh
node tools/dev-server.mjs
```

This serves the app at http://localhost:8787 and runs the real `apps-script/Code.js` against in-memory stand-ins for Google's services. Nothing is sent to Google.

- `GET /dev/setup-code` gives a setup code.
- `GET /dev/last-email` shows the last reset email.
- `GET /dev/seed-v1?pass=…` creates an old-format vault, for testing the upgrade.
- `GET /dev/clear-lock` lifts the lockout.
- `GET /dev/sheet` shows what the sheet would store.
