# PassVolt Secure System

A personal password vault that installs as an app on your phone or computer.

- **Front end:** GitHub Pages (`index.html`, `styles.css`, `app.js`, `manifest.webmanifest`, `sw.js`, `icons/`).
- **Back end:** Google Apps Script (`apps-script/`) saving to a private Google Sheet.

## How your data is protected

1. Your master passphrase never leaves your device. It goes through PBKDF2-SHA256 with 600,000 rounds and a random salt, then HKDF splits it into two keys:
   - a **vault key** (AES-256-GCM) that encrypts each login on your device, and is never sent anywhere;
   - an **auth key** that is sent to Apps Script to prove you're the owner.
2. Apps Script stores only a salted hash of the auth key, in Script Properties. Requests without a valid key or session are refused. After 5 wrong passphrases it locks for 15 minutes. Sessions last 30 minutes.
3. Each login (name, URL, username, password) is encrypted as one blob. The sheet only holds `id`, `iv`, `ct` (ciphertext) and `updated`. Search runs on your device after unlocking.
4. The app locks after 5 minutes idle. Copied passwords are cleared from the clipboard after 30 seconds where the browser allows it. The service worker caches only the app's own files, never vault data.

**There is no recovery.** If you forget your master passphrase, nobody can decrypt your logins, including you. Use **Export** in the app to keep an encrypted backup.

Because this repo is public, nothing secret is stored in the code. The Apps Script URL in `app.js` is safe to publish: every request still has to prove it knows your passphrase.

## First-time setup

1. Push the back end and deploy it (see below).
2. In the [Apps Script editor](https://script.google.com/home/projects/1HFBCMwhkYlkNWEb6yCHboXRPgYUCvwWbOuZv-VB_-HB2FPOdq3WXj7tZ/edit), choose `createSetupCode` and click **Run**. Approve the permission prompt the first time. The log shows a code like `ABCD-1234-EF56`, valid for 1 hour. This also creates the **PassVolt Vault (encrypted)** sheet in your Drive.
3. Open the app, enter the setup code, and choose a master passphrase of at least 12 characters.

Other helpers you can run from the editor:

- `showStatus`: whether the vault is set up, the sheet link, and the lockout state.
- `clearFailedAttemptLock`: lift the 15-minute lock after too many wrong passphrases.

## Deploying

The web app URL must never change, so always deploy a **new version of the existing deployment**:

```sh
clasp push
clasp deploy -i AKfycbzFG3LfGKax-aQ6PfOWEUB5TTMOS9L5eoP_Dw7CpuhnjJjJAQEyXbFS8oyNNREWZ9Uj -d "Describe the change"
```

The front end is served by GitHub Pages from the `main` branch, root folder. When you change front-end files, bump `CACHE` in `sw.js` so installed apps pick up the new files.

## Testing locally

```sh
node tools/dev-server.mjs
```

This serves the app at http://localhost:8787 and runs the real `apps-script/Code.js` against in-memory stand-ins for Google's services. Nothing is sent to Google.

- `GET /dev/setup-code` gives a setup code.
- `GET /dev/clear-lock` lifts the lockout.
- `GET /dev/sheet` shows what the sheet would store.
