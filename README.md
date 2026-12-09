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

## Logins, accounts and notes

- A website can hold several accounts (Personal, Work, …).
- Each account is either a **password** login or **Sign in with…** (Google, Facebook, Apple, GitHub, or another provider you name). Sign-in accounts store no password, only the linked account, with an **Account** copy button.
- Every account can carry private **notes** (security questions, PIN hints, backup codes). Notes are hidden until you tap **Show notes**, and are encrypted like everything else.
- Password logins show **Password updated: [date]**. The date changes only when the password itself changes.

## Collapsible website cards

Each website starts collapsed: monogram, name, domain link, an "N accounts" badge when there's more than one, and a chevron. Tap the header to open its accounts, copy buttons, notes and dates; tap again to close it, which also hides any password you revealed. **Expand all / Collapse all** sits next to the search bar. Search results start collapsed; the cyan **×** in the search bar clears the search and brings back the full list, with the cards you had open. Which cards are open is kept in memory only and resets when the vault locks.

## Deleting

Each account in an expanded card has a red trash button beside the password's eye icon (at the end of the linked-account row for "Sign in with…" accounts). It always asks first: **Delete GitHub?** for a site with one account, or **Delete Work from GitHub?** when the site has several, in which case only that account is removed and the others stay. **Cancel**, Back, Escape or tapping outside the prompt changes nothing. **Delete** saves the change to your Google Sheet; if that fails, the prompt shows the error and nothing is removed. The editor's **Delete login** button uses the same prompt for the whole site.

## Hiding sites during a password rotation

Tap the eye-off button on a site to hide it once you've updated its password. Hidden sites leave the list (search still finds them, dimmed), and a **Show all (N hidden)** pill appears under the search bar: tap it to see them with a "Hidden · date" tag, unhide one with its eye button, or tap **Unhide all**. The hidden flag and date are saved inside the encrypted login in the background, so other devices see them too; this phone also remembers its unsaved hide/unhide changes (by random site ID only) and retries if a save fails. Quick access ignores hiding.

## Unsaved changes

Closing the add/edit screen (×, Escape or Back) with changes you haven't saved asks **Discard unsaved changes?** with **Keep editing** and **Discard**. The import screen asks the same after you've picked a file but before importing. The 5-minute idle lock never waits for this question, so unsaved edits are dropped when it locks.

Opening a login to edit (or Add login) doesn't put the cursor in a field, so a phone's keyboard stays closed until you tap the field you want. The same goes for Add account, the Other provider chip, the reusable-password menu, and the reusable-password form in Settings.

## Reusable passwords

**Settings → Reusable passwords** keeps labeled passwords you use on more than one site (for example *Personal* or *Work*). Add one with a label and a password (type it or tap the refresh icon to generate one), tap the pencil to change it, and tap the trash icon twice to delete it. Each one shows how many saved logins use that exact password.

All of them are stored together in one encrypted row of the sheet (id `pv-presets`), sealed with the vault key exactly like a login, so the sheet only holds ciphertext.

In the add/edit screen, Password accounts get a **Use reusable password** menu above the password field. Picking a label fills in that password; typing in the field switches back to a custom password. A login keeps its own copy, so editing or deleting a reusable password later doesn't change logins that already use it.

Leaving Settings with an unsaved reusable password asks the same **Discard unsaved changes?** question as the editor.

## Site links

Website links on the cards and the quick-access **Open site** button open in a new browser tab (`target="_blank"` with `rel="noopener noreferrer"`), so a site never loads inside PassVolt. When PassVolt is installed as an app on Android, they open in Chrome rather than in the app window. PassVolt has no native Android wrapper; if you ever put it inside a WebView app, that app must send `http`/`https` links to the browser with `Intent.ACTION_VIEW`.

## Site photo icons

In the editor, **Icon → Upload photo** lets you pick a photo (camera or gallery on a phone) to use as the site's icon instead of its first letter. The photo is center-cropped to a square and shrunk to 96 × 96 on your device (usually a few KB), then stored inside the login itself, so it's encrypted like everything else and the sheet never holds a readable image. JPG, PNG, WebP and GIF work (HEIC where the browser can open it); SVG files aren't accepted. **Remove** goes back to the letter.

## Import from Google Passwords

1. In Google Password Manager, open **Settings → Export passwords**. You get a `.csv` file with `name,url,username,password,note` columns.
2. In PassVolt, open the menu (☰) → **Import from Google Passwords** and choose that file.
3. Review the list. Logins are grouped by site, and ones already in your vault start unticked. Tap **Encrypt and import**.

The file is read and encrypted on your device, then saved in batches of up to 200 sites. Logins for a site you already have are added as extra accounts on that site. **Delete the `.csv` afterwards**: it holds your passwords as plain text.

## Quick access

Open PassVolt straight to the logins for a site:

- **Link:** `https://dtejada3.github.io/PassVolt/#site=github.com` (also `?site=`).
- **Bookmark button:** menu → **Quick access** → **Copy bookmark**. Save it as a bookmark called PassVolt and tap it on any site.
- **Share (Android):** install PassVolt from Chrome, then use **Share → PassVolt** on any page. This uses the manifest's `share_target`, which passes the page as `?url=…&text=…&title=…`.

If the vault is locked, PassVolt asks you to unlock first, then shows the matching logins. The site is removed from the address bar once it's read, and nothing about it is sent to the server.

Web apps can't watch which app or tab you open, so automatic detection would need a separate native Android app using the Autofill service. That isn't part of PassVolt.

## Loading, fingerprint prompt and Back button

- **Loading overlay:** while PassVolt talks to Apps Script or stretches your password into keys, the lock icon splits into four puzzle tiles that snap back together until it's done. Taps and keys are paused meanwhile. The overlay only appears for work taking longer than 250 ms, and stays at least 600 ms once shown. With "reduce motion" on, the tiles stay put and pulse.
- **Fingerprint prompt opens by itself** when the lock screen appears on a phone with fingerprint unlock turned on: on app start and after an idle lock, but not right after you tap the lock button. It opens once per lock screen; if you cancel it, use **Unlock with fingerprint or face**. Some browsers (Safari on iPhone) only allow the prompt after a tap, so there the button is the way in.
- **Back button:** closes the editor or quick-access popup, goes from Import or Quick access to Settings, from Settings to the vault, and from the reset steps to the lock screen. At the vault or lock screen it asks **Exit PassVolt?** Exit locks the vault and leaves. A page can't close an installed app by itself, so if nothing was open before PassVolt, it locks and the next Back closes it. The guard starts after your first tap, because Chrome ignores history entries a page adds before you interact with it.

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

The front end is served by GitHub Pages from the `main` branch, root folder. When you change front-end files, bump the build number in **three** places so installed apps pick up the new files together: `BUILD` in `app.js`, `BUILD` in `sw.js`, and `<meta name="pv-build">` plus the `?v=` on `app.js` and `styles.css` in `index.html`. If a phone ever ends up with a page and script from different builds, the app notices, clears its cached files and reloads once; if that doesn't help, it shows "PassVolt was updated. Reload to continue."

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
