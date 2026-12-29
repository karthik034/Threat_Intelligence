# Threat Check browser extension

When someone types or searches for a web address, domain, IP address or file hash, or clicks a link to another site, a small popup at the bottom right shows the platform's risk score. It works in Chrome, Edge, Brave and Opera, and in Firefox 140 or newer. It uses the platform's existing API, so the platform needs no change.

It also adds "Check this link", "Check selected text" and "Check this site" to the right-click menu, and a toolbar button for checking by hand.

## Try it

Run `python build.py`. The result is in `dist`.

- Chrome, Edge, Brave: open `chrome://extensions`, `edge://extensions` or `brave://extensions`, switch on Developer mode, choose Load unpacked and select `dist/threat-check-chromium`. Keep that folder: the browser runs the extension from it.
- Firefox: open `about:debugging#/runtime/this-firefox`, choose Load Temporary Add-on and select `dist/threat-check-firefox.zip`. Firefox removes it when it closes, until Mozilla has signed the extension.

A page then opens. Press Connect, sign in to the platform if it asks, and press Create key. The extension reads the new key from that page, so nobody has to copy it. Each person has their own key and can revoke it under API access.

To use a copy of the platform on this computer, build with `python build.py --server http://127.0.0.1:8000`.

## What is sent to the platform

- Addresses typed in the address bar, and addresses that fail to open. Chrome doesn't say whether a failed address was typed or clicked.
- Searches on Google, Bing, DuckDuckGo, Brave, Yahoo, Ecosia, Startpage and Yandex, but only the address, domain, IP address or file hash in them. The other words are not sent.
- Clicked links that lead to another site, also from search results, a new tab or another program such as mail. This can be switched off separately in the toolbar popup.
- What someone checks by hand.

Links inside the same site, links that start a download, internal addresses and page contents are not sent. Automatic checks leave out the part of an address after "?", and cut the path before anything that looks like a key, such as in a password reset link. The same item is asked for again after an hour at the earliest, and a clicked link after 12 hours.

Every check is recorded in the activity log, which all users of the platform can see. Tell employees before they install it. They can switch automatic checks off in the toolbar popup.

The popup informs. It does not stop a page from opening.

## Files

| File | Purpose |
|---|---|
| `src/watch.js` | Notices what is typed or searched, and shows the popup |
| `src/card.*` | The popup at the bottom right |
| `src/popup.*` | The toolbar button and the window for manual checks |
| `src/connect.*` | The page where people add their API key |
| `src/pair.js` | Reads the new key from the platform when someone connects |
| `src/core.js` | Finds what to check in a text, and talks to the platform |
| `build.py` | Makes the versions for Chromium browsers and Firefox |

Pages that can't show the popup, such as error and warning pages in Chrome, get a small window at the same place instead.

Run the tests with `python build.py` and then `node --test core.test.mjs`.
