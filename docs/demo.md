# Recording the demo

I made `docs/demo.gif` by running the shot list below in a headless browser (one with no window). It uses the real extension and popup, the local test page and the public badssl.com test site. The Steam store artwork is blurred. If the interface changes, you'll need to re-record it by hand.

What you're after is a 20–30 second GIF that shows the incident's lure getting caught: a fake Steam sign-in page graded F, with the brand-impersonation and fake-login findings on screen. Save it as `docs/demo.gif`. The README already shows it.

## Setup

1. Serve the repository folder:

   ```bash
   python -m http.server 8000 --bind 127.0.0.1
   ```

2. Give your own machine a name other than localhost. The page checks skip localhost, so the demo won't work there. `steam-gift-card.127.0.0.1.nip.io` works without admin rights. The public nip.io DNS service points it at `127.0.0.1`, so the page never leaves your machine. If you'd rather not use nip.io, add `127.0.0.1  steam-gift-card.test` to your hosts file as administrator.

3. Load the extension: `chrome://extensions` → Developer mode → Load unpacked → this folder. Then pin the SentinelQA icon to the toolbar.

## Shot list

1. Open `https://store.steampowered.com` and click the icon. You should get a good grade, A or B depending on the headers Steam sends that day. This shot is there to show it isn't a blanket alarm.
2. Open `http://steam-gift-card.127.0.0.1.nip.io:8000/test-fake-login.html` and click the icon. It gets an F. Hold on the findings for a few seconds: no HTTPS, brand name in an unrelated domain, brand + reward lure, password over HTTP, and "presenting itself as Steam … likely a fake login page".
3. This one's optional. Open `https://self-signed.badssl.com`, click through the warning, and show the certificate error finding. That's the symptom you'd see on an "evil twin" fake Wi-Fi hotspot.

## Recording

On Windows, use ScreenToGif: record a region, trim it, and export as GIF at 10–15 fps, about 800 px wide. On macOS use Kap, and on Linux use Peek. Keep the file under about 5 MB so GitHub shows it inline.

Only use the bundled test page. Don't record real phishing sites or real accounts.
