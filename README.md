# SentinelQA: three tools against account-takeover scams

I built this after a colleague's chat account was hijacked and used to send scam links to everyone they knew. It's three small tools, each aimed at a different part of that attack:

- **SentinelQA** is a Chrome extension. Click its icon on any page and it grades the site A to F, with a plain-English reason for every point it takes off.
- **NetGuard** is a Wi-Fi checker you can double-click. It looks for signs that the network you're on is intercepting your traffic.
- **TrustGuard** is a chat bot. It spots scam messages, even when they come from a real colleague's account, and stops a removed attacker from quietly coming back.

![SentinelQA grading the real Steam store A, the incident's fake Steam gift-card login page F, and a rejected certificate F](docs/demo.gif)

The idea goes back to a question I kept asking as a QA engineer: *"We test functionality all day. Who tests security?"* The incident later showed me that checking links on their own isn't enough.

## What happened

My colleague's logins were most likely stolen on public Wi-Fi, and a few days later both his email and chat accounts were taken over. The attacker then messaged everyone on their friend list with a short "$50 Steam gift" link to a fake Steam site. No greeting, just the link. Because it came from someone they knew, several people clicked it and opened the fake site. One person even asked "what is this?", and trust still won.

My colleague then closed the hacked account and created a new one, and our manager added him back to the Discord server. An attacker could try the same thing with a look-alike account, so new accounts need checking too.

Spam filters miss this kind of thing because the sender is real. So I split the attack into the moments where something could have caught it:

1. **On the network.** The login was most likely stolen on open Wi-Fi. SentinelQA and NetGuard look for certificate errors, website addresses that don't match what a trusted lookup service says, and a swapped router.
2. **The scam spreads.** The hijacked account mass-messages a lure. TrustGuard scores each message (money words, external link, no greeting, look-alike brand, disguised link) and also watches for the same message sent to many people and for reports from several recipients.
3. **The link.** In our case the text showed `steamcommunity.com/gift-card/pay/50`, but a hidden short link led to a look-alike site. SentinelQA and TrustGuard both detect look-alike domains and brand names inside domains, flag very new domains, and can optionally ask Google Safe Browsing.
4. **The fake login page.** A Steam-looking sign-in form. SentinelQA flags a password form that claims to be a brand the site doesn't belong to.
5. **An attacker tries to come back.** They could join with a new, look-alike account. TrustGuard holds joins for removed accounts, look-alike names, brand-new accounts, and anyone joining during a lockdown.

## Where it stands

This is release **1.1.0** of the whole project, which contains extension 0.5.0, bot 1.1.0 and NetGuard 0.1.0 (see [CHANGELOG.md](CHANGELOG.md)). On top of the 83 automated tests, I tested everything below by hand on Windows in November 2026.

In Chrome, the extension:

- grades pages A–F and lists the reason for every point
- caught the fake Steam login page (F) and a site with a bad certificate (F), and graded a normal site fairly (C, only for missing security headers)
- shows a grey **?** instead of a grade on browser pages like the new tab
- keeps the grade pinned at the top while you scroll a long list of findings
- has an **Online checks** line that tells you whether the online lookups ran and what they found, or that they're switched off
- lets you re-scan three times per page load, then offers a page refresh

I ran NetGuard on a home network. It runs from a terminal, prints JSON with `--json`, or runs on a double-click with no setup. It remembers your router per network and warns if it changes. A DNS difference on its own now shows up as a note, because big services like Slack send different people to different servers, and that gave me a false WARNING while testing.

I ran the bot live on a Discord test server:

- normal messages are left alone
- scam links get deleted, the channel gets a warning, and moderators get an alert with every link made unclickable (`steamcommunnity[.]com`)
- disguised links, where the text says one site and the link opens another, are caught
- editing an innocent message into a scam gets caught too
- DMing a suspicious message to the bot gets a verdict back with the reasons

`python -m trustguard.demo incident` replays the whole incident offline if you don't want to set up a chat app.

## How the grade works

Every site starts at 0 points. Each problem the extension finds adds points, and the total decides the grade:

| Points | Grade | Meaning |
|---|---|---|
| 0–9 | A | Looks secure |
| 10–29 | B | Minor concerns |
| 30–49 | C | Be careful |
| 50–69 | D | Suspicious |
| 70 or more | F | High risk |

A few examples of what adds points: no HTTPS (25), a domain that copies a real brand like `steamcommunnity.com` (55), a password form on a page pretending to be a brand (35), and each missing security header (8). A certificate error adds 70 by itself, so it's always an F, and a Google Safe Browsing match adds 100. The popup lists every item that added points, so you can always see why a site got its grade. The full list is in [docs/case-study.md](docs/case-study.md).

## Running it

You'll need Chrome, Node 18+ and Python 3.10+. Run everything from this folder.

Tests first:
```bash
npm test
```
```bash
cd trustguard; python -m unittest discover -s tests; cd ..
```
```bash
cd netguard; python -m unittest discover -s tests; cd ..
```

If Windows PowerShell tells you "running scripts is disabled" when you run `npm`, type `npm.cmd test` instead. You don't need to change any Windows security settings. The bot's Discord and Slack tests are skipped unless you install it with `pip install -e "trustguard[slack,discord]"`.

To load the extension:

1. On the GitHub page, click **Code → Download ZIP** and extract it. The folder will be called `SentinelQA-main`.
2. Open `chrome://extensions` and switch on **Developer mode** (top right).
3. Click **Load unpacked** and choose the `SentinelQA-main` folder (the one with `manifest.json` inside).
4. Pin the icon, open any website and click it.

If you want to watch it catch the fake login page, serve this folder with `python -m http.server 8000 --bind 127.0.0.1` and open `http://steam-gift-card.127.0.0.1.nip.io:8000/test-fake-login.html`. That address resolves to your own machine, so nothing leaves your computer. For the certificate check, try `https://self-signed.badssl.com`.

To check your Wi-Fi, double-click `netguard.cmd`, or run `.\netguard.cmd` in a terminal.

To play with the bot without any chat app, go to the `trustguard` folder and run:
```bash
python -m trustguard.demo
```
Type a message and press Enter to see its verdict. An empty line quits.

For the live Discord bot, follow [docs/pilot-guide.md](docs/pilot-guide.md) and use a test server. Keep the bot token in `trustguard/.env` (git ignores it) and don't paste it into chats or screenshots. If it ever leaks, click **Reset Token** in the Discord developer portal.

## Privacy

The extension asks to see every website (`host_permissions` and `webRequest`) because it has to read whatever page you want graded. It only uses that inside your browser. It never collects your browsing history, passwords or what you type into forms, and the only thing that can leave your browser is the online check below, for the one site you're grading.

The extension keeps its results in your browser and clears them when the tab closes. **Online checks** is on by default. When it's on, the popup sends the scanned site's host name to rdap.org for domain age and to Cloudflare DNS for an address check. If you add your own Google Safe Browsing key, it also sends the full URL there. None of this happens while you browse normally, only when you open the popup, and you can turn it off in the extension's Settings.

NetGuard stores a hashed network name and your router's hardware address. It doesn't scan your network or record traffic.

The bot never stores message text. If you set `TRUSTGUARD_STATE_PATH`, it keeps removed-account IDs, names and approvals in a small local database.

There's more detail for an office rollout in [docs/rollout-guide.md](docs/rollout-guide.md).

## Next up

Slack is the big one. The office runs on Slack, and I've already built the Slack version of the bot: moderator commands, re-scoring of edited messages, reporting with *Share message*, and re-verification when someone joins a channel. Its automated tests use a fake Slack client, but I haven't tried it in a real workspace yet. My plan:

1. Run the 11-step Slack test in [docs/pilot-guide.md](docs/pilot-guide.md) in a separate test workspace.
2. Fix whatever that turns up.
3. Pilot in warn-only mode (raise `TRUSTGUARD_QUARANTINE_AT`) before turning on quarantine.

One thing to know: a Slack bot can't delete other people's messages. So on Slack, "quarantine" means a threaded warning plus an alert for an admin to act on.

Before the office rollout, someone has to decide whether **Online checks** should start switched off, or whether rdap.org and Cloudflare get approved as services that receive scanned host names. Whoever owns privacy should make that call.

Later on I'd like to add a Microsoft Teams adapter, language checks for scam messages that aren't in English, and smarter scoring that's harder to write around. I kept the current rules simple on purpose so every result can be explained.

## What it can't do yet

Every check is a simple rule, and every grade or verdict shows exactly which signals added points. That makes the tools easy to audit and tune, but it has a cost.

- The rules can be dodged. Someone who knows them can add a greeting or avoid money words. I tuned the scores on a small set of made-up examples, and nobody has measured accuracy on real traffic yet.
- Bots can't read private DMs between two people, on Discord or on Slack. A DM scam only gets caught if someone forwards it to the bot.
- Network attacks are spotted by their symptoms, like certificate errors, redirected DNS or a changed router. The tools don't see the attack itself.
- People still click. In the incident someone doubted the message and the scam spread anyway, so good warnings matter as much as good detection.
- Some test addresses look odd. The nip.io test page also gets a "digits in the domain" finding because its name contains `127.0.0.1`.

## Folder layout

```
manifest.json, background.js, content.js,
popup.*, options.*        the Chrome extension
lib/core.js               detection and scoring (shared by popup, content script and tests)
lib/netchecks.js          online lookups (domain age, DNS check, Safe Browsing), popup only
lib/rules.js              generated from shared/rules.json, don't edit by hand
shared/rules.json         the one rule set used by the extension and the bot
tests/                    extension tests (npm test)
netguard/, netguard.cmd   the Wi-Fi checker and its tests
trustguard/               the bot: shared engine, Discord and Slack adapters, tests, offline demo
docs/                     pilot guide, rollout guide, case study (Markdown and PDF), demo GIF
CHANGELOG.md              what changed in each release, and why
```

If you edit brands or look-alike domains in `shared/rules.json`, run `npm run build:rules` to regenerate the copies. A test fails if they drift apart.

More reading: [trustguard/README.md](trustguard/README.md), [netguard/README.md](netguard/README.md), and the full write-up in [docs/case-study.md](docs/case-study.md).
