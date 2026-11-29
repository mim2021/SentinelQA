# Detecting phishing from trusted accounts

**A layered, incident-driven anti-phishing toolkit: SentinelQA, TrustGuard and netguard**

Technical write-up, release 1.1.0 (November 2026). The incident is anonymised, and all the test messages, names and ids are fictional. Every number here comes from the code and tests in this repository.

---

## 1. Summary

Most anti-phishing tools ask *is this link bad?* The incident behind this project needed a different question: *is this sender still who they seem to be?*

An attacker took over a colleague's chat account and sent a short gift-card lure to all its contacts. The sender was familiar, so several people typed their credentials into a fake Steam page. Anyone who reused that password lost other accounts too. When the hijacked account was removed, the attacker came back with a new one, and nothing asked who they were.

The project answers each step of that chain with its own control, and every control explains its verdict:

- SentinelQA is a Chrome extension. It grades the page in front of the user from A to F, and catches look-alike brand domains, fake sign-in pages, rejected certificates and suspicious address lookups.
- TrustGuard is a chat bot with one platform-neutral engine and thin Discord and Slack adapters. It scores messages from accounts that are *trusted but compromised*. It spots one sender pushing the same lure to many people, turns user reports of private DMs into moderator alerts, and holds returning or look-alike accounts for re-verification.
- netguard is a small command-line check for signs of Wi-Fi interception: a swapped router, redirected DNS, rejected certificates.
- A shared rule set keeps the extension and the bot in step. It's one file of brand domains, abused domain endings and look-alike character pairs.

Given the incident's lure, the extension grades `steamcommunnity.com/gift-card/pay/50` F (70/100). The bot scores the same text 95/100 and quarantines it. Ordinary colleague messages score 0, even one that mentions Steam. Everything except the Slack bot has been tested by hand, on top of 83 automated tests. The scoring uses simple rules of thumb, though, and its accuracy on real traffic hasn't been measured (§11–12).

## 2. The incident

I've reconstructed this from my own observation and anonymised it.

1. Network. A colleague used public Wi-Fi while travelling. Days later his Discord account was hijacked, most likely with a session token or password stolen on the open network and used later.
2. Spread. The attacker sent everyone on his friend list a "Steam gift $50" link styled like `steamcommunity.com/gift-card/pay/50`. No greeting, nothing personal.
3. Lure and harvest. They trusted the name and were tempted by the money, so several recipients entered their Steam credentials on a look-alike page.
4. Cascade. Victims who reused the same email and password lost other accounts too.
5. Re-infiltration. The company removed the hijacked account from the work server. The attacker rejoined with a *new* account and, since there was no re-verification step, got in.
6. Human factor. At least one recipient was suspicious and replied, in effect, "what is this?". Trust in the sender still won.

That's the key point. Spam filters and link-reputation services mostly judge the *content* or the *link*, but here the sender was a real, long-standing account. So detection has to look at behaviour, like this account suddenly sending the same money lure to many people. It also has to look at context: the link imitates a brand, and the page asks for a password while claiming to be that brand. And it has to do this both before and after the click.

## 3. Threat model

I assumed an attacker who can do the things below. Each defence relies on one assumption about what that attacker can't hide.

- Network. They operate or observe an open Wi-Fi network. They can't get a valid certificate for the victim's sites, though, so interception shows up as certificate errors, DNS anomalies or a changed router.
- Takeover. They hold a valid session or credentials for a real member, which means they can send messages that look identical, at the protocol level, to the real user's.
- Lure. They register cheap or look-alike domains. These imitate brand names, and many are young.
- Harvest. They clone a brand's sign-in page. The page title or heading claims the brand, but the domain doesn't belong to it.
- Persistence. They can create new accounts at will. New accounts are young, and their names often imitate the removed one.

Out of scope: malware on the user's computer, a compromised chat platform, and reading private DMs. Platform APIs don't allow that last one (§8.5), and the project doesn't try to work around it.

## 4. Architecture

Each component answers one or more stages of the attack:

| Attack stage | What happened | Control | Component |
|---|---|---|---|
| Network | Session or credentials stolen on open Wi-Fi | Certificate errors; a second address lookup through a trusted service; the router changing; a public site pointed to a private address | Extension, netguard |
| Spread | Hijacked account mass-messages a lure | Message scoring; same-message burst detection; multi-reporter escalation; edit re-scoring | TrustGuard |
| Lure link | Look-alike Steam gift-card URL | Brand look-alike and brand-in-domain detection; masked-link detection; domain age; optional Safe Browsing | Extension, TrustGuard |
| Credential harvest | Fake Steam sign-in page | Password form whose title or heading claims a brand the domain does not own | Extension |
| Re-infiltration | Attacker rejoins with a new account | Holds for removed ids, look-alike names, very new accounts, and a post-compromise lockdown; state survives restarts | TrustGuard |

All three tools follow the same design rule: keep the logic pure and keep the platform code thin.

In the extension, all the scoring lives in `lib/core.js`, which makes no `chrome.*` calls. The popup, the page checker, the background script and the tests all load it. In the bot, `trustguard/core` has no third-party dependencies. Each adapter turns a platform event into a neutral `Message` or `JoinEvent`, calls the engine and acts on the verdict. In netguard, parsing and decisions (`checks.py`) are kept apart from the probes that run commands or open connections (`probes.py`).

What that buys me is that each part can be tested without a browser, a chat workspace or a network. Every verdict lists its signals. And a new platform needs an adapter, not a new detector.

## 5. SentinelQA browser extension

### 5.1 Data flow

```
background (background.js)                page checker (content.js)
  response headers  ─┐                      password forms, insecure parts,
  certificate errors ├─► per-tab record ◄─  brand claim on a login page
  redirect hops      │   (session storage)
  connected IP      ─┘          │
                                ▼
              popup: URL checks + record + optional online lookups
                     ─► score ─► grade A–F with itemised reasons
```

Records are kept per tab and deleted when the tab closes. Updates go through a queue so two listeners can't overwrite each other.

Findings are shown as plain text. My first version put the web address into the page as raw HTML, which would let a crafted link run its own code, and in a security tool of all places. That was the first fix I made. The grade stays pinned while the findings scroll. Pages that can't be scanned, like the new tab, show a grey "?" and no Re-scan button.

### 5.2 Checks and weights

| Level | Check | Points |
|---|---|---|
| URL | No HTTPS (local development hosts exempt) | 25 |
| URL | Raw IP address as host | 30 |
| URL | `@` in the URL (the real host follows it) | 20 |
| URL | Address written in disguised foreign letters (`xn--`) that can pass for a real name | 25 |
| URL | Abused domain ending (shared rule set) | 15 |
| URL | Digits in the domain | 5 |
| URL | Pressure words (login, verify, suspended…) | 10 each, max 20 |
| URL | URL longer than 75 characters | 10 |
| URL | Look-alike of an official brand domain | 55 |
| URL | Brand name inside an unrelated domain | 35 |
| URL | Brand + reward lure together | 15 |
| Page | Each page finding (password over HTTP, secure page loading insecure parts, fake login) | 35 |
| Transport | Certificate error recorded for the tab | 70 (always F) |
| Transport | Each missing security header | 8 |
| Transport | Redirect chain of ≥3 hops or ≥3 domains | 10 |
| Online | Domain registered < 30 days / < 180 days ago | 30 / 10 |
| Online | Site's server not among the addresses a trusted lookup gives | 10 |
| Online | Google Safe Browsing match | 100 |

Grades: A < 10, B < 30, C < 50, D < 70, F ≥ 70. The score is capped at 100.

### 5.3 Brand impersonation

The original URL checks would have scored the incident link low. It had HTTPS, an ordinary `.com` ending, no IP address and no `@`, and the checks knew nothing about brands. Now two rules compare each domain with a list of commonly impersonated brands and their official domains.

The look-alike rule first undoes common character swaps (`rn→m`, `vv→w`, `0→o`, `1→l`, `3→e`, `5→s`…). Then it counts how many single-letter changes it takes to turn the domain's main name into each official brand name. The number of changes allowed grows with length: 0 for names under 6 characters, 1 for 6–7, 2 for 8 or more. Without that scaling, ordinary words like `stream` would match `steam`. A unit test guards that case.

The contains rule fires when the brand name appears as a separate word in a domain the brand doesn't own (`steam-giftcard.xyz`).

When a page has a password field, the content script compares the page's *own* identity (title, `og:site_name`, first heading) with the domain. It ignores "Sign in with Google" buttons and partner logos, since those would otherwise raise false alarms on legitimate sites.

### 5.4 Transport and online checks

The extension's background script records certificate failures (`ERR_CERT_*` and `ERR_SSL_*`) for each page you open. It keeps them even if the user clicks through the browser's warning, because that's exactly when they matter most. It also records redirect hops and the IP address the browser actually connected to.

Online lookups are on by default, but they only run when the user opens the popup, and only for that site. That way browsing history never streams to a third party. There are three of them:

- rdap.org, the public domain registration lookup, gives the date the domain was registered. Young domains score higher.
- Cloudflare's lookup service gives the addresses the site should have. If the server the browser connected to isn't among them, the score goes up by 10. It's a weak signal, because big sites legitimately send people in different places to different servers.
- Google Safe Browsing is only used with the organisation's own API key.

Results are cached, and a failed lookup is skipped. An "Online checks" line in the popup shows whether the lookups ran and what they found, or that they're switched off in Settings.

## 6. Shared rule set

Brand domains, abused domain endings, link shorteners, multi-part suffixes (`co.uk`) and look-alike character pairs all live in `shared/rules.json`. Running `npm run build:rules` generates the extension's copy (`lib/rules.js`) and the bot's (`shared_rules.json` in the Python package). A test fails if either one is stale.

This fixed a real defect. The bot's rule table started as a copy of the extension's and then got extended, until the bot recognised Slack impersonation and the `.gift` ending and the extension didn't. The same link could get different verdicts depending on where it was opened.

Word lists that belong to one layer stay local. URL pressure words live in the extension, and greetings and urgency phrases live in the bot.

## 7. netguard: the network stage

The extension only sees web traffic, not the network underneath it. netguard covers the Wi-Fi stage from the user's own machine with a few passive checks:

- Router changed (critical). The first time you join a network, the router's hardware ID is recorded from the computer's own list of nearby devices. If a different one shows up later on the same network name and router address, that's what a fake look-alike hotspot looks like from your computer.
- DNS redirected (critical). A well-known site points to a private address on this network, but to public addresses through Cloudflare's trusted lookup.
- DNS disagreement (info). This network's answers and Cloudflare's answers have nothing in common, not even the same address range. It only becomes a warning when there's also a certificate failure for the same host.
- Certificate rejected (critical). A secure connection to a major site fails its certificate check. By default it checks Slack, Microsoft and Google sign-in.

It exits with 0 for ok, 1 for a warning and 2 for critical, so it can run from a login script. It sends nothing to other devices, scans nothing and captures no traffic. I left active techniques out on purpose: they need administrator rights, they differ on every operating system, and they add little.

Two false warnings on normal networks shaped the DNS check. First, the load-balanced `login.microsoftonline.com` got different addresses from the same range, so answers are now compared by range. Later, `slack.com` raised a WARNING on a home network. Large services send different people to different servers, so a lone disagreement is now just an info note. Neither change weakens the "private address for a public site" check, and that's the one that matters.

## 8. TrustGuard bot

### 8.1 Engine

The engine turns a normalised `Message` into a `Verdict`: allow, warn (score ≥ 35) or quarantine (≥ 60), with the reasons itemised. Both thresholds are environment variables, so a pilot can start in warn-only mode.

| Signal | Points |
|---|---|
| External link (domain not on the organisation's trusted list) | 20 |
| Money / gift / reward lure, or a currency amount | 25 |
| Link domain is a look-alike of a brand / uses a brand name | 40 / 30 |
| Masked link: visible text shows one domain, the link opens another | 30 |
| Short (≤ 25 words), greeting-less message with a link | 10 |
| Urgency wording; link shortener; abused domain ending; @everyone / @here | 10 each |
| Sender account under 7 days old (with a link) | 10 |
| Sender with history shares a domain never used before | 10 |
| Same message to ≥ 3 destinations within 10 minutes | 35 |

The "no greeting" signal comes straight from the incident. Colleagues usually greet each other, and the lure didn't. The greeting list includes the Bangla and Vietnamese forms used in the team.

### 8.2 Spread detection

A burst is one sender sending the *same* message to several destinations in a short time, like the mass DM in the incident. "Same" is decided by a fingerprint that ignores case, spacing and numbers, so the "$50" and "$100" versions still match.

### 8.3 Reports: the private-DM gap

No Discord or Slack bot can read private DMs between two users, and that's exactly how the incident spread. So user reports are the bot's window into DMs. A recipient forwards the DM to the bot (Discord) or uses *Share message* (Slack), and gets a verdict and recovery steps back.

When two *independent* people report the same sender within 30 minutes, moderators get a "possible compromised account" alert. One person reporting twice doesn't count.

### 8.4 Re-verification

A join is held for an admin if any of these is true:

- the user id was removed or marked compromised before;
- the name closely resembles a removed account, after Unicode normalisation and the same look-alike swaps used for domains;
- the account is under 7 days old;
- the community is in the 72-hour lockdown that follows marking an account compromised.

An admin releases the hold only after checking identity by call or in person.

This is the control that was missing in the incident, so it has to survive a restart. Removals, approvals and the lockdown are saved to SQLite. Only ids, names and timestamps are stored, never message text, and a test confirms that.

### 8.5 Adapters and platform reality

Discord is implemented and tested live. The bot sees server channels (through the Message Content intent) and DMs sent to the bot. Quarantine deletes the message, times the sender out for one hour and alerts moderators. The alert reports delete and timeout failures separately, because no bot can time out the server owner. A hold role restricts held joins, and bans are recorded automatically.

Slack is built and unit-tested with a fake client, but it hasn't been tested live yet. It's the planned office deployment. The bot sees channels it's invited to and DMs sent to the bot. Bot tokens can't delete other people's messages or deactivate accounts, so on Slack quarantine is a threaded warning plus a moderator alert. Deactivations are recorded automatically. Joins to protected channels are checked, including Slack Connect guests, and held people can optionally be removed. It installs from a manifest with minimal scopes and runs over Socket Mode, so there's no inbound endpoint.

Teams is future work, through the Bot Framework. Telegram and WhatsApp are out of scope: Telegram bots only see messages sent to them, and WhatsApp's API is closed.

Both adapters re-score edited messages, so nobody can turn a harmless message into a lure after people have read it. Links quoted in alerts are defanged, which means made unclickable (`hxxps://evil[.]example`). Slack turns bare domains into links by itself, so there the reason text is defanged too. A test found that; it wasn't an assumption.

The extension complements the bots. It works wherever a link opens in a browser, while the bots only protect the places they're invited to.

## 9. Privacy

| Component | Reads | Stores | Sends out |
|---|---|---|---|
| Extension | URL, headers and page structure of the active tab | Per-tab results in session storage (cleared on tab close); cached lookup results | Only on popup open, for that site, when online checks are on (default): hostname to rdap.org and Cloudflare; full URL to Safe Browsing if a key is set. Can be switched off |
| TrustGuard | Messages in channels it was added to; DMs sent to it | Removed and compromised ids, names, approvals, lockdown end (SQLite). Burst and report counters in memory only | Alerts inside the chat workspace; quarantine alerts quote up to 500 characters with links defanged |
| netguard | The computer's own network and Wi-Fi status | Hashed network id, router hardware address and date, on the user's machine | Secure connections and Cloudflare lookups for three fixed test sites (lookups optional) |

No component logs conversations, records passwords or form contents, or sends browsing history anywhere. The test data is fictional. Before rollout, the guide (`docs/rollout-guide.md`) requires a security review, notice to colleagues (with counsel confirming the lawful basis), and approval of the third-party lookup services.

## 10. Worked examples

These results come from running the current code.

Start with the incident link in the extension. `https://steamcommunnity.com/gift-card/pay/50` scores 70, grade F. That's the look-alike of `steamcommunity.com` (55) plus the brand and reward lure combination (15). The URL-only first version would have graded it A, since it's HTTPS on a `.com` domain. A variant, `https://steam-giftcard.xyz/claim`, scores 65 (D): abused ending (15), brand in an unrelated domain (35) and lure (15). The real `https://store.steampowered.com/` scores 0 (A).

The bundled fake sign-in test page, served over HTTP from a non-local name, reaches 100 (F). It gets there by combining no HTTPS, the brand name in the domain, the reward lure, the password-over-HTTP page finding, the fake-login page finding and missing headers.

In the bot, the bare text `steamcommunnity.com/gift-card/pay/50` scores 95 and is quarantined: external link (20), money lure (25), no greeting (10), brand look-alike (40). If one sender sends the same lure to three DMs within three minutes, the burst signal (35) takes it to the 100 cap. Two harmless messages score 0: "hey, standup moved to 10:30 today" and "Hello! Steam summer sale starts tomorrow, anyone want to split a bundle?" The second one mentions the brand, but it has a greeting and no link.

Then re-infiltration. After `!tg compromised` on a fictional account `rahim.dev`, a new account named `rahim_dev` that joins five days later is held because its name is a look-alike, even though the 72-hour lockdown has ended. During the lockdown, every new join is held. Both holds still apply after the bot restarts.

## 11. Evaluation

| Suite | Tests | What is covered |
|---|---|---|
| Extension (Node) | 26 | web address rules (clean site, HTTP, raw IP, `@`, disguised foreign letters, abused ending, keyword cap, long URL), the incident link → F, false-positive guards (`stream.com`, official subdomains), suffix handling, record merging (headers, page findings, certificate errors, redirects), online signals and their summary line, rule-copy parity |
| TrustGuard (Python) | 47 | Six fictional lure messages flagged and six benign ones passed; incident link quarantined; burst and window expiry; reports and escalation; masked links; re-verification incl. look-alike rejoin and lockdown; persistence across restart with no message text stored; settings file handling; Slack adapter (reports, commands, edits, channel joins) and Discord adapter (quarantine, owner who cannot be timed out, edits, forwarded messages) against fake clients |
| netguard (Python) | 10 | Parsers on captured Windows, macOS and Linux output; router change, DNS and certificate decisions; an end-to-end first-visit-then-swapped-router run |

All 83 tests pass. CI runs every suite on each push to `main` and on every pull request, and runs netguard on all three operating systems.

For release 1.1.0, everything except Slack was also tested by hand on Windows. In Chrome, the extension caught the fake sign-in page and a bad certificate, both graded F. netguard reported a home network as OK and flagged an expired certificate as critical. On a Discord test server, the bot ignored normal messages. It deleted the lure, warned the channel and sent moderators a defanged alert. It also caught a masked link, an edit that turned a message into a lure, and a lure sent to it by DM.

The Slack adapter was driven through the real Bolt 1.30 dispatcher, but it has never run in a live workspace. That live test is the next step (§13).

I want to be clear about what this evaluation isn't. It's functional testing on a small fictional set modelled on one incident, and it's the same set the weights were tuned on. There are no labelled real messages or URLs, so how many alerts are real, how many lures get caught and how often it raises false alarms are all unknown. The office pilot (§13) is designed to produce that data.

## 12. Limitations and future work

| Area | Current limitation | Future direction |
|---|---|---|
| Risk scoring | Fixed weights; no evasion handling, class-imbalance treatment or measured false-positive rate | ML-based scoring with evasion testing on labelled data |
| Bot anomaly detection | Public keyword and rate rules can be written around (add a greeting, avoid lure words) | Per-sender statistical baselines; formal threat model |
| Token theft on Wi-Fi | Symptoms detected (certificate errors, DNS redirection, router change), not the theft | Protocol-level analysis of session handling |
| Fake login detection | Brand list and simple form rules | Checking how the sign-in process actually behaves |
| Re-verification | Admin approval after an out-of-band check; pragmatic, not formally derived | Formal access-control / zero-trust identity assurance |
| User behaviour | People click despite doubt | Warning UX design and evaluation |
| Base rates | With few true phishing messages among many benign ones, even a low false-positive rate means most alerts are false | Threshold selection grounded in measured rates |

## 13. Deployment

The office rollout (`docs/rollout-guide.md`) goes in this order:

1. Approvals come first: a security review and change record, notice to colleagues, and approval of the third-party lookup services.
2. Next is the extension. It starts as a pilot in developer mode, then gets force-installed through Chrome Enterprise policy.
3. Then the bot. First comes the live Slack test in `docs/pilot-guide.md`, in a separate workspace, and any fixes from it. After that the Slack bot is installed from the manifest, with a private moderators channel and the persistent state file. It starts in warn-only mode by raising the quarantine threshold.
4. Last, netguard is offered to colleagues who travel.

During the pilot, moderators will mark each alert as a true or false positive. That will give the first real measurement of the rules.

## Appendix: reproducing the results

```bash
npm test
```
```bash
cd trustguard && python -m unittest discover -s tests -v
```
```bash
cd netguard && python -m unittest discover -s tests -v
```
