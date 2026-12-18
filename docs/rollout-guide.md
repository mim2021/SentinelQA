# Office rollout guide

There are two kinds of reader here. Colleagues will have SentinelQA in their browser and TrustGuard in team chat. Admins deploy and run both. We built these tools because a colleague's email and chat accounts were hijacked, and the chat account was used to send a scam link to the rest of the team (the README has the full story under "What happened"). The goal is to break that chain early without watching people.

## For colleagues

### What you're getting

SentinelQA is a browser extension. Click the shield icon on any page and it gives the page an A–F grade with reasons. It flags look-alike brand domains like `steamcommunnity.com`, fake sign-in pages pretending to be a brand, password forms sent without encryption, certificate errors (usually a sign of a fake Wi-Fi hotspot) and missing security headers. It doesn't block anything. It only reports.

TrustGuard is a chat bot. In the channels it's been added to, it warns about or quarantines messages that look like the lure from our incident: a money or gift offer, an outside link, a look-alike brand domain, or the same text sent to lots of places at once. If a removed account might be trying to get back in, it also holds new or returning members for a quick identity check.

### Someone you know sent you something odd

1. Don't click. Seeing a real name on the message doesn't mean that person sent it.
2. Check with them some other way: phone, in person, or a different app. Don't reply in the same chat.
3. Report it to the TrustGuard bot. In Slack, hover the message → **⋮ More actions → Share message** → send it to *TrustGuard*. Or paste it into a DM with the bot and mention the sender (`@name`). You'll get a verdict back. If two people report the same sender, the moderators get told the account may be compromised.
4. Hover over a link before you trust its text. The text can show one site while the link goes somewhere else. TrustGuard calls this a "masked link".

### You already clicked, or typed a password

Change that password, plus the password on any other account where you used the same one. Turn on two-factor authentication and sign out of all other sessions. On Discord that's Settings → Devices; for Google or Microsoft it's on their security page. Then tell an admin so they can warn everyone else.

### Public Wi-Fi

If the extension shows a certificate error on a site you use every day, stop there. Disconnect and carry on with mobile data or the company VPN. Don't click through certificate warnings on open networks, ever.

When you travel, run `netguard check` after you join a new network and before you sign in to anything. Exit code 2 or "DANGER" means disconnect. It remembers the router for networks you've used before and warns you if a hotspot with the same name turns up with a different one. That's the "evil twin" trick, a common way logins are stolen on public Wi-Fi and one possible cause of our incident. All it stores is a hash of the network name and the router's hardware address, and both stay on your machine.

## What is and isn't collected

The extension's online checks are on by default, but they only run when you open the popup.

| | SentinelQA extension | TrustGuard bot |
|---|---|---|
| **Reads** | URL, response headers and page structure of the tab you are on | Messages in channels the bot was added to; DMs you send **to the bot** |
| **Cannot read** | Other apps, network packets, other people's devices | Private DMs between colleagues (no chat platform allows a bot to read them) |
| **Stores** | Per-tab results in browser session storage, cleared when the tab closes; cached online-lookup results on your machine | Removed/compromised account IDs and names, approvals and lockdown end time (SQLite, if enabled). **No message text.** Burst and report counters live in memory only and reset when the bot restarts |
| **Sends out** | Only when you open the popup, and only for that site: the hostname to rdap.org (domain age) and Cloudflare DNS (address check), and the full URL to Google Safe Browsing if an admin set a key. All of it can be switched off in Settings | Moderator alerts inside the chat workspace. Quarantine alerts include up to 500 characters of the flagged message with its links disabled, so moderators can judge it |
| **Never** | Sends your browsing history anywhere, records passwords or form contents | Logs conversations, sends message content to any outside service |

`netguard` is optional and meant for people who travel. It keeps a hashed network id, the router's hardware address and a date in `~/.netguard/baseline.json`. The only traffic it sends is secure connections and Cloudflare lookups for three fixed test sites (turn those off with `--no-doh`). It never sends browsing data.

## For admins

### Sign-off first

Nothing goes onto colleagues' machines or into the work chat until these three are signed off.

Security review. Both components need a security review and a change record under ISO 27001 change management and SOC 2 CC8.1. The extension asks for `host_permissions` on all sites. That's broad, but it needs it to read headers and page structure on whatever site gets scanned. Either record it as an accepted risk or narrow it.

Employee notice. The bot processes colleagues' messages in any channel it's added to, so people need to be told before it goes live. Counsel should confirm the notice and the lawful basis (GDPR Arts. 6 and 13, plus any local employee-monitoring rules). This guide is not legal advice.

Third-party lookups. Online checks are on by default, which means rdap.org, Cloudflare and Google Safe Browsing get hostnames or URLs every time someone opens the popup. You need to pick one: approve them as sub-processors for this use, or change the extension so online checks are off by default.

### Deploying the extension

For the pilot, go to `chrome://extensions` → Developer mode → Load unpacked → repository folder.

For the whole fleet, pack the extension and force-install it with the Chrome Enterprise policy `ExtensionInstallForcelist`. You can self-host it with an update manifest or publish it as an unlisted Chrome Web Store item. If policy allows, use `ExtensionSettings` so users can't disable it.

The Safe Browsing key should be restricted to the Safe Browsing API. Keep it in 1Password and enter it on each install's Settings page. Don't commit it to the repository.

### Running the bot

We're on Slack in the office. The Discord adapter runs the same logic, so it's the one to use for communities that live on Discord.

On Slack, create the app from `trustguard/slack-app-manifest.yml`. It uses Socket Mode, so you don't need an inbound endpoint or a firewall change. The manifest only asks to read channels the bot is invited to and DMs sent to it, plus `chat:write` and `users:read`. It doesn't ask for email addresses. A workspace owner has to approve the install. After that:

1. Create a private `#trustguard-mods` channel, invite the bot, and set `TRUSTGUARD_MOD_CHANNEL_ID` to its id.
2. Invite the bot to the channels you want to protect. I'd start with the busiest shared channels and any Slack Connect channels.
3. Workspace admins and owners can already run `!tg` commands in the mods channel. Anyone else goes in `TRUSTGUARD_ADMIN_IDS`.
4. Optional: `TRUSTGUARD_SLACK_REMOVE_HELD=1` (plus the `channels:manage` and `groups:write` scopes) lets the bot pull a held person out of protected channels instead of just alerting.

Whichever platform you're on, install with `pip install -e "trustguard[slack]"` (or `[discord]`). Settings come from environment variables, and `trustguard/.env.example` lists them. Bot tokens belong in 1Password or the deployment platform's secret store. Never put them in `.env` files on shared machines.

Set `TRUSTGUARD_STATE_PATH` to a file on a persistent, encrypted volume. If you don't, a restart wipes every ban and compromised mark and a removed attacker can rejoin without being checked. That's exactly what happened in the incident.

Give the bot as little as it needs. On Discord that's View Channels, Send Messages, Read Message History (it needs this to reply to a message), Manage Messages, Moderate Members and Manage Roles (only for the hold role). Never Administrator. The intents are Message Content and Server Members. On Slack it's `channels:history`, `groups:history`, `im:history`, `chat:write` and `users:read`. Only add it to the channels you actually mean to protect.

Alerts go to a private moderator channel, so create one and set `TRUSTGUARD_MOD_CHANNEL_ID`. For re-verification on Discord, create a "hold" role with no channel access and set `TRUSTGUARD_HOLD_ROLE_ID`.

### When an account gets compromised

1. On Slack, run `!tg compromised @user` in the mods channel. Then go to Slack admin and either reset the user's sessions (Manage members → the user → Reset sessions) or deactivate the account. The bot can't do either of those itself, but deactivations get recorded automatically. On Discord, `!tg compromised <user>` (needs Manage Server) kicks the account. Either way the account is recorded and a 72-hour lockdown starts, during which every new member is held for verification.
2. Warn the team in a general channel. Anyone who clicked should follow the "You already clicked" steps above.
3. Before you let anyone back in, held or not, confirm who they are out-of-band (phone or in person). Then run `!tg approve <user>`.
4. Before you approve the owner of the compromised account, ask them to reset their password, revoke their sessions and turn on 2FA.

### Known limits (tell people about these)

The rules are simple rules of thumb. They were tuned on a small fictional set based on one incident. There will be some false alarms, and now and then a careful attacker will get past. Nobody has measured the false-positive rate on real traffic yet.

So collect moderator feedback during the pilot before you turn on auto-quarantine in busy channels. One way to ease in is to raise the quarantine threshold so the bot only warns at first.
