# Bot pilot guide (Slack and Discord)

This is how you get TrustGuard running live in a test workspace or server so you can watch what it does. Stick to test accounts and test channels. The bot shouldn't go near real colleagues' conversations until the rollout approvals in `docs/rollout-guide.md` are signed off.

A few steps are marked "(you)". They need your own account and they create secret tokens, so there's no way to script them. I ran the Discord pilot live in November 2026. Slack hasn't been tried in a real workspace yet, and that's what comes next.

## 0. Set up your computer (once)

Open a terminal in the project folder and run these one at a time:

```bash
pip install -e "trustguard[slack,discord]"
```
```bash
copy trustguard\.env.example trustguard\.env
```

The bot gets its settings from `trustguard\.env`. Git ignores that file, so whatever tokens you put in it won't get committed. It's for the pilot only. For the office deployment the tokens live in 1Password. If a setting is missing, the bot stops and tells you which one, for example `Missing setting(s): SLACK_BOT_TOKEN ...`.

A word on the token. It's the bot's password, so treat it like one. It goes in `trustguard\.env` and nowhere else. Don't paste it anywhere, don't let it show up in a screenshot, and close `.env` before you share your screen. VS Code may offer to inject `.env` into terminals; pick **Don't Show Again** instead of turning that on. Also don't attach `.env` to an AI chat panel. If the token leaks, reset it right away.

## Slack pilot (not yet run live)

### 1. Create the app (you, about 5 minutes)

1. Go to https://api.slack.com/apps → **Create New App** → **From an app manifest**.
2. Pick your **test** workspace, paste in the contents of `trustguard/slack-app-manifest.yml`, and click **Create**.
3. **Basic Information → App-Level Tokens → Generate Token and Scopes**: call it `socket`, add the scope `connections:write`, and generate. Copy the `xapp-...` value into `trustguard\.env` as `SLACK_APP_TOKEN`.
4. **Install App → Install to Workspace → Allow.** Copy the **Bot User OAuth Token** (`xoxb-...`) into `.env` as `SLACK_BOT_TOKEN`.
5. In Slack, make a private channel `#trustguard-mods` and a public channel `#trustguard-test`. Type `/invite @TrustGuard` in each one.
6. Open `#trustguard-mods` → channel name → scroll to the bottom → copy the **Channel ID** (`C0...`). Put it in `.env` as `TRUSTGUARD_MOD_CHANNEL_ID`.
7. Optional: if you want bans to survive a restart, set `TRUSTGUARD_STATE_PATH=trustguard-state.db` in `.env`.

### 2. Start the bot

```bash
python -m trustguard.adapters.slack_adapter
```

It keeps running until you press Ctrl+C. Because it uses Socket Mode, the bot connects out to Slack. You don't need a web address and you don't need to touch the firewall.

### 3. Test script

| # | Do this | Expected |
|---|---|---|
| 1 | In `#trustguard-test` post `hey, standup moved to 10:30 today` | Nothing. Normal messages are left alone |
| 2 | Post `steamcommunnity.com/gift-card/pay/50` | Threaded reply "Likely phishing - do not click", plus a **QUARANTINE** alert in `#trustguard-mods` with the link shown as `steamcommunnity[.]com` |
| 3 | Post `free gift`, select the text, press Ctrl+Shift+U, and link it to `https://slack-login.example.net/x` with the text `slack.com` | Warning: "link text shows slack.com but actually opens example.net" |
| 4 | Post `see you at lunch`, then edit it to `$50 steam gift https://steam-giftcard.xyz/claim` | A warning appears after the edit |
| 5 | Post the message from #2 as test user A. As test user B, hover it → **⋮ → Share message** → send to **TrustGuard** | B gets a DM verdict "Likely phishing" |
| 6 | Repeat #5 as test user C | `#trustguard-mods` gets **Possible compromised account** for user A |
| 7 | In `#trustguard-mods`, as a non-admin test user, type `!tg compromised @userA` | "Only workspace admins/owners ... can run TrustGuard commands" |
| 8 | As a workspace admin, type the same | "Marked @userA as compromised ..." |
| 9 | As admin, type `!tg removed @userD`; then user D leaves `#trustguard-test` and joins again | `#trustguard-mods` gets **Channel join needs re-verification** |
| 10 | Stop the bot (Ctrl+C), start it again, and repeat the rejoin from #9 | Still held, if `TRUSTGUARD_STATE_PATH` is set |
| 11 | As admin, `!tg approve @userD`, then D rejoins | No alert |

Some of what the bot can't do on Slack is just how Slack works, not a bug. It can't read DMs between users, which is why *Share message* is there. It can't delete other people's messages, so an admin deletes them from the alert. And it can't deactivate accounts; an admin does that in Slack admin.

## Discord pilot

### 1. Create the bot (you, about 5 minutes)

1. Go to https://discord.com/developers/applications → **New Application** → name it `TrustGuard`.
2. Make the bot private, and do it in this order. First open **Installation**, set **Install Link** to **None** and untick **User Install**. Only then go to the **Bot** tab and turn **Public Bot** off. When I did it the other way round, saving failed with a validation error.
3. **Bot** tab → **Reset Token** → copy it into `trustguard\.env` as `DISCORD_TOKEN`. While you're on that tab, turn on **Message Content Intent** and **Server Members Intent**.
4. **OAuth2 → URL Generator**: tick the scope `bot`, then tick only these permissions: View Channels, Send Messages, Read Message History, Manage Messages, Moderate Members and Manage Roles. Leave Administrator unticked. Open the generated URL and add the bot to your **test** server.
5. In Discord, turn on **User Settings → Advanced → Developer Mode**. Create a private `#trustguard-mods` channel and add the bot to it (**Edit Channel → Permissions → Add members or roles → TrustGuard**). Don't skip this. Without it the bot can't post alerts there. Right-click the channel → **Copy Channel ID** → put it in `.env` as `TRUSTGUARD_MOD_CHANNEL_ID`.
6. Optional: create a role `held` with no channel access, drag it **below** the TrustGuard role, and copy its ID into `.env` as `TRUSTGUARD_HOLD_ROLE_ID`.

### 2. Start the bot

```bash
python -m trustguard.adapters.discord_adapter
```

You'll see `TrustGuard connected as ...` in the terminal. After that, leave the terminal alone. Test messages go in Discord. Anything you type into that terminal never reaches Discord. The only ways to stop the bot are Ctrl+C or closing the terminal.

To DM the bot, press Ctrl+K in Discord, type `@TrustGuard` and open the DM.

### 3. Test script

| # | Do this | Expected |
|---|---|---|
| 1 | Post `hey, standup moved to 10:30 today` in a channel | Nothing |
| 2 | As a test user (not an admin), post `steamcommunnity.com/gift-card/pay/50` | Message deleted, user timed out for 1 hour, notice in the channel, **Quarantined** alert in `#trustguard-mods` |
| 3 | Post `[slack.com](https://slack-login.example.net/x) free gift` | Warning about a masked link |
| 4 | Post `see you at lunch`, then edit it to `$50 steam gift https://steam-giftcard.xyz/claim` | Handled after the edit |
| 5 | Two different test users each DM the bot the lure text **and mention the sender** (`@user`). The mention is what counts it as a report against that person | Each gets a verdict; after the second, **Possible compromised account** in `#trustguard-mods` |
| 6 | As an admin (Manage Server), `!tg compromised @user` | User kicked and recorded; 72-hour lockdown starts |
| 7 | A test account joins the server during lockdown | **Join held for re-verification** alert; gets the `held` role if configured |
| 8 | Ban a test user, then have them rejoin with a new account whose name resembles the old one | Held: "name resembles removed account" |
| 9 | `!tg approve <id>` | Hold role removed |

Same as Slack, the bot can't read DMs between users. Forwarding a message to it is the only way it hears about a DM scam.

If you only have your own account to test with, here's what I found. No bot can time out a server owner, so when you post as the owner the alert says "could not time out the sender". The message still gets deleted. Anything that needs a second person (two reporters, the kick, rejoining) can't be tested with one account. The offline replay covers those. Run it from the `trustguard` folder:

```bash
python -m trustguard.demo incident
```

## After the pilot

Reset the test tokens so they stop working. On Slack that's **Basic Information → Revoke**; on Discord it's **Bot → Reset Token**. Then clear them out of `trustguard\.env`.

Write down how many alerts were real and how many were false alarms. That's the first real measure of how well the rules work.
