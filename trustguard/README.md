# TrustGuard

TrustGuard is the chat bot part of the toolkit. It looks for scam messages coming from a trusted colleague's hijacked account, and it checks who someone is when they come back after being removed. I kept the rules simple so every verdict can list the signals that fired and how many points each one added.

Where it's at: this is release 1.1.0, bot 1.1.0. I tested the Discord version live on a test server in November 2026. The Slack version is built and passes its automated tests, but I haven't tried it in a real workspace yet.

## Quick try, no chat app needed

From the `trustguard` folder:
```bash
python -m trustguard.demo incident
```
That replays the incident step by step, with made-up names. Or:
```bash
python -m trustguard.demo
```
and type a message to see the verdict, score and reasons the bot would give.

## Scoring

Every message starts at zero and each signal adds points:

| Signal | Points |
|---|---|
| External link (not in `TRUSTGUARD_TRUSTED_DOMAINS`) | 20 |
| Money, gift or reward lure, or a currency amount | 25 |
| Link domain is a look-alike of a known brand / uses a brand name | 40 / 30 |
| Masked link: the visible text shows one domain, the link opens another | 30 |
| Short message with a link and no greeting | 10 |
| Urgent wording, link shortener, a domain ending common in phishing, @everyone | 10 each |
| Sender account under 7 days old (with a link) | 10 |
| Sender with a history shares a domain they've never used before | 10 |
| Same message sent to 3 or more places within 10 minutes | 35 |

At 35 or more the message gets a warning. At 60 or more it's quarantined.

What quarantine does depends on the platform. On Discord the message is deleted, the sender gets a 1-hour timeout, and moderators get an alert. On Slack a bot can't delete other people's messages, so it posts a threaded warning and sends moderators an alert quoting the message, and an admin deletes it. Either way, links in the alert are "defanged" so they can't be clicked, like `steamcommunnity[.]com`.

Edited messages get scored again. Otherwise someone could post something harmless and turn it into a scam after people have already seen it.

### Reports

No bot can read private DMs between two people, on Discord or Slack. So if you get a suspicious DM, forward or paste it to the bot and mention the sender. You get a verdict back. If two different people report the same sender within 30 minutes, moderators get a "possible compromised account" alert.

### People coming back

A new join is held when any of these is true:

- the user ID was banned or marked compromised
- the name looks like a removed account
- the account is under 7 days old
- the community is in the 72-hour lockdown that starts after `!tg compromised`

On Discord, held means a hold role plus a moderator alert. On Slack it's a moderator alert. Moderators then confirm who the person is some other way, like a call or in person, and run `!tg approve <user>`.

## Discord

```bash
pip install -e ".[discord]"
```
```bash
python -m trustguard.adapters.discord_adapter
```

The bot reads its settings from environment variables in `trustguard/.env`. Copy `.env.example` to `.env` and fill in the bot token, the moderators channel, trusted domains, score thresholds and, if you want one, a state file. The full walkthrough is in [docs/pilot-guide.md](../docs/pilot-guide.md). Start on a test server.

On my Discord test server:

- normal messages were left alone
- scam links were deleted, the channel got a warning, and moderators got an alert with the links defanged
- masked links, where the text shows one site and the link opens another, were caught
- editing a message into a scam got caught
- DMing a message to the bot got a verdict back

Discord never lets a bot time out the server owner, or anyone with a role above the bot's. The moderator alert says separately whether the delete or the timeout failed, so you know which step you have to do by hand.

### Tokens

A bot token is basically the bot's password. For a pilot, keep it only in `trustguard/.env`, which git ignores. For a real deployment, put it in a secrets manager (at SuccessKPI that's 1Password) and load it into the environment from there. Never paste a token into a chat or a screenshot. If one leaks, reset it in the platform's developer portal. On Discord that's **Reset Token**.

## Slack (next step)

I've built the Slack version and unit-tested it against a fake Slack client, but it hasn't run in a real workspace yet. Next I'll run the Slack test from [docs/pilot-guide.md](../docs/pilot-guide.md) in a separate test workspace, fix what comes up, and then pilot in warn-only mode by raising `TRUSTGUARD_QUARANTINE_AT` before turning quarantine on.

To set it up:

1. Create the app from [`slack-app-manifest.yml`](slack-app-manifest.yml) at api.slack.com/apps, using From an app manifest. It only asks for the permissions the bot uses. It runs in Socket Mode, which means it connects out to Slack, so you don't need a public web address.
2. Generate an app-level token with `connections:write` (`SLACK_APP_TOKEN`), install the app, and copy the bot token (`SLACK_BOT_TOKEN`).
3. Create a private moderators channel, invite the bot, and set `TRUSTGUARD_MOD_CHANNEL_ID`. Invite the bot to every channel it should protect.
4. `pip install -e ".[slack]"`, then `python -m trustguard.adapters.slack_adapter`.

Commands go in the moderators channel. A workspace admin or owner can post them, and so can anyone listed in `TRUSTGUARD_ADMIN_IDS`.

| Command | Effect |
|---|---|
| `!tg compromised @user` | Record the account as compromised and start the 72-hour lockdown |
| `!tg removed @user` | Record a removal (deactivated accounts are also recorded automatically) |
| `!tg approve @user` | Release a hold after checking the person's identity some other way |

To report a suspicious DM, people use **Share message → TrustGuard**, or paste it and mention the sender.

If a held person joins a protected channel, moderators get an alert. That covers a look-alike of a removed account, or a removed ID coming back, for example through Slack Connect. If you set `TRUSTGUARD_SLACK_REMOVE_HELD=1` and add the `channels:manage` / `groups:write` permissions, the bot also removes them from that channel.

## Tests

Run these from inside the `trustguard` folder. The `tests` folder has no `__init__.py`, so it has to be run from here.
```bash
python -m unittest discover -s tests -v
```
The Discord and Slack adapter tests are skipped unless you install with `pip install -e "trustguard[slack,discord]"` from the project root.

## Code layout

```
trustguard/core/        the shared engine (no third-party dependencies)
  scoring.py            signals for a single message
  mass_message.py       same message sent to many places, several people reporting one sender
  reverify.py           rules for holding people who rejoin
  engine.py             TrustGuard: the one object the adapters talk to
trustguard/adapters/    discord_adapter.py, slack_adapter.py (receive -> normalize -> score -> act)
tests/                  unit tests and made-up, incident-style examples
```

## Known gaps

Message bursts, reports and each sender's history live in memory, so they reset when the bot restarts. Set `TRUSTGUARD_STATE_PATH` and removals, approvals and lockdowns will survive a restart. That's a small SQLite database with IDs, names and timestamps only, never message text. Without it, a restart gives a removed attacker a window to rejoin.

The rules are tuned on a small, made-up set of examples based on one incident. Nobody has measured how accurate they are on real traffic. Someone who knows the rules can write around them, for example by adding a greeting or avoiding money words. Detection that holds up against that is still an open problem, and this prototype is mostly here to show it.
