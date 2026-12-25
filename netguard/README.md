# NetGuard

NetGuard is a small Wi-Fi checker. I wrote it for the first stage of the incident, when my colleague's login was most likely stolen on public Wi-Fi. The idea is you run it after joining a network and before you sign in to anything. All it needs is Python.

On Windows the easiest way is to double-click `netguard.cmd` in the project folder. Or run it from a terminal opened there:
```bash
.\netguard.cmd
```
Options go after it, for example:
```bash
.\netguard.cmd check --host self-signed.badssl.com
```

On any system, run this from the `netguard` folder:
```bash
python -m netguard check
```
Add `--json` if you want machine-readable output. The exit code is 0 for OK, 1 for a warning, 2 for critical and 3 if a test site couldn't be reached, so it works from a login script or a scheduled task.

## The checks

**Router changed** (critical). The first time you join a network, NetGuard writes down the router's hardware ID for that network. It reads it from your computer's own list of nearby devices. If a different router shows up later under the same network name, that's what a fake look-alike hotspot looks like.

**DNS redirected** (critical). On this network a well-known test site points to a private address, but Cloudflare's trusted lookup says it has public addresses.

**Certificate rejected** (critical). A secure connection to a major site fails its certificate check.

**DNS disagreement** (info, or warning). This network and Cloudflare's trusted lookup give a site completely different addresses. On its own that's just a note. Big services send different people to different servers, and slack.com gave me a false WARNING on a normal home network while I was testing. It only becomes a warning when the same site also fails its certificate check.

By default the test sites are `slack.com`, `login.microsoftonline.com` and `accounts.google.com`. You can change them with `--host`, and you can repeat it.

If IT swaps a router for a real reason, run `.\netguard.cmd trust` to accept the new one, or `python -m netguard trust` from the `netguard` folder.

## Privacy

NetGuard only looks. It reads your computer's own network and Wi-Fi status and makes ordinary secure connections. It doesn't send anything to other devices, scan your network or capture traffic.

It stores one file, `~/.netguard/baseline.json`, or whatever file you set in `NETGUARD_STATE`. That holds a scrambled copy of the network name and router address, the router's hardware address, and the date it was first seen. Network names never go in there as plain text.

As for what it sends: secure connections to the test sites, and, if online lookups are on, the test site names to Cloudflare. That's the test site names only, not your browsing. `--no-doh` turns it off.

## What it won't catch

Because it trusts whatever router it sees the first time, it can't catch an attacker who's already there on your first visit. Networks with several routers or a backup link can also trip a false "router changed".

It looks for the usual symptoms of interception, not the theft itself. An attacker who copies session cookies from unencrypted traffic without touching DNS or certificates won't show up.

On Windows 11, `netsh wlan` may need location permission before it shows the network name. Without that, the check goes by the router's address alone.
