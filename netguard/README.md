# NetGuard

NetGuard is a small Wi-Fi checker. I wrote it for the first stage of the incident, when my colleague's login was stolen on public Wi-Fi. The idea is you run it after joining a network and before you sign in to anything. All it needs is Python.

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
Add `--json` if you want machine-readable output. The exit code is 0 for OK, 1 for a warning and 2 for critical, so it works from a login script or a scheduled task.

## The checks

**Router changed** (critical). The first time you join a network, NetGuard records the router's hardware address for that network name and gateway IP. It gets it from the operating system's ARP cache, which is the list of nearby devices. If a different one shows up later, that's what a fake "evil twin" hotspot or ARP spoofing looks like.

**DNS redirected** (critical). A test site resolves to a private address on this network, but to public addresses over DNS-over-HTTPS. DNS-over-HTTPS here means asking a trusted DNS service over HTTPS.

**Certificate rejected** (critical). A secure connection to a major site fails its certificate check.

**DNS disagreement** (info, or warning). This network's DNS and DNS-over-HTTPS give answers with nothing in common, meaning no shared /16 block. On its own that's just a note. Big services hand out different servers to different resolvers, and slack.com gave me a false WARNING on a normal home network while I was testing. It only becomes a warning when the same site also fails its certificate check.

By default the test sites are `slack.com`, `login.microsoftonline.com` and `accounts.google.com`. You can change them with `--host`, and you can repeat it.

If IT swaps a router for a real reason, run `.\netguard.cmd trust` to accept the new one, or `python -m netguard trust` from the `netguard` folder.

## Privacy

NetGuard only looks. It reads the operating system's own ARP, route and Wi-Fi status and makes ordinary HTTPS connections. It doesn't send ARP packets, scan your network or capture traffic.

It stores one file, `~/.netguard/baseline.json`, or whatever file you set in `NETGUARD_STATE`. That holds a hash of the network name and gateway IP, the router's hardware address, and the date it was first seen. Network names never go in there as plain text.

As for what it sends: secure connections to the test sites, and if DNS-over-HTTPS is on, the test site names to Cloudflare. That's the test site names only, not your browsing. `--no-doh` turns it off.

## What it won't catch

Because it trusts whatever router it sees the first time, it can't catch an attacker who's already there on your first visit. Networks with several routers or a backup link can also trip a false "router changed".

It looks for the usual symptoms of interception, not the theft itself. An attacker who copies session cookies from unencrypted traffic without touching DNS or certificates won't show up.

On Windows 11, `netsh wlan` may need location permission before it shows the network name. Without that, the check goes by the gateway IP alone.
