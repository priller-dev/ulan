# Setting up VPNs with Ulan

Ulan runs the person's VPNs (FortiGate, GlobalProtect, OpenVPN, Tailscale,
NetBird) from one command, `ulan`. You can add, change, check, connect and
disconnect VPNs with it. This guide is everything you need.

## Rules

1. **Never ask for a password, one-time code or key password in chat**, and
   never put one in a command. When a VPN needs one, Ulan asks the person in
   its own window. Saved passwords stay in the person's Keychain.
2. **Ask before connecting or disconnecting** anything: it changes the
   person's network.
3. **Read results as JSON**: add `-json` after the command (`ulan status -json`).
   With `-json`, errors are `{"error": "..."}` on stdout. Every command exits
   0 on success and 1 on failure.
4. Start with `ulan doctor`. If it fails, show the person its fix lines
   (some need `sudo`, which the person runs).

## Commands

| Command | What it does |
|---|---|
| `ulan doctor` | checks the engine and the VPN programs |
| `ulan status` | every VPN and its state; `ulan list` is the same |
| `ulan show <name>` | one VPN's settings, state and networks |
| `ulan add <name> -type <type> ...` | adds a VPN (options below) |
| `ulan edit <name> ...` | changes only the options you give; `-name new` renames |
| `ulan remove <name>` | removes a VPN and its saved passwords |
| `ulan forget <name>` | removes its saved passwords only |
| `ulan <name>` | connects |
| `ulan off <name>` | disconnects; `ulan off` disconnects all |
| `ulan accounts tailscale` | Tailscale accounts (or `accounts netbird`: NetBird profiles) |
| `ulan output <name>` | what the VPN program printed lately |
| `ulan log -vpn <name> -n 200` | the engine's log for one VPN |

Names are lowercase letters, digits, `-` and `_`, up to 32 characters.

## What to ask the person, and how to add each type

Ask for what the type needs and nothing else. File paths can be relative;
Ulan stores them as absolute paths, so the files must stay where they are.

**FortiGate (SSL VPN)**: server address (with `:port` if not 443), user name,
and the realm if they use one.

    ulan add office -type forti -server vpn.example.com:10443 -user alice
    ulan add office -type forti -server vpn.example.com -user alice -gateway myrealm

**GlobalProtect**: portal address and user name; a gateway only if the
person names one.

    ulan add work -type globalprotect -server portal.example.com -user alice
    ulan add work -type globalprotect -server portal.example.com -user alice -gateway gw2.example.com

**OpenVPN**: the `.ovpn` file. Add `-user` only if the server asks for a
user name and password. A client certificate and key can be given separately.

    ulan add home -type openvpn -config ~/Downloads/home.ovpn
    ulan add lab -type openvpn -config lab.ovpn -user alice
    ulan add lab -type openvpn -config lab.ovpn -cert me.p12 -key-locked

**Tailscale**: the Tailscale app must be installed and logged in. Pick the
account from `ulan accounts tailscale -json` (its `value`).

    ulan add tailnet -type tailscale -account alice@example.com

**NetBird**: pick the profile from `ulan accounts netbird -json`.

    ulan add mesh -type netbird -account default

### Options for every type

- `-split`: send only the office networks through the VPN, even if the
  server asks for all traffic. `-split=false` turns it off.
- `-routes 10.20.0.0/16,10.30.0.0/16`: extra networks to send through it.
- `-domains corp.example.com,intra.example`: names to look up through the
  VPN's DNS. Needed when internal names don't resolve while connected.
- `-check host:port`: something that must answer once connected; Ulan
  reconnects when it stops answering.
- `-server-cert pin-sha256:...`: trust a server certificate that isn't from a
  public authority (see Trust below).

`ulan edit <name> -routes ""` clears a list; `ulan add -h` lists every option.

## Connecting

`ulan <name>` (from your shell, with no terminal) asks Ulan to connect.
If a password or code is needed and not saved, Ulan shows a dialog to the
person and the command prints that it is waiting; it waits up to 5 minutes.
It ends with the VPN on (exit 0), or failed, cancelled or unanswered (exit 1,
with the reason). With `-json` it prints one status object per line.

Tailscale and NetBird connect directly. If they need a login, the command
fails and says so: the person logs in through the Tailscale or NetBird app.

## Trust

If a connect fails because the server's certificate is not trusted, the
person can accept it in Ulan's dialog on the next connect. If the person
gives you the fingerprint instead, save it:

    ulan edit office -server-cert pin-sha256:AbC123...

## When something is wrong

1. `ulan doctor -json`: anything with status `failed` comes with a `fix`.
2. `ulan show <name> -json`: the state and its `detail`.
3. `ulan output <name>` and `ulan log -vpn <name> -n 200`: what happened.
4. Overlap warnings in `ulan status` mean two VPNs claim the same
   addresses; only one can reach them at a time.
