[Back to README](../README.md)

# Configuration & running

The agent uses a JSON configuration file. You can point to one with `-c <path>`, or create/update it interactively with `-i`. Most fields are populated for you during [pairing](../README.md#pairing-with-your-account) and interactive setup (`directgate -i`, `directgate -s`).

## Default configuration path

- Agent: `~/.config/directgate/agent.json` (falls back to `./agent.json` if `$HOME` is unset)

## Logging

```json
{
  "log": {
    "path": "/var/log/directgate",
    "toScreen": true,
    "toFile": false,
    "flush": true,
    "levels": ["panic", "error", "warn", "note", "info", "debug"]
  }
}
```

| Field          | Type    | Description              |
|----------------|---------|--------------------------|
| `log.toScreen` | boolean | Output logs to console   |
| `log.toFile`   | boolean | Write logs to file       |
| `log.path`     | string  | Log file directory       |

A level means the same in the agent, `dg` and the relay:

| Level   | What is logged at it                                                                                          |
|---------|---------------------------------------------------------------------------------------------------------------|
| `error` | what the program itself failed at: its own files, keys, memory, processes, the relay or API it cannot use     |
| `warn`  | what went wrong and was survived - a fallback to a slower path, a retry - and every peer that failed to sign in, broke the protocol or was refused |
| `note`  | the life of each connection and session: the relay link, the sign-in, the session's mode, the route, the data channel, the end |
| `info`  | each step and operation inside them: a file operation and its outcome, a forwarded connection, a token refresh |
| `debug` | diagnostics                                                                                                   |
| `trace` | every frame, chunk and keepalive, and the raw handshakes and SDP                                              |

With no `-v` and no `log.levels` only errors and warnings are logged, so an agent that runs as it should writes nothing.
`-v 2` adds notes, `-v 3` info, `-v 4` debug and `-v 5` trace.

The default log directory is platform-specific: `/var/log/directgate` on Linux and macOS, and `%ProgramData%\directgate` (normally `C:\ProgramData\directgate`) on Windows, next to the machine-wide `agent.json`. Setting `log.path` overrides it everywhere; on Windows either separator may be used.

`log.path` and `log.ident` are honoured by the agent itself, which runs as `shell.user` - the same account that owns `agent.json`. They are **ignored** by any process that outranks that account: the Windows LocalSystem launcher, the SYSTEM desktop helper, the pre-logon agent, and a POSIX agent that has not dropped privileges yet all log to the platform default under their own names, and say so in the log when they do. Letting a file the unprivileged account can rewrite choose where a SYSTEM or root process creates directories would be a privilege-escalation path, not a setting. An explicit `-l <path>` still applies everywhere, because that comes from whoever started the process rather than from the file.

## Agent configuration

```json
{
  "signalingUrl": "wss://relay1.directgate.io/websock",
  "deviceId": "<unique_uuidv4>",
  "iceServers": [
    "stun:stun.cloudflare.com:3478",
    "stun:stun.l.google.com:19302"
  ],
  "shell": {
    "user": "username",
    "home": "/home/username"
  },
  "desktop": {
    "elevatedInput": true,
    "lockScreen": true,
    "preLogon": true
  },
  "forward": {
    "enabled": true,
    "allow": ["localhost", "10.0.0.0/8:5432"]
  },
  "auth": {
    "srp": {
      "verifier": "<srp_verifier_hex>",
      "salt": "<64_hex_chars>"
    },
    "key": {
      "agentIdentity": {
        "seed": "<base64_ed25519_seed>",
        "pub": "<base64_ed25519_public_key>"
      },
      "authorizedKeys": [
        "<base64_ed25519_client_public_key>",
        { "key": "<base64_ed25519_client_public_key>", "scope": ["exec", "files"] }
      ],
      "keyDetails": {
        "<base64_ed25519_client_public_key>": { "label": "claude on the laptop", "added": 1795400000 }
      },
      "managedOrganizationId": "<organization_uuid>"
    }
  }
}
```

| Field                         | Type     | Description                                |
|-------------------------------|----------|--------------------------------------------|
| `signalingUrl`                | string   | WebSocket relay endpoint URL               |
| `deviceId`                    | string   | Unique device identifier for pairing       |
| `iceServers`                  | string[] | Manual ICE/TURN override (optional; normally delivered by the API - see [WebRTC P2P](webrtc.md#iceturn-server-configuration)) |
| `shell.user`                  | string   | Unix user for the shell session            |
| `shell.home`                  | string   | Working directory for the shell            |
| `desktop.elevatedInput`       | bool     | **Windows only**, default `true`. Lets a desktop session drive privileged UI - UAC prompts, Task Manager, elevated windows - through the service's SYSTEM helper. Setting it to `false` leaves those visible but frozen. Read [Elevated UI and the secure desktop](windows.md#elevated-ui-and-the-secure-desktop) before changing it: with it on, a remote operator who approves a UAC prompt is effectively an administrator on the host |
| `desktop.lockScreen`          | bool     | **Windows only**, default `true`. Also allows the lock screen and the Ctrl+Alt+Del security screen. Ignored when `desktop.elevatedInput` is `false` |
| `desktop.preLogon`            | bool     | **Windows only**, default `true`. Keeps the device reachable while nobody is logged on, by running the agent as SYSTEM in the console session so the logon screen can be driven remotely - the only way back into a machine that rebooted unattended. Such an agent serves desktop sessions and nothing else, and is retired at the first logon. Ignored when `desktop.elevatedInput` is `false`. See [Reaching a machine before anyone logs on](windows.md#reaching-a-machine-before-anyone-logs-on) |
| `forward.enabled`             | bool     | Default `true`. Whether clients may forward ports through this device (`dg forward`); `false` refuses every forward session and stops offering it. See [Port forwarding](#port-forwarding) |
| `forward.allow`               | string[] | Default `["localhost"]`. What the agent connects to for a forward: addresses and networks, each with an optional port or port range, at most 32 entries. An empty list allows nothing. An entry that does not parse is logged and allows nothing; it is kept in the file as written |
| `auth.srp.salt`               | string   | SRP salt in hex (32 bytes / 64 hex chars)  |
| `auth.srp.verifier`           | string   | SRP verifier in hex                        |
| `auth.srp.suite`              | number   | SRP credential suite advertised at auth (managed by the agent; older records are upgraded in place on load) |
| `auth.key.agentIdentity.seed` | string   | Agent Ed25519 identity seed for key auth   |
| `auth.key.agentIdentity.pub`  | string   | Agent Ed25519 public identity for key auth |
| `auth.key.authorizedKeys`     | array    | Authorized client Ed25519 public keys, at most 16. A plain string is a full key; `{"key", "scope"}` is a [scoped key](#scoped-keys), which opens only the modes its `scope` names. An entry the agent cannot read - an unknown scope name, an empty or repeated one, an object without a `scope` - is skipped, never taken as a full key |
| `auth.key.keyDetails`         | object   | Written by the agent: per key, the `label` people gave it and the time it was `added` (Unix seconds). Informational only - it grants nothing, and a key missing here is still authorized |
| `auth.key.managedOrganizationId` | string | The organization this device's operator allowed to authorize client keys through the managed-key lease, as given with `-m <org_id>`. Only `-m` changes it - not an API response, not a re-pairing without `-m`, not a revoked enrollment - and it applies only while the enrollment is in that same organization. Absent: managed keys are off; `-m ""` removes it. See [Security](security.md#organization-managed-keys) |

### Terminal sessions

The terminal runs `shell.user`'s login shell from the account database, unless that shell is `nologin`, `false` or missing, in which case the agent falls back to its own `$SHELL`, then `bash`, then `sh`. `HOME`, `USER`, `LOGNAME`, `SHELL` and `TERM` are set for that account rather than inherited from the agent, and the shell starts in `shell.home` when it is set, otherwise in the account's home directory.

Output is paced to the client: when more than 4 MB is waiting to be sent, the agent stops reading the terminal until the backlog drops below 1 MB, and the program writing to it simply blocks, the way it would on a slow terminal. Input that would push the backlog towards the shell past 8 MB is refused. Closing a session hangs the shell up and, if it has not exited half a second later, kills its process group - without the agent waiting for it.

### Commands (exec sessions)

A client can also run one command without a terminal - what `ssh host 'command'` does, and what `dg exec` and AI agents use. The command runs as the same account the terminal would, through that account's shell (`<shell> -c <command>`; `%COMSPEC% /d /s /c` on Windows), with the terminal's environment except `TERM=dumb`. stdout and stderr reach the client separately, and its exit code (or the signal that ended it) comes back last.

- It starts in the directory the client names, which has to be an absolute path (a relative one is refused before anything runs); one that cannot be entered fails the command (exit 127) instead of running it elsewhere. Without one it starts where a terminal would, falling back to `/`.
- It runs in a process group of its own, with every inherited descriptor beyond stdin, stdout and stderr closed and every signal at its default. A signal the client forwards, a timeout it asked for and a session that goes away all reach that whole group. It does not outlive the agent either: on Linux the shell is killed when the agent dies (and never starts if the agent is already gone), on Windows the whole job is.
- Output is paced exactly like a terminal's (4 MB / 1 MB), and at most 8 MB of input may wait for a command that is not reading it.
- Output takes the session's WebRTC data channel, direct or through TURN. The relay carries it only when WebRTC cannot be established - the client says so, or no channel opened within 15 s - and there it is kept below the limit the relay announces, so one busy command never holds up the device's other sessions on the relay link. A command does not start before its output has a route (`the data channel is not ready`); `dg` starts it once its channel is open, or after 10 s on the relay.
- A client may keep one session for many commands and file operations, one at a time (session mode `remote`, `dg session`): signalling and authentication happen once, not per command.
- A client may ask for no more than so much of each stream (`outputMax`, `dg exec -o`). The rest is read and dropped on the device rather than sent, so the command runs exactly as it would with all of its output read - it is never blocked or cut off by the limit - and the link carries only what the client will keep. A command that prints without end still runs until its timeout.
- The exit is reported the moment the command ends. On Linux 5.3 and later the agent waits for it as an event, so a command that has closed its output (`make > build.log 2>&1`) costs the agent nothing while it runs; elsewhere such an exit is polled for, from every 5 ms backing off to every 100 ms.
- The agent logs that a command ran - session, pid, exit code, duration - but never the command line, which can carry a password as easily as a path.

A pre-logon Windows agent and a temporary desktop share never run commands. The wire format is in [`exec`](../../docs/protocol.md#exec).

### Port forwarding

A client can reach a TCP port on the device, or on an address the device reaches, from a port on its own machine - what `ssh -L` does, and what `dg forward` uses. The client listens; for each connection that comes, the agent opens one to the target and carries the bytes both ways, end to end encrypted, over the session's data channel (or the relay, kept below its limit, when WebRTC cannot be established).

The agent connects only where `forward.allow` lets it. By default that is `localhost` - 127.0.0.0/8 and ::1 - on every port: services the device runs for itself, such as a database listening on loopback, and nothing beyond the machine. An entry is `localhost`, an IPv4 or IPv6 address, or a network in CIDR form, with an optional port or port range:

```json
"forward": {
  "allow": [
    "localhost:5432",
    "10.0.0.0/8:80-443",
    "192.168.1.20:22",
    "[fd00::]/8:22"
  ]
}
```

- Clients name targets as `localhost` or an IP address. The agent never resolves a name a client sends, so what the list allows is exactly what is reached. `localhost` is tried on 127.0.0.1, then on ::1 when that refuses and the list allows ::1.
- Some targets are refused whatever the list says: the unspecified address (0.0.0.0/8, ::), multicast, broadcast and 240.0.0.0/4. Link-local addresses (169.254.0.0/16, fe80::/10), where a cloud's metadata service answers, are reached only through an entry inside the link-local range itself: not even `0.0.0.0/0` covers them.
- A connection that does not finish within 10 s fails. A session may have 64 connections at once, each with its own flow control, so a slow application holds back its own connection and nothing else.
- A connection the client ends, or one cut short by a session that ends, reaches the target as a reset, never as an end of file: the application at the target never takes a cut-short stream for one that ended.
- A forward whose data channel goes ends its session rather than move to the relay midway.
- The agent logs each connection - target, bytes each way, how long it lasted - and each refused request, up to ten a minute per session; past that it logs how many it left out. It never logs a client's own text for a target.
- `forward.enabled: false` turns it off. The agent reads `forward` when it starts.

Who may forward at all is the session's business: a device password or a full key may, and a [scoped key](#scoped-keys) only with `forward` in its scope. A pre-logon Windows agent and a temporary desktop share never forward. The wire format is in [`forward`](../../docs/protocol.md#forward).

## Running the agent

The agent exits with an error at start-up when its configuration has not been paired, or has no usable SRP password record: pair it first (see [Command-line options](#command-line-options)).

Run the installed binary directly:

```bash
directgate -c ~/.config/directgate/agent.json
```

If built from source without installing, the binary is at `build/directgate`.

### Command-line options

```
Usage: directgate [options]
Options are:
  -d <id>       Device ID for this agent
  -u <url>      WebSocket relay URL
  -c <path>     Config JSON path
  -l <path>     Log directory path
  -t <token>    Pairing token for enrollment
  -v <number>   Set/override verbosity level (0-5)
  -g <path>     Generate a client key file and exit
  -a <path>     Authorize this agent against an existing key file and exit
  -m <org_id>   Enable organization-managed client keys for this organization (a UUID). With -e it is saved
                with the pairing; on its own it is saved into the existing config, then exit. "" disables
  -r            Rotate agent identity keypair, push new pub to API, and exit
  -w            Enable WebRTC verbose logging (works with -v)
  -i            Init config and exit
  -e            Enroll device and exit
  -s            Init SRP verifier and exit
  -h            Print version and usage
```

Common one-shot commands:

```bash
directgate -sed <id> -t <token>  # pair this device with your account and init config
directgate -sed <id> -t <token> -m <org_id>  # pair into an organization and let it manage client keys here
directgate -m <org_id>           # enable organization-managed keys on an already paired device
directgate -m ""                 # disable them again
directgate -i                    # create/update the agent config interactively
directgate -s                    # set/change the SRP password (regenerates the verifier)
directgate -r                    # rotate the agent identity keypair
```

## Systemd hardening

By default, DirectGate installs its systemd service with `PrivateTmp=true`, which gives the service isolated `/tmp` and `/var/tmp` directories. It also uses `NoNewPrivileges=false`, which is basically required to make `sudo` work correctly within remote terminal sessions (similar to how SSH works).

This default is a deliberate tradeoff between functionality and isolation. Although `NoNewPrivileges` is disabled, the agent does not execute user sessions with elevated privileges by default and drops privileges to the configured account before handling interactive workloads.

If you do not require `sudo` capabilities from remote sessions, you may set:

```ini
NoNewPrivileges=true
```

for additional hardening.

Administrators are also encouraged to apply further systemd sandboxing restrictions where appropriate, such as filesystem restrictions, capability filtering, address family restrictions, and other hardening directives based on their deployment requirements.

As with any remote access software, the appropriate hardening profile depends on the balance between functionality and security required by your environment.

## CLI client

`dg` signs in to your DirectGate account, lists the devices on it and connects
to the one you pick - the same path the workspace UI takes.

`dg -h` (also `dg --help`, `dg help` and `dg <command> -h`) prints the whole usage and exits `0`: every command and
option, the exit codes, the `dg session` and `dg mcp` protocols, the environment and examples - enough on its own for
an AI agent told to run `dg -h` first. It needs no configuration or sign-in. On a terminal headings are bold and hints
dim; piped, with `NO_COLOR` set or with `TERM=dumb` it is plain text. Arguments `dg` does not understand print a
one-line pointer to `dg -h` on stderr and exit `255`.

`-v <1-5>` writes `dg`'s log to stderr. 1 is what `dg` shows anyway, errors and warnings; 2 adds the steps of the
connection: the relay, authentication, the WebRTC route with its candidates' types, the data channel. 3 details each
step and each connection `dg forward` carries, 4 adds debugging, and 5 everything down to each frame and file chunk.
From 2 on, stderr is that log, so `dg`'s own words there - a failure, a warning, a note about the relay - are lines of
it, timestamped and tagged `<note>` like the steps around them, in the same words, but under the operation's name:
`Forward:`, `Exec:`, `Copy:`, `Move:`, `Remove:`, `Mkdir:`, `List:` or `Session:` where they would begin with
`dg: forward:`, `dg: exec:`, `dg: cp:` and so on. So is what `dg` would print on stdout when stdout is the terminal
the log is on, `dg forward`'s listening line for one. A stdout that is piped or redirected always gets its output as it is.

### Signing in

```sh
dg login
```

This runs an OAuth 2.0 authorization code flow with PKCE. The CLI opens a short-lived listener on `127.0.0.1` (ports 40777-40784), opens your browser, and exchanges the returned authorization code for a session. Tokens are written
to `~/.config/directgate/auth/auth.json` with `0600` permissions inside a `0700` directory, created on demand alongside the client key, and refreshed automatically as they expire - you only sign in again when the refresh token is gone. That includes a
sign-in ended from another device (Settings → Signed-in devices on the web): the API then refuses even an access token
that has not run out, the refresh is refused too, and `dg` forgets the dead session and starts a new sign-in - or,
without a terminal, exits telling you to run `dg login`.

The CLI holds no identity-provider configuration of its own. It knows exactly two hosts - the API and the web app - and the code exchange and refresh go through `POST /api/v1/auth/cli/token` and `/api/v1/auth/cli/refresh`, which the
API performs against the provider on its behalf. Swapping the provider therefore needs no new CLI release, and the repository carries no provider credentials.

The link it prints points at `https://directgate.io/cli-auth/start`, which forwards to the auth provider. The web app never shows this URL - `supabase-js` navigates to it from JavaScript - but the CLI has to print it, so it goes through our own domain rather than asking you to trust a raw project host. The page takes only a loopback port and a mode; it rebuilds the redirect target itself, so the link cannot be rewritten to send an authorization code elsewhere. Set `webUrl` to empty at build time and the CLI falls back to printing the provider URL directly.

On a machine with no browser (a box you reached over SSH, for example) the CLI detects the missing display - or you pass `-B` - and asks for the code to come back through `https://directgate.io/cli-auth` instead. That page hands the code to the listener when it can reach it and otherwise shows it for you to paste back into the terminal.

`dg logout` deletes the stored session; `dg whoami` prints the account it belongs to.

### Connecting

```sh
dg                # pick a device with the arrow keys, then connect
dg homelab        # connect by device name or unique prefix, in any case
dg -d <device-id> # connect by device id
dg devices        # just list the account's devices (dg ls does the same)
```

Device names match in any case. The exact spelling is tried first, then a whole name in any case, then a prefix in any case, so `dg homelab` connects to `HomeLab` even when `HomeLab-Backup` exists too. A query that fits more than one device at that step connects to none of them rather than guessing.

A device someone shared with you never takes the name of one of your own: at each step your own devices are looked at first, and a shared one is picked only when none of yours fits. Whoever shares a device chooses its name, and a password typed for `homelab` should only ever go to your `homelab`.

The picker marks each device online (green), offline (yellow) or unavailable (red) and refuses to connect to devices the backend would reject anyway - unpaired, expired enrollment, or a share invitation you have not accepted. When stdin is not a terminal it falls back to a numbered prompt.

Once a device is chosen the CLI calls `POST /api/v1/sessions/connect`, which returns the relay URL, the short-lived browser JWT, the routing key and the ICE servers in one round trip. The routing key becomes the `?rk=` query parameter on the relay WebSocket handshake; without it the relay has no route to the agent and drops the connection. The requests of one connect - the token renewal, the device list, the connect itself - share one HTTPS connection to the API, so only the first pays for the TCP and TLS handshakes. `dg forward` also sends `"kind": "forward"`, so the account's activity feed shows the connect as a forward; any other dg connect sends no kind and is recorded as a `dg` terminal by its User-Agent.

The device password is prompted for after the device is chosen and is never written to disk.

A production build of `dg` connects only to a `wss://` relay, whether the URL came from the API or from its own configuration: the first relay message carries the access token, so a plaintext relay would hand it to the network. Debug builds also accept `ws://` for local development.

`dg` exits `0` when the session ran and ended: the host closed it, or `-A` authorized the key (or found it already authorized). Anything a script has to be able to tell apart from that exits non-zero: a configuration that does not load, a device that cannot be connected, a login that did not complete (a wrong password, a host that could not prove itself), a host with nobody logged on (it serves desktop sessions only, and `dg` has no desktop client), a session broken by a protocol violation after the login, and a key the device refused.

### Staying connected

`dg` keeps a session the way the workspace does (the rules are in [WebRTC](webrtc.md#fallback) and
[the protocol](../../docs/protocol.md#dg-keeps-its-session)):

- It prefers a direct peer-to-peer channel. A terminal that could not get one stays on the relay and tries again in
  the background, and one that went through TURN keeps looking for a direct route and moves to it without losing a
  byte. A channel that goes quiet is probed and replaced.
- A relay link that drops does not end a session whose data channel is up, when the device's agent can resume it:
  the session goes on over the channel while `dg` reconnects to the relay in the background, and resumes on the new
  link. Past 60 s without a relay, or with the channel gone too, the session ends with exit 255 and says why -
  `The connection to the device was lost: ...` - a shell on the terminal `dg` has given back by then.
- `dg forward` goes further: a session it cannot resume is replaced by a new one, for up to 10 minutes (see
  [Port forwarding with dg](#port-forwarding-with-dg)).

None of it needs configuring. `-v 2` or more logs each step (`The relay link was lost`, `Resumed the session on a new
relay link`, `The session moved to a direct route`); a shell's terminal is the session's, so there they go only to the
log file. An agent from before resume ends the session with its relay link, as it always did.

### Key authentication

`dg` can authenticate with an Ed25519 key instead of typing the device password every time. The key is always tried first; the password is only reached when there is no usable key or the host refuses the one offered.

```sh
dg -g                 # generate a key at ~/.config/directgate/auth/key.json
dg -k /path/to/key.json <device>
```

`-g` writes the key `0600` inside a `0700` directory and prints the public half. `-A` then hands that public half to a device over an authenticated session - the same `admin/add-key` the workspace UI uses - so a device can be authorized from anywhere the CLI already reaches it:

```sh
dg -A                 # pick a device, authorize the key, exit
dg -A -d homelab      # or name the device
dg -A -k /path/to/other-key.json
```

Without `-d` it shows the usual device picker, headed with what it is about to do so the operator can see this is not a connection attempt. The key it adds is the one `-k` names, or the default path; with neither present it prints where the key would live and how to get one.

Since a key file holds a single identity, the key being authorized is by definition not yet authorized, so `-A` authenticates with the device password the way `ssh-copy-id` does. After that the password is no longer needed for that device.

`-S` gives the key a scope and `-L` a label, both only with `-A`:

```sh
dg -A -d homelab -S exec,files -L "claude on the laptop"   # commands and files, nothing else
dg -A -d homelab -S full                                    # widen it back to everything
```

Run again for a key that is already authorized, `-A` changes what `-S` and `-L` name and leaves the rest as it is; it says whether anything changed. A new scope ends every session the key has open on the device, so it takes effect at once.

With `-S` or `-L`, `dg` first asks the device for its key list. A device whose agent predates scoped keys does not know that request - and would authorize any key as a full one - so `dg` stops there, adds nothing and exits non-zero; update the agent, or authorize the key without `-S` and `-L`.

#### Scoped keys

A key handed to a script, a CI job or an AI agent rarely needs everything the device owner's key can do. A **scope** limits a key to the session modes it names:

| Name       | Opens                                                                    |
|------------|--------------------------------------------------------------------------|
| `exec`     | Commands: `dg exec`, and the command tools of `dg mcp`                   |
| `files`    | The file manager and transfers: `dg cp`, `ls`, `rm`, `mkdir`, `mv`, and the file tools of `dg mcp` |
| `terminal` | An interactive shell                                                     |
| `desktop`  | The remote desktop                                                       |
| `forward`  | Port forwarding: `dg forward`, to what the device's allow list allows    |
| `full`     | Everything, administration included - what a key without a scope is     |

A scoped key can never administer the device: it cannot widen itself, authorize or remove another key, or open a temporary share. The device enforces the scope itself, whatever the client asks for; a key that asks for a mode it lacks gets an error and its session ends. For an AI agent, give it its own key with only what it needs - `-S exec,files` for every `dg mcp` tool, `-S files` for one that only moves files - so its access can be narrowed or removed without touching yours (see [MCP server](#mcp-server)). A scope picks the modes, not the paths: inside them the key acts as the agent's shell user, anywhere that user can.

The workspace lists a device's keys with their scope, label and when they were added, and removes them (device menu, **Authorized keys**); removing a key ends its open sessions too. On the device itself the list is `auth.key.authorizedKeys` in `agent.json`.

A device can also authorize a key locally, without the CLI:

```sh
directgate -a /path/to/key.json
```

Without `-k`, `~/.config/directgate/auth/key.json` is used when it exists; `-k` always wins over it. The distinction matters on failure: an unusable `-k` is an error, because the key was asked for by name, while the default path simply not existing is the ordinary password-only setup.

Two things have to line up for a key attempt to happen. The key file has to load, and the device has to have published an `agentPub` during enrollment - that value comes from the API over TLS and is what the host is pinned to. A
host presenting any other identity is refused outright rather than falling back, since it is not provably the device that was asked for. A host that proves its identity but has not authorized the key is a different case: that is what the password is for, so the CLI reconnects and runs SRP instead.

The file is the same `directgate-client-key-v2` identity the agent generates and the web client loads, so one key works across all three.

### Remote operations (scripts and AI agents)

The same connection can do one thing and exit, with no terminal, no prompt and nothing on stdout but the result - so a script, a CI job or an AI agent can use a device the way it uses `ssh` and `scp`:

```sh
dg exec homelab 'df -h /'                     # stdout/stderr kept apart, exit code is the command's
echo data | dg exec homelab 'cat > /tmp/x'    # piped stdin goes to the command
dg exec homelab 'sort -u' < names.txt         # so does a file; < /dev/null is an empty input
dg exec -t 30 -C /srv/app homelab -- make test   # timeout (seconds) and directory, before the device
dg exec -o 64K homelab 'journalctl -b'        # at most 64 KB of each stream; the rest is dropped on the device
dg cp homelab:/etc/hostname .                 # download; a directory keeps the remote name
dg cp homelab:/etc/hostname -                 # download to stdout
dg cp ./build.tar homelab:/tmp/               # upload; a remote path ending in / keeps the local name
tar c src | dg cp - homelab:/tmp/src.tar      # upload from stdin
dg cp -f notes.txt homelab:/tmp/notes.txt     # -f replaces an existing file, in either direction
dg cp -r ./site homelab:/srv/                 # -r: a directory and all in it, either way; links stay links
dg ls homelab:/var/log                        # a listing; -j prints it as JSON
dg rm homelab:/tmp/old.log                    # a file or an empty directory
dg rm -r homelab:/tmp/old-build               # -r: a directory with everything in it
dg mkdir homelab:/tmp/new
dg mv homelab:/tmp/a homelab:/tmp/b           # rename on the device; an existing target is refused
dg mv homelab:/tmp/build ./build              # move here: copied, verified, then removed there
dg mv ./logs homelab:/srv/archive/            # and the other way; a file or a directory
dg ls -j                                      # the account's devices, as JSON (as does devices -j)
dg session -t 120 homelab                     # many of the above on one connection, requests on stdin
```

Each of these connects, authenticates and sets up its data channel for one operation, unless
[workers](#workers) keep connections open between them. `dg session <device>` does
that once and then runs operations one after another for as long as its caller keeps it: it writes `{"ready":true}`
on its first line, then reads one JSON request per line - `{"argv":["exec","homelab","df -h /"]}`, with an optional `"stdin"`
(text for the command) and `"max"` (bytes kept of each stream, 16 MB at most) - and answers each with a JSON line,
`{"exitCode":0,"stdout":12,"stderr":0,"truncated":false}`, followed by exactly that many bytes of stdout and then of
stderr. `argv` is any of the operations above, written as on the command line without `dg`; it names the device
exactly as `dg session` was given it (`homelab:/etc/hostname` for a path), and any other device is refused. The session ends at end of input, after 10 minutes
with no request (`-t` sets fewer seconds), and once it has lived 30 minutes - never in the middle of an operation - so
what the account may reach is checked again on the next connection. Errors that end it exit 255.

Data - file contents and command output - moves over WebRTC, direct or through TURN, like every other session's. When
no data channel opens within 10 s, or WebRTC fails outright, `dg` tells the device so and the relay carries it,
kept below the relay's per-session limit.

The operation comes first, then its options, then its operands. Each option belongs to the operations it means something to - `-f` to `cp` and `mv`, `-r` to `rm` and `cp`, `-j` to `ls`, `-t`, `-C` and `-o` to `exec` - and is refused anywhere else rather than ignored (`rm -rf` asks you to drop the `f`; nothing ever asks before removing). `exec` takes the device and then the command; whatever follows the device belongs to the command (`dg exec host ls -la` runs `ls -la`, and `--` may separate them). The file operations name the remote side the way `scp` does, as `<device>:<path>`: `cp` copies whichever way that points, so exactly one of its two arguments is remote. `mv` moves the same way across, or, with both of its arguments on one device (`homelab:/a homelab:/b`), renames there. Anything with no `<device>:` in front is local; a single letter before the colon is a Windows drive (`C:\dir`), and `./name:with:colons` is how to name a local file whose name holds a colon. Remote paths must be absolute.

Nothing is replaced without `-f`: not an existing local file a download would land on, and not an existing remote file an upload would land on. The local check happens before anything is fetched and again when the finished download is moved into place, so a file that appears in the meantime is not replaced either - the download fails and leaves it alone.

Ctrl-C (or SIGTERM) is forwarded to a running command, whose exit is still waited for; a second one ends `dg`. A command still running when its session ends - `dg` gone, the connection lost - is hung up and then killed, with its process group. Should the agent itself die, Linux kills the command's shell with it and Windows its whole job; on macOS it runs on until it ends.

Exit codes: `exec` exits with the command's own status - 128 + the signal for one ended by a signal, 137 for one killed for its timeout. A status wider than the 8 bits a shell sees, as Windows programs have, keeps its low byte, except that one whose low byte is zero becomes 1: a command that failed never reads as success. `dg` itself failing - bad arguments, signing in, connecting, a device that does not match, an agent too old to run commands (it says so) - exits 255, as ssh does. The file operations exit 0 on success and 1 when the device refuses or a local file is in the way (the reason is on stderr).

`cp -r` copies a directory and everything in it, one entry at a time, in either direction. A link is copied as a link and never followed, and files and directories keep their `rwx` permission bits - less the umask on this machine, while a directory made on a device stays open to its owner so it can be filled. As with a single file, a destination that is a directory, or ends in `/`, takes the copy under the source's own name. A copy already there is copied into only with `-f`: files are then replaced as `cp -f` replaces one and links are made again, but a directory is never replaced, nor gone into through a link that stands where it goes. An entry that fails is named on stderr and the rest is copied (exit code 1). Nesting deeper than 128 levels is refused. `dg` on Windows makes no links: a link in a tree it downloads is named and left out.

`mv` between this machine and a device - of a file or of a whole directory - copies the same way, but stops at the first failure and removes nothing. Once the copy is complete it is checked again, every entry where it was put and as what it was: the device lists the copy again, and a local copy must still be the very file `dg` wrote. Only then does the source go, entry by entry and deepest first, never with a recursive delete: a file only if it is still as it was when it was copied (as far as the device's listing of its directory tells), a directory only once it is empty. So whatever changed or appeared in the source while it moved stays where it was, with the directories that hold it, and `dg` names each one (exit code 1). `mv` does not take `/`, `.` or `..` as its source.

These never ask for a password without a terminal, so authenticate with a client key first (`dg -g`, then `dg -A -d <device>`, above). A download is written next to its destination, checked against its SHA-256 and only then moved into place; an upload is reserved on the device first and only replaces anything once it is verified there.

### Port forwarding with dg

`dg forward` reaches ports on a device from ports on this machine, until Ctrl-C:

```sh
dg forward homelab 5432                        # 127.0.0.1:5432 here reaches localhost:5432 on homelab
dg forward homelab 15432:5432                  # ... from another local port; 0 takes any free one
dg forward homelab 8080:10.0.0.5:80            # ... to an address homelab reaches, if its allow list says so
dg forward homelab '*:8080:localhost:80'       # listen on every interface here (dg warns), not just loopback
dg forward homelab /tmp/pg.sock:5432           # on a local socket instead, readable by you alone (not Windows)
dg forward homelab 15432:5432 16379:6379       # up to 16 at once
```

A spec is what `ssh -L` takes: `[<bind>:]<local port>:<host>:<port>`, with a bare `<port>` or `<local port>:<port>` for `localhost` on the device, and IPv6 addresses in brackets. `<bind>` is `localhost`, `*` or an IP address; without it `dg` listens on 127.0.0.1 only. `<host>` is `localhost` or an IP address - the device resolves no names.

`dg` binds every local port first, so one that is taken fails the command before anything connects. It then asks the device whether it would connect to each target, so one its allow list refuses fails the command at once, saying so, rather than on the first connection. Once everything listens, stdout has one line per spec, the port `dg` got for a 0 included:

```
127.0.0.1:15432 -> localhost:5432
```

With `-v 2` or more on the same terminal, that line is a line of the log instead, one that says what it is -
`Forward: listening on 127.0.0.1:15432, connections go to localhost:5432 on the device` (see
[CLI client](#cli-client)); at `-v 3` the log has each connection too, who made it and, when it ends, the bytes each
way and how long it lasted.

Each connection that comes is carried to the device as a stream of its own; one the device cannot make is closed here and said on stderr. The streams take the data channel, or the relay when WebRTC cannot be established (`dg` says so on stderr, since the relay's limit then caps the throughput). A forward is never moved to the relay midway, and a session it loses - its data channel, its relay link, the device's agent restarting - does not end it: the connections it carried are reset at both ends, `dg` says so on stderr, keeps listening, and signs in again on a new session with the key or the password it started with (it never asks again, and keeps of the password only what it derived from it, in memory). Connections made meanwhile wait in the listen backlog and are carried once the new session is up. A session it can resume instead is simply resumed, and nothing is reset. It gives up 10 minutes after the loss, after five sessions in a row that lived less than 15 s, or when the device refuses the new sign-in. Ctrl-C or SIGTERM ends it with exit 0; a device that cannot forward, a refused target, a forward that gave up or anything else that ends it exits 255. Each connection still open then is reset at both ends.

A key that is only to forward ports gets `-S forward`. `dg forward` never keeps a connection in a [worker](#workers).

### Workers

Every remote operation looks its device up, gets a relay session, authenticates and sets up a data channel before it does anything. With `workers` turned on in `client.json`, only the first one does, as with ssh's `ControlMaster`: it leaves its connection open in the background, with a worker, and the next ones use it.

```json
{
  "workers": { "count": 2, "idleSec": 300, "maxSec": 1800 }
}
```

```sh
dg exec homelab uptime            # connects, asks for the password if it has to, and leaves a worker with the connection
dg exec homelab 'df -h /'         # runs on it: no sign-in, no password
dg cp homelab:/etc/hostname .     # and so does this
dg disconnect homelab             # ends it, and any other worker for homelab
dg disconnect                     # ends all of them, whatever device they are for
```

They are off by default, and for Linux and macOS: `dg` on Windows ignores them and connects for each operation.

| Field     | Type    | Default | Description                                                                       |
|-----------|---------|---------|-----------------------------------------------------------------------------------|
| `count`   | number  | -       | Workers at once, for all devices together, 0 to 16; `0` turns them off            |
| `enabled` | boolean | -       | Optional. `false` turns them off whatever `count` is                              |
| `idleSec` | number  | `300`   | Seconds without an operation after which a worker ends, 1 to 1800                 |
| `maxSec`  | number  | `1800`  | Seconds it may live in all, 1 to 1800; an operation that is running then finishes |

A `count` above 0 is all it takes to turn them on. `"enabled": true` without a `count` means 2, and a `workers` object with neither leaves them off. `dg -i` asks for all but `maxSec`, and writes both `enabled` and `count`. `DIRECTGATE_WORKERS` in the environment is a count for the commands run there, over the config: `DIRECTGATE_WORKERS=0` turns them off. A value in the file that makes no sense stops `dg` with an error rather than being guessed at.

Each worker is a process of its own, `dg --worker`, started in the background by the operation that needed it. It has nothing but the connection: the operation itself is still the work of the `dg` you ran, so output, pipes, relative paths, Ctrl-C and exit codes are exactly what they are without it. The two talk over a Unix socket in `~/.config/directgate/run/`, which only your user can open; the process ends with the connection.

- **What shares a worker.** An operation uses only a connection it could have made itself: the same account, API and relay, the same device and the same client key. What the device is called does not matter: its id, its whole name and the start of it all lead to the same worker. A name is looked up with the API the first time it is used, and not again for as long as the worker lives. Where the device did not know that key, or there is none, it is the connection the password opened, and it serves scripts without a terminal too. `-k` uses only a connection that key opened.
- **One operation at a time on each, and as many workers as `count`.** While a worker runs an operation, another one does not wait for it: it starts a new worker, for the same device or a different one, and leaves that too. With `count` of them already there, the one that has been idle longest ends to make room; when every one of them is running something, the operation makes a connection for itself alone and leaves nothing. Without a client key every new connection asks for the password again: a worker does not hold on to it.
- **What ends one.** `idleSec`, `maxSec`, a newer worker that needs its place, `dg disconnect`, `dg logout`, authorizing a key on the device with `dg -A`, the relay or the device closing the connection, and any operation that does not end cleanly - interrupted by a second Ctrl-C, killed, its output no longer read: whatever it left running on the device ends with the connection, as it always did. `dg disconnect` lets a running operation finish first. It takes a device by its id, its whole name or any name an operation has used for it, and does not look a name up: `dg disconnect relay1` leaves `relay10` alone.
- **Nothing runs twice.** An operation whose connection is lost under it fails (exit code 255 for `exec`, 1 for the rest) and is never sent again. A connection that has been quiet is tested with the device before an operation is given to it; if there is no answer within 3 s, a new one is made and the operation runs on that. A worker that is itself stuck is waited for once, for 10 s, and then left alone: it still counts as one of `count` until its process is gone.
- **Direct when it can be.** A worker whose data channel did not open in time serves its operations over the relay, and keeps offering the device a channel while it is idle. Once one is up, and the device has taken everything sent on the relay, the operations after it run over the channel. A channel lost while an operation is attached ends the worker, as it does one that started on a channel.
- **What does not use them.** Interactive terminals, `-A`, `dg session` and `dg mcp`, which keeps connections of its own with `keep_open`.

An agent too old for remote sessions gets a connection per operation, and `dg` says so. To the account, every worker is an open session for as long as it lives, idle or not, and counts against the plan's limit of parallel sessions together with the ones in the browser. Two of them leave one of the free plan's three; set `count` with that in mind.

### MCP server

`dg mcp` serves the same operations to an AI agent as [Model Context Protocol](https://modelcontextprotocol.io) tools, over stdio: `list_devices`, `exec`, `list_directory`, `read_file`, `write_file`, `upload`, `download`, `remove`, `make_directory`, `move` and `disconnect`. A call runs `dg` again for that one operation - its own connection, authentication and end-to-end keys - unless it passes `keep_open: true`: then the connection (a `dg session`) stays open, and the device's next calls run on it without signalling or authenticating again, until `disconnect` closes it, the session's idle or lifetime limit ends it, or `dg mcp` exits. At most 8 are kept, the least recently used one closing first; a kept connection that turns out to be gone is opened again for the call, and an agent too old for sessions gets one connection per call as before. It runs on the machine the AI agent runs on - the keys never leave it - and takes the options its calls should use (`-c`, `-k`, `-a`, `-w`).

Give the AI agent a key of its own, scoped to what it needs, rather than yours - its access can then be narrowed or removed on the device without touching your own:

```sh
dg -g -k ~/.config/directgate/auth/agent-key.json
dg -A -d homelab -k ~/.config/directgate/auth/agent-key.json -S exec,files -L "claude on the laptop"
dg mcp -k ~/.config/directgate/auth/agent-key.json --root ~/projects/site
```

A tool the key's scope does not cover is refused by the device, and the call returns its error. `-S files` leaves `exec` out; `-S exec` leaves out every file tool.

`upload` and `download` touch this machine's files only inside the one directory given with `--root <dir>`; without it they are off and say so. What a device prints goes back to the model, so a planted instruction could ask for any local path - `~/.ssh` included - and the root is what bounds it: a relative `local_path` is taken from the root, every link and `..` is resolved first, and a path that ends up outside is refused, as is a download into a directory that does not exist. The tools are handed the resolved absolute path, never the model's spelling of it. A `--root` that names no directory stops the server at once. On Windows the path is normalised but links are not followed; none of the tools can create one. The remote tools (`exec`, `list_directory`, `read_file`, `write_file`, `remove`, `make_directory`, `move`) work on the device and are not affected.

For Claude Code, for example, with transfers kept to the project's own directory:

```sh
claude mcp add directgate -- dg mcp --root "$PWD"
```

or in an MCP client's JSON configuration:

```json
{ "mcpServers": { "directgate": { "command": "dg", "args": ["mcp", "--root", "/home/me/transfers"] } } }
```

`exec` returns the exit code, stdout and stderr (each cut at 128 KB) both as text and as structured content, and is an error result when the command exits non-zero. The device is asked for no more than that (`-o`), so a command that prints megabytes does not send them over the link only for them to be thrown away; a cut is reported as `truncated`. `read_file` returns UTF-8 text up to 256 KB and refuses anything larger or binary, pointing at `download`. A command gets 600 s unless the call names a `timeout_seconds`.

### Client config

`dg` runs with no config at all. A `client.json` is only needed to override the built-in endpoints:

```json
{
  "apiUrl": "https://api.directgate.io",
  "webUrl": "https://directgate.io",
  "signalingUrl": "wss://relay1.directgate.io/websock",
  "iceServers": ["stun:stun.cloudflare.com:3478"]
}
```

| Field          | Type     | Description                                              |
|----------------|----------|----------------------------------------------------------|
| `apiUrl`       | string   | Control-plane API origin                                  |
| `webUrl`       | string   | Web app origin, hosts the `/cli-auth` sign-in page        |
| `signalingUrl` | string   | Relay endpoint; normally supplied by the session envelope |
| `apiToken`     | string   | Pre-issued bearer token; replaces the browser sign-in     |
| `keyPath`      | string   | Client key file tried before the password                 |
| `iceServers`   | string[] | ICE/TURN server URLs for WebRTC (optional)                |
| `workers`      | object   | Keep connections open between remote operations: see [Workers](#workers) |

`apiUrl` and `webUrl` may also be set per shell through `DIRECTGATE_API_URL` and `DIRECTGATE_WEB_URL`, which take precedence over the config file. Their compiled-in defaults come from the CMake cache variables of the same names, so a self-hosted build ships a binary that points at its own stack - and since those are the only endpoints it carries, that is all a fork has to change.

Setting `apiToken` skips the account sign-in entirely and is the path to use for automation, where no browser is available to authorize anything.
