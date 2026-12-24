[Back to README](../README.md)

# Security model

DirectGate implements a layered security architecture. Because the agent is the component that runs on your machine, the cryptography below is exactly what you can audit in this repository.

For additional detail about the threat model, trust assumptions, and frequently asked questions, see [directgate.io/security](https://directgate.io/security).

## Transport Layer Security (TLS/SSL)

All WebSocket connections use WSS (WebSocket Secure). This provides:

- Encrypted signaling channels between all components
- Server certificate verification
- Protection against man-in-the-middle attacks at the transport level

## WebRTC data channel (DTLS)

The WebRTC data channel is secured with DTLS (Datagram Transport Layer Security), providing transport-level encryption for the P2P link. Because WebRTC signaling (offer, answer, ICE candidates) is exchanged over the authenticated E2E channel after SRP authentication, embedded DTLS fingerprints are integrity-protected. This prevents relay-level or network-level manipulation of peer identity during negotiation.

Nothing is taken from a data channel in the clear. The few messages the relay sends unencrypted (`status`, `error`, `verify`, and `auth` before a session is authenticated) count only on the relay link; on a data channel the agent drops them, whatever session they name. A client of one session - a temporary share's guest, a scoped key - can therefore not end another session, nor sign in past the relay's checks and the attempts it allows.

## End-to-end encryption (AES-256-SIV)

Terminal data exchanged between agent and client is encrypted end-to-end using AES-256-SIV at the application layer, independent of transport. The keys are derived from the SRP session key via HKDF-SHA256, using the agent nonce, client nonce, and agent ID as context. Using both nonces in the derivation ensures session freshness and prevents either side from unilaterally determining the resulting encryption keys. Separate keys are derived for each direction, so traffic sent by the agent and traffic sent by the client are protected with different encryption keys.

All post-authentication traffic is protected by authenticated encryption. Each packet includes authenticated continuity metadata: a global counter plus a strictly increasing counter scoped to reliable session data, signaling, or unordered replaceable input. The receiver rejects duplicates or regressions inside each scope and transport epoch. Separate scopes prevent legitimate cross-channel reordering from invalidating keyboard input while preserving replay protection for every stream.

DirectGate additionally generates a fresh cryptographically secure random nonce for every encrypted packet. The combination of per-packet nonces and authenticated packet metadata helps prevent ciphertext repetition across otherwise identical messages. AES-SIV was chosen because it is nonce-misuse resistant by design: accidental nonce reuse does not result in the catastrophic confidentiality failures associated with conventional nonce-based AEAD modes such as AES-GCM. The design does not rely on any single mechanism for uniqueness or replay protection; packet counters, authenticated metadata, per-packet nonces, and AES-SIV's nonce-misuse resistance provide multiple independent layers of protection.

This ensures:

- The relay cannot access plaintext terminal data even when forwarding it
- The relay cannot access signaling messages, including SDP offers, answers, ICE candidates, and DTLS fingerprints
- Only the paired agent and client can decrypt session data - the relay has zero knowledge of payload contents
- End-to-end encryption is preserved across both the WebSocket relay path and the WebRTC P2P path
- Session integrity is maintained end-to-end regardless of the underlying transport
- Replay attacks, reflected packets, message tampering, payload modification, and transport-level manipulation are mitigated

## Remote desktop encryption

Remote desktop is the one subsystem that does not carry its payload inside the AES-256-SIV envelope, and it is worth stating precisely what protects it.

Desktop **control and input** messages (monitor selection, resize requests, mouse and keyboard events) are ordinary session traffic and are always AES-256-SIV encrypted like terminal and file data.

Desktop **video** depends on the active pipeline:

- **`webrtc-video`** (default, lowest latency) - H.264 is packetized into RTP and sent on a WebRTC media track, which is encrypted with **DTLS-SRTP** rather than AES-256-SIV. This is still end-to-end: the SRTP keys come from a DTLS handshake performed directly between the agent and the client, and the DTLS fingerprints that authenticate that handshake are exchanged inside the AES-SIV-protected signaling channel. A relay or TURN server therefore cannot substitute a fingerprint, insert itself into the handshake, or decrypt the stream - it sees only encrypted media.
- **`h264-datachannel`** (fallback) - H.264 chunks travel over the WebRTC data channel and are AES-256-SIV encrypted like all other session data. The agent falls back to this pipeline automatically when the media track is unavailable or fails.

The trade-off is that on the `webrtc-video` pipeline the confidentiality of the video stream rests on DTLS-SRTP (as implemented by libdatachannel) instead of the application-layer AES-SIV construction described above. The agent reports the active pipeline and its transport (`dtls-srtp` or `aes-siv-datachannel`) to the client, so you can always see which protection is in effect for a live session.

Desktop **audio** (the host's system output, when enabled) is carried the same way as `webrtc-video`: a send-only Opus track on the same DTLS-SRTP connection, so it inherits the identical end-to-end guarantee and a relay sees only encrypted media. Audio is **opt-in** - the host captures nothing until the client explicitly enables it, and only ever captures the default output device's loopback, never a microphone.

## What a desktop session can do

A desktop session necessarily has two capabilities, and it is worth being explicit about them rather than leaving them implied:

- **Screen capture** - the agent captures the display the client selects (X11/XShm on Linux, the desktop portal's PipeWire stream on GNOME/KDE Wayland, `zwlr_screencopy_manager_v1` on wlroots Wayland, DXGI Desktop Duplication with a GDI fallback on Windows, ScreenCaptureKit on macOS) for as long as the session is active.
- **Input injection** - the agent injects the mouse and keyboard events the client sends (XTest on Linux, the portal's RemoteDesktop interface on GNOME/KDE Wayland, the wlroots virtual pointer and keyboard protocols on wlroots Wayland, `SendInput` on Windows, `CGEvent` on macOS).

On GNOME and KDE Wayland the compositor additionally asks the person at the machine before the first session (and remembers the answer). X11 and wlroots compositors (labwc, Wayfire, sway - Raspberry Pi OS) have no such prompt: their capture and input interfaces are open to every application of the user's session, and the agent uses them only when the session's portal has no RemoteDesktop interface at all - never instead of a portal whose prompt was declined or went unanswered ([details](linux.md#wlroots-compositors-raspberry-pi-os-labwc-wayfire-sway)).
- **System-audio capture** (opt-in, off by default) - when the client enables it, the agent captures the default output device's loopback (the PulseAudio / PipeWire monitor on Linux, WASAPI loopback on Windows, ScreenCaptureKit on macOS) for as long as it stays enabled. It is never a microphone, it excludes the agent's own output where the platform allows, and it stops the moment the client disables it or the session ends.

Remote desktop cannot function without these; they are the feature, not a side effect. Both are constrained the same way as every other session capability:

- They are reachable only after a completed SRP-6a or Ed25519 handshake. Neither the relay nor an unauthenticated peer can start a desktop session, capture a frame, or inject an event.
- They are reachable only when the client explicitly requests desktop mode, and they stop when the session ends.
- All desktop control and input traffic is AES-256-SIV encrypted; video is encrypted as described above.
- They act as `shell.user`, the same account the terminal already runs as. A client that can start a desktop session can already run arbitrary commands as that user through the PTY, so desktop access grants no privilege that shell access does not.

## What a command session can do

A session in `exec` mode runs one command and reports its exit - the `ssh host 'command'` of DirectGate, used by `dg exec` and AI agents. It grants nothing a terminal does not: the same completed SRP-6a or Ed25519 handshake, the same `shell.user`, the same pre-logon and temporary-share refusals, and all of its traffic - the command line included - encrypted end to end. What it does add is shaped by the fact that nobody is watching a terminal:

- **Nothing inherited.** The command gets stdin, stdout and stderr and no other descriptor of the agent's - the relay socket, the TLS state, log files - whether or not they were marked close-on-exec; and every signal at its default, so nothing the agent ignores is ignored by the command.
- **No surprises in where it runs.** A directory the client names has to be absolute - a relative one would resolve against wherever the shell happens to start - and is entered as `shell.user`, after the identity change; one that cannot be entered fails the command instead of letting it run somewhere else (a `rm -rf` meant for one directory must not land in another).
- **Nothing outlives its session.** The command leads its own process group; a timeout, a forwarded signal and a session that goes away all reach everything it started there (a program that deliberately leaves the group, as a daemon does, leaves as it would under ssh). Nor does it outlive the agent: on Linux its shell is killed when the agent dies and never starts if the agent is already gone; on Windows the whole job is killed.
- **Bounded.** Output stops being read while the transport is backed up, queued input is capped, and the command line has a size limit. A client that asks for only so much of each stream (`outputMax`) gets only that: the rest is dropped on the device and never crosses the link, and a limit that is not a whole number of bytes is refused rather than read as none.
- **Logged without its secrets.** The agent records that a command ran, its pid, exit code, duration and how many bytes each stream sent - never the command line or its output.
- **A kept session is bounded too.** A `remote` session (`dg session`, MCP `keep_open`) runs one command at a time on one authentication. The client ends it after 10 minutes idle and 30 minutes in all, so access is checked again on a fresh connection at least that often; the agent ends it like any session when the relay or the client goes, and a new authentication is needed for the next.
- **A connection kept between commands is one user's, and one identity's.** With `workers` (off by default), `dg` leaves authenticated connections, each with a background process of its own, that later `dg` runs attach to ([details](configuration.md#workers)). For as long as one is open, whatever runs as that user on that machine can use it without the password - the trade ssh's `ControlPersist` makes. What bounds it:
  - It is reached through a Unix socket of mode `0600` in a directory of mode `0700`, both checked before use - a link, another owner or a group bit and nothing is kept - and both ends also ask the kernel which user is on the other.
  - The socket's name is a hash of the account, API, relay, device and client key, so an operation finds only the connection it would have made itself: one that has a key scoped to files is never handed a connection that another key, or the password in its place, opened for more. The device in that name is its id. Any other name for it is a link in the same directory, which its worker makes only after the API, asked with that account, has said which device the name means, and takes away when it ends; dg never guesses from a name that looks alike. A device renamed meanwhile is therefore found by its old name for at most as long as its worker lives. Authorizing a key with `dg -A` ends what was kept to that device before.
  - What an attached process sends is parsed, and only command, file and file-manager messages of that one session are passed on - no terminal, no desktop, no administration, no signalling.
  - The process is handed the password or key over a pipe, never in its arguments or environment, and wipes them, with the relay token, once it is signed in; the session keys stay in memory for the connection's life. It leaves no core file, and on Linux other processes of the same user cannot trace it or read its memory.
  - There are no more at once than `count` says, for all devices together, and never more than 16.
  - Each ends after 5 minutes idle and 30 minutes in all by default - neither can be set past 30 minutes, so access is checked again at least that often - and at `dg disconnect` and `dg logout`. A connection that may still have something of an interrupted command on it is ended, not reused.
- **Data off the relay.** Command output and file data move over the session's WebRTC data channel, still sealed end to end. The relay sees them only when WebRTC cannot be established, and then at no more than the limit it announces; the agent accepts that limit only from the relay link itself, never from a message a client could send.

Because an AI agent acting on a prompt it was given is still the user acting, its access should be what the user would grant a script: a client key of its own (`dg -g -k <path>`, authorized on just the devices it should reach) rather than the user's own, so it can be withdrawn by itself.

The machine the agent runs on is bounded the same way. What a device prints goes back to the model, so an instruction planted on a device - in a file, a log, a command's output - can ask for any local path, `~/.ssh` included. `dg mcp` therefore reaches no local file at all unless the user names one directory with `--root`, and then nothing outside it: every link and `..` is resolved before the check, and the transfer is handed the resolved path rather than the model's spelling of it.

### Privileged UI on Windows

There is one place where the "no more privilege than shell access" property above does **not** hold, and it deserves to be stated plainly rather than buried.

On Windows, `desktop.elevatedInput` (default **true**) lets a desktop session drive UI that `shell.user` cannot reach on their own: UAC consent prompts, Task Manager and other elevated windows, and - with `desktop.lockScreen`, also default true - the lock screen and the Ctrl+Alt+Del security screen. It works by routing the refused input through a SYSTEM helper the service spawns into the interactive session; the mechanics are in [Elevated UI and the secure desktop](windows.md#elevated-ui-and-the-secure-desktop).

**A client that can approve a UAC prompt is, in practice, an administrator on that machine, and one that can drive the lock screen can log in.** That is inherent to the feature: there is no way to show someone a consent dialog remotely and let them answer it without also letting them answer it. Enable it knowing that, or turn it off.

What the design does bound:

- The helper injects only when the input desktop is not `Default`, or when the foreground window belongs to a process of higher integrity than the agent. On the ordinary desktop with an ordinary window focused it drops the event, so a compromised agent gains nothing there that it did not already have as `shell.user`.
- The helper exists only while a desktop session is live, is spawned only by the launcher, and exits when the agent process does.
- It never parses network data. It reads only fixed-size records the agent has already validated, over unnamed channels no third process can address, so the privilege-separation rule this whole model rests on - the untrusted parser is never SYSTEM - still holds.
- `"desktop": { "elevatedInput": false }` removes the capability entirely and restores the previous behaviour: privileged UI stays visible but cannot be interacted with. `"lockScreen": false` keeps UAC working while refusing the lock screen.

`desktop.preLogon` (default **true**) is the same trade made one step earlier. While nobody is logged on there is no `shell.user` to run as, so the launcher runs the agent as SYSTEM in the console session; that is what keeps a machine which rebooted unattended reachable at all, and an operator who can reach its logon screen can sign in to it. The exposure is bounded on purpose: such an agent serves `desktop` sessions only - never a terminal, never the file manager - it is retired the moment anyone logs on, and the flag that puts it in that mode is refused by any process that is not actually LocalSystem. `"desktop": { "preLogon": false }` gives up remote recovery in exchange for a machine that is simply dark until someone signs in at the keyboard. See [Reaching a machine before anyone logs on](windows.md#reaching-a-machine-before-anyone-logs-on).

Two more things to be aware of when deciding whether to enable desktop access at all:

- The agent does **not** display a local on-screen indicator while a desktop session is live. Someone physically at the machine has no built-in signal that a session is active. Treat desktop access exactly as you treat shell access, and be deliberate about enabling it on shared or multi-user machines where the person at the keyboard may not be the person who configured the agent.
- On macOS the operating system enforces its own Screen Recording and Accessibility permissions, which must be granted to the agent before capture or input will work at all.

## What a forwarding session can do

A session in `forward` mode carries TCP connections from ports on the client's machine to targets the device connects to - the `ssh -L` of DirectGate, used by `dg forward` ([details](configuration.md#port-forwarding)). It takes the same completed SRP-6a or Ed25519 handshake as any session, and every byte of every connection is sealed end to end. What it reaches is narrower than a terminal, on purpose: a device that serves a database to itself on loopback should not become a way into the network it sits on.

- **The device decides where.** The agent connects only where its own `forward.allow` lets it, and by default that is the machine itself (127.0.0.0/8, ::1). The client cannot widen it, and nothing in the API or on the relay can either.
- **Exactly what the list says.** A client names a target as `localhost` or an IP address; the agent never resolves a name it was sent, so DNS cannot make an allowed name point somewhere else, and what the list allows is what is reached. The unspecified address, multicast, broadcast and 240.0.0.0/4 are refused whatever the list says. Link-local addresses (169.254.0.0/16, fe80::/10), where a cloud's metadata service hands out the machine's credentials, are reached only through an entry inside the link-local range itself - not through `0.0.0.0/0` or any other wide one.
- **Its own scope.** A [scoped key](#scoped-keys) forwards only with `forward` in its scope, and a key that has only `forward` gets no shell, no files and no desktop. A pre-logon Windows agent and a temporary desktop share never forward, and `forward.enabled: false` stops the device from offering it at all.
- **Bounded.** A session has at most 64 connections; each direction of each is flow-controlled - at most 1 MB granted per connection, 4 MB to all of a session's together, with a floor of 64 KB for one that has nothing left - so what a client can make the agent hold for it stays under 8 MB. A connect that does not finish within 10 s fails. On the relay the traffic is kept below the limit the relay announces, like command output.
- **No half-truths at the target.** A connection the client ends, or one a session cut short, reaches the target as a reset, never as an end of file, so a service never takes a truncated request for a whole one. A data channel that goes ends the session instead of moving to the relay midway, where a gap in a stream would go unseen.
- **Strict.** Bytes beyond what was granted, a stream that never was, an id used twice or a malformed number ends the session as a protocol violation; a refused open spends its id like one that opened.
- **Logged without what it carries.** The agent records each connection - target as it parsed it, bytes each way, duration - and refused requests up to ten a minute per session, the rest as a count. It never logs the data, nor a client's own spelling of a target, which could carry escape sequences into a terminal reading the log.

The connections are made by the agent's own process, as the account it runs as. A service on the device that trusts every local caller - many do on loopback - trusts a forwarding client the same way; that is the reason the allow list starts at loopback rather than at nothing, and the reason it should be no wider than the targets clients really need.

## SRP-6a authentication

Authentication uses SRP-6a (Secure Remote Password). No password is ever transmitted in any form:

1. Client sends SRP public value `A` and client `nonce` (`auth/hello`)
2. Agent responds with `salt`, `B`, agent `nonce`, and credential `suite` (`auth/challenge`)
3. Client sends SRP proof `M1` (`auth/proof`)
4. Agent verifies `M1`, replies with `M2` (`auth/result`)
5. Client verifies `M2` before enabling encryption
6. Both sides derive E2E keys from the SRP session key `K` via HKDF-SHA256
7. On success: agent starts the PTY, client enables encrypted terminal I/O

The credential `suite` (advertised in `auth/challenge`) pins both the `x` derivation and the proof transcript. Under the current suite (`1`), the agent and client nonces are folded into the `M1`/`M2` transcript in addition to seeding the E2E HKDF salt. Because the nonces are now covered by the mutually verified proof, a relay that tampers with either nonce in transit is rejected at authentication - it can no longer silently force the two sides to derive mismatched keys. The agent, the native client, and the browser client all require this exact suite; there is no legacy fallback, so a device enrolled under an earlier scheme must re-run SRP password setup to regenerate its credential.

The secret half of the exchange - the private exponents `a` and `b`, the password's `x`, the values computed from them - is exponentiated in constant time by the agent and by `dg`, and cleansed from memory when it is done with, so another process on the machine can read neither the CPU cache nor freed memory for it.

**What `dg forward` keeps.** A forward signs in again by itself when its connection is replaced, so `dg` holds on to `x`, the scrypt result its password sign-in used, for the forward's life - never the password. That value is worth as much as the password to this device, so it is kept out of reach: it is never written to a file and is cleansed when the forward ends. On Linux and macOS the process writes no core file, and on Linux it also refuses to be traced by the user's other programs. On Windows `x` is encrypted in place with a key the system holds for this process (`CryptProtectMemory`) except for the moment a sign-in reads it, crash reports carry no heap, and the process denies the user's other programs the rights to read its memory, duplicate its handles or start threads in it. This stops other programs, page files, dumps and memory images; it does not stop code that already runs inside `dg`, nor an administrator, who can take any process over. The `dg` [workers](configuration.md#workers) are closed the same way. A forward signed in with a key keeps no such value at all.

After step 6, the client initiates WebRTC P2P negotiation in parallel with the active terminal session. The P2P link uses DTLS-secured WebRTC data channels for transport, and the payload is additionally protected by AES-256-SIV using keys derived from the SRP session key.

## Key-based authorization (optional)

In addition to SRP, the agent supports Ed25519 key authorization. The agent holds an identity keypair (`agentIdentity`) and a list of `authorizedKeys`; clients can be authorized by public key, and new keys can be added at runtime over the authenticated channel (`admin/add-key`), just like `ssh-copy-id` does. See [Configuration](configuration.md).

### Scoped keys

A key on the local list can be limited to some session modes - `exec`, `files`, `terminal`, `desktop`, `forward` - so a key handed to a script or an AI agent opens only what it was given (see [Configuration](configuration.md#scoped-keys)). The properties it rests on:

- **The device decides.** The scope lives next to the key in `agent.json` and nowhere else: not in the key file, not in the API, not on the relay. Whoever holds the key cannot change what it opens; only a full session on the device - the owner's password or a key without a scope - can, through `admin/add-key`.
- **One choke point.** Every mode starts in the same function, whatever asked for it - a `cmd/start`, or a mode named before the login - and that is where a scoped session is held to its scope. A mode the key lacks ends the session. `remote` mode serves commands and file operations from one session, so each of its requests is checked again against the key.
- **No administration.** A scoped session is refused every `admin` action: it cannot widen its own key, add, list or remove another, or open a temporary desktop share.
- **Fails closed.** An entry the agent cannot read - an unknown scope name, an empty or repeated one, `full` next to another name, an object without a `scope` - is skipped, not taken as a full key, and a malformed `scope` in a request is refused, never read as none. Full keys are still written as plain strings, and a scoped one as an object an older agent cannot read as a key, so rolling the agent back drops scoped keys instead of widening them.
- **Changes take effect at once.** The key is looked up again when its proof verifies, so a key removed or narrowed since the hello gets what the list says at that moment. A new scope, or a removal, ends every session the key opened, on the relay and on direct WebRTC alike, and holds in memory even when the config file cannot be written.

A scope narrows what the key can open, not what is done inside it: an `exec` key runs commands, and a `files` key reaches files, as the agent's shell user and with that user's rights, anywhere that user can. (`dg mcp --root` bounds the other end - the files of the machine the AI agent runs on.) Removing the key ends its access, which, as with any credential, does not undo what was already done with it.

### Organization-managed keys

A device enrolled into an organization can also accept the client keys the organization approved for it, from a lease the agent fetches from the API (the contract is in the superproject's `docs/enroll.md`, *Managed Key Lease*). It does so only when the device's operator allowed it, on the device:

- The allowance is the organization id the operator gives on the command line, `directgate -sed <id> -t <token> -m <org_id>` at pairing (the config does not exist before it, so it is saved with the pairing) or `directgate -m <org_id>` later. It is stored as `auth.key.managedOrganizationId`, and nothing but `-m` changes it: no API response, no re-pairing without `-m`, no revoked enrollment. `-m ""` takes it back. The id is checked as a UUID before the pairing token is spent.
- It names one organization. The lease applies only while the enrollment's `organizationId`, which the API reports, is that organization. An API that names an organization the operator did not allow - on a personal device, or a different one on an organization device - gets no worker, no request and no lease: it can switch managed keys off, never on.
- It lives at the trust level of `authorizedKeys`, in the same file: whoever can write it can already authorize any key directly. That is also why the pre-logon agent honours it like the local list (desktop only, see [Windows](windows.md)).
- The lease is volatile. It is never written to `agent.json` and never merged into the local `authorizedKeys`, which stay the device owner's list. A key on both lists is a local login.
- It is fetched about once a minute by a worker thread, never on the event loop, under the same endpoint rule as pairing (HTTPS in production builds), authenticated with the device refresh token. A device without the allowance runs no worker and makes no request.
- It is enforced on the agent's monotonic clock: a lease holds for at most five minutes from the moment it arrived, whatever its timestamps say, so neither a wrong host clock nor an unreachable API stretches access past that. A transient failure keeps the lease to that deadline. An explicit refusal from the API (enrollment revoked or expired, device not organization-managed, invalid refresh token) drops it at once; a `4xx` without the API's code, as a CDN or WAF in front of it answers, counts as transient.
- A managed key is checked at the key-auth hello and again after the proof verifies, so a key the lease dropped in between never starts the mode it asked for.
- A session that authenticated with a managed key is rechecked on every housekeeping pass, including on direct WebRTC, and closed when the lease drops its key, expires, or the organization enrollment ends (a terminal refresh clears `organizationId`). It is refused every `admin` action: it cannot add a key to the local list or manage temporary desktop shares.

What this changes in the trust model: on a device whose operator has not allowed managed keys - every personal device, and any organization device whose operator did not give its id with `-m` - the control plane still cannot open a session, even fully compromised, because SRP verifiers and authorized keys live only on the host and in the browser. On a device whose operator allowed them, the API, and anyone holding an approving account of that organization, decide which client keys get a shell. That is the feature, and the operator's allowance is the consent to it: a compromise of either then reaches those devices. The API binds an approval to the exact key the approver was shown, so a key swapped in after the review is not approved with it. Two limits remain: a managed session has the same shell as any other, so removing a key ends access but does not undo what was done with it; and SRP stays enabled on organization devices, so offboarding also has to cover any SRP password the member knows.

## Relay-visible metadata

End-to-end encryption protects payload contents, not routing metadata. The relay necessarily sees the device ID / routing key used to pair endpoints, source IP addresses, connection timing, and traffic volume carried through the relay. This metadata exposure is inherent to the relay design; "zero knowledge" refers to terminal, file, editor, and signaling payload contents.

## Unencrypted control messages

A limited number of operational control messages are intentionally excluded from the session-level end-to-end encryption scheme. Relay-generated messages such as errors, status updates, disconnect notifications, and verification acknowledgements cannot be end-to-end encrypted because the relay does not possess the session encryption keys.

The `verify` protocol is connection-level authorization traffic exchanged directly between the agent and relay. The agent sends `verify/update` when its relay access token is refreshed, and the relay responds with `verify/ack`. Because `verify/update` contains an access token, its confidentiality depends on the TLS-protected `wss://` connection.

These operational messages do not contain terminal output, file contents, session encryption keys, or other end-to-end session data. A compromised relay may forge, drop, or modify them, but their effects are limited to authorization failure, incorrect status reporting, or denial of service. A compromised relay already has the ability to delay packets or terminate connections.

That includes the `lost` mark on a relay's `status: "closed"`, which lets a desktop with a working data channel outlive its relay route for up to 60 s instead of ending at once. A relay that forged it would gain nothing it does not have already: it could just as well withhold the `closed` entirely. What the mark must never do is soften a sign-out, so the relay only sets it when the client's socket went away on its own - never when the relay itself closed the client - and the host bounds every detached session to 60 s, its data channel and its enrollment, however it got there. A detached session never sends to the relay and takes nothing from it, so a relay that hands its id to another client reaches nothing of it.

Such a session can be taken back by its client on a new relay socket ([session resume](../../docs/protocol.md#session-resume)) instead of being re-authenticated. The request travels in the clear, as all `auth` does, but what decides it is a proof sealed with the session's own end-to-end keys, which the relay never has: it names the session, the new socket's id and the device, and passes the session's replay window, so it is good once and nowhere else. The relay cannot forge one, replay one, or move a session to a socket of its choosing. The host answers with a sealed proof of its own, so the client does not take the relay's word for an `ok` either. Resume adds no way around a sign-out: the new socket still passes the relay's token and sign-out checks, and a detached session still ends 60 s after it lost its route. Only an authenticated desktop with its data channel up can be resumed; a temporary share's guest never can.

Both ends hold the relay to exactly that. Before authentication the relay is the only party that can speak, so `dg` accepts only the handshake's own messages from it - `auth`, the relay's `cmd` start, `status`, `error` and `keepalive` - and treats anything else (terminal data, a file transfer, WebRTC signaling, an `admin` verdict) as a protocol violation instead of writing it to the terminal or the working directory. After authentication every message from the host must be encrypted; only the relay's own `error` and `status` notices may still arrive in the clear. Text that reaches the screen from the relay or from another account - error reasons, the names and owners of shared devices - is shown with control characters replaced, so it cannot act as terminal escape sequences.

## Operational checklist

- **TLS encryption** - all WebSocket connections use WSS
- **WebRTC DTLS** - the P2P data channel is additionally secured by DTLS
- **End-to-end encryption** - terminal data, file contents, and editor data is AES-256-SIV encrypted between agent and client; neither the relay nor any intermediary can access plaintext
- **Remote desktop** - control and input are AES-256-SIV encrypted; video is end-to-end encrypted with DTLS-SRTP on the media channel (fingerprints authenticated over the AES-SIV channel), so the relay cannot decrypt it either
- **SRP-6a auth** - password proof exchange without ever sending the plaintext password
- **Continuity counter** - each encrypted packet carries a monotonic counter to prevent replay attacks
- **Zero-knowledge payloads** - in relay mode, the server is cryptographically incapable of decrypting session data, but necessarily sees the routing and traffic metadata described above
- **P2P bypass** - when the WebRTC channel is active, terminal data does not pass through the relay at all
- The agent allows to set any password you want and it is up to you to use strong passwords for SRP credentials (according to NIST, 15+ characters is recommended). Repeated failed proofs are throttled with a doubling delay, which slows guessing but is no substitute for a strong password. Only a sign-in with the owner's own credential - the password, or a key without a scope - clears the failures, or an hour without another one; a scoped key, an organization's key or a share clears nothing, so nobody holding one can use it to guess the password at full speed
- Review the `shell.user` permissions in the agent configuration - the agent grants shell access as that user
- A desktop session can capture the screen and inject mouse/keyboard input as `shell.user`, with no local on-screen indicator; it requires authentication, and grants no privilege the terminal does not already grant
- Port forwarding reaches only what `forward.allow` lists - by default the device's own loopback; widen it to the targets clients need and no further, or turn it off with `forward.enabled: false`
- Keep the agent updated through the package repositories (or build from source) so you receive security fixes

## Cloud side

The cloud side - account management, device pairing, and the signaling/relay service is operated by [directgate.io](https://directgate.io) and is not part of this repository. Using the hosted web client requires trust in that service, as with any SaaS platform; the agent's job is to make sure the relay never sees your plaintext.

## Read more about security

Visit [directgate.io/security](https://directgate.io/security) for the threat model and FAQ.

## Reporting security issues

If you find a security issue, please report it to [security@directgate.io](mailto:security@directgate.io).
