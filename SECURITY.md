# Security Policy

LANS is a virtual LAN (L2 overlay) for small groups. Its cryptography and
network protocol are home-grown and have **not** undergone an external audit.
Do not treat LANS as a hardened enterprise VPN.

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories
("Report a vulnerability" in the repository Security tab). Do not open a
public issue for an unpatched vulnerability. Include reproduction steps,
affected version/commit and impact; we will confirm receipt and coordinate a
fix and disclosure.

## Supported versions

Security fixes are applied to the latest published release on `main`.

## What is protected

- End-to-end encrypted Ethernet frames: X25519 key agreement +
  ChaCha20-Poly1305 with per-session ephemeral keys, rekeying every 5 minutes
  by default. A passive relay or internet observer sees only metadata.
- Lobby passwords use salted PBKDF2-HMAC-SHA256 (100 000 iterations). Legacy
  unsalted SHA-256 hashes from older state files are still accepted and are
  transparently upgraded to PBKDF2 after the next successful join.
- Steam network passwords use challenge-response
  (`HMAC-SHA256(PBKDF2(password), random challenge)`); the verifier is never
  sent in HELLO. Steam hosts can require manual guest approval, and the policy
  survives manual handoff/automatic host migration. Guests approved by the host
  are remembered per network token in `steam-approved.json` and admitted on the
  next join; kick/deny removes the approval.
- Session tokens and relay tokens are stored hashed on the server; the client
  never sends the raw session token to the UDP relay.
- Settings secrets (`host_token`, share codes) and the Auto-connect password
  (`saved_password`) are encrypted at rest with Windows DPAPI. Plaintext
  passwords are never written.
- While a Steam network is running, the host advertises a searchable Steam
  lobby (`Invisible`) whose metadata contains the host Steam ID, network
  token, network name and password/approval flags. The LANS watcher lists only lobbies hosted by
  Steam friends, but the metadata is readable by any client that enumerates
  lobbies for the shared test AppID; the token is not a password and joining
  still requires the network password and/or host approval when enabled. Lobby
  metadata never contains the password itself.
- Each installation has a persistent X25519-based Node ID (stored in
  `identity.key`); the UI shows a short fingerprint for out-of-band checks.
  First-seen peers are remembered in `known_peers.json`; a new Node ID/name is
  highlighted with a warning in the journal so the user can verify it.
- The Windows helper service `LANSHelper` accepts local named-pipe requests
  only from the installed `LANS.exe` in the active console session and launches
  the privileged worker with that user's elevated token; it does not accept
  arbitrary commands. If the service is unavailable, the worker is started via
  the normal UAC prompt.
- The GUI warns when a custom lobby URL uses plain `http://` outside localhost.
- Update manifests are signed with Ed25519 and verified with a key embedded in
  the app; the downloaded installer is checked by SHA-256 before launch.

## Known limitations / threat model

- A malicious member who knows the share code and password is inside the
  virtual L2 segment: they can sniff broadcast/multicast traffic and perform
  ARP spoofing against other members. Only invite people you trust.
- The lobby server/host is a trusted party for membership and host transfer.
  Persistent fingerprints help manual verification, but there is no global
  identity directory or automated key transparency.
- Automatic host migration is best-effort and has no consensus/epoch fencing;
  a network partition can produce two independent hosts. Manual handoff uses
  a two-phase ACK/commit protocol but is not a formal Byzantine agreement.
- HTTP lobby API has no built-in TLS. Always put a public server behind
  Caddy/HTTPS. The built-in local server always listens on LAN
  (`0.0.0.0:8080`, UDP relay `40000`) and is intended only for a trusted local
  network, never for exposure to the internet.
- No Authenticode certificate is currently used; Windows SmartScreen may warn.
- Diagnostics exports redact share codes but still contain peer names, IPs
  and journal messages; review before sharing.
- The Steam transport depends on the unofficial test AppID 480 and on a
  running Steam client.
- Dependency auditing runs in CI (`rustsec/audit-check`). Deterministic fuzz
  smoke tests cover random/mutated frames, wire messages, relay datagrams and
  share codes, but there is no coverage-guided fuzzing or formal verification.
- Weak network passwords are still guessable offline if an attacker captures
  a Steam challenge/response transcript (PBKDF2 raises the cost); use strong
  passwords. A PAKE (SPAKE2/OPAQUE) is not implemented.
- Steam metadata files (`steam-approved.json`, `steam-known.json`,
  `steam-leases.json`) store peer names, Steam IDs, virtual octets and network
  tokens in the user profile without encryption; they are used for guest
  approvals, host-migration discovery and sticky virtual IPs.
