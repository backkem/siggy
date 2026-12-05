# siggy convention: passkey-derived keys

- **Extends:** siggy core protocol v1, §3 and §4 ([spec.md](../spec.md)); room security scheme `pk` ([room-pk.md](room-pk.md))
- **Implementation:** built. Rust: `siggy-passkey` (the derivation; the application supplies the root, §1). TypeScript: `@siggy/client` (the derivation, and the browser ceremony of §1). Both are checked against `vectors/v1/passkey-keys.json` (§8).
- **Kind:** client convention (optional)
- **Upstream:**
  - WebAuthn Level 3, the `prf` extension;
  - CTAP 2.1, the `hmac-secret` extension;
  - RFC 5869 (HKDF).

One passkey yields every siggy key a user needs. Any device on which the passkey is available derives the same rooms, secrets and capabilities. The passkey provider's sync (for example a platform keychain or password manager) makes it available across devices.

The user's devices can therefore reach each other with:

- no pairing step;
- no credentials to distribute;
- no server-side state.

Every room this convention derives is an ordinary `pk` room (room-pk.md). The relay sees nothing of the passkey: no assertion, no public key, no origin. Passkeys reach siggy only this way.

Combined with admission (core §7) and the presence schedule ([presence-schedule.md](presence-schedule.md)), this gives passkey-to-P2P for any app.

## 1. Root secret

**Registration.** The client creates a credential with `navigator.credentials.create()`:

```text
extensions:             { prf: {} }
authenticatorSelection: { residentKey: "required", userVerification: "required" }
rp:                     { id: <RP ID>, name: <the application's name> }
user:                   { id: <16 random bytes>, name: <shown to the user>, displayName: <shown to the user> }
pubKeyCredParams:       Ed25519 (-8), ES256 (-7), RS256 (-257)
```

- It MUST check `getClientExtensionResults().prf.enabled`. A credential without PRF support cannot be used, and the client tells the user so.
- The credential MUST be discoverable (`residentKey: "required"`). Evaluation then needs no credential ID, so a device stores nothing at all.
- `user.id` is random and means nothing to siggy. The credential's public key is not used (§7).

**Evaluation.** The client calls `navigator.credentials.get()` with:

```text
allowCredentials: []                                           ; discoverable credentials only
extensions:       { prf: { eval: { first: UTF8("siggy/v1/root") } } }
userVerification: "required"
```

```text
root = getClientExtensionResults().prf.results.first          ; 32 bytes
```

- **User verification MUST be required,** and the client MUST check that the assertion's authenticator data has the UV flag (bit 2 of the flags byte). `hmac-secret` authenticators keep two secrets per credential, one used when user verification happens and one when it does not, so the PRF output differs between the two cases. A root from an assertion without UV would name other rooms.
- A client MUST refuse a result whose `first` is missing or not 32 bytes long.
- **Salt isolation.** The browser turns the input into the authenticator salt `SHA-256("WebAuthn PRF" ‖ 0x00 ‖ input)`. This isolates web PRF use from other uses of the same authenticator.
- **Several passkeys.** A user with more than one passkey for the RP ID picks one in the browser's prompt. Each passkey gives a different root, hence different rooms; the fingerprint (§6) shows which one was used.
- **Scope.** The passkey's RP ID, not the origin, limits who can evaluate it. Every origin the RP ID covers, every origin allowed through WebAuthn Related Origin Requests, and every native app associated with the RP ID can derive the same root, and so every key below.
  - An RP ID equal to the app's exact host is RECOMMENDED: `app.example.com` for `https://app.example.com`.
  - A parent domain that other applications share (`example.com`) SHOULD NOT be the RP ID.
- **One ceremony per session.** The input is fixed, so a single ceremony yields the root. Clients keep `root`, and the keys derived from it, in memory only as long as needed, and zeroize them afterwards.
- **Key custody.** Zeroization in JavaScript is best effort: engines may copy byte arrays, and the garbage collector frees them when it chooses. Where the platform allows, clients therefore:
  - import each derived key as a non-extractable Web Crypto key as soon as it is derived: seeds as Ed25519 private keys, `signaling_secret` as an HKDF or HMAC key;
  - keep only that key, and persist it, if at all, only in that form, for example in IndexedDB.

  Script injected later can still use such keys while it runs, but cannot copy them out. Some derivations need raw bytes, for example the E2E key schedule (core §10.2), so this narrows exposure rather than removing it.
- **Native platforms** reach the same PRF through their own authenticator APIs (CTAP 2.1 `hmac-secret`, with the salt above). An SDK that cannot run the ceremony takes the 32-byte root from the application.
- **Other uses.** Other uses of the same passkey pick other PRF inputs, so they never see this root.

## 2. Derivation

```text
PRK = HKDF-Extract(salt = "siggy-passkey-v1", IKM = root)        ; HKDF with SHA-256
```

For a room label `ℓ` and a generation `g`:

```cddl
PasskeyInfo = [
  context:    "siggy-passkey",
  version:    1,
  purpose:    "room" / "initiator" / "responder" / "signaling",
  label:      tstr,                            ; 1 to 256 bytes of UTF-8
  generation: uint .le 9007199254740991,       ; 0 unless the room was rotated; at most 2^53 − 1
]
```

```text
info(p)          = canonical(PasskeyInfo with purpose p, label ℓ, generation g)     ; core §5

room_seed        = HKDF-Expand(PRK, info("room"),      32)    ; room_sk (RFC 8032 seed); room_pk follows
initiator_seed   = HKDF-Expand(PRK, info("initiator"), 32)    ; peer_sk of the initiator role
responder_seed   = HKDF-Expand(PRK, info("responder"), 32)    ; peer_sk of the responder role
signaling_secret = HKDF-Expand(PRK, info("signaling"), 32)
```

- Every holder of the passkey derives all of a room's keys, for both roles.
- Increasing `g` rotates a room, for example after a suspected compromise of that room.
- A label outside 1 to 256 bytes, or a generation above 2⁵³ − 1, derives nothing: implementations refuse it.
- The room is the `pk` room `["pk", room_pk]` (room-pk.md §1). Everything keyed by the room's `signaling_secret` follows as for any room: the E2E master key (core §10.2), the presence schedule's phase, and the doorbell's ring keys ([doorbell.md](doorbell.md) §4).

## 3. Capabilities on demand

A holder can derive `room_sk`, so it mints capabilities locally whenever it needs one (room-pk.md §3). Nothing is distributed.

- A device mints a capability for its own role: `peer_pk` from that role's seed, `permissions` 3 (connect and send).
- Clients SHOULD mint short-lived capabilities, for example valid for one hour to one day. The expiry also bounds how long a session waits for the other peer (room-pk.md §9); a device that waits longer mints a new capability and starts a new session when the old authorization expires.
- `capability_nonce` is random. Capabilities do not need to match across devices.
- The credential bundle (core §4.1) is built locally, with `room_scheme` `"pk"`. It never has to leave the device.

## 4. Roles

A room has two roles. Two devices that take the same role never meet: both listen on one channel and send to the other.

**Names.** An application identifier `app` and every device name are UTF-8 strings of at least one byte that contain no `/`. A label built from them is at most 256 bytes (§2). The `/` rule makes every label below name exactly one room: a label can be split back into its parts.

- **Pair rooms** (RECOMMENDED for device-to-device connections).
  - The label is `app "/pair/" a "/" b`, where `a` and `b` are the two devices' names and `a` sorts before `b` bytewise. A device cannot pair with itself: `a ≠ b`.
  - Device `a` is the initiator and device `b` the responder.
  - Each device computes the room from its own name and the other device's name alone.
- **Home rooms.**
  - The label is `app "/home/" d`. Device `d` listens as the responder, and any other device calls in as the initiator.
  - This is simpler, but callers contend for the initiator role. A second caller at the same moment disrupts the first: its fresh ephemeral key looks like a restart of the initiator (core §10.1), and the two callers keep restarting `d`.
  - SDKs that see the peer's key change repeatedly report role contention and back off (core §13.2). Hosts with counters also limit each role's connections per room (core §16), so callers beyond that limit are refused.
  - Pair rooms have one device per role, and avoid contention. Home rooms suit devices that are called by one other device at a time.

Other rules:

- **Device names** are stable, unique per user and app-defined, for example chosen at setup. How devices learn each other's names is out of scope. Options include app sync, user entry or a QR code. Names are not secret.
- **Application identifiers** SHOULD be reverse domain names (for example `com.example.notes`), so that several apps sharing one RP ID never collide.
- **Generations** apply per label (§2). How devices agree on a room's generation is the application's, as with names.

## 5. End to end (informative)

```text
passkey ceremony, with user verification           → root
root, label "com.example.notes/pair/laptop/phone"  → room keys and signaling_secret
mint a capability for this device's role           → bundle, built locally
Info, then admission (ticket or pow)               → connect, following the presence schedule or the doorbell
greeting                                           → WebRTC → handover
```

## 6. Availability and portability

- PRF support varies by platform and authenticator. Clients check it at registration (§1).
- A synced passkey is expected to give the same PRF output on every device. Real-world reports show different outputs in some cross-device flows, so clients MUST NOT assume portability.
- Clients SHOULD display a fingerprint so users can compare two devices:

  ```text
  fingerprint = SHA-256(room_pk)[0..8]     ; room_pk of the label app "/fingerprint", generation 0
  ```

  It is shown as 16 lowercase hexadecimal digits in four groups of four, separated by spaces, for example `3f2a 9c01 77de 0b45`. Two devices that show the same fingerprint for an app derived the same root. The label `app "/fingerprint"` names no room that is ever used.
- Losing the passkey loses the derived keys. The user's rooms change once a new passkey is set up. Nothing else in siggy depends on the old keys.

## 7. Security considerations

- **Root exposure.** Anyone able to run script on an origin that can evaluate the PRF (§1) while the user completes a ceremony can derive every key. Standard web hardening (a strict Content Security Policy, no third-party script) applies.
- **Long-lived rooms.** Room keys and `signaling_secret` stay the same across sessions.
  - Each session's ephemeral keys (core §10.1) still give it fresh AES-GCM keys and nonces.
  - A later leak of the root or of `signaling_secret` does not decrypt recorded sessions, apart from their `hello` messages, which carry nothing. It does let its holder act as either peer of every derived room, until the room is rotated (§2), and forge doorbell rings for it (doorbell.md §14).
- **Linkability.** The relay sees the same `room_pk` every time a device pair connects, so it can link their sessions over time. Applications that care can put a period (for example the month) in the label, and try the previous period during a short grace window.
- **Compromise.**
  - A leaked root exposes every room derived from it. Recovery means a new passkey.
  - A single leaked room key is recovered by increasing that label's generation.
- **The passkey's own key.** This convention does not use the passkey's public key or its signatures: assertions stay in the browser, and the relay never sees anything from the ceremony. The fingerprint (§6) is the only thing derived from the root that users see.

## 8. Test vectors

`vectors/v1/passkey-keys.json`, generated by `dev/vectors` and read by both SDKs:

- `derive`: from fixed roots, labels and generations: the PRK, the four `info` encodings, the seeds, `room_pk`, both `peer_pk`s and `signaling_secret`;
- `labels`: pair and home labels from names, with the caller's role in a pair room;
- `invalid_labels`: names and labels that derive nothing (empty, a `/`, a device paired with itself, too long), and a generation above 2⁵³ − 1;
- `fingerprints`: fingerprints, as bytes and as text.
