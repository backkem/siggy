# siggy room security scheme: `pk`

- **Extends:** siggy core protocol v1, §3 ([spec.md](../spec.md))
- **Scheme identifier and path segment:** `pk`
- **Status:** mandatory to implement

Self-certifying rooms. A room is an Ed25519 keypair generated offline, and its public key is the room's identity. The room's key signs capabilities for peers, and peers sign each request with their own key.

Nothing is registered with the relay beforehand. The relay learns which room a request is for from the capability, never from the URL (core §3.2).

## 1. Room identity

```text
room_id = room_pk                   ; 32 bytes
RoomRef = ["pk", room_pk]
peer_id = peer_pk                   ; 32 bytes
```

Applications MAY use `base64url(room_pk)` (43 characters) as a textual room identifier, for example to display or compare rooms. It never appears in relay URLs.

Using the public key directly avoids introducing an unnecessary public hash namespace.

## 2. Room authority

Every room has a fresh Ed25519 keypair:

```text
room_sk
room_pk
```

`room_sk` is generated and retained entirely by the room creator.

The relay never receives `room_sk`.

The room key SHOULD normally be unique per room.

An application backend MAY deterministically derive per-room keypairs from an application master secret.

## 3. Peer access keys and capabilities

Each participant has an Ed25519 access keypair:

```text
peer_sk
peer_pk
```

The room authority signs a capability:

```cddl
RoomCapability = [
  context:          "siggy-cap",
  version:          1,
  room_pk:          public-key,
  peer_pk:          public-key,
  role:             role,            ; 0 initiator, 1 responder
  permissions:      uint .le 3,      ; bit 0 connect, bit 1 send; other bits MUST be zero
  expiry:           unix-time,       ; valid while now < expiry
  capability_nonce: bstr .size 16,   ; random; keeps capabilities distinct
]

SignedCapability = [
  capability:    bstr .cbor RoomCapability,   ; canonical encoding (core §5)
  cap_signature: signature,
]

public-key = bstr .size 32           ; Ed25519
signature  = bstr .size 64           ; Ed25519
```

```text
cap_signature = Ed25519.sign(room_sk, capability)
```

The room creator MAY delete `room_sk` after issuing both peer capabilities.

## 4. Room creation

Room creation is entirely offline:

```text
generate room keypair
generate peer A keypair
generate peer B keypair
generate signaling_secret            ; core §4

sign capability A
sign capability B
```

Each peer receives its client credential (§5) and `signaling_secret`, usually in a credential bundle (core §4.1) with `room_scheme` = `"pk"`.

## 5. Client credential

`CredentialBundle.client_credential` is `canonical(PkClientCredential)`:

```cddl
PkClientCredential = [
  peer_sk:    bstr .size 32,                ; Ed25519 private key (RFC 8032 seed)
  capability: bstr .cbor SignedCapability,
]
```

A client MUST check that `peer_sk` corresponds to the capability's `peer_pk` before using it.

## 6. Request credential and proof

In `RequestAuth` (core §6.1):

- `credential` is the `SignedCapability`, exactly as encoded.
- `proof` is the 64-byte signature:

```text
proof = Ed25519.sign(peer_sk, canonical(RequestProof))
```

`RequestProof.credential_hash` is `SHA-256(SignedCapability)`. The signature therefore covers the capability that names the room.

## 7. Verification

**Claim** (cheap, no cryptography):

```text
decode SignedCapability and RoomCapability strictly (core §5)
assert capability.version == 1
assert room_pk and peer_pk are canonical Ed25519 point encodings, not of small order

claim = RoomAuth {
    room_id:     capability.room_pk,
    peer_id:     capability.peer_pk,
    role:        capability.role,
    permissions: capability.permissions,
    expiry:      capability.expiry,
}
```

**Verify:**

```text
verify cap_signature over the capability bytes using capability.room_pk
verify proof over canonical(RequestProof) using capability.peer_pk
```

The capability's own `room_pk` names the room. Verifying the capability with that same key is what makes rooms self-certifying. A valid capability for an existing room cannot be produced without its `room_sk`.

The request carries no signing key besides the capability's `peer_pk`. "The request signing key equals `capability.peer_pk`" therefore holds by construction.

## 8. Ed25519 verification rules

All verifiers, both relay and clients, MUST apply RFC 8032 Ed25519 verification with these rules:

- reject if `S ≥ L`;
- reject non-canonical encodings of `A` or `R`;
- reject `A` or `R` of small order;
- use the cofactorless equation `[S]B = R + [k]A`.

ed25519-dalek's `verify_strict` implements these rules. Pinning them gives identical accept and reject decisions across implementations.

## 9. Security considerations

- **Room isolation.** Access to a room requires a capability signed by that room's key, together with a signature by the capability's peer key.
- **Permissionless creation.** Anyone can create rooms. This does not let anyone enter someone else's room. Abuse of relay resources is handled by admission (core §7).
- **Key reuse.** A room creator may reuse `room_sk` as its own `peer_sk`. Capabilities and request proofs start with different context strings (`"siggy-cap"`, `"siggy-req"`), so neither signature can pass for the other.
- **Compromise.** A leaked `room_sk` lets its holder issue capabilities for that room until the room is abandoned. A leaked `peer_sk` lets its holder act as that peer until the capability expires. Rooms SHOULD NOT be reused.
- **Capability lifetime.** A capability's expiry is also how long its peer may wait for the other peer ([presence-schedule.md](presence-schedule.md)). Choose it as long as the invitation should stay usable, and no longer.
  - For invitations, follow core §4.1: short lifetimes, joining only after a user action, the short authentication string after handover, and optionally a fresh room sent over the data channel, which makes the invitation effectively single-use.
  - The relay enforces no lifetime ceiling for `pk`. The room creator's own code signs each capability.
- **Visibility.** The relay operator sees `room_pk` and `peer_pk` in request headers and bodies (core §19). They are public keys, not secrets.

## 10. Test vectors

`vectors/v1/room-pk.json`: capabilities and signatures, request proofs and signatures, claims, strict-verification edge cases (small-order keys, non-canonical `S`).
