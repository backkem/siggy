# siggy convention: presence schedule

- **Extends:** siggy core protocol v1, §13 ([spec.md](../spec.md))
- **Kind:** client convention (optional)
- **Interoperability:** two clients that are online at different times meet without an agreed time if both follow this convention, or if one of them stays connected continuously.

WebRTC needs both peers online at the same time, and the relay buffers nothing (core §13). Two peers that are online together meet through the core's greeting alone. This convention covers the other case: peers that come online at different times, for example when an invitation is opened minutes or hours after it was sent.

Each peer connects on a schedule derived from the room's key material. The schedules make the two peers' connections overlap, without any agreed time, and a peer connects less often the longer it waits.

Relays are unaware of this convention. It only shapes when clients connect.

## 1. Clock

Times are the device's clock, which the operating system keeps synchronized (core §9).

A relay's `Date` header ([binding-https-ws.md](binding-https-ws.md) §8) can tell a client that its clock is off, so that it can warn the user. It never shifts the schedule.

## 2. Slots

Slots lie on lattices shared by both peers:

```text
phase    = u64be(HKDF-Expand(PRK = master, info = "rendezvous phase", L = 8)) mod 1920
slots(L) = { phase + n · 30 · 2^L : n integer }        ; level L = 0 … 6: every 30 s … every 32 min
```

- `master` is the E2E master key (core §10.2). Each room therefore gets its own phase, which spreads the load on the relay evenly over time. The relay cannot compute the phase, because it lacks `signaling_secret`.
- Each period divides the next, so `slots(L+1)` is a subset of `slots(L)`. A peer present at every slot of its own level is also present at every slot of any higher level.

## 3. Presence

A waiting peer that follows this convention:

- keeps a current level `L`. It starts at 0 when the peer begins waiting, for example on page load or after an abandoned negotiation (core §13.2);
- is connected and subscribed from 5 seconds before until 25 seconds after every slot in `slots(L)`. This 30-second **presence window** fits in one connection at the minimum connection age (core §15);
- joins a window late rather than not at all. When its timer fires after a window has begun, it connects at once and stays until the window ends. It MUST NOT skip a window that is still open;
- moves up one level after two slots at its current level, up to its maximum level. The default maximum is 5 (every 16 minutes), and the highest allowed is 6;
- disconnects at the end of a window, unless it has made contact (core §13.4);
- stops when its authorization or ticket expires, or when the application gives up.

A peer MAY be present at any other time. Continuous presence is always compatible with the schedule.

## 4. Meeting guarantee

Two waiting peers at levels `L_A` and `L_B` are both present at every slot of `slots(max(L_A, L_B))`. A peer that arrives while the other is waiting therefore meets it at the other's next slot, at most `30 · 2^L` seconds later. This holds whenever each of them arrived, without any agreed time.

Presence windows overlap by at least 20 seconds while the two peers' clocks differ by less than 10 seconds. Operating-system time synchronization normally keeps clocks within a second.

## 5. Cost

With the default progression, a peer stays at level 0 for 1 minute, level 1 for 2 minutes, level 2 for 4 minutes, and so on. It reaches 16-minute periods about half an hour after it started waiting.

Each window is one connection, admitted like any other (core §7):

- with `pow`, one solution per window;
- with a ticket, nothing extra while the ticket lasts.

The maximum level trades a late arrival's wait against cost:

| Maximum level | Period | Longest wait for a late arrival | Windows per day at the cap | Share of time connected |
|---|---|---|---|---|
| 3 | 4 min | 4 min | 360 | 12.5% |
| 4 | 8 min | 8 min | 180 | 6.2% |
| 5 (default) | 16 min | 16 min | 90 | 3.1% |
| 6 | 32 min | 32 min | 45 | 1.6% |

Continuous presence with 60-second connections costs 1 440 connections a day. It is a reasonable choice for a peer whose admission is paid and confers a long connection age (core §15). It is not a reasonable choice under `pow`.

A model of random arrivals (`cargo run --release -p siggy-rendezvous-model`, dev/model) gives the waits below. Its inputs: 100 000 pairs; the gap between arrivals log-uniform from 10 seconds to 3 days; clocks less than 10 seconds apart; a connection 0.5 to 2 seconds to `Subscribed`; each peer's maximum level drawn from 3 to 6. All pairs met within the bound. The median wait after the second arrival was about 80 seconds, and the 95th percentile about 16.5 minutes.

The median depends mostly on how often arrivals come close together, which the model assumes and cannot know. With gaps from 20 seconds instead of 10 it is about 96 seconds; with gaps uniform up to 3 days, about 4 minutes; for a peer that has waited long enough to reach its cap, about half its period (7.6 minutes at level 5). The 95th percentile follows the maximum levels: about 14 minutes when both use the default of 5. (An earlier design simulation, not kept, reported a median of 92 seconds and a 95th percentile of about 15 minutes; `-- calibrate` shows which inputs come near it.) This is informative, not normative.

With the doorbell ([doorbell.md](doorbell.md)), a peer that arrives meets a waiting peer within seconds, and this schedule becomes the fallback. A listener whose doorbell is healthy may then run at level 6 (doorbell.md §8).

## 6. Client considerations

- **Background tabs.** Browsers throttle timers in hidden tabs, and mobile browsers suspend background pages. Clients SHOULD run the schedule from a dedicated Web Worker. A throttled client may connect earlier and stay longer, since extra presence is always allowed. A late one still joins a window that is open (§3). A client that wakes after a window has ended MAY connect at once for a full window.
- **Tracking a waiting device.** A waiting peer connects in every window with the same room identity and capability, from whatever address it has at the time.
  - The relay learns the room's phase from the first window, and can follow the device's IP address across networks for as long as it waits.
  - Network observers see the periodic pattern too.
  - The capability's expiry bounds this, so invitations SHOULD carry short-lived capabilities (core §4.1).
  - Rooms that last, such as passkey-derived rooms ([passkey-keys.md](passkey-keys.md) §7), make a device trackable whenever it waits. A period in the label limits linking to one period.
- **Offline peers.** The waiting peer's application must be running. Waking a peer that is not running is out of scope (core §20).
- **Same relay.** Both peers must use the same relay (core §13).

## 7. Test vectors

`vectors/v1/schedule.json`: for several rooms and secrets, `master` (core §10.2), `phase_bytes` and the phase (§2), and the first slot of each level 0 to 6 at or after a reference time. There are no vectors yet for the level progression from given start times.
