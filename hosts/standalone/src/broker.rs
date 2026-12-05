//! The in-memory subscription table (host-standalone.md §1, §3).
//!
//! Every Connect session registers under its channel, and every Listen under
//! its doorbell channel. Send (or Ring) publishes to every session registered
//! under the destination channel, synchronously, through
//! relay-core's [`Publisher`] port. Each session has a bounded queue; a
//! session whose queue is full is removed and told to close with
//! `slow_consumer`. Nothing is buffered for channels without sessions
//! (spec §13: the relay buffers nothing).
//!
//! Duplicate suppression (spec §9): each channel remembers the `message_id`s
//! of its recent deliveries for a short time, together with the sessions each
//! one reached, and does not deliver the same message to the same session
//! twice. A session that registers later (for example after a rollover,
//! spec §13.4) still receives a retransmission it has not seen.

use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use siggy_proto::ErrorCode;
use siggy_relay_core::{ChannelId, Publication, Publisher};
use tokio::sync::{mpsc, oneshot};

/// Default per-session delivery queue depth.
pub const DEFAULT_QUEUE_DEPTH: usize = 32;
/// How long a channel remembers a delivered `message_id` (spec §9).
pub const DEDUP_WINDOW: Duration = Duration::from_secs(30);
/// How many recent `message_id`s a channel remembers at most.
pub const DEDUP_CAPACITY: usize = 64;

#[derive(Debug)]
struct Member {
    id: u64,
    tx: mpsc::Sender<Bytes>,
    kill: Option<oneshot::Sender<ErrorCode>>,
}

#[derive(Debug)]
struct Recent {
    message_id: String,
    at: Instant,
    reached: Vec<u64>,
}

#[derive(Debug, Default)]
struct Channel {
    members: Vec<Member>,
    recent: VecDeque<Recent>,
}

#[derive(Debug, Default)]
struct Table {
    channels: HashMap<ChannelId, Channel>,
    next_id: u64,
}

#[derive(Debug)]
struct Inner {
    depth: usize,
    table: Mutex<Table>,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The broker: shared by both bindings, cheap to clone (host-standalone.md §4).
#[derive(Clone, Debug)]
pub struct Broker {
    inner: Arc<Inner>,
}

impl Default for Broker {
    fn default() -> Self {
        Broker::new(DEFAULT_QUEUE_DEPTH)
    }
}

impl Broker {
    /// An empty broker whose sessions queue at most `depth` deliveries.
    pub fn new(depth: usize) -> Broker {
        Broker { inner: Arc::new(Inner { depth: depth.max(1), table: Mutex::new(Table::default()) }) }
    }

    /// Registers a session under `channel`. Deliveries published after this
    /// returns reach the returned [`Subscriber`] (spec §12.1), until it is
    /// dropped or removed as a slow consumer.
    pub fn register(&self, channel: ChannelId) -> Subscriber {
        let (tx, rx) = mpsc::channel(self.inner.depth);
        let (kill_tx, kill_rx) = oneshot::channel();
        let mut t = self.inner.lock();
        let id = t.next_id;
        t.next_id = t.next_id.wrapping_add(1);
        t.channels.entry(channel.clone()).or_default().members.push(Member { id, tx, kill: Some(kill_tx) });
        drop(t);
        Subscriber { deliveries: rx, kill: kill_rx, membership: Membership { inner: self.inner.clone(), channel, id } }
    }

    /// Registered sessions across all channels.
    pub fn sessions(&self) -> usize {
        self.inner.lock().channels.values().map(|c| c.members.len()).sum()
    }

    /// Channels with at least one registered session.
    pub fn channels(&self) -> usize {
        self.inner.lock().channels.len()
    }

    /// Removes every session, telling each to close with `code`.
    pub fn close_all(&self, code: ErrorCode) {
        let channels = std::mem::take(&mut self.inner.lock().channels);
        for member in channels.into_values().flat_map(|c| c.members) {
            if let Some(kill) = member.kill {
                let _ = kill.send(code);
            }
        }
    }

    fn deliver(&self, channel: &ChannelId, message_id: &str, envelope: &[u8]) {
        let now = Instant::now();
        let mut t = self.inner.lock();
        let Some(ch) = t.channels.get_mut(channel) else {
            return;
        };
        while ch.recent.front().is_some_and(|r| now.saturating_duration_since(r.at) >= DEDUP_WINDOW) {
            ch.recent.pop_front();
        }
        let idx = ch.recent.iter().position(|r| r.message_id == message_id);
        let already: &[u64] = idx.and_then(|i| ch.recent.get(i)).map_or(&[], |r| &r.reached);

        let bytes = Bytes::copy_from_slice(envelope);
        let mut reached = Vec::new();
        let mut dropped = Vec::new();
        for m in &ch.members {
            if already.contains(&m.id) {
                continue;
            }
            match m.tx.try_send(bytes.clone()) {
                Ok(()) => reached.push(m.id),
                Err(mpsc::error::TrySendError::Full(_)) => dropped.push((m.id, true)),
                Err(mpsc::error::TrySendError::Closed(_)) => dropped.push((m.id, false)),
            }
        }
        for (id, slow) in dropped {
            if let Some(pos) = ch.members.iter().position(|m| m.id == id) {
                let mut m = ch.members.swap_remove(pos);
                if let (true, Some(kill)) = (slow, m.kill.take()) {
                    let _ = kill.send(ErrorCode::SlowConsumer);
                }
            }
        }
        match idx.and_then(|i| ch.recent.get_mut(i)) {
            Some(r) => r.reached.extend(reached),
            None => {
                if ch.recent.len() >= DEDUP_CAPACITY {
                    ch.recent.pop_front();
                }
                ch.recent.push_back(Recent { message_id: message_id.to_owned(), at: now, reached });
            }
        }
        if ch.members.is_empty() {
            t.channels.remove(channel);
        }
    }
}

impl Publisher for Broker {
    type Error = Infallible;

    /// Delivers to every session registered under the channel, never
    /// blocking. An envelope for a channel without sessions is dropped.
    fn publish(&self, p: &Publication<'_>) -> Result<(), Infallible> {
        self.deliver(p.channel, p.message_id, p.envelope);
        Ok(())
    }
}

/// One registered session's end of the broker.
#[derive(Debug)]
pub struct Subscriber {
    /// Envelopes delivered to this session, byte for byte.
    pub deliveries: mpsc::Receiver<Bytes>,
    /// Fires when the broker removes this session: `slow_consumer`, or the
    /// code given to [`Broker::close_all`].
    pub kill: oneshot::Receiver<ErrorCode>,
    membership: Membership,
}

impl Subscriber {
    /// Splits into the delivery queue, the kill signal, and the membership
    /// guard that unregisters the session when dropped.
    pub fn into_parts(self) -> (mpsc::Receiver<Bytes>, oneshot::Receiver<ErrorCode>, Membership) {
        (self.deliveries, self.kill, self.membership)
    }
}

/// Keeps a session registered; unregisters it on drop.
#[derive(Debug)]
pub struct Membership {
    inner: Arc<Inner>,
    channel: ChannelId,
    id: u64,
}

impl Drop for Membership {
    fn drop(&mut self) {
        let mut t = self.inner.lock();
        if let Some(ch) = t.channels.get_mut(&self.channel) {
            ch.members.retain(|m| m.id != self.id);
            if ch.members.is_empty() {
                t.channels.remove(&self.channel);
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    // ChannelId has no public constructor: tests derive real channels by
    // connecting through a relay.
    fn channel(label: u8) -> ChannelId {
        crate::testutil::channel(label)
    }

    fn publish(b: &Broker, ch: &ChannelId, id: &str, env: &[u8]) {
        b.publish(&Publication { channel: ch, message_id: id, envelope: env }).unwrap();
    }

    #[tokio::test]
    async fn delivers_to_all_members_of_the_channel_only() {
        let b = Broker::new(4);
        let (c1, c2) = (channel(1), channel(2));
        let mut s1 = b.register(c1.clone());
        let mut s2 = b.register(c1.clone());
        let mut s3 = b.register(c2.clone());
        publish(&b, &c1, "m1", b"hello");
        assert_eq!(&s1.deliveries.recv().await.unwrap()[..], b"hello");
        assert_eq!(&s2.deliveries.recv().await.unwrap()[..], b"hello");
        assert!(s3.deliveries.try_recv().is_err());
        assert_eq!(b.sessions(), 3);
        assert_eq!(b.channels(), 2);
    }

    #[tokio::test]
    async fn no_channel_no_buffering() {
        let b = Broker::new(4);
        let c = channel(1);
        publish(&b, &c, "m1", b"lost");
        let mut s = b.register(c.clone());
        assert!(s.deliveries.try_recv().is_err());
        assert_eq!(b.channels(), 1);
    }

    #[tokio::test]
    async fn duplicates_suppressed_per_session() {
        let b = Broker::new(4);
        let c = channel(1);
        let mut s1 = b.register(c.clone());
        publish(&b, &c, "m1", b"x");
        publish(&b, &c, "m1", b"x");
        assert!(s1.deliveries.recv().await.is_some());
        assert!(s1.deliveries.try_recv().is_err(), "second copy suppressed");
        // A session that registers later still gets the retransmission.
        let mut s2 = b.register(c.clone());
        publish(&b, &c, "m1", b"x");
        assert!(s2.deliveries.try_recv().is_ok());
        assert!(s1.deliveries.try_recv().is_err());
        publish(&b, &c, "m2", b"y");
        assert!(s1.deliveries.try_recv().is_ok());
    }

    #[tokio::test]
    async fn dedup_ring_is_bounded() {
        let b = Broker::new(DEDUP_CAPACITY * 2 + 2);
        let c = channel(1);
        let mut s = b.register(c.clone());
        for i in 0..=DEDUP_CAPACITY {
            publish(&b, &c, &format!("m{i}"), b"x");
        }
        // m0 fell out of the ring, so it is delivered again.
        publish(&b, &c, "m0", b"x");
        let mut n = 0;
        while s.deliveries.try_recv().is_ok() {
            n += 1;
        }
        assert_eq!(n, DEDUP_CAPACITY + 2);
    }

    #[tokio::test]
    async fn slow_consumer_removed_and_killed() {
        let b = Broker::new(2);
        let c = channel(1);
        let mut slow = b.register(c.clone());
        let mut fast = b.register(c.clone());
        for i in 0..3 {
            publish(&b, &c, &format!("m{i}"), b"x");
            assert!(fast.deliveries.recv().await.is_some());
        }
        assert_eq!(slow.kill.try_recv().unwrap(), ErrorCode::SlowConsumer);
        assert_eq!(b.sessions(), 1);
        // The two queued envelopes are still readable, then the queue ends.
        assert!(slow.deliveries.recv().await.is_some());
        assert!(slow.deliveries.recv().await.is_some());
        assert!(slow.deliveries.recv().await.is_none());
    }

    #[tokio::test]
    async fn drop_unregisters() {
        let b = Broker::new(2);
        let c = channel(1);
        let s1 = b.register(c.clone());
        let s2 = b.register(c.clone());
        drop(s1);
        assert_eq!(b.sessions(), 1);
        let (_rx, _kill, membership) = s2.into_parts();
        drop(membership);
        assert_eq!(b.sessions(), 0);
        assert_eq!(b.channels(), 0);
    }

    #[tokio::test]
    async fn closed_receiver_is_pruned() {
        let b = Broker::new(2);
        let c = channel(1);
        let s = b.register(c.clone());
        let (rx, _kill, membership) = s.into_parts();
        drop(rx);
        publish(&b, &c, "m", b"x");
        assert_eq!(b.sessions(), 0);
        drop(membership);
    }

    #[tokio::test]
    async fn close_all_kills_everyone() {
        let b = Broker::new(2);
        let mut s1 = b.register(channel(1));
        let mut s2 = b.register(channel(2));
        b.close_all(ErrorCode::Unavailable);
        assert_eq!(s1.kill.try_recv().unwrap(), ErrorCode::Unavailable);
        assert_eq!(s2.kill.try_recv().unwrap(), ErrorCode::Unavailable);
        assert_eq!(b.sessions(), 0);
    }
}
