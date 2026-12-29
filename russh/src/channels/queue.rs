//! The queue between a session and the [`super::ChannelReadHalf`] of one of
//! its channels.
//!
//! The receive window bounds channel data in bytes. The queue bounds messages
//! by their number. Many small packets would fill the queue before the window
//! is spent and stall the session for every channel. Data that arrives behind
//! other data of any kind is appended to it and takes no new slot. Empty data
//! packets cost the peer no window and are not queued. Window adjustments take
//! no slot either, because only the last one matters

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker};

use bytes::{Buf, Bytes, BytesMut};

use super::ChannelMsg;

enum Entry {
    Msg(ChannelMsg),
    /// Consecutive data packets in one buffer. Each stretch is the kind and
    /// length of a part of it, with `Some(ext)` for extended data.
    ///
    /// A stretch takes 16 bytes and the deque may hold twice the capacity
    /// that it uses. 1-byte packets of alternating kinds take 33 times the
    /// window at worst
    Data(BytesMut, VecDeque<(Option<u32>, usize)>),
}

fn data_parts(msg: &ChannelMsg) -> Option<(Option<u32>, &Bytes)> {
    match msg {
        ChannelMsg::Data { data } => Some((None, data)),
        ChannelMsg::ExtendedData { data, ext } => Some((Some(*ext), data)),
        _ => None,
    }
}

struct State {
    entries: VecDeque<Entry>,
    capacity: usize,
    /// The last window adjustment that was not received yet. In `entries` it
    /// would keep data apart that shares a slot otherwise
    adjusted: Option<u32>,
    sender_gone: bool,
    receiver_closed: bool,
    /// The session is the only sender. There is one receiver
    sender_waker: Option<Waker>,
    receiver_waker: Option<Waker>,
}

impl State {
    /// `Err` returns a message that needs a slot when none is free
    fn push(&mut self, msg: ChannelMsg) -> Result<(), ChannelMsg> {
        if let ChannelMsg::WindowAdjusted { new_size } = msg {
            self.adjusted = Some(new_size);
            return Ok(());
        }
        let Some((ext, data)) = data_parts(&msg) else {
            return self.push_entry(msg);
        };
        // An empty packet costs the peer no window. It must not take a slot
        if data.is_empty() {
            return Ok(());
        }
        // The tail is a single data message. Convert it to a run that can grow
        if let Some(Entry::Msg(tail)) = self.entries.back()
            && let Some((tail_ext, tail_data)) = data_parts(tail)
        {
            let mut buf = BytesMut::with_capacity(tail_data.len() + data.len());
            buf.extend_from_slice(tail_data);
            let run = Entry::Data(buf, VecDeque::from([(tail_ext, tail_data.len())]));
            self.entries.pop_back();
            self.entries.push_back(run);
        }
        let Some(Entry::Data(buf, stretches)) = self.entries.back_mut() else {
            return self.push_entry(msg);
        };
        buf.extend_from_slice(data);
        match stretches.back_mut() {
            Some((last, len)) if *last == ext => *len += data.len(),
            _ => stretches.push_back((ext, data.len())),
        }
        Ok(())
    }

    fn pop(&mut self) -> Option<ChannelMsg> {
        // Data goes first, so that many adjustments cannot hold it up. Everything
        // else goes last, so that nothing follows the end of the channel
        let has_data = match self.entries.front() {
            Some(Entry::Msg(msg)) => data_parts(msg).is_some(),
            Some(Entry::Data(..)) => true,
            None => false,
        };
        if !has_data && let Some(new_size) = self.adjusted.take() {
            return Some(ChannelMsg::WindowAdjusted { new_size });
        }
        let Some(Entry::Data(buf, stretches)) = self.entries.front_mut() else {
            return match self.entries.pop_front()? {
                Entry::Msg(msg) => Some(msg),
                Entry::Data(..) => None,
            };
        };
        let (ext, len) = stretches.pop_front()?;
        let data = if stretches.is_empty() {
            let Some(Entry::Data(buf, _)) = self.entries.pop_front() else {
                return None;
            };
            buf.freeze()
        } else {
            // A reader that holds a part of the buffer would make every push
            // reallocate and copy the rest. Copy the stretch out
            let data = Bytes::copy_from_slice(buf.get(..len).unwrap_or_default());
            buf.advance(len);
            data
        };
        Some(match ext {
            None => ChannelMsg::Data { data },
            Some(ext) => ChannelMsg::ExtendedData { data, ext },
        })
    }

    fn push_entry(&mut self, msg: ChannelMsg) -> Result<(), ChannelMsg> {
        if self.entries.len() >= self.capacity {
            return Err(msg);
        }
        self.entries.push_back(Entry::Msg(msg));
        Ok(())
    }
}

struct Shared(Mutex<State>);

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        // Nothing here panics while holding the lock
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn wake(waker: Option<Waker>) {
    if let Some(waker) = waker {
        waker.wake()
    }
}

/// The receiver is gone or has stopped taking messages
#[derive(Debug)]
pub struct Closed;

pub struct QueueSender(Arc<Shared>);

pub struct QueueReceiver(Arc<Shared>);

/// A queue with `capacity` slots. See the module documentation
pub fn queue(capacity: usize) -> (QueueSender, QueueReceiver) {
    let shared = Arc::new(Shared(Mutex::new(State {
        entries: VecDeque::new(),
        capacity: capacity.max(1),
        adjusted: None,
        sender_gone: false,
        receiver_closed: false,
        sender_waker: None,
        receiver_waker: None,
    })));
    (QueueSender(shared.clone()), QueueReceiver(shared))
}

impl std::fmt::Debug for QueueSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueueSender").finish_non_exhaustive()
    }
}

impl QueueSender {
    /// Waits for a slot if the message needs one
    pub async fn send(&self, msg: ChannelMsg) -> Result<(), Closed> {
        let mut msg = Some(msg);
        std::future::poll_fn(|cx| {
            let mut state = self.0.lock();
            let Some(next) = msg.take() else {
                return Poll::Ready(Ok(()));
            };
            if state.receiver_closed {
                return Poll::Ready(Err(Closed));
            }
            match state.push(next) {
                Ok(()) => {
                    let waker = state.receiver_waker.take();
                    drop(state);
                    wake(waker);
                    Poll::Ready(Ok(()))
                }
                Err(next) => {
                    msg = Some(next);
                    state.sender_waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await
    }

    /// Fails if the message would have to wait
    pub fn try_send(&self, msg: ChannelMsg) -> Result<(), Closed> {
        let mut state = self.0.lock();
        if state.receiver_closed || state.push(msg).is_err() {
            return Err(Closed);
        }
        let waker = state.receiver_waker.take();
        drop(state);
        wake(waker);
        Ok(())
    }

    pub fn is_closed(&self) -> bool {
        self.0.lock().receiver_closed
    }
}

impl Drop for QueueSender {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.sender_gone = true;
        let waker = state.receiver_waker.take();
        drop(state);
        wake(waker);
    }
}

impl QueueReceiver {
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<ChannelMsg>> {
        let mut state = self.0.lock();
        match state.pop() {
            Some(msg) => {
                let waker = state.sender_waker.take();
                drop(state);
                wake(waker);
                Poll::Ready(Some(msg))
            }
            None if state.sender_gone || state.receiver_closed => Poll::Ready(None),
            None => {
                state.receiver_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    pub async fn recv(&mut self) -> Option<ChannelMsg> {
        std::future::poll_fn(|cx| self.poll_recv(cx)).await
    }

    /// Whether nothing is queued that takes a slot
    pub fn is_empty(&self) -> bool {
        self.0.lock().entries.is_empty()
    }

    /// Refuses further messages. Those already queued can still be received
    pub fn close(&mut self) {
        let mut state = self.0.lock();
        state.receiver_closed = true;
        let waker = state.sender_waker.take();
        drop(state);
        wake(waker);
    }
}

impl Drop for QueueReceiver {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(bytes: &'static [u8]) -> ChannelMsg {
        ChannelMsg::Data {
            data: Bytes::from_static(bytes),
        }
    }

    fn stderr(bytes: &'static [u8]) -> ChannelMsg {
        ChannelMsg::ExtendedData {
            data: Bytes::from_static(bytes),
            ext: 1,
        }
    }

    #[tokio::test]
    async fn consecutive_data_shares_a_slot() {
        let (sender, mut receiver) = queue(2);
        for _ in 0..1000 {
            sender.try_send(data(b"ab")).expect("joins the data");
        }
        // Kinds may alternate. An empty packet is dropped
        for _ in 0..1000 {
            sender.try_send(stderr(b"e")).expect("joins the data");
            sender.try_send(data(b"")).expect("dropped");
            sender.try_send(stderr(b"f")).expect("joins the data");
            sender.try_send(data(b"x")).expect("joins the data");
        }
        // Other messages take a slot each. Data behind them takes one too
        sender.try_send(ChannelMsg::Eof).expect("second slot");
        assert!(sender.try_send(data(b"y")).is_err());

        match receiver.recv().await {
            Some(ChannelMsg::Data { data }) => assert_eq!(data.len(), 2000),
            other => panic!("unexpected {other:?}"),
        }
        for _ in 0..1000 {
            match receiver.recv().await {
                Some(ChannelMsg::ExtendedData { data, ext: 1 }) => assert_eq!(&data[..], b"ef"),
                other => panic!("unexpected {other:?}"),
            }
            match receiver.recv().await {
                Some(ChannelMsg::Data { data }) => assert_eq!(&data[..], b"x"),
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(matches!(receiver.recv().await, Some(ChannelMsg::Eof)));
        assert!(receiver.is_empty());
    }

    #[tokio::test]
    async fn data_joins_a_partly_read_run() {
        let (sender, mut receiver) = queue(1);
        // An empty packet is dropped even when the queue is empty
        sender.try_send(data(b"")).expect("dropped");
        assert!(receiver.is_empty());
        sender.try_send(data(b"ab")).expect("the slot");
        sender.try_send(stderr(b"cd")).expect("joins the data");
        sender.try_send(data(b"ef")).expect("joins the data");

        match receiver.recv().await {
            Some(ChannelMsg::Data { data }) => assert_eq!(&data[..], b"ab"),
            other => panic!("unexpected {other:?}"),
        }
        assert!(!receiver.is_empty());
        sender.try_send(data(b"gh")).expect("joins the data");
        sender.try_send(stderr(b"ij")).expect("joins the data");
        assert!(sender.try_send(ChannelMsg::Eof).is_err());

        match receiver.recv().await {
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => assert_eq!(&data[..], b"cd"),
            other => panic!("unexpected {other:?}"),
        }
        match receiver.recv().await {
            Some(ChannelMsg::Data { data }) => assert_eq!(&data[..], b"efgh"),
            other => panic!("unexpected {other:?}"),
        }
        match receiver.recv().await {
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => assert_eq!(&data[..], b"ij"),
            other => panic!("unexpected {other:?}"),
        }
        assert!(receiver.is_empty());
    }

    #[tokio::test]
    async fn window_adjustments_take_no_slot() {
        let (sender, mut receiver) = queue(2);
        for new_size in 0..1000 {
            sender.try_send(data(b"a")).expect("joins the data");
            sender
                .try_send(ChannelMsg::WindowAdjusted { new_size })
                .expect("no slot");
        }
        sender.try_send(ChannelMsg::Eof).expect("second slot");
        sender
            .try_send(ChannelMsg::WindowAdjusted { new_size: 1000 })
            .expect("no slot");

        match receiver.recv().await {
            Some(ChannelMsg::Data { data }) => assert_eq!(data.len(), 1000),
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(
            receiver.recv().await,
            Some(ChannelMsg::WindowAdjusted { new_size: 1000 })
        ));
        assert!(matches!(receiver.recv().await, Some(ChannelMsg::Eof)));
        assert!(receiver.is_empty());
    }

    #[tokio::test]
    async fn send_waits_for_a_slot_and_order_is_kept() {
        let (sender, mut receiver) = queue(1);
        sender.send(ChannelMsg::Eof).await.expect("first slot");
        let blocked = tokio::spawn(async move {
            sender.send(ChannelMsg::Close).await.expect("receiver is there");
        });
        tokio::task::yield_now().await;
        assert!(!blocked.is_finished());

        assert!(matches!(receiver.recv().await, Some(ChannelMsg::Eof)));
        assert!(matches!(receiver.recv().await, Some(ChannelMsg::Close)));
        blocked.await.expect("sender task");
        // The sender is gone
        assert!(receiver.recv().await.is_none());
    }

    #[tokio::test]
    async fn close_keeps_what_is_queued_and_refuses_the_rest() {
        let (sender, mut receiver) = queue(4);
        sender.try_send(data(b"a")).expect("slot");
        receiver.close();
        assert!(sender.is_closed());
        assert!(sender.send(data(b"b")).await.is_err());
        assert!(matches!(receiver.recv().await, Some(ChannelMsg::Data { .. })));
        assert!(receiver.recv().await.is_none());
    }
}
