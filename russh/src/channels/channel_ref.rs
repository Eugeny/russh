use std::sync::Mutex;

use tokio::sync::mpsc::{self, Receiver, Sender};
use tokio::sync::oneshot;

use super::WindowSizeRef;
use crate::ChannelMsg;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenReplyOutcome {
    Delivered,
    Cancelled,
    Unmanaged,
}

/// A handle to the [`super::Channel`]'s to be able to transmit messages
/// to it and update it's `window_size`.
#[derive(Debug)]
pub struct ChannelRef {
    pub(super) sender: Sender<ChannelMsg>,
    pub(super) window_size: WindowSizeRef,
    open_reply: Mutex<Option<oneshot::Sender<ChannelMsg>>>,
}

impl ChannelRef {
    pub fn new(sender: Sender<ChannelMsg>) -> Self {
        Self {
            sender,
            window_size: WindowSizeRef::new(0),
            open_reply: Mutex::new(None),
        }
    }

    pub(crate) fn pending(
        buffer_size: usize,
    ) -> (Self, Receiver<ChannelMsg>, oneshot::Receiver<ChannelMsg>) {
        let (sender, receiver) = mpsc::channel(buffer_size);
        let (open_tx, open_rx) = oneshot::channel();
        (
            Self {
                sender,
                window_size: WindowSizeRef::new(0),
                open_reply: Mutex::new(Some(open_tx)),
            },
            receiver,
            open_rx,
        )
    }

    pub(crate) fn is_open_cancelled(&self) -> bool {
        let open_reply = self.open_reply.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = open_reply.as_ref() {
            tx.is_closed()
        } else {
            self.sender.is_closed()
        }
    }

    pub(crate) async fn send_open_reply(&self, message: ChannelMsg) -> OpenReplyOutcome {
        let open_reply = self.open_reply.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(tx) = open_reply {
            if tx.send(message).is_ok() {
                OpenReplyOutcome::Delivered
            } else {
                OpenReplyOutcome::Cancelled
            }
        } else {
            let _ = self.sender.send(message).await;
            OpenReplyOutcome::Unmanaged
        }
    }

    pub(crate) fn window_size(&self) -> &WindowSizeRef {
        &self.window_size
    }
}

impl Drop for ChannelRef {
    fn drop(&mut self) {
        self.window_size.close();
    }
}

impl std::ops::Deref for ChannelRef {
    type Target = Sender<ChannelMsg>;

    fn deref(&self) -> &Self::Target {
        &self.sender
    }
}
