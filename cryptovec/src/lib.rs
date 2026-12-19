#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

// Copyright 2016 Pierre-Étienne Meunier
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

// Re-export CryptoVec from the cryptovec module
mod cryptovec;
pub use cryptovec::CryptoVec;

// Platform-specific modules
mod platform;

/// Windows only: the cap on memory pages locked with `VirtualLock` at once.
///
/// Locking keeps key material out of the page file. Every concurrent
/// connection holds pages of its own, so a server with hundreds of sessions
/// can reach the default cap ([`DEFAULT_MAX_LOCKED_PAGES`], 1 MiB with 4 KiB
/// pages); past it, new buffers are left unlocked and a warning is logged
/// once. Raise it early, before connections are accepted. Unix has no such
/// cap of its own (`RLIMIT_MEMLOCK` applies instead).
#[cfg(windows)]
pub use platform::{DEFAULT_MAX_LOCKED_PAGES, max_locked_pages, set_max_locked_pages};

#[cfg(feature = "ssh-encoding")]
mod ssh;
