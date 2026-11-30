// Copyright 2026-Present Datadog, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! The metadata a host application reports for this client. For now this is
//! only the host tags ("key:value" strings), used by the backend for RPC
//! targeting.

use std::sync::Arc;

use tokio::sync::watch;

/// The latest metadata reported by the host application.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct HostMetadata {
    /// The normalised host tags, see [`normalise_tags()`].
    tags: Arc<[String]>,
}

impl HostMetadata {
    pub(crate) fn tags(&self) -> &[String] {
        &self.tags
    }
}

/// Normalises tags: empty and duplicate strings are dropped, values are then
/// sorted.
fn normalise_tags(tags: impl IntoIterator<Item = impl AsRef<str>>) -> Arc<[String]> {
    let mut tags: Vec<String> = tags
        .into_iter()
        .map(|v| v.as_ref().to_owned())
        .filter(|v| !v.is_empty())
        .collect();
    tags.sort_unstable();
    tags.dedup();
    tags.into()
}

/// Publishes the metadata reported by an `rc-x509-client` instance.
///
/// The latest metadata is kept, and every [`HostMetadataSubscriber`] is
/// notified when it changes.
#[derive(Debug, Clone)]
pub struct HostMetadataPublisher(Arc<watch::Sender<HostMetadata>>);

impl HostMetadataPublisher {
    /// Construct a new [`HostMetadataPublisher`], starting out with no
    /// metadata.
    pub(crate) fn new() -> Self {
        Self(Arc::new(watch::Sender::new(HostMetadata::default())))
    }

    /// Subscribe to the metadata published from now on, starting from the
    /// latest metadata.
    pub(crate) fn subscribe(&self) -> HostMetadataSubscriber {
        HostMetadataSubscriber(self.0.subscribe())
    }

    /// Replace the full set of host tags.
    pub fn set_tags(&self, tags: impl IntoIterator<Item = impl AsRef<str>>) {
        let tags = normalise_tags(tags);
        self.0.send_if_modified(|current| {
            if current.tags == tags {
                return false;
            }
            current.tags = tags;
            true
        });
    }
}

/// Observes the metadata published by the [`HostMetadataPublisher`] it was
/// subscribed from.
#[derive(Debug)]
pub(crate) struct HostMetadataSubscriber(watch::Receiver<HostMetadata>);

impl HostMetadataSubscriber {
    /// Wait for the metadata to change, returning the new metadata, or
    /// [`None`] once it can no longer change because every
    /// [`HostMetadataPublisher`] has been dropped.
    pub(crate) async fn next_change(&mut self) -> Option<HostMetadata> {
        self.0.changed().await.ok()?;
        Some(self.latest())
    }

    /// The latest metadata, marking it as seen by [`Self::next_change()`].
    pub(crate) fn latest(&mut self) -> HostMetadata {
        self.0.borrow_and_update().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalise_tags() {
        let got = normalise_tags(["env:prod", "", "app:web", "env:prod", "env:staging"]);
        assert_eq!(*got, ["app:web", "env:prod", "env:staging"]);
    }

    #[test]
    fn test_normalise_tags_ignores_order_and_duplicates() {
        let a = normalise_tags(["env:prod", "host:a"]);
        let b = normalise_tags(["host:a", "env:prod", "host:a"]);
        let c = normalise_tags(["env:prod", "host:b"]);

        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn test_set_tags_only_notifies_on_change() {
        let publisher = HostMetadataPublisher::new();
        let mut subscriber = publisher.subscribe();

        publisher.set_tags(["env:prod", "host:a"]);
        assert!(subscriber.0.has_changed().unwrap());
        assert_eq!(subscriber.latest().tags(), ["env:prod", "host:a"]);

        // The same set, in a different order, with a duplicate.
        publisher.set_tags(["host:a", "env:prod", "env:prod"]);
        assert!(!subscriber.0.has_changed().unwrap());

        publisher.set_tags(["env:prod", "host:b"]);
        assert!(subscriber.0.has_changed().unwrap());
        assert_eq!(subscriber.latest().tags(), ["env:prod", "host:b"]);
    }

    #[test]
    fn test_late_subscriber_sees_latest_tags() {
        let publisher = HostMetadataPublisher::new();
        publisher.set_tags(["env:prod"]);

        let mut late = publisher.subscribe();
        assert_eq!(late.latest().tags(), ["env:prod"]);
    }

    #[tokio::test]
    async fn test_next_change_returns_new_metadata() {
        let publisher = HostMetadataPublisher::new();
        let mut subscriber = publisher.subscribe();
        publisher.set_tags(["env:prod"]);

        let metadata = subscriber.next_change().await.expect("publisher is alive");
        assert_eq!(metadata.tags(), ["env:prod"]);
    }

    #[tokio::test]
    async fn test_next_change_ends_once_publisher_dropped() {
        let publisher = HostMetadataPublisher::new();
        let mut subscriber = publisher.subscribe();
        drop(publisher);
        assert!(subscriber.next_change().await.is_none());
    }
}
