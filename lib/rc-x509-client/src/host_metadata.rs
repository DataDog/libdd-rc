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

use futures::Stream;
use tokio::sync::watch;
use tokio_stream::wrappers::WatchStream;

/// The latest metadata reported by the host application.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(test, derive(proptest_derive::Arbitrary))]
pub struct HostMetadata {
    /// The normalised host tags, see [`normalise_tags()`].
    #[cfg_attr(test, proptest(strategy = "crate::tests::arbitrary_tags()"))]
    tags: Arc<[String]>,
}

impl HostMetadata {
    /// The normalised host tags.
    pub fn tags(&self) -> &[String] {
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
    /// The latest metadata, marking it as seen so [`Self::into_stream()`] only
    /// yields later changes.
    pub(crate) fn latest(&mut self) -> HostMetadata {
        self.0.borrow_and_update().clone()
    }

    /// A stream of the metadata changes not yet seen, ending once every
    /// [`HostMetadataPublisher`] has been dropped.
    pub(crate) fn into_stream(self) -> impl Stream<Item = HostMetadata> {
        WatchStream::from_changes(self.0)
    }
}

#[cfg(test)]
mod tests {
    use tokio_stream::StreamExt;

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
    async fn test_stream_yields_changes_after_latest() {
        let publisher = HostMetadataPublisher::new();
        let mut subscriber = publisher.subscribe();
        publisher.set_tags(["env:prod"]);
        assert_eq!(subscriber.latest().tags(), ["env:prod"]);

        let changes = subscriber.into_stream();
        tokio::pin!(changes);

        // Setting the same tags again isn't a change, so the first item is the
        // next different set.
        publisher.set_tags(["env:prod"]);
        publisher.set_tags(["env:staging"]);

        let metadata = changes.next().await.expect("publisher is alive");
        assert_eq!(metadata.tags(), ["env:staging"]);
    }

    #[tokio::test]
    async fn test_stream_ends_once_publisher_dropped() {
        let publisher = HostMetadataPublisher::new();
        let changes = publisher.subscribe().into_stream();
        tokio::pin!(changes);

        drop(publisher);
        assert!(changes.next().await.is_none());
    }
}
