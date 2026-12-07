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

use std::{collections::BTreeSet, sync::Arc};

use futures::Stream;
use tokio::sync::watch;
use tokio_stream::wrappers::WatchStream;

/// The latest metadata reported by the host application.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(test, derive(proptest_derive::Arbitrary))]
pub struct HostMetadata {
    /// The normalised host tags, see [`normalise_tags()`]. Being a set, they
    /// are always unique and sorted lexicographically by byte value.
    #[cfg_attr(test, proptest(strategy = "crate::tests::arbitrary_tags()"))]
    tags: Arc<BTreeSet<String>>,
}

impl HostMetadata {
    /// The normalised host tags.
    pub fn tags(&self) -> &BTreeSet<String> {
        &self.tags
    }
}

/// Normalises tags into a set: empty strings are dropped, and duplicates
/// collapse into one. The set orders them lexicographically by byte value.
fn normalise_tags(tags: impl IntoIterator<Item = impl AsRef<str>>) -> Arc<BTreeSet<String>> {
    Arc::new(
        tags.into_iter()
            .map(|v| v.as_ref().to_owned())
            .filter(|v| !v.is_empty())
            .collect(),
    )
}

/// Publishes the metadata reported by an `rc-x509-client` instance.
///
/// The latest metadata is kept, and every stream from [`Self::subscribe()`]
/// yields it when it changes.
#[derive(Debug, Clone)]
pub struct HostMetadataPublisher(Arc<watch::Sender<HostMetadata>>);

impl Default for HostMetadataPublisher {
    fn default() -> Self {
        Self::new()
    }
}

impl HostMetadataPublisher {
    /// Construct a new [`HostMetadataPublisher`], starting out with no
    /// metadata.
    pub(crate) fn new() -> Self {
        Self(Arc::new(watch::Sender::new(HostMetadata::default())))
    }

    /// The latest metadata.
    pub(crate) fn latest(&self) -> HostMetadata {
        self.0.borrow().clone()
    }

    /// A stream of the metadata changes published after this call, ending once
    /// every [`HostMetadataPublisher`] has been dropped.
    pub(crate) fn subscribe(&self) -> impl Stream<Item = HostMetadata> + use<> {
        WatchStream::from_changes(self.0.subscribe())
    }

    /// Replace the full set of host tags. Subscribers are notified only if the
    /// normalised tags differ from the current ones.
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

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use tokio_stream::StreamExt;

    use super::*;

    #[test]
    fn test_normalise_tags() {
        let got = normalise_tags(["env:prod", "", "app:web", "env:prod", "env:staging"]);
        assert_eq!(
            Vec::from_iter(got.iter()),
            ["app:web", "env:prod", "env:staging"]
        );
    }

    /// Pins normalisation to the known host tag implementation: values
    /// are lexicographically and deduplicated.
    #[test]
    fn test_normalise_tags_fixtures() {
        let cases: [(&str, &[&str], &[&str]); 3] = [
            (
                "sorting",
                &["env:prod", "app:web", "region:us-east-1"],
                &["app:web", "env:prod", "region:us-east-1"],
            ),
            (
                "deduplication",
                &["env:prod", "app:web", "env:prod", "env:staging", "app:web"],
                &["app:web", "env:prod", "env:staging"],
            ),
            (
                "invalid tags",
                &["no-colon", "x::::", ":value", "key:", "env:prod", ""],
                &[":value", "env:prod", "key:", "no-colon", "x::::"],
            ),
        ];

        for (name, input, want) in cases {
            let got = normalise_tags(input);
            assert_eq!(Vec::from_iter(got.iter()), want, "{name}");
        }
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
        let mut rx = publisher.0.subscribe();

        publisher.set_tags(["env:prod", "host:a"]);
        assert!(rx.has_changed().unwrap());
        rx.mark_unchanged();
        assert_eq!(
            Vec::from_iter(publisher.latest().tags()),
            ["env:prod", "host:a"]
        );

        // The same set, in a different order, with a duplicate.
        publisher.set_tags(["host:a", "env:prod", "env:prod"]);
        assert!(!rx.has_changed().unwrap());

        publisher.set_tags(["env:prod", "host:b"]);
        assert!(rx.has_changed().unwrap());
        assert_eq!(
            Vec::from_iter(publisher.latest().tags()),
            ["env:prod", "host:b"]
        );
    }

    #[tokio::test]
    async fn test_subscribe_yields_later_changes() {
        let publisher = HostMetadataPublisher::new();
        publisher.set_tags(["env:prod"]);

        let changes = publisher.subscribe();
        tokio::pin!(changes);

        // Setting the same tags again isn't a change, so the first item is the
        // next different set.
        publisher.set_tags(["env:prod"]);
        publisher.set_tags(["env:staging"]);

        let metadata = changes.next().await.expect("publisher is alive");
        assert_eq!(Vec::from_iter(metadata.tags()), ["env:staging"]);
    }

    #[tokio::test]
    async fn test_subscribe_ends_once_publisher_dropped() {
        let publisher = HostMetadataPublisher::new();
        let changes = publisher.subscribe();
        tokio::pin!(changes);

        drop(publisher);
        assert!(changes.next().await.is_none());
    }

    proptest! {
        /// Normalising doesn't depend on the order the tags arrive in.
        #[test]
        fn prop_normalise_ignores_order(
            (tags, shuffled) in prop::collection::vec(any::<String>(), 0..16)
                .prop_flat_map(|v| (Just(v.clone()), Just(v).prop_shuffle())),
        ) {
            prop_assert_eq!(normalise_tags(&tags), normalise_tags(&shuffled));
        }

        /// Duplicate tags are collapsed into one, without changing the output.
        /// (The set type rules out duplicates and keeps the order, so this
        /// checks that every tag survives and that duplicating the input
        /// doesn't change the output.)
        #[test]
        fn prop_normalise_collapses_duplicates(
            tags in prop::collection::vec(any::<String>(), 0..16),
        ) {
            let doubled: Vec<_> = tags.iter().chain(tags.iter()).cloned().collect();
            let out = normalise_tags(&doubled);

            // Every non-empty input tag is in the output
            for tag in tags.iter().filter(|v| !v.is_empty()) {
                prop_assert!(out.contains(tag), "missing tag: {:?}", tag);
            }

            // Duplicates in the input don't change the output
            prop_assert_eq!(&out, &normalise_tags(&tags));
        }

        /// Publishing tags notifies subscribers only when the normalised tags change.
        #[test]
        fn prop_set_tags_only_notifies_on_change(
            (a, b) in prop::collection::vec(any::<String>(), 0..16)
                .prop_flat_map(|v| {
                    let doubled: Vec<_> = v.iter().chain(v.iter()).cloned().collect();
                    prop_oneof![
                        // An unrelated set of tags, which almost always normalises
                        // differently and so should notify.
                        (Just(v.clone()), prop::collection::vec(any::<String>(), 0..16)),
                        // The same tags reordered and duplicated, which normalise the same
                        // and so should not notify.
                        (Just(v), Just(doubled).prop_shuffle()),
                    ]
                })
        ) {
            let publisher = HostMetadataPublisher::new();
            let mut rx = publisher.0.subscribe();

            publisher.set_tags(&a);
            rx.mark_unchanged();
            publisher.set_tags(&b);
            prop_assert_eq!(rx.has_changed().unwrap(), normalise_tags(&a) != normalise_tags(&b));
        }
    }
}
