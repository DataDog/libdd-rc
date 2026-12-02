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

//! Structure-aware DER mutation.
//!
//! Certificates are nested ASN.1 TLV (tag, length, value) structures, where
//! every enclosing structure encodes the length of its contents. A byte-level
//! mutation that changes the size of a single field (such as truncating a
//! serial number to zero bytes) produces an invalid encoding unless the length
//! of every enclosing structure is also fixed up - something a byte-level
//! fuzzer ~never achieves.
//!
//! Instead, a known-good certificate template is parsed into a [`Node`] tree,
//! arbitrary [`Mutation`]s are applied to individual nodes, and the tree is
//! re-encoded with correct lengths. This lets the fuzzer produce certificates
//! that pass DER parsing, but contain unexpected field values / structures.

use arbitrary::Arbitrary;

/// The `OCTET STRING` universal tag.
const TAG_OCTET_STRING: u8 = 0x04;

/// The `BIT STRING` universal tag.
const TAG_BIT_STRING: u8 = 0x03;

/// The constructed encoding bit in the identifier octet.
const CONSTRUCTED: u8 = 0x20;

/// A single DER TLV node.
#[derive(Debug, Clone)]
pub(crate) enum Node {
    /// A node with opaque content bytes.
    Primitive { tag: Vec<u8>, content: Vec<u8> },

    /// A node containing a sequence of child nodes.
    ///
    /// `prefix` contains any bytes preceding the encoded children within the
    /// content of this node (the "unused bits" octet of a `BIT STRING`
    /// encapsulating DER).
    Constructed {
        tag: Vec<u8>,
        prefix: Vec<u8>,
        children: Vec<Node>,
    },
}

/// A modification to a single [`Node`] in a tree.
///
/// Nodes are addressed by their index in a pre-order traversal of the tree,
/// modulo the number of nodes.
#[derive(Debug, Arbitrary)]
pub(crate) enum Mutation {
    /// Replace the content of the node, discarding any children.
    SetContent { node: u16, content: Vec<u8> },

    /// Replace the first identifier octet of the node (changing the type).
    SetTag { node: u16, tag: u8 },

    /// Remove the node from its parent.
    Remove { node: u16 },

    /// Insert a copy of the node immediately after itself.
    Duplicate { node: u16 },
}

impl Mutation {
    fn target(&self) -> u16 {
        match self {
            Self::SetContent { node, .. }
            | Self::SetTag { node, .. }
            | Self::Remove { node }
            | Self::Duplicate { node } => *node,
        }
    }
}

/// Parse `buf` as exactly one DER node, returning [`None`] if `buf` is not a
/// valid encoding or contains trailing bytes.
pub(crate) fn parse(buf: &[u8]) -> Option<Node> {
    let (node, rem) = parse_one(buf)?;
    rem.is_empty().then_some(node)
}

/// Apply `mutations` to the tree rooted at `root` and return the DER encoding.
pub(crate) fn mutate_and_encode(root: &Node, mutations: Vec<Mutation>) -> Vec<u8> {
    let mut roots = vec![root.clone()];

    for m in mutations {
        let n = count(&roots);
        if n == 0 {
            break;
        }
        let mut idx = usize::from(m.target()) % n;
        apply(&mut roots, &mut idx, m);
    }

    let mut out = Vec::new();
    for v in &roots {
        encode(v, &mut out);
    }
    out
}

fn parse_one(buf: &[u8]) -> Option<(Node, &[u8])> {
    // Identifier octets, including multi-byte high tag numbers.
    let first = *buf.first()?;
    let mut tag_len = 1;
    if first & 0x1f == 0x1f {
        loop {
            let b = *buf.get(tag_len)?;
            tag_len += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    let (tag, buf) = buf.split_at(tag_len);

    // Length octets (definite form only).
    let (&len_byte, mut buf) = buf.split_first()?;
    let len = if len_byte & 0x80 == 0 {
        usize::from(len_byte)
    } else {
        let n = usize::from(len_byte & 0x7f);
        if n == 0 || n > std::mem::size_of::<usize>() || buf.len() < n {
            return None;
        }
        let (len_bytes, rem) = buf.split_at(n);
        buf = rem;
        len_bytes
            .iter()
            .fold(0_usize, |acc, &b| (acc << 8) | usize::from(b))
    };

    if buf.len() < len {
        return None;
    }
    let (content, rem) = buf.split_at(len);
    let tag = tag.to_vec();

    let node = if first & CONSTRUCTED != 0 {
        match parse_children(content) {
            Some(children) => Node::Constructed {
                tag,
                prefix: Vec::new(),
                children,
            },
            None => Node::Primitive {
                tag,
                content: content.to_vec(),
            },
        }
    } else {
        encapsulated(tag, content)
    };

    Some((node, rem))
}

/// Attempt to parse primitive string content that encapsulates DER (such as
/// X509 extension values, or signature values), falling back to treating the
/// content as opaque bytes.
fn encapsulated(tag: Vec<u8>, content: &[u8]) -> Node {
    let prefix_len = match tag.as_slice() {
        [TAG_OCTET_STRING] => Some(0),
        [TAG_BIT_STRING] if content.first() == Some(&0) => Some(1),
        _ => None,
    };

    if let Some(prefix_len) = prefix_len {
        let (prefix, inner) = content.split_at(prefix_len);
        if let Some(children) = parse_children(inner).filter(|v| !v.is_empty()) {
            return Node::Constructed {
                tag,
                prefix: prefix.to_vec(),
                children,
            };
        }
    }

    Node::Primitive {
        tag,
        content: content.to_vec(),
    }
}

fn parse_children(mut buf: &[u8]) -> Option<Vec<Node>> {
    let mut children = Vec::new();
    while !buf.is_empty() {
        let (node, rem) = parse_one(buf)?;
        children.push(node);
        buf = rem;
    }
    Some(children)
}

fn count(nodes: &[Node]) -> usize {
    nodes
        .iter()
        .map(|v| match v {
            Node::Primitive { .. } => 1,
            Node::Constructed { children, .. } => 1 + count(children),
        })
        .sum()
}

/// Apply `m` to the node at pre-order index `idx`, returning true once applied.
fn apply(nodes: &mut Vec<Node>, idx: &mut usize, m: Mutation) -> bool {
    // Mutation is moved into the recursive call, so thread it through an
    // Option to apply it at most once.
    fn inner(nodes: &mut Vec<Node>, idx: &mut usize, m: &mut Option<Mutation>) -> bool {
        let mut i = 0;
        while i < nodes.len() {
            if *idx == 0 {
                match m.take().expect("mutation applied once") {
                    Mutation::SetContent { content, .. } => {
                        let tag = match &nodes[i] {
                            Node::Primitive { tag, .. } | Node::Constructed { tag, .. } => {
                                tag.clone()
                            }
                        };
                        nodes[i] = Node::Primitive { tag, content };
                    }
                    Mutation::SetTag { tag: new, .. } => match &mut nodes[i] {
                        Node::Primitive { tag, .. } | Node::Constructed { tag, .. } => {
                            tag[0] = new;
                        }
                    },
                    Mutation::Remove { .. } => {
                        nodes.remove(i);
                    }
                    Mutation::Duplicate { .. } => {
                        let v = nodes[i].clone();
                        nodes.insert(i + 1, v);
                    }
                }
                return true;
            }
            *idx -= 1;

            if let Node::Constructed { children, .. } = &mut nodes[i]
                && inner(children, idx, m)
            {
                return true;
            }
            i += 1;
        }
        false
    }

    inner(nodes, idx, &mut Some(m))
}

fn encode(node: &Node, out: &mut Vec<u8>) {
    let (tag, content) = match node {
        Node::Primitive { tag, content } => (tag, content.clone()),
        Node::Constructed {
            tag,
            prefix,
            children,
        } => {
            let mut content = prefix.clone();
            for v in children {
                encode(v, &mut content);
            }
            (tag, content)
        }
    };

    out.extend_from_slice(tag);

    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        let bytes = &bytes[skip..];
        out.push(0x80 | bytes.len() as u8);
        out.extend_from_slice(bytes);
    }

    out.extend_from_slice(&content);
}
