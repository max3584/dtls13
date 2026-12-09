//! DTLS 1.3 ([RFC 9147]) and DTLS 1.2 ([RFC 6347]) in Rust, sans-I/O, with the
//! hybrid X25519MLKEM768 key exchange ([RFC 10024]).
//!
//! **Status: design phase. This crate is empty.** It is the facade that will
//! re-export the protocol crates behind cargo features. See
//! [docs/DESIGN.md](https://github.com/max3584/dtls13/blob/main/docs/DESIGN.md)
//! for the plan.
//!
//! [RFC 9147]: https://www.rfc-editor.org/rfc/rfc9147
//! [RFC 6347]: https://www.rfc-editor.org/rfc/rfc6347
//! [RFC 10024]: https://www.rfc-editor.org/rfc/rfc10024

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
