//! Member-oriented decoding of pax or GNU tar streams.
//!
//! The decoder applies format extensions to member paths and link targets.
//! It does not normalize these values for extraction. Do not use them directly
//! as file-system paths.
#![cfg_attr(
    feature = "fs",
    doc = "[`ArchiveTrait::extract_in`] validates and normalizes them as",
    doc = "specified by [`crate::extract::ExtractPolicy`]."
)]

use std::collections::HashSet;

use archive_trait::{
    Archive as ArchiveTrait, Member, MemberMetadata, MemberPayload as MemberPayloadTrait,
    SpecialKind,
};
use tar_framing::{
    BLOCK_SIZE, FrameError, FrameErrorInner, PaxExtension, PaxKeyword, PaxKind, PaxRecord,
    PaxValue, StreamPolicy, UstarKind,
    logical::{MemberExtensions, MemberFrame, MemberPayload as FramingMemberPayload, TarReader},
    sparse::SparseMap,
    stream::DataOwner,
};
use thiserror::Error;
use tokio::io::AsyncRead;

pub use tar_framing::{
    DEFAULT_MAX_GLOBAL_PAX_EXTENSIONS_SIZE, DEFAULT_MAX_GNU_EXTENSION_SIZE,
    DEFAULT_MAX_PAX_EXTENSION_SIZE, TrailingDataPolicy,
};

/// This type reads one structurally valid pax or GNU tar archive in one pass.
///
/// Member paths and link targets are not normalized for extraction. A direct
/// consumer must validate them before it uses them as file-system paths.
///
/// By default, member iteration validates final record padding and waits for
/// EOF before reporting the end of the archive. See [`DecodePolicy::trailing_data_policy`].
///
/// After a member or payload read returns an error, subsequent reads return
/// [`DecodeError::Poisoned`]. At the end of the archive, member iteration
/// returns `Ok(None)`. Cancelled reads can be retried.
#[cfg_attr(
    feature = "fs",
    doc = "",
    doc = "[`ArchiveTrait::extract_in`] validates member paths and link targets",
    doc = "during extraction."
)]
pub struct TarArchive<R> {
    reader: TarReader<R>,
    policy: DecodePolicy,
    poisoned: bool,
}

impl<R> TarArchive<R> {
    /// Creates an archive decoder from an uncompressed tar reader.
    pub fn new(reader: R) -> Self {
        Self {
            reader: TarReader::new(reader),
            policy: DecodePolicy::default(),
            poisoned: false,
        }
    }

    /// Configures the decoding policy used by this archive.
    ///
    /// Call before reading any members.
    pub fn with_policy(mut self, policy: DecodePolicy) -> Self {
        let stream_policy = StreamPolicy::default()
            .trailing_data_policy(policy.trailing_data_policy)
            .max_pax_extension_size(policy.pax_policy.max_extension_size)
            .max_global_pax_extensions_size(policy.pax_policy.max_global_extensions_size)
            .allow_pax_hardlink_linkdata(policy.pax_policy.allow_hardlink_linkdata)
            .allow_all_nul_numeric_fields(policy.allow_all_nul_numeric_fields)
            .allow_header_uname_and_gname_without_terminator(
                policy.allow_header_uname_and_gname_without_terminator,
            )
            .allow_gnu_extensions_without_terminator(policy.allow_gnu_extensions_without_terminator)
            .allow_pax_base256_uid_and_gid(policy.pax_policy.allow_base256_uid_and_gid)
            .max_gnu_extension_size(policy.max_gnu_extension_size)
            .allow_gnu_sparse(policy.allow_gnu_sparse);
        self.reader = self.reader.with_policy(stream_policy);
        self.policy = policy;
        self
    }
}

/// Controls tar compatibility and the feature subset member decoding may accept.
///
/// See each configuration API for its default.
#[derive(Clone, Debug)]
pub struct DecodePolicy {
    trailing_data_policy: TrailingDataPolicy,
    allow_gnu: bool,
    allow_contiguous_files: bool,
    allow_all_nul_numeric_fields: bool,
    allow_header_uname_and_gname_without_terminator: bool,
    allow_gnu_extensions_without_terminator: bool,
    max_gnu_extension_size: u64,
    allow_gnu_sparse: bool,
    pax_policy: PaxDecodePolicy,
}

/// Controls pax compatibility and the feature subset member decoding may accept.
///
/// See each allow API for its default.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaxDecodePolicy {
    max_extension_size: u64,
    max_global_extensions_size: u64,
    allow_non_utf8_pax_vendor_values: bool,
    allow_global_pax_extensions: bool,
    vendor_extension_policy: PaxVendorExtensionPolicy,
    allow_duplicate_pax_records: bool,
    allow_global_pax_member_metadata: bool,
    allow_hardlink_linkdata: bool,
    allow_base256_uid_and_gid: bool,
    cap_size_to_ustar: bool,
}

/// Controls which vendor-namespaced pax records may be ignored during decoding.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum PaxVendorExtensionPolicy {
    /// Reject every unknown vendor-namespaced pax record.
    #[default]
    RejectUnknown,
    /// Ignore only records whose vendor namespaces appear in this allowlist.
    ///
    /// A vendor namespace such as `SCHILY` permits every `SCHILY.*` record.
    Ignore(PaxVendorAllowlist),
    /// Ignore every unknown vendor-namespaced pax record.
    ///
    /// Unknown vendor semantics can affect the archive's intended contents.
    AllowUnknown,
}

impl PaxVendorExtensionPolicy {
    /// Ignores vendor records whose vendor namespaces appear in `vendors`.
    ///
    /// A vendor namespace such as `SCHILY` permits every `SCHILY.*` record.
    pub fn ignore(vendors: impl IntoIterator<Item = &'static str>) -> Self {
        Self::Ignore(PaxVendorAllowlist {
            vendors: vendors.into_iter().collect(),
        })
    }
}

/// An opaque allowlist of pax vendor namespaces.
///
/// Construct an allowlist with [`PaxVendorExtensionPolicy::ignore`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaxVendorAllowlist {
    vendors: HashSet<&'static str>,
}

impl Default for PaxDecodePolicy {
    fn default() -> Self {
        Self {
            max_extension_size: DEFAULT_MAX_PAX_EXTENSION_SIZE,
            max_global_extensions_size: DEFAULT_MAX_GLOBAL_PAX_EXTENSIONS_SIZE,
            allow_non_utf8_pax_vendor_values: true,
            allow_global_pax_extensions: true,
            vendor_extension_policy: PaxVendorExtensionPolicy::default(),
            allow_duplicate_pax_records: false,
            allow_global_pax_member_metadata: false,
            allow_hardlink_linkdata: false,
            allow_base256_uid_and_gid: false,
            cap_size_to_ustar: false,
        }
    }
}

impl Default for DecodePolicy {
    fn default() -> Self {
        Self {
            trailing_data_policy: TrailingDataPolicy::default(),
            allow_gnu: true,
            allow_contiguous_files: false,
            allow_all_nul_numeric_fields: true,
            allow_header_uname_and_gname_without_terminator: false,
            allow_gnu_extensions_without_terminator: false,
            max_gnu_extension_size: DEFAULT_MAX_GNU_EXTENSION_SIZE,
            allow_gnu_sparse: false,
            pax_policy: PaxDecodePolicy::default(),
        }
    }
}

impl DecodePolicy {
    /// Configures which bytes may follow the two-block end-of-archive marker.
    ///
    /// The default is [`TrailingDataPolicy::BlockingFactor`] with a factor of 20.
    pub fn trailing_data_policy(mut self, policy: TrailingDataPolicy) -> Self {
        self.trailing_data_policy = policy;
        self
    }

    /// Configures whether archives in the GNU framing family may be decoded.
    ///
    /// GNU tar archives are **allowed by default**.
    ///
    /// Users who wish to parse strictly pax-confirming tar archives may wish to
    /// disable this setting.
    pub fn allow_gnu(mut self, allow: bool) -> Self {
        self.allow_gnu = allow;
        self
    }

    /// Configures whether contiguous files (typeflag `7`) are decoded as [`Member::File`].
    ///
    /// Contiguous files are **rejected by default** in both pax/ustar and GNU archives.
    pub fn allow_contiguous_files(mut self, allow: bool) -> Self {
        self.allow_contiguous_files = allow;
        self
    }

    /// Configures whether wholly NUL numeric metadata fields may be accepted.
    ///
    /// This compatibility option applies to the ordinary header's `mode`, `uid`,
    /// `gid`, and `mtime` fields in both pax/ustar and GNU archives. It is
    /// **enabled by default**. When enabled, a wholly NUL field is represented
    /// as missing; every other value must be a valid numeric encoding for its
    /// archive family.
    pub fn allow_all_nul_numeric_fields(mut self, allow: bool) -> Self {
        self.allow_all_nul_numeric_fields = allow;
        self
    }

    /// Configures whether ordinary header `uname` and `gname` fields may omit their NUL terminators.
    ///
    /// This compatibility option applies to ordinary pax/ustar and GNU member
    /// headers and is **disabled by default**. Enabling it accepts names that
    /// occupy all 32 bytes of either field.
    pub fn allow_header_uname_and_gname_without_terminator(mut self, allow: bool) -> Self {
        self.allow_header_uname_and_gname_without_terminator = allow;
        self
    }

    /// Configures whether GNU long-name and long-link payloads may omit their NUL terminators.
    ///
    /// This compatibility option is **disabled by default**. Enabling it
    /// accepts the whole payload as the value when it contains no NUL byte.
    pub fn allow_gnu_extensions_without_terminator(mut self, allow: bool) -> Self {
        self.allow_gnu_extensions_without_terminator = allow;
        self
    }

    /// Configures the maximum payload size accepted for one GNU metadata extension.
    ///
    /// The limit applies independently to long-name and long-link extensions,
    /// and to the extension blocks of an old GNU sparse member. An extension
    /// that declares a larger payload is rejected before its payload is
    /// consumed, and sparse extension blocks once they exceed the limit. The
    /// default is [`DEFAULT_MAX_GNU_EXTENSION_SIZE`].
    /// Setting the limit to zero rejects every GNU extension. Setting it to
    /// [`u64::MAX`] permits unbounded metadata buffering.
    pub fn max_gnu_extension_size(mut self, max_gnu_extension_size: u64) -> Self {
        self.max_gnu_extension_size = max_gnu_extension_size;
        self
    }

    /// Configures whether GNU sparse files may be decoded.
    ///
    /// This accepts old GNU sparse members (typeflag `'S'`) and pax members
    /// using GNU sparse format 0.0, 0.1 or 1.0. The `GNU.sparse.offset` and
    /// `GNU.sparse.numbytes` records that format 0.0 repeats are exempt from
    /// [`PaxDecodePolicy::allow_duplicate_pax_records`].
    ///
    /// A decoded sparse file's payload yields its expanded contents, with
    /// zero bytes for each hole, and its size is the expanded size. For pax
    /// sparse members, `GNU.sparse.name` takes precedence over an earlier
    /// `path` record.
    ///
    /// Sparse members that GNU tar, Go and Python read differently are
    /// rejected. This includes some members that GNU tar writes: a `path`
    /// record after `GNU.sparse.name` (GNU tar writes one for a non-ASCII
    /// name in format 0.1 or 1.0, and for a long name in format 0.1), and a
    /// `size` record after the real size (GNU tar writes one when the stored
    /// data is 8 GiB or more).
    /// The `GNU.sparse.*` records that describe a sparse member are interpreted
    /// rather than subject to [`PaxDecodePolicy::vendor_extension_policy`].
    /// Old GNU sparse extension blocks count against
    /// [`Self::max_gnu_extension_size`], which by default allows about 5,300
    /// data regions, and a pax 1.0 map against
    /// [`PaxDecodePolicy::max_extension_size`].
    ///
    /// This is **disabled by default**, because the expanded size is not
    /// bounded by the archive size: a small archive can describe an
    /// arbitrarily large file of holes. When disabled, typeflag `'S'` is
    /// rejected and `GNU.sparse.*` records are uninterpreted vendor records.
    pub fn allow_gnu_sparse(mut self, allow: bool) -> Self {
        self.allow_gnu_sparse = allow;
        self
    }

    /// Configures the accepted pax feature subset.
    pub fn pax_policy(mut self, policy: PaxDecodePolicy) -> Self {
        self.pax_policy = policy;
        self
    }

    fn check_member<R>(&self, frame: &MemberFrame<'_, R>) -> Result<(), DecodeError> {
        match &frame.extensions {
            MemberExtensions::Pax(state) => {
                // Framing has interpreted and validated the `GNU.sparse.*`
                // records in a sparse member's local extension.
                let sparse = frame.header.sparse_map.is_some();
                for extension in state.extensions() {
                    self.pax_policy
                        .check_extension(extension, sparse && extension.kind == PaxKind::Local)?;
                }
            }
            MemberExtensions::Gnu {
                long_name,
                long_link,
            } if !self.allow_gnu => {
                let position = long_name
                    .iter()
                    .chain(long_link)
                    .map(|extension| extension.position)
                    .min()
                    .unwrap_or(frame.header.position);
                return Err(DecodeError::policy_violation(
                    position,
                    DecodePolicyViolation::GnuArchive,
                ));
            }
            MemberExtensions::Gnu { .. } => {}
        }

        let declared_size = frame.header.declared_size;
        let effective_size = frame.header.effective_size;
        if self.pax_policy.cap_size_to_ustar && declared_size != effective_size {
            return Err(DecodeError::policy_violation(
                frame.header.position,
                DecodePolicyViolation::PaxSizeMismatch {
                    declared_size,
                    effective_size,
                },
            ));
        }

        if frame.header.kind == UstarKind::Contiguous && !self.allow_contiguous_files {
            return Err(DecodeError::policy_violation(
                frame.header.position,
                DecodePolicyViolation::ContiguousFile,
            ));
        }
        Ok(())
    }
}

impl PaxDecodePolicy {
    /// Configures the maximum payload size in bytes accepted for one pax extension.
    ///
    /// The limit applies independently to each local or global extension and
    /// covers all records in that extension. It also applies to a pax 1.0
    /// sparse map. An extension that declares a larger payload is rejected
    /// before its payload is consumed, and a sparse map once it exceeds the limit.
    ///
    /// The default is [`DEFAULT_MAX_PAX_EXTENSION_SIZE`]. Setting the limit to
    /// zero rejects every nonempty pax extension. Setting it to [`u64::MAX`]
    /// removes the limit for each extension. Each global extension still counts
    /// toward the limit for the full archive.
    pub fn max_extension_size(mut self, max_extension_size: u64) -> Self {
        self.max_extension_size = max_extension_size;
        self
    }

    /// Sets the maximum total payload size of all global pax extensions.
    ///
    /// This limit applies to the full archive. It does not reset after an
    /// ordinary member.
    ///
    /// The default is [`DEFAULT_MAX_GLOBAL_PAX_EXTENSIONS_SIZE`]. A value of zero
    /// rejects each nonempty global extension. A value of [`u64::MAX`] removes
    /// this limit. The separate limit for each extension still applies.
    pub fn max_global_extensions_size(mut self, max_global_extensions_size: u64) -> Self {
        self.max_global_extensions_size = max_global_extensions_size;
        self
    }

    /// Configures whether vendor-namespaced pax record values may contain non-UTF-8 bytes.
    ///
    /// This compatibility option is enabled by default to accommodate raw extensions
    /// incorrectly emitted by other real-world writers. Disabling it requires every vendor
    /// record value to be valid UTF-8. Vendor values remain exposed as opaque
    /// bytes in either mode.
    ///
    /// [`Self::vendor_extension_policy`] separately controls whether decoding
    /// may ignore vendor records after they have been parsed.
    pub fn allow_non_utf8_pax_vendor_values(mut self, allow: bool) -> Self {
        self.allow_non_utf8_pax_vendor_values = allow;
        self
    }

    /// Configures whether global pax extension headers may be accepted.
    ///
    /// When enabled, [`Self::allow_global_pax_member_metadata`] separately
    /// controls whether global `path`, `linkpath`, and `size` records are
    /// accepted. Trailing global headers without a following ordinary member
    /// are consumed and ignored before policy checks.
    ///
    /// Global pax extension headers are **allowed by default**.
    pub fn allow_global_pax_extensions(mut self, allow: bool) -> Self {
        self.allow_global_pax_extensions = allow;
        self
    }

    /// Configures which unknown vendor-namespaced pax records may be ignored.
    ///
    /// [`PaxVendorExtensionPolicy::Ignore`] accepts every record under its
    /// explicitly listed vendor namespaces, while
    /// [`PaxVendorExtensionPolicy::AllowUnknown`] accepts every
    /// vendor-namespaced record. Accepted values are parsed structurally, but
    /// their semantics are not interpreted.
    ///
    /// This can produce output that differs from the archive's intended
    /// contents. For example, `GNU.sparse.*` records can change a member's
    /// effective name, logical size, and mapping from stored payload bytes to
    /// file contents; these semantics are ignored when this option is enabled,
    /// unless [`DecodePolicy::allow_gnu_sparse`] is also enabled.
    ///
    /// **IMPORTANT**: Only permit records whose ignored semantics are
    /// acceptable. Unknown vendor-namespaced pax records are **forbidden by
    /// default**.
    pub fn vendor_extension_policy(mut self, policy: PaxVendorExtensionPolicy) -> Self {
        self.vendor_extension_policy = policy;
        self
    }

    /// Configures whether one pax extended header may repeat a keyword.
    ///
    /// When enabled, standard pax precedence applies and the last record for
    /// a repeated keyword takes effect.
    ///
    /// Duplicated pax records within a single header are **forbidden by default**.
    pub fn allow_duplicate_pax_records(mut self, allow: bool) -> Self {
        self.allow_duplicate_pax_records = allow;
        self
    }

    /// Configures whether global pax headers may set member path or size data.
    ///
    /// When enabled, standard pax semantics permit global `path`, `linkpath`,
    /// and `size` records to apply to following members until overridden.
    ///
    /// Member metadata within global pax headers is **forbidden by default**,
    /// as it is extremely differential-prone.
    pub fn allow_global_pax_member_metadata(mut self, allow: bool) -> Self {
        self.allow_global_pax_member_metadata = allow;
        self
    }

    /// Allows pax hard links to carry file data, as written by `pax -o linkdata`.
    ///
    /// This is **disabled by default** because readers disagree on whether the
    /// block after a hard link contains file data or the next member header.
    /// When enabled, the effective pax size determines the payload length.
    /// If hard-link extraction is also enabled, a nonempty payload replaces the
    /// target file's contents.
    #[cfg_attr(
        feature = "fs",
        doc = "See [`crate::extract::LinkPolicy::allow_hard_links`]."
    )]
    pub fn allow_hardlink_linkdata(mut self, allow: bool) -> Self {
        self.allow_hardlink_linkdata = allow;
        self
    }

    /// Configures whether ustar header `uid` and `gid` fields may use GNU base-256 encoding.
    ///
    /// This compatibility option is **disabled by default**. Every other ustar
    /// header numeric field must still be octal.
    pub fn allow_base256_uid_and_gid(mut self, allow: bool) -> Self {
        self.allow_base256_uid_and_gid = allow;
        self
    }

    /// Configures whether the effective pax `size` must match the ustar header's `size` field.
    ///
    /// When enabled, a larger or smaller pax size results in
    /// [`DecodePolicyViolation::PaxSizeMismatch`], even if the header size is
    /// zero. Readers that use the header size, such as the `tar` crate before
    /// 0.4.45, can otherwise disagree on where the next member begins.
    ///
    /// This check is **disabled by default**. Pax permits the record to override
    /// the header field, and writers rely on this for members of 8 GiB or more.
    pub fn cap_size_to_ustar(mut self, cap: bool) -> Self {
        self.cap_size_to_ustar = cap;
        self
    }

    /// Checks the records of one pax extension.
    ///
    /// When `sparse` is set, the extension's `GNU.sparse.*` records describe a
    /// sparse member and are not unknown vendor records.
    fn check_extension(&self, extension: &PaxExtension, sparse: bool) -> Result<(), DecodeError> {
        let position = extension.position;
        if extension.kind == PaxKind::Global && !self.allow_global_pax_extensions {
            return Err(DecodeError::policy_violation(
                position,
                DecodePolicyViolation::GlobalPaxExtension,
            ));
        }

        let records = extension.records();
        for record in records {
            if let PaxRecord::Vendor {
                vendor,
                name,
                value,
            } = record
                && !(sparse && vendor.as_ref() == "GNU" && name.starts_with("sparse."))
            {
                let allowed = match &self.vendor_extension_policy {
                    PaxVendorExtensionPolicy::RejectUnknown => false,
                    PaxVendorExtensionPolicy::Ignore(allowed) => {
                        allowed.vendors.contains(vendor.as_ref())
                    }
                    PaxVendorExtensionPolicy::AllowUnknown => true,
                };
                if !allowed {
                    return Err(DecodeError::policy_violation(
                        position,
                        DecodePolicyViolation::PaxVendorExtension {
                            vendor: vendor.to_string(),
                            name: name.to_string(),
                        },
                    ));
                }

                if !self.allow_non_utf8_pax_vendor_values
                    && let PaxValue::Value(value) = value
                    && std::str::from_utf8(value).is_err()
                {
                    return Err(DecodeError::policy_violation(
                        position,
                        DecodePolicyViolation::NonUtf8PaxVendorValue {
                            vendor: vendor.to_string(),
                            name: name.to_string(),
                        },
                    ));
                }
            }
        }

        if extension.kind == PaxKind::Global && !self.allow_global_pax_member_metadata {
            for record in records {
                let keyword = match record.keyword() {
                    PaxKeyword::Path => Some("path"),
                    PaxKeyword::LinkPath => Some("linkpath"),
                    PaxKeyword::Size => Some("size"),
                    _ => None,
                };
                if let Some(keyword) = keyword {
                    return Err(DecodeError::policy_violation(
                        position,
                        DecodePolicyViolation::GlobalPaxMemberMetadata { keyword },
                    ));
                }
            }
        }

        if !self.allow_duplicate_pax_records {
            let mut keywords = HashSet::new();
            for record in records {
                let keyword = record.keyword();
                // A format 0.0 sparse map repeats these records by design, and
                // framing has read every repetition in order.
                if sparse
                    && matches!(
                        &keyword,
                        PaxKeyword::Vendor { vendor, name } if vendor.as_ref() == "GNU"
                            && matches!(name.as_ref(), "sparse.offset" | "sparse.numbytes")
                    )
                {
                    continue;
                }
                if !keywords.insert(keyword.clone()) {
                    return Err(DecodeError::policy_violation(
                        position,
                        DecodePolicyViolation::DuplicatePaxRecord {
                            keyword: keyword.to_string(),
                        },
                    ));
                }
            }
        }

        Ok(())
    }
}

/// A tar feature accepted by framing but rejected by the selected [`DecodePolicy`].
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum DecodePolicyViolation {
    /// A GNU-family frame appeared when only POSIX-pax decoding is allowed.
    #[error("GNU archives are not allowed")]
    GnuArchive,
    /// A member header specifies a contiguous file (typeflag `7`).
    #[error("contiguous files (typeflag '7') are not allowed")]
    ContiguousFile,
    /// A global POSIX pax extended header appeared when it is forbidden.
    #[error("global pax extended headers are not allowed")]
    GlobalPaxExtension,
    /// A vendor-namespaced POSIX pax record appeared.
    #[error("pax vendor extension {vendor}.{name} is not allowed")]
    PaxVendorExtension {
        /// Vendor namespace.
        vendor: String,
        /// Keyword suffix following the vendor namespace.
        name: String,
    },
    /// A vendor-namespaced POSIX pax record contains a non-UTF-8 value.
    #[error("pax vendor extension {vendor}.{name} contains a non-UTF-8 value")]
    NonUtf8PaxVendorValue {
        /// Vendor namespace.
        vendor: String,
        /// Keyword suffix following the vendor namespace.
        name: String,
    },
    /// One POSIX pax extended header repeats the same logical keyword.
    #[error("pax extended header contains duplicate record {keyword}")]
    DuplicatePaxRecord {
        /// The repeated POSIX pax record keyword.
        keyword: String,
    },
    /// A global POSIX pax header supplies per-member identity or framing data.
    #[error("global pax extended header contains restricted member metadata {keyword}")]
    GlobalPaxMemberMetadata {
        /// The restricted global record keyword.
        keyword: &'static str,
    },
    /// A POSIX pax `size` record differs from the member header's `size` field.
    #[error("pax size {effective_size} does not match header size {declared_size}")]
    PaxSizeMismatch {
        /// The size encoded in the member header field.
        declared_size: u64,
        /// The size supplied by the pax `size` record.
        effective_size: u64,
    },
}

/// An error produced while decoding tar members.
#[derive(Debug, Error)]
pub enum DecodeError {
    /// The underlying tar stream is not structurally valid.
    #[error(transparent)]
    Framing(#[from] FrameError),
    /// An effective member path or link target is not UTF-8 text.
    #[error("at byte {position}: {field} is not valid UTF-8")]
    InvalidUtf8 {
        /// Source tar block position.
        position: u64,
        /// Metadata field being decoded.
        field: &'static str,
    },
    /// A structurally valid tar feature was rejected by decode policy.
    #[error("at byte {position}: decode policy rejected input: {violation}")]
    PolicyViolation {
        /// Source header position for the rejected feature.
        position: u64,
        /// The selected policy rule that rejected the feature.
        violation: DecodePolicyViolation,
    },
    /// An earlier decoding operation failed.
    #[error("tar reader is poisoned after a decoding error")]
    Poisoned,
}

impl DecodeError {
    fn policy_violation(position: u64, violation: DecodePolicyViolation) -> Self {
        Self::PolicyViolation {
            position,
            violation,
        }
    }
}

/// A tar member payload adapted to [`MemberPayloadTrait`].
///
/// A sparse file's payload yields its expanded contents.
pub struct TarMemberPayload<'a, R> {
    payload: FramingMemberPayload<'a, R>,
    sparse: Option<SparseExpansion<'a>>,
    poisoned: &'a mut bool,
}

/// The progress of expanding a sparse member's stored data regions.
struct SparseExpansion<'a> {
    position: u64,
    map: &'a SparseMap,
    /// The index of the first map entry that does not end before `offset`.
    entry: usize,
    /// The number of expanded bytes already yielded.
    offset: u64,
    /// Stored data read from the member payload but not yet yielded.
    stored: Vec<u8>,
    stored_start: usize,
}

impl<'a> SparseExpansion<'a> {
    fn new(position: u64, map: &'a SparseMap) -> Self {
        Self {
            position,
            map,
            entry: 0,
            offset: 0,
            stored: Vec::new(),
            stored_start: 0,
        }
    }

    async fn next_chunk<R: AsyncRead + Unpin>(
        &mut self,
        payload: &mut FramingMemberPayload<'_, R>,
        buffer: &mut Vec<u8>,
        target_len: usize,
    ) -> Result<bool, DecodeError> {
        let target_len = target_len.max(BLOCK_SIZE);
        loop {
            let (start, end) = match self.map.entries().get(self.entry) {
                Some(entry) => (entry.offset, entry.offset + entry.length),
                None => (self.map.real_size(), self.map.real_size()),
            };
            if self.offset < start {
                // A hole before the next stored region, or at the end of the file.
                let len = (start - self.offset).min(target_len as u64);
                buffer.clear();
                buffer.resize(len as usize, 0);
                self.offset += len;
                return Ok(true);
            }
            if self.offset == end {
                if self.entry == self.map.entries().len() {
                    return Ok(false);
                }
                self.entry += 1;
                continue;
            }

            if self.stored_start == self.stored.len() {
                // Reset first: a cancelled read may take the buffer's contents.
                self.stored.clear();
                self.stored_start = 0;
                if !payload.next_chunk(&mut self.stored, target_len).await? {
                    // Framing checks that the map's data regions sum to the
                    // stored size, so this is unreachable for a valid map.
                    return Err(FrameError {
                        position: self.position,
                        inner: FrameErrorInner::TruncatedPayload {
                            owner: DataOwner::Member,
                            remaining: end - self.offset,
                        },
                    }
                    .into());
                }
            }
            let available = &self.stored[self.stored_start..];
            let len = (end - self.offset)
                .min(target_len as u64)
                .min(available.len() as u64) as usize;
            if self.stored_start == 0 && len == available.len() {
                std::mem::swap(buffer, &mut self.stored);
                self.stored.clear();
            } else {
                buffer.clear();
                buffer.extend_from_slice(&available[..len]);
                self.stored_start += len;
            }
            self.offset += len as u64;
            return Ok(true);
        }
    }
}

impl<R: AsyncRead + Unpin> MemberPayloadTrait for TarMemberPayload<'_, R> {
    type Error = DecodeError;

    async fn next_chunk(
        &mut self,
        buffer: &mut Vec<u8>,
        target_len: usize,
    ) -> Result<bool, Self::Error> {
        if *self.poisoned {
            return Err(DecodeError::Poisoned);
        }
        match &mut self.sparse {
            Some(sparse) => {
                sparse
                    .next_chunk(&mut self.payload, buffer, target_len)
                    .await
            }
            None => self
                .payload
                .next_chunk(buffer, target_len)
                .await
                .map_err(Into::into),
        }
        .inspect_err(|_| *self.poisoned = true)
    }

    async fn skip(self) -> Result<(), Self::Error> {
        if *self.poisoned {
            return Err(DecodeError::Poisoned);
        }
        self.payload
            .skip()
            .await
            .inspect_err(|_| *self.poisoned = true)
            .map_err(Into::into)
    }
}

impl<R: AsyncRead + Unpin> ArchiveTrait for TarArchive<R> {
    type Error = DecodeError;
    type Payload<'a>
        = TarMemberPayload<'a, R>
    where
        Self: 'a;

    async fn next_member<'a>(
        &'a mut self,
    ) -> Result<Option<Member<Self::Payload<'a>>>, Self::Error> {
        let poisoned = &mut self.poisoned;
        if *poisoned {
            return Err(DecodeError::Poisoned);
        }

        let member = match self.reader.next_frame().await {
            Ok(Some(frame)) => decode_member(frame, &self.policy).map(Some),
            Ok(None) => Ok(None),
            Err(error) => Err(error.into()),
        }
        .inspect_err(|_| *poisoned = true)?;
        Ok(member.map(|member| {
            member.map_payload(|(payload, sparse)| TarMemberPayload {
                payload,
                sparse,
                poisoned,
            })
        }))
    }
}

/// A member's framing payload and, for a sparse file, its expansion state.
type DecodedPayload<'a, R> = (FramingMemberPayload<'a, R>, Option<SparseExpansion<'a>>);

fn decode_member<'a, R>(
    frame: MemberFrame<'a, R>,
    policy: &DecodePolicy,
) -> Result<Member<DecodedPayload<'a, R>>, DecodeError> {
    policy.check_member(&frame)?;
    let position = frame.header.position;
    let kind = frame.header.kind;
    let sparse_map = frame.header.sparse_map;
    let size = sparse_map.map_or(frame.header.effective_size, SparseMap::real_size);
    let executable = frame.header.mode.unwrap_or_default() & 0o100 != 0;
    let path = std::str::from_utf8(frame.effective_path()?)
        .map(str::to_owned)
        .map_err(|_| DecodeError::InvalidUtf8 {
            position,
            field: "path",
        })?;
    let target = if matches!(kind, UstarKind::HardLink | UstarKind::SymbolicLink) {
        std::str::from_utf8(frame.effective_link_path()?)
            .map(str::to_owned)
            .map_err(|_| DecodeError::InvalidUtf8 {
                position,
                field: "linkpath",
            })?
    } else {
        String::new()
    };
    let metadata = MemberMetadata { path, position };

    Ok(match kind {
        UstarKind::Regular | UstarKind::Contiguous => Member::File {
            metadata,
            size,
            executable,
            payload: (
                frame.payload,
                sparse_map.map(|map| SparseExpansion::new(position, map)),
            ),
        },
        UstarKind::Directory => Member::Directory { metadata },
        UstarKind::SymbolicLink => Member::SymbolicLink { metadata, target },
        UstarKind::HardLink => Member::HardLink {
            metadata,
            target,
            size,
            payload: (frame.payload, None),
        },
        UstarKind::CharacterDevice => Member::Special {
            metadata,
            kind: SpecialKind::CharacterDevice,
        },
        UstarKind::BlockDevice => Member::Special {
            metadata,
            kind: SpecialKind::BlockDevice,
        },
        UstarKind::Fifo => Member::Special {
            metadata,
            kind: SpecialKind::Fifo,
        },
    })
}
