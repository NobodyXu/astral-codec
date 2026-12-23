pub mod support;

use std::{
    error::Error,
    io,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

use support::{ArchiveBuilder, ArchiveFormat, header, set_checksum};
use tar_codec::{
    Archive as _, DecodeError, DecodePolicy, DecodePolicyViolation, Member, MemberPayload,
    PaxDecodePolicy, TarArchive,
};
use tar_framing::{
    BLOCK_SIZE, Block, FrameError, FrameErrorInner, StreamPolicy, header::LINK_NAME_RANGE,
    logical::TarReader, sparse::SparseEntry, stream::DataOwner,
};
use tokio::io::{AsyncRead, ReadBuf};

type TestResult = Result<(), Box<dyn Error>>;

/// The byte range of the four sparse map entries in an old GNU header.
const OLD_GNU_ENTRIES_START: usize = 386;
/// The byte index of the extension flag in an old GNU header.
const OLD_GNU_IS_EXTENDED_OFFSET: usize = 482;
/// The byte offset of the expanded file size in an old GNU header.
const OLD_GNU_REAL_SIZE_START: usize = 483;
/// The byte index of the extension flag in an old GNU sparse extension block.
const EXTENSION_IS_EXTENDED_OFFSET: usize = 504;

fn sparse_policy() -> DecodePolicy {
    DecodePolicy::default().allow_gnu_sparse(true)
}

async fn read_payload<P: MemberPayload<Error = DecodeError>>(
    mut payload: P,
) -> Result<Vec<u8>, DecodeError> {
    let mut data = Vec::new();
    let mut chunk = Vec::new();
    while payload.next_chunk(&mut chunk, 3).await? {
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

/// A sparse file and the regions that a writer would store.
struct SparseFile {
    contents: Vec<u8>,
    entries: Vec<SparseEntry>,
}

impl SparseFile {
    /// Builds a file of `real_size` bytes whose stored regions contain a byte pattern.
    fn new(real_size: u64, regions: &[(u64, u64)]) -> Self {
        let mut contents = vec![0; real_size as usize];
        let entries = regions
            .iter()
            .map(|&(offset, length)| {
                for (index, byte) in contents[offset as usize..(offset + length) as usize]
                    .iter_mut()
                    .enumerate()
                {
                    *byte = (offset as usize + index) as u8 | 1;
                }
                SparseEntry { offset, length }
            })
            .collect();
        Self { contents, entries }
    }

    /// Returns a layout with leading, interior, and trailing holes, as GNU tar
    /// writes it: every data region but the last fills whole blocks, and the
    /// final entry is an empty region at the end of the file.
    fn with_holes() -> Self {
        Self::new(
            20_000,
            &[(4_096, 1_024), (9_216, 512), (12_288, 1_000), (20_000, 0)],
        )
    }

    /// Returns a layout whose map needs several old GNU extension blocks and
    /// several pax 1.0 map blocks.
    fn fragmented() -> Self {
        let regions = (0..60)
            .map(|index| (index * 2_048 + 1_024, 512))
            .chain([(122_880, 0)])
            .collect::<Vec<_>>();
        Self::new(122_880, &regions)
    }

    fn real_size(&self) -> u64 {
        self.contents.len() as u64
    }

    fn stored(&self) -> Vec<u8> {
        self.entries
            .iter()
            .flat_map(|entry| {
                &self.contents[entry.offset as usize..(entry.offset + entry.length) as usize]
            })
            .copied()
            .collect()
    }

    /// Returns the map numbers in order: each entry's offset, then its length.
    fn map_numbers(&self) -> Vec<String> {
        self.entries
            .iter()
            .flat_map(|entry| [entry.offset.to_string(), entry.length.to_string()])
            .collect()
    }

    /// Returns the format 0.0 records, which keep the member name in `path`.
    fn pax_0_0_records(&self) -> Vec<u8> {
        let (size, count) = (self.real_size().to_string(), self.entries.len().to_string());
        let numbers = self.map_numbers();
        let pairs = numbers.chunks(2).flat_map(|pair| {
            [
                ("GNU.sparse.offset", &*pair[0]),
                ("GNU.sparse.numbytes", &*pair[1]),
            ]
        });
        let header = [
            ("GNU.sparse.size", &*size),
            ("GNU.sparse.numblocks", &*count),
        ];
        pax(&header.into_iter().chain(pairs).collect::<Vec<_>>())
    }

    fn pax_0_1_records(&self, name: &str) -> Vec<u8> {
        pax(&[
            ("GNU.sparse.size", &self.real_size().to_string()),
            ("GNU.sparse.numblocks", &self.entries.len().to_string()),
            ("GNU.sparse.name", name),
            ("GNU.sparse.map", &self.map_numbers().join(",")),
        ])
    }

    fn pax_1_0_records(&self, name: &str) -> Vec<u8> {
        pax(&[
            ("GNU.sparse.major", "1"),
            ("GNU.sparse.minor", "0"),
            ("GNU.sparse.name", name),
            ("GNU.sparse.realsize", &self.real_size().to_string()),
        ])
    }

    /// Returns the pax 1.0 member payload: the block-padded map, then the stored data.
    fn pax_1_0_payload(&self) -> Vec<u8> {
        let mut payload = format!("{}\n", self.entries.len()).into_bytes();
        for entry in &self.entries {
            payload.extend_from_slice(format!("{}\n{}\n", entry.offset, entry.length).as_bytes());
        }
        payload.resize(payload.len().next_multiple_of(BLOCK_SIZE), 0);
        payload.extend_from_slice(&self.stored());
        payload
    }

    /// Appends an old GNU sparse member, with extension blocks for entries
    /// beyond the four that fit in its header.
    fn append_old_gnu(&self, archive: &mut ArchiveBuilder, name: &str) {
        let (header_entries, rest) = self.entries.split_at(self.entries.len().min(4));
        let extensions = rest.chunks(21).collect::<Vec<_>>();
        archive.block(&old_gnu_header(
            name,
            self.stored().len() as u64,
            self.real_size(),
            header_entries,
            !extensions.is_empty(),
        ));
        for (index, entries) in extensions.iter().enumerate() {
            archive.block(&old_gnu_extension(entries, index + 1 < extensions.len()));
        }
        append_payload(archive, &self.stored());
    }

    fn append(&self, archive: &mut ArchiveBuilder, format: SparseFormat, name: &str) {
        let (records, path, payload) = match format {
            SparseFormat::OldGnu => return self.append_old_gnu(archive, name),
            SparseFormat::Pax0_0 => (self.pax_0_0_records(), name, self.stored()),
            SparseFormat::Pax0_1 => (
                self.pax_0_1_records(name),
                "GNUSparseFile.1/file",
                self.stored(),
            ),
            SparseFormat::Pax1_0 => (
                self.pax_1_0_records(name),
                "GNUSparseFile.1/file",
                self.pax_1_0_payload(),
            ),
        };
        archive
            .pax(b'x', &records)
            .ustar(path, b'0', &payload, "", 0o755);
    }
}

/// Appends a regular file in the archive family used by `format`.
fn append_regular(archive: &mut ArchiveBuilder, format: SparseFormat, name: &str, payload: &[u8]) {
    match format {
        SparseFormat::OldGnu => archive.gnu(name, b'0', payload, "", 0o644),
        SparseFormat::Pax0_0 | SparseFormat::Pax0_1 | SparseFormat::Pax1_0 => {
            archive.ustar(name, b'0', payload, "", 0o644)
        }
    };
}

fn append_payload(archive: &mut ArchiveBuilder, payload: &[u8]) {
    for chunk in payload.chunks(BLOCK_SIZE) {
        let mut block = [0; BLOCK_SIZE];
        block[..chunk.len()].copy_from_slice(chunk);
        archive.block(&block);
    }
}

fn set_octal(field: &mut [u8], value: u64) {
    let width = field.len() - 1;
    field.copy_from_slice(format!("{value:0width$o}\0").as_bytes());
}

fn set_entries(entries_field: &mut [u8], entries: &[SparseEntry]) {
    for (field, entry) in entries_field
        .as_chunks_mut::<24>()
        .0
        .iter_mut()
        .zip(entries)
    {
        set_octal(&mut field[..12], entry.offset);
        set_octal(&mut field[12..], entry.length);
    }
}

fn old_gnu_header(
    name: &str,
    stored_size: u64,
    real_size: u64,
    entries: &[SparseEntry],
    extended: bool,
) -> Block {
    let mut block = header(ArchiveFormat::Gnu, name, b'S', stored_size, "", 0o755);
    set_entries(
        &mut block[OLD_GNU_ENTRIES_START..OLD_GNU_IS_EXTENDED_OFFSET],
        entries,
    );
    block[OLD_GNU_IS_EXTENDED_OFFSET] = u8::from(extended);
    set_octal(
        &mut block[OLD_GNU_REAL_SIZE_START..OLD_GNU_REAL_SIZE_START + 12],
        real_size,
    );
    set_checksum(&mut block);
    block
}

fn old_gnu_extension(entries: &[SparseEntry], extended: bool) -> Block {
    let mut block = [0; BLOCK_SIZE];
    set_entries(&mut block[..EXTENSION_IS_EXTENDED_OFFSET], entries);
    block[EXTENSION_IS_EXTENDED_OFFSET] = u8::from(extended);
    block
}

/// The encodings that can carry a sparse map.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SparseFormat {
    OldGnu,
    Pax0_0,
    Pax0_1,
    Pax1_0,
}

const FORMATS: [SparseFormat; 4] = [
    SparseFormat::OldGnu,
    SparseFormat::Pax0_0,
    SparseFormat::Pax0_1,
    SparseFormat::Pax1_0,
];

/// Decodes the first member of `bytes`, discarding it.
async fn decode_first(bytes: &[u8], policy: DecodePolicy) -> Result<(), DecodeError> {
    TarArchive::new(bytes)
        .with_policy(policy)
        .members()
        .next()
        .await
        .map(|_| ())
}

fn sparse_error(result: Result<(), DecodeError>) -> Option<&'static str> {
    match result {
        Err(DecodeError::Framing(FrameError {
            inner: FrameErrorInner::InvalidSparseMap { reason },
            ..
        })) => Some(reason),
        _ => None,
    }
}

#[tokio::test]
async fn decodes_sparse_files_into_their_expanded_contents() -> TestResult {
    for file in [
        SparseFile::with_holes(),
        SparseFile::fragmented(),
        SparseFile::new(0, &[]),
        SparseFile::new(5_000, &[(5_000, 0)]),
        SparseFile::new(700, &[(0, 700)]),
    ] {
        for format in FORMATS {
            // Pax formats 0.0 and 0.1 cannot encode an empty map.
            if file.entries.is_empty()
                && matches!(format, SparseFormat::Pax0_0 | SparseFormat::Pax0_1)
            {
                continue;
            }
            let mut archive = ArchiveBuilder::new();
            file.append(&mut archive, format, "sparse");
            append_regular(&mut archive, format, "after", b"after");
            let bytes = archive.finish();

            let mut members = TarArchive::new(bytes.as_slice())
                .with_policy(sparse_policy())
                .members();
            let Some(Member::File {
                metadata,
                size,
                executable,
                payload,
            }) = members.next().await?
            else {
                return Err(io::Error::other("expected sparse file member").into());
            };
            assert_eq!(metadata.path, "sparse", "{format:?}");
            assert_eq!(size, file.real_size(), "{format:?}");
            assert!(executable, "{format:?}");
            assert!(
                read_payload(payload).await? == file.contents,
                "{format:?} expanded contents differ"
            );

            let Some(Member::File {
                metadata, payload, ..
            }) = members.next().await?
            else {
                return Err(io::Error::other("expected member after sparse file").into());
            };
            assert_eq!(metadata.path, "after", "{format:?}");
            assert_eq!(read_payload(payload).await?, b"after");
            assert!(members.next().await?.is_none());
        }
    }
    Ok(())
}

/// Mirrors the pax 1.0 members that macOS bsdtar writes for sparse release
/// binaries: a `mtime` record before the sparse records, no
/// `GNU.sparse.size`, a `GNUSparseFile.0` placeholder path, a map without a
/// trailing empty entry, and other members before and after the sparse one.
#[tokio::test]
async fn decodes_bsdtar_pax_1_0_members() -> TestResult {
    let file = SparseFile::new(
        40_000,
        &[
            (0, 4_096),
            (12_288, 1_024),
            (20_480, 4_096),
            (32_768, 7_232),
        ],
    );
    let records = [
        ("mtime", "1648302026.740739663"),
        ("GNU.sparse.major", "1"),
        ("GNU.sparse.minor", "0"),
        ("GNU.sparse.name", "./pkg/bin"),
        ("GNU.sparse.realsize", &file.real_size().to_string()),
    ];
    let mut archive = ArchiveBuilder::new();
    archive
        .ustar("./pkg/", b'5', b"", "", 0o755)
        .ustar("./pkg/README", b'0', b"readme", "", 0o644)
        .pax(b'x', &pax(&records))
        .ustar(
            "./pkg/GNUSparseFile.0/bin",
            b'0',
            &file.pax_1_0_payload(),
            "",
            0o755,
        )
        .ustar("./pkg/LICENSE", b'0', b"license", "", 0o644);
    let bytes = archive.finish();

    let mut members = TarArchive::new(bytes.as_slice())
        .with_policy(sparse_policy())
        .members();
    let mut files = Vec::new();
    while let Some(member) = members.next().await? {
        if let Member::File {
            metadata,
            size,
            payload,
            ..
        } = member
        {
            let contents = read_payload(payload).await?;
            assert_eq!(size, contents.len() as u64, "{}", metadata.path);
            files.push((metadata.path.to_string(), contents));
        }
    }
    assert_eq!(files.len(), 3);
    assert_eq!(files[0], ("./pkg/README".to_owned(), b"readme".to_vec()));
    assert_eq!(files[1].0, "./pkg/bin");
    assert!(files[1].1 == file.contents, "expanded contents differ");
    assert_eq!(files[2], ("./pkg/LICENSE".to_owned(), b"license".to_vec()));
    Ok(())
}

/// A reader that returns [`Poll::Pending`] before every short read.
struct InterruptingReader {
    bytes: Vec<u8>,
    position: usize,
    pending: bool,
}

impl AsyncRead for InterruptingReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.pending = !self.pending;
        if self.pending {
            context.waker().wake_by_ref();
            return Poll::Pending;
        }
        let end = self
            .bytes
            .len()
            .min(self.position + 100)
            .min(self.position + buffer.remaining());
        buffer.put_slice(&self.bytes[self.position..end]);
        self.position = end;
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn cancelled_sparse_reads_can_be_retried() -> TestResult {
    let file = SparseFile::fragmented();
    for format in FORMATS {
        let mut archive = ArchiveBuilder::new();
        file.append(&mut archive, format, "sparse");
        let reader = InterruptingReader {
            bytes: archive.finish(),
            position: 0,
            pending: false,
        };
        let mut archive = TarArchive::new(reader).with_policy(sparse_policy());
        let mut context = Context::from_waker(Waker::noop());
        let member = loop {
            // Each pending poll drops, and therefore cancels, the read.
            if let Poll::Ready(member) = pin!(archive.next_member()).poll(&mut context) {
                break member?;
            }
        };
        let Some(Member::File { mut payload, .. }) = member else {
            return Err(io::Error::other("expected sparse file member").into());
        };
        let mut contents = Vec::new();
        let mut chunk = Vec::new();
        loop {
            let poll = pin!(payload.next_chunk(&mut chunk, 700)).poll(&mut context);
            match poll {
                Poll::Ready(Ok(true)) => contents.extend_from_slice(&chunk),
                Poll::Ready(Ok(false)) => break,
                Poll::Ready(Err(error)) => return Err(error.into()),
                Poll::Pending => {}
            }
        }
        assert!(contents == file.contents, "{format:?}");
    }
    Ok(())
}

#[tokio::test]
async fn skips_unread_sparse_payloads() -> TestResult {
    for format in FORMATS {
        let mut archive = ArchiveBuilder::new();
        SparseFile::fragmented().append(&mut archive, format, "sparse");
        append_regular(&mut archive, format, "after", b"");
        let bytes = archive.finish();

        let mut members = TarArchive::new(bytes.as_slice())
            .with_policy(sparse_policy())
            .members();
        assert!(matches!(members.next().await?, Some(Member::File { .. })));
        assert!(matches!(
            members.next().await?,
            Some(Member::File { metadata, .. }) if metadata.path == "after"
        ));
    }
    Ok(())
}

#[tokio::test]
async fn exposes_sparse_maps_on_logical_members() -> TestResult {
    let file = SparseFile::fragmented();
    for format in FORMATS {
        let mut archive = ArchiveBuilder::new();
        file.append(&mut archive, format, "sparse");
        let bytes = archive.finish();

        let mut reader = TarReader::new(bytes.as_slice())
            .with_policy(StreamPolicy::default().allow_gnu_sparse(true));
        let mut member = reader.next_frame().await?.expect("expected sparse member");
        let map = member.header.sparse_map.expect("expected sparse map");
        assert_eq!(map.real_size(), file.real_size());
        assert_eq!(map.entries(), file.entries);
        // The effective size stays the physical payload size, including a pax 1.0 map.
        assert_eq!(member.header.effective_size, member.header.declared_size);

        // The logical payload is the stored data, without any map blocks.
        let mut stored = Vec::new();
        while let Some(block) = member.payload.next_block().await? {
            stored.extend_from_slice(&block.block[..block.len]);
        }
        assert_eq!(stored, file.stored());
    }
    Ok(())
}

#[cfg(feature = "fs")]
#[tokio::test]
async fn extracts_sparse_files() -> TestResult {
    use tar_codec::extract::ExtractPolicy;
    use tempfile::tempdir;

    let file = SparseFile::with_holes();
    for format in FORMATS {
        let mut archive = ArchiveBuilder::new();
        file.append(&mut archive, format, "dir/sparse");
        let bytes = archive.finish();

        let temp = tempdir()?;
        TarArchive::new(bytes.as_slice())
            .with_policy(sparse_policy())
            .extract_in(temp.path(), ExtractPolicy::default())
            .await?;
        assert!(std::fs::read(temp.path().join("dir/sparse"))? == file.contents);
    }
    Ok(())
}

#[tokio::test]
async fn sparse_members_satisfy_cap_size_to_ustar() -> TestResult {
    let policy = sparse_policy().pax_policy(PaxDecodePolicy::default().cap_size_to_ustar(true));
    for format in FORMATS {
        let mut archive = ArchiveBuilder::new();
        SparseFile::with_holes().append(&mut archive, format, "sparse");
        let bytes = archive.finish();
        decode_first(&bytes, policy.clone()).await?;
    }
    Ok(())
}

#[tokio::test]
async fn rejects_old_gnu_sparse_typeflag_outside_gnu_archives() -> TestResult {
    let mut ustar = ArchiveBuilder::new();
    ustar.ustar("sparse", b'S', &[], "", 0o644);
    let mut pax_archive = ArchiveBuilder::new();
    pax_archive
        .pax(b'x', &pax(&[("mtime", "0")]))
        .ustar("sparse", b'S', &[], "", 0o644);
    for archive in [ustar, pax_archive] {
        let result = decode_first(&archive.finish(), sparse_policy()).await;
        assert!(matches!(
            result,
            Err(DecodeError::Framing(FrameError {
                inner: FrameErrorInner::UnsupportedTypeflag { typeflag: b'S' },
                ..
            }))
        ));
    }
    Ok(())
}

#[tokio::test]
async fn sparse_members_require_opt_in() -> TestResult {
    for format in FORMATS {
        let mut archive = ArchiveBuilder::new();
        SparseFile::with_holes().append(&mut archive, format, "sparse");
        let bytes = archive.finish();

        let result = decode_first(&bytes, DecodePolicy::default()).await;
        match format {
            SparseFormat::OldGnu => assert!(matches!(
                result,
                Err(DecodeError::Framing(FrameError {
                    inner: FrameErrorInner::UnsupportedTypeflag { typeflag: b'S' },
                    ..
                }))
            )),
            _ => assert!(matches!(
                result,
                Err(DecodeError::PolicyViolation {
                    violation: DecodePolicyViolation::PaxVendorExtension { vendor, name },
                    ..
                }) if vendor == "GNU" && name.starts_with("sparse.")
            )),
        }
    }
    Ok(())
}

#[tokio::test]
async fn pax_sparse_names_take_precedence_over_paths() -> TestResult {
    let file = SparseFile::with_holes();
    let path = pax(&[("path", "GNUSparseFile.1/a-very-long-name")]);
    for (records, payload, expected) in [
        (
            [path.clone(), file.pax_0_1_records("real")].concat(),
            file.stored(),
            "real",
        ),
        (
            [path.clone(), file.pax_1_0_records("real")].concat(),
            file.pax_1_0_payload(),
            "real",
        ),
        // Without `GNU.sparse.name`, the ordinary path rules apply.
        (
            [
                path.clone(),
                pax(&[
                    ("GNU.sparse.major", "1"),
                    ("GNU.sparse.minor", "0"),
                    ("GNU.sparse.realsize", "20000"),
                ]),
            ]
            .concat(),
            file.pax_1_0_payload(),
            "GNUSparseFile.1/a-very-long-name",
        ),
    ] {
        let mut archive = ArchiveBuilder::new();
        archive
            .pax(b'x', &records)
            .ustar("GNUSparseFile.1/a", b'0', &payload, "", 0o644);
        let bytes = archive.finish();

        let mut members = TarArchive::new(bytes.as_slice())
            .with_policy(sparse_policy())
            .members();
        let Some(Member::File {
            metadata, payload, ..
        }) = members.next().await?
        else {
            return Err(io::Error::other("expected sparse file member").into());
        };
        assert_eq!(metadata.path, expected);
        assert!(read_payload(payload).await? == file.contents);
    }

    // A deleted sparse name cannot fall back to the renamed ustar path.
    let mut archive = ArchiveBuilder::new();
    archive.pax(b'x', &file.pax_0_1_records("")).ustar(
        "GNUSparseFile.1/a",
        b'0',
        &file.stored(),
        "",
        0o644,
    );
    let bytes = archive.finish();
    let result = decode_first(&bytes, sparse_policy()).await;
    assert!(matches!(
        result,
        Err(DecodeError::Framing(FrameError {
            inner: FrameErrorInner::DeletedPaxRecord {
                keyword: "GNU.sparse.name"
            },
            ..
        }))
    ));
    Ok(())
}

#[tokio::test]
async fn sparse_records_remain_subject_to_other_pax_policy() -> TestResult {
    let file = SparseFile::with_holes();
    for records in [
        // Unknown vendor records on a sparse member are still rejected.
        [
            file.pax_0_1_records("sparse"),
            pax(&[("GNU.dumpdir", "value")]),
        ]
        .concat(),
        // Repeated sparse records are still duplicates.
        [
            file.pax_0_1_records("sparse"),
            pax(&[("GNU.sparse.name", "other")]),
        ]
        .concat(),
        // Format 0.0 may repeat only its map records.
        [file.pax_0_0_records(), pax(&[("GNU.sparse.size", "20000")])].concat(),
    ] {
        let mut archive = ArchiveBuilder::new();
        archive
            .pax(b'x', &records)
            .ustar("GNUSparseFile.1/a", b'0', &file.stored(), "", 0o644);
        let bytes = archive.finish();
        assert!(matches!(
            decode_first(&bytes, sparse_policy()).await,
            Err(DecodeError::PolicyViolation { .. })
        ));
    }
    Ok(())
}

#[tokio::test]
async fn rejects_malformed_old_gnu_sparse_maps() -> TestResult {
    // A header that stores 1 KiB with `entries`, extended or not.
    let sparse = |real_size, entries: &[(u64, u64)], extended| {
        let entries = entries
            .iter()
            .map(|&(offset, length)| SparseEntry { offset, length })
            .collect::<Vec<_>>();
        old_gnu_header("sparse", 1_024, real_size, &entries, extended)
    };
    let entries = [(0, 512), (1_024, 512)];
    let empty = [(0, 0); 4];
    let mut extension_padding = old_gnu_extension(&[], false);
    extension_padding[BLOCK_SIZE - 1] = 1;
    let mut empty_then_entry = sparse(1_536, &entries, false);
    // The fourth entry follows the empty third entry.
    empty_then_entry[OLD_GNU_ENTRIES_START + 72] = b'1';
    let mut invalid_flag = sparse(1_536, &entries, false);
    invalid_flag[OLD_GNU_IS_EXTENDED_OFFSET] = 2;
    let mut invalid_entry = sparse(1_536, &entries, false);
    invalid_entry[OLD_GNU_ENTRIES_START] = b'9';
    let mut stored_size_mismatch = sparse(1_536, &entries, false);
    set_octal(&mut stored_size_mismatch[124..136], 1_023);

    let offset_0_extension = old_gnu_extension(
        &[SparseEntry {
            offset: 0,
            length: 1_024,
        }],
        false,
    );
    // Each case names a substring of the expected error.
    for (mut blocks, expected) in [
        (
            vec![sparse(1_536, &[(1_024, 512), (0, 512)], false)],
            "out of order",
        ),
        (
            vec![sparse(1_536, &[(0, 512), (256, 512)], false)],
            "out of order or overlap",
        ),
        (
            vec![sparse(1_100, &entries, false)],
            "beyond the real file size",
        ),
        (
            vec![stored_size_mismatch],
            "do not match the stored data size",
        ),
        // GNU tar reads each region from a new block, other readers do not.
        (
            vec![sparse(1_536, &[(0, 500), (1_012, 524)], false)],
            "ends within a block",
        ),
        // GNU tar extends the file only up to the end of the last entry.
        (
            vec![sparse(2_000, &entries, false)],
            "does not end at the real file size",
        ),
        (
            vec![sparse(1_536, &entries, true), old_gnu_extension(&[], false)],
            "contains an empty entry",
        ),
        (vec![empty_then_entry], "follows an empty entry"),
        (vec![invalid_flag], "invalid extension flag"),
        (vec![invalid_entry], "invalid map entry"),
        (
            vec![sparse(1_536, &empty, true), extension_padding],
            "padding is not NUL",
        ),
        // Python drops extension block entries at offset 0.
        (
            vec![sparse(1_024, &empty, true), offset_0_extension],
            "entry at offset 0",
        ),
    ] {
        set_checksum(&mut blocks[0]);
        let mut archive = ArchiveBuilder::new();
        for block in &blocks {
            archive.block(block);
        }
        append_payload(&mut archive, &[1; 1_024]);
        let bytes = archive.finish();
        let result = decode_first(&bytes, sparse_policy()).await;
        assert!(
            sparse_error(result).is_some_and(|reason| reason.contains(expected)),
            "{expected}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn old_gnu_sparse_members_cannot_have_link_targets() -> TestResult {
    let mut block = old_gnu_header("sparse", 0, 10, &[], false);
    block[LINK_NAME_RANGE.start] = b't';
    set_checksum(&mut block);
    let mut archive = ArchiveBuilder::new();
    archive.block(&block);
    let bytes = archive.finish();
    assert!(matches!(
        decode_first(&bytes, sparse_policy()).await,
        Err(DecodeError::Framing(FrameError {
            inner: FrameErrorInner::UnexpectedLinkTarget { .. },
            ..
        }))
    ));
    Ok(())
}

/// Encodes `(keyword, value)` pairs as pax records.
fn pax(records: &[(&str, &str)]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for (keyword, value) in records {
        let body = format!(" {keyword}={value}\n");
        let mut length = body.len();
        while length != body.len() + length.to_string().len() {
            length = body.len() + length.to_string().len();
        }
        bytes.extend_from_slice(format!("{length}{body}").as_bytes());
    }
    bytes
}

#[tokio::test]
async fn rejects_malformed_pax_sparse_records() -> TestResult {
    const SIZE: (&str, &str) = ("GNU.sparse.size", "200");
    const REALSIZE: (&str, &str) = ("GNU.sparse.realsize", "200");
    const BLOCKS: (&str, &str) = ("GNU.sparse.numblocks", "2");
    const BLOCK: (&str, &str) = ("GNU.sparse.numblocks", "1");
    const MAP: (&str, &str) = ("GNU.sparse.map", "0,10,100,10");
    const OFFSET: (&str, &str) = ("GNU.sparse.offset", "0");
    const BYTES: (&str, &str) = ("GNU.sparse.numbytes", "20");
    const MAJOR: (&str, &str) = ("GNU.sparse.major", "1");
    const MINOR: (&str, &str) = ("GNU.sparse.minor", "0");
    let map = |map| ("GNU.sparse.map", map);
    let version = |major, minor| [("GNU.sparse.major", major), ("GNU.sparse.minor", minor)];
    // Each case names a substring of the expected error.
    for (records, expected) in [
        (
            vec![SIZE, ("GNU.sparse.numblocks", "3"), MAP],
            "does not match the number",
        ),
        (
            vec![SIZE, ("GNU.sparse.numblocks", "0"), map("")],
            "invalid decimal value",
        ),
        (
            vec![SIZE, BLOCKS, map("0,10,100")],
            "an offset without a length",
        ),
        (vec![SIZE], "require GNU.sparse.numblocks"),
        (
            vec![SIZE, BLOCKS],
            "require GNU.sparse.map or GNU.sparse.offset",
        ),
        // GNU tar sizes the map when it reads `GNU.sparse.numblocks`.
        (
            vec![SIZE, MAP, BLOCKS],
            "the map precedes GNU.sparse.numblocks",
        ),
        (
            vec![SIZE, OFFSET, BYTES, BLOCK],
            "the map precedes GNU.sparse.numblocks",
        ),
        (
            vec![SIZE, BLOCKS, MAP, BLOCKS],
            "GNU.sparse.numblocks follows the map",
        ),
        // Python applies records in order, so these replace the real size or name there.
        (
            vec![SIZE, BLOCKS, MAP, ("size", "20")],
            "a size record follows",
        ),
        (
            vec![SIZE, BLOCKS, MAP, ("GNU.sparse.name", "a"), ("path", "b")],
            "a path record follows",
        ),
        (
            vec![("GNU.sparse.size", "9223372036854775808"), BLOCKS, MAP],
            "exceeds the largest signed 64-bit value",
        ),
        (vec![SIZE, BLOCK, BYTES, OFFSET], "do not alternate"),
        (vec![SIZE, BLOCK, OFFSET, OFFSET], "do not alternate"),
        (
            vec![SIZE, BLOCK, OFFSET, BYTES, OFFSET],
            "an offset without a length",
        ),
        (
            vec![SIZE, BLOCKS, OFFSET, BYTES],
            "does not match the number",
        ),
        // Python only recognizes format 0.0 by its `GNU.sparse.size` record.
        (
            vec![REALSIZE, BLOCK, OFFSET, BYTES],
            "format 0.0 requires GNU.sparse.size",
        ),
        // Go reads the 0.0 records and Python reads the 0.1 map.
        (
            vec![SIZE, BLOCKS, MAP, OFFSET, BYTES],
            "combined with GNU.sparse.offset",
        ),
        (vec![BLOCKS, MAP], "real file size is missing"),
        (
            vec![SIZE, ("GNU.sparse.realsize", "300"), BLOCKS, MAP],
            "disagree",
        ),
        (
            vec![("GNU.sparse.size", "0200"), BLOCKS, MAP],
            "invalid decimal value",
        ),
        (
            vec![SIZE, BLOCKS, map("0,10,+100,10")],
            "invalid decimal value",
        ),
        (
            vec![SIZE, BLOCKS, MAP, ("GNU.sparse.other", "1")],
            "unknown GNU sparse record",
        ),
        (
            vec![MAJOR, SIZE],
            "only one of GNU.sparse.major and GNU.sparse.minor",
        ),
        (
            [&version("2", "0")[..], &[REALSIZE]].concat(),
            "unsupported GNU sparse format version 2.0",
        ),
        (
            [&version("0", "2")[..], &[REALSIZE]].concat(),
            "unsupported GNU sparse format version 0.2",
        ),
        (
            vec![MAJOR, MINOR, REALSIZE, BLOCKS, MAP],
            "stores its map in the member payload",
        ),
        (
            vec![MAJOR, MINOR, REALSIZE, BLOCKS, OFFSET],
            "stores its map in the member payload",
        ),
        // Python reads a member with `GNU.sparse.size` as format 0.0.
        (
            vec![MAJOR, MINOR, SIZE],
            "records its real size in GNU.sparse.realsize",
        ),
    ] {
        let mut archive = ArchiveBuilder::new();
        archive
            .pax(b'x', &pax(&records))
            .ustar("sparse", b'0', &[1; 20], "", 0o644);
        let bytes = archive.finish();
        let message = decode_first(&bytes, sparse_policy())
            .await
            .err()
            .map(|error| error.to_string());
        assert!(
            message
                .as_deref()
                .is_some_and(|message| message.contains(expected)),
            "{records:?}: {message:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn rejects_sparse_records_on_other_member_types() -> TestResult {
    let file = SparseFile::new(10, &[(10, 0)]);
    for (typeflag, link_name) in [(b'7', ""), (b'2', "target"), (b'5', "")] {
        let mut archive = ArchiveBuilder::new();
        archive
            .pax(b'x', &file.pax_0_1_records("sparse"))
            .ustar("member", typeflag, b"", link_name, 0o644);
        let bytes = archive.finish();
        let result = decode_first(&bytes, sparse_policy()).await;
        assert_eq!(
            sparse_error(result),
            Some("sparse member is not a regular file"),
            "{typeflag}"
        );
    }
    Ok(())
}

/// GNU tar writes no version records for formats 0.0 and 0.1, but GNU tar, Go
/// and Python read either map under either 0.x version.
#[tokio::test]
async fn accepts_either_0_x_version_with_either_0_x_map() -> TestResult {
    let file = SparseFile::with_holes();
    for minor in ["0", "1"] {
        for map in [file.pax_0_0_records(), file.pax_0_1_records("sparse")] {
            let records = [
                pax(&[("GNU.sparse.major", "0"), ("GNU.sparse.minor", minor)]),
                map,
            ]
            .concat();
            let mut archive = ArchiveBuilder::new();
            archive
                .pax(b'x', &records)
                .ustar("sparse", b'0', &file.stored(), "", 0o644);
            let bytes = archive.finish();

            let mut members = TarArchive::new(bytes.as_slice())
                .with_policy(sparse_policy())
                .members();
            let Some(Member::File { payload, .. }) = members.next().await? else {
                return Err(io::Error::other("expected sparse file member").into());
            };
            assert!(read_payload(payload).await? == file.contents, "0.{minor}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn rejects_malformed_pax_1_0_maps() -> TestResult {
    let records = SparseFile::new(200, &[]).pax_1_0_records("sparse");
    let padded = |map: &[u8], data: &[u8]| {
        let mut payload = map.to_vec();
        payload.resize(BLOCK_SIZE, 0);
        payload.extend_from_slice(data);
        payload
    };
    let mut garbage_padding = padded(b"1\n0\n10\n", &[1; 10]);
    garbage_padding[BLOCK_SIZE - 1] = b'x';
    for (case, payload, expected) in [
        ("garbage padding", garbage_padding, "map padding is not NUL"),
        (
            "leading zero",
            padded(b"1\n00\n0\n", b""),
            "invalid decimal value",
        ),
        (
            "non-decimal",
            padded(b"1\n0x0\n0\n", b""),
            "invalid decimal value",
        ),
        (
            "unterminated line",
            padded(b"1\n0\n0", b""),
            "invalid decimal value",
        ),
        (
            "map beyond payload",
            b"2\n0\n10\n".to_vec(),
            "map extends beyond the member payload",
        ),
        (
            "stored size mismatch",
            padded(b"1\n0\n10\n", &[1; 11]),
            "map entry lengths do not match the stored data size",
        ),
        (
            "empty payload",
            Vec::new(),
            "member payload does not contain its map",
        ),
    ] {
        let mut archive = ArchiveBuilder::new();
        archive
            .pax(b'x', &records)
            .ustar("sparse", b'0', &payload, "", 0o644);
        let bytes = archive.finish();
        let result = decode_first(&bytes, sparse_policy()).await;
        assert_eq!(sparse_error(result), Some(expected), "{case}");
    }
    Ok(())
}

#[tokio::test]
async fn rejects_truncated_sparse_maps() -> TestResult {
    // Keep each member header and its first map block.
    for (format, len) in [
        (SparseFormat::OldGnu, 2 * BLOCK_SIZE),
        (SparseFormat::Pax1_0, 4 * BLOCK_SIZE),
    ] {
        let mut archive = ArchiveBuilder::new();
        SparseFile::fragmented().append(&mut archive, format, "sparse");
        let mut bytes = archive.into_unterminated();
        bytes.truncate(len);
        let result = decode_first(&bytes, sparse_policy()).await;
        let Err(DecodeError::Framing(FrameError { inner, .. })) = result else {
            return Err(io::Error::other("expected a framing error").into());
        };
        match format {
            SparseFormat::OldGnu => assert!(matches!(
                inner,
                FrameErrorInner::UnexpectedEof {
                    expected: "old GNU sparse extension block"
                }
            )),
            _ => assert!(matches!(
                inner,
                FrameErrorInner::TruncatedPayload {
                    owner: DataOwner::SparseMap,
                    ..
                }
            )),
        }
    }
    Ok(())
}

/// Sparse map blocks count against the extension size limit of their format.
#[tokio::test]
async fn bounds_sparse_map_blocks() -> TestResult {
    // The fragmented map needs three old GNU extension blocks or two pax 1.0 map blocks.
    for (format, archive_format, header_position, map_size) in [
        (
            SparseFormat::OldGnu,
            ArchiveFormat::Gnu,
            0,
            3 * BLOCK_SIZE as u64,
        ),
        (
            SparseFormat::Pax1_0,
            ArchiveFormat::Pax,
            2 * BLOCK_SIZE as u64,
            2 * BLOCK_SIZE as u64,
        ),
    ] {
        let policy = |limit| match format {
            SparseFormat::OldGnu => sparse_policy().max_gnu_extension_size(limit),
            _ => sparse_policy().pax_policy(PaxDecodePolicy::default().max_extension_size(limit)),
        };
        let mut archive = ArchiveBuilder::new();
        SparseFile::fragmented().append(&mut archive, format, "sparse");
        let bytes = archive.finish();
        decode_first(&bytes, policy(map_size)).await?;
        assert!(
            matches!(
                decode_first(&bytes, policy(map_size - 1)).await,
                Err(DecodeError::Framing(FrameError {
                    position,
                    inner: FrameErrorInner::ExtensionTooLarge { format, size, limit },
                })) if position == header_position
                    && format == archive_format
                    && size == map_size
                    && limit == map_size - 1
            ),
            "{format:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn rejects_sparse_records_in_global_pax_headers() -> TestResult {
    let mut archive = ArchiveBuilder::new();
    archive
        .pax(b'g', &pax(&[("GNU.sparse.name", "global")]))
        .ustar("file", b'0', b"", "", 0o644);
    let bytes = archive.finish();

    let result = decode_first(&bytes, sparse_policy()).await;
    assert_eq!(
        sparse_error(result),
        Some("GNU sparse records cannot appear in a global pax header")
    );
    Ok(())
}
