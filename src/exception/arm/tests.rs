use super::*;

#[test]
fn huge_declared_size_does_not_reserve_memory() {
    // The largest multiple of 8 in a `u32`. Before the fix, `parse` reserved 4 GiB for
    // this size, and the reservation panicked on 32-bit targets.
    let size = u32::MAX - u32::MAX % 8;
    let result = PackedExceptionDirectory::parse(0x1000, size, |_, _| None);
    assert!(result.is_err());
}

/// Before the fix, `is_packed` was true for a `Flag` 3 record link.
#[test]
fn record_link_is_not_packed_and_has_a_parent() {
    let link = PackedRuntimeFunction {
        begin_address: 0x2000,
        unwind_data: 0x1000 | 3,
    };
    assert!(!link.is_packed());
    assert_eq!(link.parent_record_rva(), Some(0x1000));
    assert_eq!(link.exception_data_rva(), None);
    let packed = PackedRuntimeFunction {
        begin_address: 0x1000,
        unwind_data: 0x0020_0011,
    };
    assert!(packed.is_packed());
    assert_eq!(packed.parent_record_rva(), None);
}

/// Before the fix, the records were written in caller order without a check.
#[test]
fn serialization_requires_ascending_records() {
    let mut directory = PackedExceptionDirectory {
        functions: vec![
            PackedRuntimeFunction {
                begin_address: 0x2000,
                unwind_data: 1,
            },
            PackedRuntimeFunction {
                begin_address: 0x1000,
                unwind_data: 1,
            },
        ],
    };
    assert!(directory.try_to_bytes().is_err());
    directory.sort();
    assert_eq!(directory.try_to_bytes().unwrap().len(), 16);
    directory.functions[1].begin_address = 0x1000;
    assert!(directory.try_to_bytes().is_err());
}

/// Before the fix, `parse` refused a directory size that was not a multiple of 8 (such as a
/// trailing 4-byte `ReadyToRun` sentinel).
#[test]
fn trailing_partial_bytes_are_ignored() {
    let mut bytes = Vec::new();
    for (begin_address, unwind_data) in [(0x1000_u32, 1_u32), (0x2000, 1)] {
        bytes.extend_from_slice(
            &PackedRuntimeFunction {
                begin_address,
                unwind_data,
            }
            .to_bytes(),
        );
    }
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    let size = u32::try_from(bytes.len()).unwrap();
    let parsed = PackedExceptionDirectory::parse(0, size, |rva, len| {
        let start = usize::try_from(rva).ok()?;
        bytes
            .get(start..start.checked_add(len)?)
            .map(<[u8]>::to_vec)
    })
    .expect("trailing partial bytes must not fail parse");
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed.functions[0].begin_address, 0x1000);
    assert_eq!(parsed.functions[1].begin_address, 0x2000);

    let short = PackedExceptionDirectory::parse(0x1000, 4, |_, _| None)
        .expect("a table shorter than one record is empty");
    assert!(short.is_empty());
}
