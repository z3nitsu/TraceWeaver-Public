use serde::Serialize;
use std::path::Path;

/// Maximum total number of inspected filesystem objects, including the root.
pub const MAX_STORAGE_USAGE_ENTRIES: u64 = 100_000;
/// Maximum descendant directory depth below the selected root.
pub const MAX_STORAGE_USAGE_DEPTH: usize = 64;
/// Maximum byte length of any absolute path examined.
pub const MAX_STORAGE_USAGE_PATH_BYTES: usize = 4_096;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StorageUsageReport {
    pub schema_version: u32,
    /// Includes the selected root directory.
    pub directory_count_including_root: u64,
    pub file_count: u64,
    /// Sum of regular-file st_size values.
    pub logical_file_bytes: u64,
    /// Sum of regular-file st_blocks values multiplied by 512.
    pub allocated_file_bytes: u64,
    /// Capacity reported for the filesystem containing the opened root.
    pub filesystem_capacity_bytes: u64,
    /// Available bytes reported for the filesystem containing the opened root.
    pub filesystem_available_bytes: u64,
}

/// Inspect one explicit bundle root and return a fixed-schema aggregate report.
///
/// The report is a bounded observational metadata snapshot. It does not validate
/// bundle contents, identify reclaimable data, or promise an atomic view.
pub fn collect(bundle_root: &Path) -> Result<StorageUsageReport, &'static str> {
    #[cfg(target_os = "linux")]
    {
        linux::collect(bundle_root)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = bundle_root;
        Err("unsupported_platform")
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{
        StorageUsageReport, MAX_STORAGE_USAGE_DEPTH, MAX_STORAGE_USAGE_ENTRIES,
        MAX_STORAGE_USAGE_PATH_BYTES,
    };
    use std::ffi::{CStr, CString};
    use std::fs::File;
    use std::mem::MaybeUninit;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    const PATH_FAILED: &str = "bundle_root_unavailable";
    const UNSAFE_PATH: &str = "unsafe_bundle_root_or_entry";
    const BUDGET_EXCEEDED: &str = "storage_usage_budget_exceeded";
    const CHANGED: &str = "storage_metadata_changed";
    const OVERFLOW: &str = "storage_usage_overflow";
    const IO_FAILED: &str = "storage_metadata_unavailable";

    #[derive(Clone, Copy)]
    struct Limits {
        entries: u64,
        depth: usize,
        path_bytes: usize,
    }

    impl Limits {
        const DEFAULT: Self = Self {
            entries: MAX_STORAGE_USAGE_ENTRIES,
            depth: MAX_STORAGE_USAGE_DEPTH,
            path_bytes: MAX_STORAGE_USAGE_PATH_BYTES,
        };
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Snapshot {
        dev: libc::dev_t,
        ino: libc::ino_t,
        mode: u32,
        uid: u32,
        gid: u32,
        nlink: libc::nlink_t,
        size: i64,
        blocks: i64,
        mtime_sec: i64,
        mtime_nsec: i64,
        ctime_sec: i64,
        ctime_nsec: i64,
    }

    struct DirectoryLink {
        parent_index: usize,
        child_index: usize,
        name: CString,
        snapshot: Snapshot,
        full_snapshot: bool,
    }

    struct Accounting {
        report: StorageUsageReport,
        visited: u64,
        root_device: u64,
        uid: libc::uid_t,
        limits: Limits,
    }

    struct DirectoryStream(*mut libc::DIR);

    impl Drop for DirectoryStream {
        fn drop(&mut self) {
            // SAFETY: fdopendir returned this live stream and this wrapper owns it.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }

    pub(super) fn collect(bundle_root: &Path) -> Result<StorageUsageReport, &'static str> {
        collect_with_limits(bundle_root, Limits::DEFAULT)
    }

    fn collect_with_limits(
        bundle_root: &Path,
        limits: Limits,
    ) -> Result<StorageUsageReport, &'static str> {
        let root_path_bytes = bundle_root.as_os_str().as_bytes();
        if root_path_bytes.is_empty()
            || root_path_bytes.len() > limits.path_bytes
            || !root_path_bytes.starts_with(b"/")
        {
            return Err(PATH_FAILED);
        }

        let components = absolute_components(root_path_bytes)?;
        let mut directories = Vec::with_capacity(components.len().saturating_add(1));
        let root_c_path = CString::new("/").expect("fixed root path has no NUL");
        // SAFETY: root_c_path is a valid NUL-terminated path, flags request a
        // read-only directory descriptor, and no caller-controlled string is used.
        let root_fd = unsafe {
            libc::open(
                root_c_path.as_ptr(),
                libc::O_RDONLY
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
            )
        };
        if root_fd < 0 {
            return Err(PATH_FAILED);
        }
        // SAFETY: open returned a new descriptor that is now owned by File.
        let root = unsafe { File::from_raw_fd(root_fd) };
        // SAFETY: geteuid reads the process effective user identifier and takes no pointers.
        let uid = unsafe { libc::geteuid() };
        let root_snapshot = snapshot_fd(root.as_raw_fd())?;
        verify_directory(root_snapshot, uid, components.len() > 1)?;
        directories.push(root);

        let mut links = Vec::with_capacity(components.len());
        let mut parent_index = 0usize;
        for (index, name) in components.iter().enumerate() {
            let parent_fd = directories[parent_index].as_raw_fd();
            let before = snapshot_at(parent_fd, name)?;
            if file_type(before) != libc::S_IFDIR {
                return Err(UNSAFE_PATH);
            }
            let child = open_directory_at(parent_fd, name)?;
            let opened = snapshot_fd(child.as_raw_fd())?;
            let is_selected_root = index + 1 == components.len();
            if (is_selected_root && opened != before)
                || (!is_selected_root && !same_directory_identity(opened, before))
            {
                return Err(CHANGED);
            }
            let allow_shared_sticky_ancestor = index.saturating_add(2) < components.len();
            verify_directory(opened, uid, allow_shared_sticky_ancestor)?;
            links.push(DirectoryLink {
                parent_index,
                child_index: directories.len(),
                name: name.clone(),
                snapshot: opened,
                full_snapshot: is_selected_root,
            });
            directories.push(child);
            parent_index = directories.len() - 1;
        }

        let selected_root_fd = directories
            .last()
            .expect("root descriptor is always present")
            .as_raw_fd();
        let selected_snapshot = snapshot_fd(selected_root_fd)?;
        verify_directory(selected_snapshot, uid, false)?;
        let root_device = selected_snapshot.dev;

        let mut accounting = Accounting {
            report: StorageUsageReport {
                schema_version: 1,
                directory_count_including_root: 1,
                file_count: 0,
                logical_file_bytes: 0,
                allocated_file_bytes: 0,
                filesystem_capacity_bytes: 0,
                filesystem_available_bytes: 0,
            },
            visited: 1,
            root_device,
            uid,
            limits,
        };

        scan_directory(
            &mut accounting,
            selected_root_fd,
            selected_snapshot,
            0,
            root_path_bytes.len(),
        )?;
        verify_directory_links(&directories, &links)?;

        let (capacity, available) = filesystem_space(selected_root_fd)?;
        accounting.report.filesystem_capacity_bytes = capacity;
        accounting.report.filesystem_available_bytes = available;
        Ok(accounting.report)
    }

    fn absolute_components(raw_path: &[u8]) -> Result<Vec<CString>, &'static str> {
        let mut components = Vec::new();
        for component in raw_path.split(|byte| *byte == b'/') {
            if component.is_empty() {
                continue;
            }
            if component == b"." || component == b".." {
                return Err(PATH_FAILED);
            }
            let name = CString::new(component).map_err(|_| PATH_FAILED)?;
            components.push(name);
            if components.len() > MAX_STORAGE_USAGE_DEPTH {
                return Err(BUDGET_EXCEEDED);
            }
        }
        Ok(components)
    }

    fn snapshot_fd(fd: libc::c_int) -> Result<Snapshot, &'static str> {
        let mut value = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: value points to writable storage for libc::stat and fd is an
        // open descriptor owned by this call's caller.
        if unsafe { libc::fstat(fd, value.as_mut_ptr()) } != 0 {
            return Err(IO_FAILED);
        }
        // SAFETY: fstat succeeded and initialized the complete stat structure.
        Ok(snapshot_from_stat(unsafe { value.assume_init() }))
    }

    fn snapshot_at(fd: libc::c_int, name: &CString) -> Result<Snapshot, &'static str> {
        let mut value = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: name is NUL-terminated, value is writable, and AT_SYMLINK_NOFOLLOW
        // prevents following a substituted symbolic link.
        if unsafe {
            libc::fstatat(
                fd,
                name.as_ptr(),
                value.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(PATH_FAILED);
        }
        // SAFETY: fstatat succeeded and initialized the complete stat structure.
        Ok(snapshot_from_stat(unsafe { value.assume_init() }))
    }

    fn snapshot_from_stat(value: libc::stat) -> Snapshot {
        Snapshot {
            dev: value.st_dev,
            ino: value.st_ino,
            mode: value.st_mode,
            uid: value.st_uid,
            gid: value.st_gid,
            nlink: value.st_nlink,
            size: value.st_size,
            blocks: value.st_blocks,
            mtime_sec: value.st_mtime,
            mtime_nsec: value.st_mtime_nsec,
            ctime_sec: value.st_ctime,
            ctime_nsec: value.st_ctime_nsec,
        }
    }

    fn open_directory_at(parent_fd: libc::c_int, name: &CString) -> Result<File, &'static str> {
        // SAFETY: name is a single NUL-terminated path component; no-follow and
        // directory flags reject symlinks and non-directory substitutions.
        let fd = unsafe {
            libc::openat(
                parent_fd,
                name.as_ptr(),
                libc::O_RDONLY
                    | libc::O_DIRECTORY
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(UNSAFE_PATH);
        }
        // SAFETY: openat returned a new descriptor that is now owned by File.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn open_metadata_at(parent_fd: libc::c_int, name: &CString) -> Result<File, &'static str> {
        // SAFETY: name is a single NUL-terminated path component; O_PATH opens
        // only a metadata descriptor and O_NOFOLLOW leaves symlinks unfollowed.
        let fd = unsafe {
            libc::openat(
                parent_fd,
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(UNSAFE_PATH);
        }
        // SAFETY: openat returned a new descriptor that is now owned by File.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn verify_directory(
        value: Snapshot,
        uid: libc::uid_t,
        allow_shared_sticky_ancestor: bool,
    ) -> Result<(), &'static str> {
        let owner_trusted = value.uid == uid || value.uid == 0;
        let writable_by_group_or_other = value.mode & 0o022 != 0;
        let protected_shared_root = value.uid == 0 && value.mode & libc::S_ISVTX != 0;
        if file_type(value) != libc::S_IFDIR
            || !owner_trusted
            || (writable_by_group_or_other
                && !(allow_shared_sticky_ancestor && protected_shared_root))
        {
            return Err(UNSAFE_PATH);
        }
        Ok(())
    }

    fn verify_regular_file(value: Snapshot, uid: libc::uid_t) -> Result<(), &'static str> {
        if file_type(value) != libc::S_IFREG
            || (value.uid != uid && value.uid != 0)
            || value.mode & 0o022 != 0
            || value.nlink != 1
        {
            return Err(UNSAFE_PATH);
        }
        Ok(())
    }

    fn file_type(value: Snapshot) -> libc::mode_t {
        value.mode & libc::S_IFMT
    }

    fn scan_directory(
        accounting: &mut Accounting,
        directory_fd: libc::c_int,
        initial: Snapshot,
        depth: usize,
        path_bytes: usize,
    ) -> Result<(), &'static str> {
        if initial.dev != accounting.root_device {
            return Err(UNSAFE_PATH);
        }
        verify_directory(initial, accounting.uid, false)?;
        let stream = directory_stream(directory_fd)?;
        while let Some(name_bytes) = next_name(&stream)? {
            accounting.visited = accounting.visited.checked_add(1).ok_or(OVERFLOW)?;
            if accounting.visited > accounting.limits.entries {
                return Err(BUDGET_EXCEEDED);
            }
            let next_path_bytes = path_bytes
                .checked_add(1)
                .and_then(|value| value.checked_add(name_bytes.len()))
                .ok_or(OVERFLOW)?;
            if next_path_bytes > accounting.limits.path_bytes {
                return Err(BUDGET_EXCEEDED);
            }
            let name = CString::new(name_bytes).map_err(|_| UNSAFE_PATH)?;
            let entry = snapshot_at(directory_fd, &name)?;
            if entry.dev != accounting.root_device {
                return Err(UNSAFE_PATH);
            }
            match file_type(entry) {
                libc::S_IFREG => {
                    verify_regular_file(entry, accounting.uid)?;
                    let file = open_metadata_at(directory_fd, &name)?;
                    let opened = snapshot_fd(file.as_raw_fd())?;
                    if opened != entry {
                        return Err(CHANGED);
                    }
                    verify_regular_file(opened, accounting.uid)?;
                    let logical = u64::try_from(opened.size).map_err(|_| OVERFLOW)?;
                    let allocated = allocated_bytes(opened.blocks)?;
                    accounting.report.file_count = checked_add(accounting.report.file_count, 1)?;
                    accounting.report.logical_file_bytes =
                        checked_add(accounting.report.logical_file_bytes, logical)?;
                    accounting.report.allocated_file_bytes =
                        checked_add(accounting.report.allocated_file_bytes, allocated)?;
                    let after = snapshot_fd(file.as_raw_fd())?;
                    let linked_after = snapshot_at(directory_fd, &name)?;
                    if after != opened || linked_after != opened {
                        return Err(CHANGED);
                    }
                }
                libc::S_IFDIR => {
                    let child_depth = depth.checked_add(1).ok_or(OVERFLOW)?;
                    if child_depth > accounting.limits.depth {
                        return Err(BUDGET_EXCEEDED);
                    }
                    let child = open_directory_at(directory_fd, &name)?;
                    let opened = snapshot_fd(child.as_raw_fd())?;
                    if opened != entry {
                        return Err(CHANGED);
                    }
                    verify_directory(opened, accounting.uid, false)?;
                    accounting.report.directory_count_including_root =
                        checked_add(accounting.report.directory_count_including_root, 1)?;
                    scan_directory(
                        accounting,
                        child.as_raw_fd(),
                        opened,
                        child_depth,
                        next_path_bytes,
                    )?;
                    let after = snapshot_fd(child.as_raw_fd())?;
                    let linked_after = snapshot_at(directory_fd, &name)?;
                    if after != opened || linked_after != opened {
                        return Err(CHANGED);
                    }
                }
                _ => return Err(UNSAFE_PATH),
            }
        }
        let after = snapshot_fd(directory_fd)?;
        if after != initial {
            return Err(CHANGED);
        }
        Ok(())
    }

    fn directory_stream(fd: libc::c_int) -> Result<DirectoryStream, &'static str> {
        let dot = CString::new(".").expect("fixed current-directory component has no NUL");
        // SAFETY: fd is an open directory descriptor, dot is one fixed component,
        // and openat creates a new close-on-exec open file description.
        let duplicate = unsafe {
            libc::openat(
                fd,
                dot.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if duplicate < 0 {
            return Err(IO_FAILED);
        }
        // SAFETY: duplicate is a valid descriptor and ownership transfers to DIR.
        let stream = unsafe { libc::fdopendir(duplicate) };
        if stream.is_null() {
            // SAFETY: fdopendir failed and therefore did not take ownership.
            unsafe {
                libc::close(duplicate);
            }
            return Err(IO_FAILED);
        }
        Ok(DirectoryStream(stream))
    }

    fn next_name(stream: &DirectoryStream) -> Result<Option<Vec<u8>>, &'static str> {
        loop {
            // SAFETY: Linux exposes the calling thread's errno location.
            unsafe {
                *libc::__errno_location() = 0;
            }
            // SAFETY: stream owns a live DIR pointer and no other code accesses it.
            let entry = unsafe { libc::readdir(stream.0) };
            if entry.is_null() {
                // SAFETY: Linux exposes the calling thread's errno location.
                let error = unsafe { *libc::__errno_location() };
                return if error == 0 { Ok(None) } else { Err(IO_FAILED) };
            }
            // SAFETY: readdir returns a live dirent whose d_name is NUL-terminated
            // until the next readdir call on this stream.
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }
                .to_bytes()
                .to_vec();
            if name != b"." && name != b".." {
                return Ok(Some(name));
            }
        }
    }

    fn checked_add(left: u64, right: u64) -> Result<u64, &'static str> {
        left.checked_add(right).ok_or(OVERFLOW)
    }

    fn allocated_bytes(blocks: i64) -> Result<u64, &'static str> {
        u64::try_from(blocks)
            .map_err(|_| OVERFLOW)?
            .checked_mul(512)
            .ok_or(OVERFLOW)
    }

    fn filesystem_space(fd: libc::c_int) -> Result<(u64, u64), &'static str> {
        let mut value = MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: value points to writable statvfs storage and fd is the opened
        // selected root directory.
        if unsafe { libc::fstatvfs(fd, value.as_mut_ptr()) } != 0 {
            return Err(IO_FAILED);
        }
        // SAFETY: fstatvfs succeeded and initialized the complete structure.
        let value = unsafe { value.assume_init() };
        let fragment_size = value.f_frsize;
        if fragment_size == 0 {
            return Err(IO_FAILED);
        }
        let blocks = value.f_blocks;
        let available_blocks = value.f_bavail;
        let capacity = blocks.checked_mul(fragment_size).ok_or(OVERFLOW)?;
        let available = available_blocks
            .checked_mul(fragment_size)
            .ok_or(OVERFLOW)?;
        Ok((capacity, available))
    }

    fn same_directory_identity(left: Snapshot, right: Snapshot) -> bool {
        left.dev == right.dev
            && left.ino == right.ino
            && left.mode == right.mode
            && left.uid == right.uid
            && left.gid == right.gid
    }

    fn verify_directory_links(
        directories: &[File],
        links: &[DirectoryLink],
    ) -> Result<(), &'static str> {
        for link in links {
            let opened = snapshot_fd(directories[link.child_index].as_raw_fd())?;
            let linked = snapshot_at(directories[link.parent_index].as_raw_fd(), &link.name)?;
            let matches_snapshot = if link.full_snapshot {
                opened == link.snapshot && linked == link.snapshot
            } else {
                same_directory_identity(opened, link.snapshot)
                    && same_directory_identity(linked, link.snapshot)
            };
            if !matches_snapshot {
                return Err(CHANGED);
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;
        use std::io::{Seek, SeekFrom, Write};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::time::{SystemTime, UNIX_EPOCH};

        fn private_root(label: &str) -> (std::path::PathBuf, std::path::PathBuf) {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let parent = std::env::temp_dir().join(format!(
                "tw-storage-usage-{}-{label}-{nonce}",
                std::process::id()
            ));
            fs::create_dir(&parent).unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
            let root = parent.join("bundle");
            fs::create_dir(&root).unwrap();
            (parent, root)
        }

        #[test]
        fn exact_regular_counts_bytes_and_sparse_allocation() {
            let (parent, root) = private_root("numbers");
            let nested = root.join("nested");
            fs::create_dir(&nested).unwrap();
            let regular = root.join("ordinary.bin");
            fs::write(&regular, b"thirteen bytes").unwrap();
            let sparse = nested.join("sparse.bin");
            let mut sparse_file = File::create(&sparse).unwrap();
            sparse_file.set_len(16 * 1024 * 1024).unwrap();
            sparse_file.seek(SeekFrom::Start(0)).unwrap();
            sparse_file.write_all(b"x").unwrap();
            drop(sparse_file);

            let report = collect(&root).unwrap();
            let regular_metadata = fs::metadata(&regular).unwrap();
            let sparse_metadata = fs::metadata(&sparse).unwrap();
            let expected_logical = regular_metadata.len() + sparse_metadata.len();
            let expected_allocated = (regular_metadata.blocks() + sparse_metadata.blocks()) * 512;

            assert_eq!(report.schema_version, 1);
            assert_eq!(report.directory_count_including_root, 2);
            assert_eq!(report.file_count, 2);
            assert_eq!(report.logical_file_bytes, expected_logical);
            assert_eq!(report.allocated_file_bytes, expected_allocated);
            assert!(report.allocated_file_bytes < report.logical_file_bytes);
            assert!(report.filesystem_capacity_bytes > 0);
            assert!(report.filesystem_available_bytes <= report.filesystem_capacity_bytes);
            fs::remove_dir_all(parent).unwrap();
        }

        #[test]
        fn missing_root_and_symlink_root_fail_closed() {
            let (parent, root) = private_root("root-links");
            let missing = parent.join("missing");
            assert_eq!(collect(&missing), Err(PATH_FAILED));
            let link = parent.join("link");
            std::os::unix::fs::symlink(&root, &link).unwrap();
            assert_eq!(collect(&link), Err(UNSAFE_PATH));
            fs::remove_dir_all(parent).unwrap();
        }

        #[test]
        fn symlink_fifo_and_hard_link_entries_fail_closed() {
            let (parent, root) = private_root("entry-types");
            let outside = parent.join("outside.bin");
            fs::write(&outside, b"payload that must never be printed").unwrap();
            std::os::unix::fs::symlink(&outside, root.join("linked")).unwrap();
            assert_eq!(collect(&root), Err(UNSAFE_PATH));
            fs::remove_file(root.join("linked")).unwrap();

            let fifo = root.join("fifo");
            let fifo_c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
            // SAFETY: fifo_c is NUL-terminated and mkfifo creates only this fixture.
            assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
            assert_eq!(collect(&root), Err(UNSAFE_PATH));
            fs::remove_file(&fifo).unwrap();

            let hard_link = root.join("hard-link");
            fs::hard_link(&outside, &hard_link).unwrap();
            assert_eq!(collect(&root), Err(UNSAFE_PATH));
            fs::remove_file(hard_link).unwrap();
            fs::remove_dir_all(parent).unwrap();
        }

        #[test]
        fn writable_root_or_file_is_refused() {
            let (parent, root) = private_root("writable");
            fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
            assert_eq!(collect(&root), Err(UNSAFE_PATH));
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();

            let file = root.join("writable.bin");
            fs::write(&file, b"x").unwrap();
            fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).unwrap();
            assert_eq!(collect(&root), Err(UNSAFE_PATH));
            fs::remove_dir_all(parent).unwrap();
        }

        #[test]
        fn sticky_shared_directory_is_allowed_only_above_protected_parent() {
            // SAFETY: geteuid reads the process effective user identifier and takes no pointers.
            let uid = unsafe { libc::geteuid() };
            let sticky_root = Snapshot {
                dev: 0,
                ino: 1,
                mode: libc::S_IFDIR | 0o1777,
                uid: 0,
                gid: 0,
                nlink: 2,
                size: 0,
                blocks: 0,
                mtime_sec: 0,
                mtime_nsec: 0,
                ctime_sec: 0,
                ctime_nsec: 0,
            };
            assert!(verify_directory(sticky_root, uid, true).is_ok());
            assert_eq!(verify_directory(sticky_root, uid, false), Err(UNSAFE_PATH));
            let user_sticky = Snapshot { uid, ..sticky_root };
            assert_eq!(verify_directory(user_sticky, uid, true), Err(UNSAFE_PATH));
        }

        fn path_link_fixture(parent: &Path, root: &Path) -> (Vec<File>, Vec<DirectoryLink>) {
            let ancestor = File::open(parent.parent().unwrap()).unwrap();
            let parent_directory = File::open(parent).unwrap();
            let root_directory = File::open(root).unwrap();
            let parent_snapshot = snapshot_fd(parent_directory.as_raw_fd()).unwrap();
            let root_snapshot = snapshot_fd(root_directory.as_raw_fd()).unwrap();
            let parent_name = CString::new(parent.file_name().unwrap().as_bytes()).unwrap();
            let root_name = CString::new(root.file_name().unwrap().as_bytes()).unwrap();
            let directories = vec![ancestor, parent_directory, root_directory];
            let links = vec![
                DirectoryLink {
                    parent_index: 0,
                    child_index: 1,
                    name: parent_name,
                    snapshot: parent_snapshot,
                    full_snapshot: false,
                },
                DirectoryLink {
                    parent_index: 1,
                    child_index: 2,
                    name: root_name,
                    snapshot: root_snapshot,
                    full_snapshot: true,
                },
            ];
            (directories, links)
        }

        #[test]
        fn ancestor_sibling_change_is_tolerated_but_selected_root_change_is_refused() {
            let (parent, root) = private_root("ancestor-sibling");
            let (directories, links) = path_link_fixture(&parent, &root);
            let parent_before = links[0].snapshot;
            fs::create_dir(parent.join("unrelated-sibling")).unwrap();
            let parent_after = snapshot_fd(directories[1].as_raw_fd()).unwrap();
            assert_ne!(parent_before, parent_after);
            assert!(same_directory_identity(parent_before, parent_after));
            assert!(verify_directory_links(&directories, &links).is_ok());

            fs::write(root.join("selected-root-change"), b"x").unwrap();
            assert_eq!(verify_directory_links(&directories, &links), Err(CHANGED));
            fs::remove_dir_all(parent).unwrap();
        }

        #[test]
        fn ancestor_permission_and_path_substitution_are_refused() {
            let (parent, root) = private_root("ancestor-substitution");
            let (directories, links) = path_link_fixture(&parent, &root);
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o770)).unwrap();
            assert_eq!(verify_directory_links(&directories, &links), Err(CHANGED));
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();

            let moved = parent.with_file_name(format!(
                "{}-moved",
                parent.file_name().unwrap().to_string_lossy()
            ));
            fs::rename(&parent, &moved).unwrap();
            fs::create_dir(&parent).unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(verify_directory_links(&directories, &links), Err(CHANGED));
            fs::remove_dir_all(parent).unwrap();
            fs::remove_dir_all(moved).unwrap();
        }

        #[test]
        fn entry_depth_and_path_budgets_fail_closed() {
            let (parent, root) = private_root("budgets");
            fs::create_dir(root.join("child")).unwrap();
            fs::write(root.join("child").join("item"), b"x").unwrap();

            let entry_limited = Limits {
                entries: 2,
                ..Limits::DEFAULT
            };
            assert_eq!(
                collect_with_limits(&root, entry_limited),
                Err(BUDGET_EXCEEDED)
            );
            let depth_limited = Limits {
                depth: 0,
                ..Limits::DEFAULT
            };
            assert_eq!(
                collect_with_limits(&root, depth_limited),
                Err(BUDGET_EXCEEDED)
            );
            let path_limited = Limits {
                path_bytes: root.as_os_str().as_bytes().len() + 1,
                ..Limits::DEFAULT
            };
            assert_eq!(
                collect_with_limits(&root, path_limited),
                Err(BUDGET_EXCEEDED)
            );
            fs::remove_dir_all(parent).unwrap();
        }

        #[test]
        fn arithmetic_overflow_is_reported() {
            assert_eq!(checked_add(u64::MAX, 1), Err(OVERFLOW));
            assert_eq!(allocated_bytes(i64::MAX), Err(OVERFLOW));
        }
    }
}
