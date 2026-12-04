// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::time::Instant;
use std::path::PathBuf;
use std::mem::swap;
use std::hash::Hash;
use std::fs::File;
use std::io::{BufReader, Read, Seek};
use std::collections::{BTreeMap, HashMap, hash_map};
use std::cmp::Ordering;
use std::fmt::Debug;

use anyhow::{bail, Context as _};
use clap::{Parser, ValueEnum};
use console::style;
use indicatif::ParallelProgressIterator as _;
use rayon::{ThreadPoolBuilder, prelude::*};
use size::Size;
use jwalk::WalkDir;

const PREHASH_SIZE: usize = 4 * 1024;

/// Finds duplicate files and optionally deletes them.
///
/// This program recursively analyzes one or more paths and tries to find files
/// that appear in multiple places, possibly with different names, but have the
/// exact same content. This can happen, for example, if you restore a
/// collection of backups from different dates, which is the case that motivated
/// the author.
#[derive(Parser)]
struct Drupes {
    /// Also consider empty files, which will report all empty files except one
    /// as duplicate; by default, empty files are ignored, because this is
    /// rarely what you actually want.
    #[clap(short, long, help_heading = "Filtering and Sort")]
    empty: bool,

    /// Don't print the first filename in a set of duplicates, so that all the
    /// printed filenames are files to consider removing.
    #[clap(short('f'), long, help_heading = "Filtering and Sort")]
    omit_first: bool,

    /// Sort method for determining which file in a set of duplicates is
    /// "first." Since file contents are identical, sorting is based only on the
    /// path and how the path was found. This can be provided more than once, or
    /// have multiple values separated by commas, in which case methods will be
    /// applied in the order given to resolve ties.
    #[clap(short, long, value_delimiter = ',', default_value = "root,lex-asc")]
    #[clap(help_heading = "Filtering and Sort")]
    sort: Vec<Sort>,

    /// Instead of listing or operating on duplicates, print a summary of what
    /// was found.
    #[clap(short('m'), long)]
    summarize: bool,

    /// Engages "paranoid mode" and performs byte-for-byte comparisons of files,
    /// in case you've found the first real-world BLAKE3 hash collision (please
    /// publish it if so)
    #[clap(short, long, help_heading = "Extras")]
    paranoid: bool,

    /// Try to delete all duplicates but one, skipping any files that cannot be
    /// deleted for whatever reason (cannot be combined with --summarize/-m)
    #[clap(long, conflicts_with("summarize"))]
    delete: bool,

    /// Don't consider files that have the same device number and inode number
    /// as a file that has already been seen. With this option, drupes considers
    /// only one of the filenames for a file that has multiple names, and will
    /// not report duplicates for files that are hardlinked to the same backing
    /// storage.
    #[cfg(unix)]
    #[clap(short, long, help_heading = "Filtering and Sort")]
    unique: bool,

    /// Set the number of threads used for execution of I/O. A large number of
    /// threads may be useful for systems with many CPUs and fast storage, but
    /// too many threads can bog down operation on slower devices, particularly
    /// spinning-rust disks that take time to seek. The default is to start one
    /// thread per CPU.
    #[clap(short('j'), long, help_heading = "Extras")]
    num_threads: Option<usize>,

    /// Set the I/O size used during full-file hashing.
    #[clap(short('b'), long, help_heading = "Extras", default_value_t = 1048576)]
    buf_size: usize,

    /// Enable additional output about what the program is doing.
    #[clap(short, long, help_heading = "Extras")]
    verbose: bool,

    /// List of directories to search, recursively, for duplicate files; if
    /// omitted, the current directory is searched.
    roots: Vec<PathBuf>,
}

#[derive(Copy, Clone, Debug, ValueEnum)]
enum Sort {
    /// Order paths found through earlier command line arguments before paths
    /// found through later arguments.
    Root,
    /// Order shorter paths before longer paths.
    LenAsc,
    /// Order paths ASCIIbetically.
    LexAsc,
}

/// Uniquely identifies a file (which might be reachable from several paths) on
/// Unix-like systems.
#[cfg(unix)]
#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct FileId {
    device: u64,
    inode: u64,
}

#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct AnnotatedPath {
    path: PathBuf,
    root_index: usize,
}

fn main() -> anyhow::Result<()> {
    let start = Instant::now();

    let mut args = Drupes::parse();

    if args.roots.is_empty() {
        // Search the current directory by default.
        args.roots.push(".".into());
    }

    let mut pool_builder = ThreadPoolBuilder::new();
    if let Some(nt) = args.num_threads {
        pool_builder = pool_builder.num_threads(nt);
    }
    pool_builder.build_global()?;

    let progress_style = indicatif::ProgressStyle::with_template(
        "[{elapsed_precise}] {wide_bar:.magenta/blue} [ETA: {eta}]"
    ).unwrap();

    let n_passes= if args.paranoid { 4 } else { 3 };

    // PASS ONE
    //
    // Traverse the requested parts of the filesystem, collating files by size
    // (i.e. producing a map with file sizes as keys, and lists of files as
    // values).
    //
    // Any value in the map with more than one path represents a "file size
    // group," which is a potential duplicate group. On the other hand, any
    // value in the map containing only _one_ path need not be considered
    // further.
    //
    // We do this because, generally speaking, getting the size of a file is
    // much cheaper than reading its contents, and in practice file sizes are
    // _relatively_ unique.
    let mut paths: BTreeMap<u64, Vec<AnnotatedPath>> = BTreeMap::new();

    #[cfg(unix)]
    let mut seen = std::collections::BTreeSet::new();

    let mut total_dirents = 0;
    let mut total_files = 0;

    let n_roots = args.roots.len();
    eprintln!("{} walking {n_roots} root(s)",
        style(format!("[1/{n_passes}]")).bold().dim(),
    );

    let walk_spinner_style = indicatif::ProgressStyle::with_template("    {spinner} {wide_msg} {elapsed_precise}")
            .unwrap();

    for (root_index, root) in args.roots.iter().enumerate() {
        let walk_spinner = indicatif::ProgressBar::new_spinner()
            .with_style(walk_spinner_style.clone());
        walk_spinner.set_message(root.display().to_string());
        if args.verbose {
            eprintln!("{:?} starting walk of root {root_index}: {}",
                start.elapsed(), root.display());
        }

        for entry in WalkDir::new(root) {
            total_dirents += 1;
            walk_spinner.tick();

            let entry = entry
                .with_context(|| format!("problem reading dirent in {}", root.display()))?;
            let meta = entry.metadata()
                .with_context(|| format!("problem getting metadata for {}",
                        entry.path().display()))?;
            if meta.is_file() {
                total_files += 1;

                if meta.len() == 0 && !args.empty {
                    continue;
                }

                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;

                    if args.unique {
                        // Check if we're reaching this file by another path,
                        // and skip it if so.
                        let id = FileId { device: meta.dev(), inode: meta.ino() };
                        if !seen.insert(id) {
                            continue;
                        }
                    }
                }

                let p = entry.path();

                paths.entry(meta.len())
                    .or_default()
                    .push(AnnotatedPath {
                        path: p.clone(),
                        root_index,
                    });
            }
        }
        walk_spinner.finish();
    }


    if args.verbose {
        eprintln!("{:?} directory walks complete ({total_dirents} dirents, {total_files} files)",
            start.elapsed());
    }

    // Drop all file size groups that contain no duplicates (have only one
    // member).
    //
    // This saves about 10% of runtime.
    let paths_len_with_unique_sizes = paths.len();
    paths.retain(|_size, paths| paths.len() > 1);

    let left = paths.values().map(|group| group.len()).sum::<usize>();

    eprintln!("{} prefix hashing {left} candidates (out of {total_files} files)",
        style(format!("[2/{n_passes}]")).bold().dim(),
    );

    if args.verbose {
        let n_gone = paths_len_with_unique_sizes - paths.len();
        eprintln!("...{n_gone} have unique sizes and can be eliminated");
        let maybe_dupes = left - paths.len();
        eprintln!("...{maybe_dupes} candidates remain among {left} files");
        eprintln!("{:?} starting prehashing pass (block size={PREHASH_SIZE})", start.elapsed());
    }

    // PASS TWO
    //
    // We've reduced the data set to files whose sizes are not unique. This pass
    // takes those files and hashes the first `PREHASH_SIZE` bytes of each. If
    // two files have different hashes for the first `PREHASH_SIZE` bytes, they
    // cannot possibly be duplicates, so we can use this to avoid reading the
    // full contents of files.
    //
    // This is a significant performance improvement for directories of large
    // files like photos or videos (~50%).
    //
    // This is constructed as a Rayon pipeline because (1) I find it reasonably
    // clear this way once I got used to it and (2) it's by far the
    // easiest-to-reach "go faster button."
    let pass2bar = indicatif::ProgressBar::new(left as u64)
        .with_style(progress_style.clone());
    let mut hashed_files: HashMap<blake3::Hash, Vec<&AnnotatedPath>> = paths.par_iter()
        // Flatten the map into an iterator of paths to hash with filesize
        .flat_map(|(size, paths)| paths.par_iter().map(|x| (x, *size)))
        .progress_with(pass2bar)
        // Hash each path, producing a (path, hash) pair. Note that this can
        // fail to access the filesystem.
        //
        // We use `map_with` here to allocate exactly one I/O buffer per backing
        // Rayon thread, instead of one per closure, because I'm neurotic.
        .map_with(vec![0u8; PREHASH_SIZE], |buf, (path, size)| {
            let mut f = File::open(&path.path)
                .with_context(|| format!("unable to open: {}", path.path.display()))?;

            // If the file is shorter than `PREHASH_SIZE` truncate the buffer
            // to ignore the unwritten bytes in the hash.
            let buf = &mut buf[..PREHASH_SIZE.min(size as usize)];
            f.read_exact(buf)?;

            // Hash the first chunk of the file.
            Ok::<_, anyhow::Error>((blake3::hash(buf), path))
        })
        // Squawk about any reads that failed, and remove them from further
        // consideration.
        .filter_map(squawk_errors)
        // Take the stream of (hash, path) pairs and collate them by hash,
        // producing "hash groups."
        //
        // Rayon's fold is a little surprising: this produces, not a single map,
        // but a _stream_ of maps, because (roughly speaking) each thread
        // calculates its own.
        //
        // Many hash-groups will only contain one path, and will be filtered out
        // below. Any group containing multiple paths needs to be hashed more
        // fully in the next pass.
        .fold(HashMap::<blake3::Hash, Vec<&AnnotatedPath>>::default, |mut map, (hash, path)| {
            map.entry(hash).or_default().push(path);
            map
        })
        // Collapse the stream of hashmaps into one, merging hash groups as
        // required.
        .reduce(HashMap::default, merge_hash_maps);

    let unique_prehash_groups = hashed_files.len();

    hashed_files.retain(|_hash, paths| paths.len() > 1);

    let left = hashed_files.values()
        .map(|paths| paths.len())
        .sum::<usize>();
    eprintln!("{} hashing {left} files that have non-unique first blocks",
        style(format!("[3/{n_passes}]")).bold().dim(),
    );

    if args.verbose {
        eprintln!("{:?} prehashing complete, found {unique_prehash_groups} \
            unique first blocks",
            start.elapsed());
        let uniques = unique_prehash_groups - hashed_files.len();
        eprintln!("...of which {uniques} appear in only one file and can be eliminated");
        let dupes = left - paths.len();
        eprintln!("...and so {dupes} candidates remain among {left} files");
        eprintln!("{:?} starting full hashing pass",
            start.elapsed());
    }

    // PASS THREE
    //
    // For any files whose first `PREHASH_SIZE` bytes match at least one other
    // file, hash the entire contents to scan for differences later on.
    let pass3bar = indicatif::ProgressBar::new(left as u64)
        .with_style(progress_style.clone());
    let mut hashed_files = hashed_files.into_par_iter()
        // Ignore groups with only one member.
        .filter(|(_, paths)| paths.len() > 1)
        // Flatten the `prehash => vec of paths` map to a stream of `prehash,
        // path` pairs. Since the prehash has no (straightforward) relation to
        // the hash of the overall file, we don't need to maintain the group
        // structure.
        //
        // We do, however, forward the prehash value on, so that we can use it
        // for keying below.
        .flat_map(|(hash, paths)| paths.into_par_iter().map(move |p| (hash, p)))
        .progress_with(pass3bar)
        // Hash the tail of each file to produce `(path, hash)` pairs. Note that
        // this can fail to access the filesystem (again).
        //
        // This takes the prehash as input, and uses it as the key for a keyed
        // hash of the rest of the file. This is important for correctness: if
        // we just hashed the tail end of every file, we could detect two files
        // as "identical" even if their first `PREHASH_SIZE` bytes differed! By
        // incorporating the prehash as key we chain the two hashes and prevent
        // this.
        //
        // For files smaller than `PREHASH_SIZE`, we immediately finalize the
        // keyed hash without reading anything.
        .map_with(vec![0; args.buf_size], |buf, (prehash, path)| {
            let mut f = File::open(&path.path)
                .with_context(|| format!("unable to open: {}", path.path.display()))?;
            let mut hasher = blake3::Hasher::new_keyed(prehash.as_bytes());

            // Small files have already been completely hashed. Skip them.
            if f.metadata()?.len() > PREHASH_SIZE as u64 {
                f.seek(std::io::SeekFrom::Start(PREHASH_SIZE as u64))?;
                feed_hasher(buf, f, &mut hasher)?;
            }
            Ok::<_, anyhow::Error>((hasher.finalize(), path))
        })
        // Squawk about any reads that failed, and remove them from further
        // consideration.
        .filter_map(squawk_errors)
        // Collect groups of (path, hash) pairs and collate them by hash. This
        // is identical to the end of Pass Two.
        .fold(HashMap::<_, Vec<&AnnotatedPath>>::new, |mut map, (hash, path)| {
            map.entry(hash).or_default().push(path);
            map
        })
        // Collapse the stream of hashmaps into one, merging hash groups as
        // required. This is also identical to the end of Pass Two.
        .reduce(HashMap::new, merge_hash_maps);

    // Eliminate singleton sets.
    hashed_files.retain(|_, files| files.len() > 1);

    if args.verbose {
        eprintln!("{:?} full hashing complete",
            start.elapsed());
    }

    if args.paranoid {
        // Given our map of collated hash-groups from the previous step, let's
        // check our work.
        //
        // This takes each hash-group containing at least two paths and reads
        // the contents of each file, comparing them to one another. The files
        // are not kept in memory, so this works fine on very large files
        // (keeping files in memory is the operating system's job).
        //
        // Note that if this ever finds anything, it is **almost certainly** a
        // bug in this program. If it isn't a bug in this program, it's probably
        // a file being modified out from under us. BLAKE3 is
        // collision-resistant, and finding two files with the same length, same
        // BLAKE3 hash, and different contents would be a newsworthy event. It's
        // certainly possible, but rather unlikely.
        eprintln!("{} PARANOID MODE: doing byte-for-byte comparison of {} file groups",
            style(format!("[4/{n_passes}]")).bold().dim(),
            hashed_files.len(),
        );
        let parabar = indicatif::ProgressBar::new(hashed_files.len() as u64)
            .with_style(progress_style.clone());
        hashed_files.par_iter()
            .progress_with(parabar)
            .try_for_each(|(_, files)| {
                // Arbitrarily choose the first file in each group as a
                // "representative."
                let first = &files[0];
                let first_f = File::open(&first.path)?;
                let first_meta = first_f.metadata()?;
                let mut first_f = BufReader::new(first_f);

                // Compare it to every other file in the group, one at a time.
                for other in &files[1..] {
                    // ...starting from the beginning of the first file, please.
                    first_f.rewind()?;

                    let other_f = File::open(&other.path)?;
                    let other_meta = other_f.metadata()?;
                    let mut other_f = BufReader::new(other_f);

                    // This provides some _very basic_ protection against files
                    // being modified while this program is running, but in
                    // general, this program is not written with that situation
                    // in mind.
                    if first_meta.len() != other_meta.len() {
                        bail!("files no longer have same length:\n{}\n{}",
                            first.path.display(),
                            other.path.display());
                    }

                    // Read one byte at a time from each file, comparing each
                    // byte. Single byte reads are the easiest thing to
                    // implement, and are reasonably fast because BufReader
                    // converts them into larger reads under the hood. No need
                    // to reimplement the standard library!
                    let mut buf1 = [0u8];
                    let mut buf2 = [0u8];
                    for _ in 0..first_meta.len() {
                        first_f.read_exact(&mut buf1)?;
                        other_f.read_exact(&mut buf2)?;
                        if buf1 != buf2 {
                            bail!("files differ (blake3 collision found?):\n{}\n{}",
                                first.path.display(),
                                other.path.display());
                        }
                    }
                }
                Ok(())
            })?;
        eprintln!("files really are duplicates");
        if args.verbose {
            eprintln!("{:?} paranoid check complete",
                start.elapsed());
        }
    }

    if args.summarize {
        // Work out some statistics, instead of printing filenames.

        // How many unique size classes did we discover in the first pass?
        let unique_size_classes = paths.len();
        // How many files did we find in our recursive scan?
        let total_files_checked = paths.values().map(|v| v.len()).sum::<usize>();

        // How many hash-groups containing duplicates did we discover?
        let set_count = hashed_files.len();
        // And how many duplicates, beyond the first in each group, did we find?
        let dupe_count = hashed_files.values()
            .map(|files| files.len() - 1)
            .sum::<usize>();
        // How large are the duplicates on disk?
        let dupe_size = hashed_files.values()
            .try_fold(0, |sum, files| {
                std::fs::metadata(&files[0].path)
                    .map(|meta| sum + meta.len() * (files.len() as u64 - 1))
            })?;
        // Convenient unit formatting:
        let dupe_size = Size::from_bytes(dupe_size);

        println!("{dupe_count} duplicate files (in {set_count} sets), \
            occupying {dupe_size}");
        println!("checked {total_files_checked} files in \
            {unique_size_classes} size classes");
        println!("prehashing identified {unique_prehash_groups} groups");
    } else {
        // Not summarizing, operating on each duplicate file.

        // Begin by flattening our hash-keyed map into a Vec<Vec<_>>.
        let mut groups = hashed_files.into_values().collect::<Vec<_>>();

        // Sort the contents of each duplicate-group using the user-provided
        // sort priority.
        if args.verbose {
            eprintln!("{:?} applying prioritization",
                start.elapsed());
        }
        for files in &mut groups {
            files.sort_by(|a, b| {
                args.sort.iter().fold(Ordering::Equal, |o, s| o.then_with(|| {
                    match s {
                        Sort::Root => {
                            a.root_index.cmp(&b.root_index)
                        }
                        Sort::LenAsc => {
                            a.path.as_os_str().len().cmp(&b.path.as_os_str().len())
                        }
                        Sort::LexAsc => {
                            a.path.as_os_str().cmp(b.path.as_os_str())
                        }
                    }
                }))
            });
        }

        // Now, sort the overall groups so the output order is deterministic.
        if args.verbose {
            eprintln!("{:?} making order deterministic",
                start.elapsed());
        }
        groups.sort();

        if args.verbose {
            eprintln!("{:?} starting print",
                start.elapsed());
        }

        // Print filenames of each duplicate-group.
        for files in &groups {
            let mut files = files.iter();
            // Implement the omit-first flag by skipping:
            if args.omit_first {
                files.next();
            }

            for f in files {
                println!("{}", f.path.display());
            }
            if !args.omit_first {
                println!();
            }
        }

        if args.delete {
            // The scary delete mode!
            for files in &groups {
                for f in &files[1..] {
                    println!("deleting: {}", f.path.display());
                    if let Err(e) = std::fs::remove_file(&f.path) {
                        eprintln!("error deleting {}: {e}", f.path.display());
                    }
                }
            }
        }
    }

    if args.verbose {
        eprintln!("{:?} all done",
            start.elapsed());
    }

    Ok(())
}

/// Combine two hashmaps. In cases where a key is present in both hash maps,
/// concatenate the values.
///
/// The order of concatenation is not defined, to allow some flexibility in
/// the implementation.
fn merge_hash_maps<K: Eq + Hash, V>(
    mut a: HashMap<K, Vec<V>>,
    mut b: HashMap<K, Vec<V>>,
) -> HashMap<K, Vec<V>> {
    // Make sure we're folding the smaller map into the larger one.
    if b.len() > a.len() {
        swap(&mut a, &mut b);
    }
    // Process each key-value pair in the smaller map.
    for (k, mut v) in b {
        match a.entry(k) {
            hash_map::Entry::Vacant(vac) => { vac.insert(v); }
            hash_map::Entry::Occupied(mut occ) => {
                let existing = occ.get_mut();
                // Try to always extend the longer vec with the shorter one.
                if existing.len() < v.len() {
                    swap(existing, &mut v);
                }
                existing.extend(v);
            }
        }
    }

    a
}

fn squawk_errors<T, E: Debug>(result: Result<T, E>) -> Option<T> {
    match result {
        Ok(data) => Some(data),
        Err(e) => {
            eprintln!("{e:?}");
            None
        }
    }
}

fn feed_hasher(
    buf: &mut [u8],
    mut reader: impl std::io::Read,
    hasher: &mut blake3::Hasher,
) -> std::io::Result<u64> {
    let mut total = 0;
    loop {
        match reader.read(buf) {
            Ok(0) => return Ok(total),
            Ok(n) => {
                hasher.update(&buf[..n]);
                total += n as u64;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}
