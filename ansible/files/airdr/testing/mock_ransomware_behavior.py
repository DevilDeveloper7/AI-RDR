#!/usr/bin/env python3
"""
AI-RDR detection-pipeline smoke test — SAFE, non-destructive simulation.

Does NOT encrypt or damage anything, and only ever deletes synthetic files it
created itself in its own scratch directory. It exercises the exact filesystem
operations the Honey File Deception Layer (SRS REQ-1.1) is specified to watch via
inotify (IN_ACCESS, IN_MODIFY, IN_CLOSE_WRITE, IN_MOVED_TO/FROM, optionally
IN_DELETE), against real decoy files, so you can confirm the detection pipeline
fires correctly before ever running a real sample.

Three independent modes:
  --honeyfiles <registry.json>   Touch each configured decoy file with the exact
                                 operations that should trigger an alert. Content
                                 is restored after each write; renames are cycled
                                 back to the original name. Nothing is deleted
                                 unless --include-delete-test is passed explicitly.
  --simulate-mass-encryption     Generates high-entropy synthetic files inside its
                                 OWN scratch subdirectory and renames them with a
                                 fake encrypted extension, at a configurable rate —
                                 exercises the ML engine's entropy_score/
                                 file_mod_rate/rename_rate features. Never touches
                                 anything outside its own scratch directory.
                                 With --encryption-style copy-delete it instead
                                 writes an encrypted .locked copy of each synthetic
                                 file and deletes the original (the common real
                                 ransomware pattern).
  --measure-directory-order      PathPredict spec S7 validation: creates --file-count
                                 empty files with varied, non-sequential names (NOT
                                 document_0000.txt-style, so creation order and
                                 alphabetical order are decoupled), then lists its OWN
                                 scratch subdirectory with os.listdir() and logs both
                                 the raw filesystem enumeration order and the
                                 alphabetically-sorted order as separate JSON lines, so
                                 Spearman rho between them can be computed afterward.
                                 Even more inert than --simulate-mass-encryption:
                                 nothing is ever written to, renamed, or encrypted -
                                 files are created empty and only ever listed/deleted.

Safety: refuses to run against any path unless a `.airdr-test-safe` marker file
already exists directly inside --target-dir — create that marker yourself once
you've confirmed the directory is a disposable test area, not real data.

Every action is printed as a single JSON line with a timestamp, so results can be
cross-referenced against Falco/OpenSearch alerts and the dashboard afterward.
"""

import argparse
import json
import os
import random
import secrets
import sys
import time
from pathlib import Path

SAFETY_MARKER = ".airdr-test-safe"


def log(event_type: str, **fields) -> None:
    record = {"ts": time.time(), "event": event_type, **fields}
    print(json.dumps(record), flush=True)


def check_target_is_safe(target_dir: Path) -> None:
    marker = target_dir / SAFETY_MARKER
    if not marker.is_file():
        sys.exit(
            f"Refusing to run: {marker} does not exist.\n"
            f"Create it yourself once you've confirmed {target_dir} is disposable:\n"
            f"  touch {marker}"
        )
    forbidden = {"/", "/home", "/etc", "/root", "/var", "/usr", "/bin", "/boot"}
    if str(target_dir.resolve()) in forbidden:
        sys.exit(f"Refusing to run directly against {target_dir} — too broad.")


def touch_honeyfile(path: Path, include_delete_test: bool) -> None:
    if not path.is_file():
        log("honeyfile_missing", path=str(path))
        return

    original = path.read_bytes()

    with open(path, "rb") as f:
        f.read(1)
    log("honeyfile_access", path=str(path), op="open+read")

    with open(path, "ab") as f:
        f.write(b"\x00")
    path.write_bytes(original)
    log("honeyfile_modify", path=str(path), op="append+restore")

    tmp = path.with_name(path.name + ".airdr-rename-test")
    os.rename(path, tmp)
    os.rename(tmp, path)
    log("honeyfile_rename", path=str(path), op="rename-away-and-back")

    if include_delete_test:
        os.remove(path)
        path.write_bytes(original)
        log("honeyfile_delete", path=str(path), op="delete+recreate")


def run_honeyfile_tests(registry_path: Path, include_delete_test: bool) -> None:
    registry = json.loads(registry_path.read_text())
    paths = registry["honeyfiles"] if isinstance(registry, dict) else registry
    log("honeyfile_test_start", count=len(paths), include_delete_test=include_delete_test)
    for raw_path in paths:
        touch_honeyfile(Path(raw_path), include_delete_test)
        time.sleep(0.05)
    log("honeyfile_test_done")


def high_entropy_bytes(n: int) -> bytes:
    return secrets.token_bytes(n)


def run_copy_delete_encryption_simulation(scratch: Path, file_count: int, files_per_second: float) -> None:
    """The most common real ransomware pattern: write an encrypted copy of each
    file next to it, then delete the original. Only ever touches the
    synthetic files it creates in its own scratch directory."""
    log("copy_delete_sim_start", scratch_dir=str(scratch), file_count=file_count)
    delay = 1.0 / files_per_second if files_per_second > 0 else 0
    created = []
    for i in range(file_count):  # synthetic "victim" files, created up front
        fpath = scratch / f"document_{i:04d}.txt"
        fpath.write_bytes(f"benign placeholder content {i}\n".encode())
        created.append(fpath)
    log("copy_delete_files_created", count=len(created))
    for fpath in created:
        locked = fpath.with_suffix(fpath.suffix + ".locked")
        locked.write_bytes(high_entropy_bytes(4096))
        fpath.unlink()
        log("file_encrypted_copy_delete", path=str(fpath), new_path=str(locked))
        time.sleep(delay)
    log("copy_delete_sim_done", scratch_dir=str(scratch))


def run_mass_encryption_simulation(
    target_dir: Path, file_count: int, files_per_second: float, style: str = "overwrite-rename"
) -> None:
    scratch = target_dir / ".airdr-mock-scratch"
    scratch.mkdir(exist_ok=True)
    if style == "copy-delete":
        run_copy_delete_encryption_simulation(scratch, file_count, files_per_second)
        return
    log("mass_encryption_sim_start", scratch_dir=str(scratch), file_count=file_count)

    delay = 1.0 / files_per_second if files_per_second > 0 else 0

    created = []
    for i in range(file_count):
        fpath = scratch / f"document_{i:04d}.txt"
        fpath.write_bytes(f"benign placeholder content {i}\n".encode())
        created.append(fpath)
        log("file_create", path=str(fpath))
        time.sleep(delay)

    for fpath in created:
        with open(fpath, "wb") as f:
            f.write(high_entropy_bytes(4096))
        log("file_high_entropy_write", path=str(fpath), entropy_target="~8 bits/byte")
        time.sleep(delay)

    for fpath in created:
        locked = fpath.with_suffix(fpath.suffix + ".locked")
        os.rename(fpath, locked)
        log("file_rename_encrypted_ext", path=str(fpath), new_path=str(locked))
        time.sleep(delay)

    log("mass_encryption_sim_done", scratch_dir=str(scratch))


def run_directory_order_measurement(target_dir: Path, file_count: int) -> None:
    """PathPredict spec S7: the real, open question is what order the real
    filesystem (ext4, on airdr-target) returns directory entries in via a
    plain readdir-equivalent call - independent of creation order, and
    independent of alphabetical order. `--simulate-mass-encryption`'s
    `document_NNNN.txt` names are sequential and already alphabetical by
    construction, so they can never answer this. Here, names are varied
    (random hex token + shuffled creation order) specifically to decouple
    creation order from alphabetical order, so whatever order os.listdir()
    actually returns is informative rather than an artifact of how the
    files were named/created.

    Nothing is touched/encrypted/renamed - files are created empty and only
    ever listed, then deleted. Even more inert than the mass-encryption
    simulation."""
    scratch = target_dir / ".airdr-dirorder-scratch"
    scratch.mkdir(exist_ok=True)
    log("dirorder_sim_start", scratch_dir=str(scratch), file_count=file_count)

    names = [f"{secrets.token_hex(6)}_{i}.tmp" for i in range(file_count)]
    random.shuffle(names)  # creation order != numeric/alphabetical order either

    for name in names:
        (scratch / name).touch()

    raw_listing = os.listdir(scratch)
    alphabetical = sorted(raw_listing)

    log(
        "directory_listing_order",
        file_count=file_count,
        scratch_dir=str(scratch),
        entries=raw_listing,
    )
    log(
        "directory_listing_alphabetical",
        file_count=file_count,
        scratch_dir=str(scratch),
        entries=alphabetical,
    )

    for name in raw_listing:
        (scratch / name).unlink()
    scratch.rmdir()
    log("dirorder_sim_done", scratch_dir=str(scratch), file_count=file_count)


def cleanup(target_dir: Path) -> None:
    removed_any = False
    for subdir_name in (".airdr-mock-scratch", ".airdr-dirorder-scratch"):
        scratch = target_dir / subdir_name
        if scratch.is_dir():
            for f in scratch.iterdir():
                f.unlink()
            scratch.rmdir()
            log("cleanup_done", scratch_dir=str(scratch))
            removed_any = True
    if not removed_any:
        log("cleanup_noop", reason="no scratch dir found")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--target-dir", required=True, type=Path, help="Disposable test directory (must contain .airdr-test-safe)")
    parser.add_argument("--honeyfiles", type=Path, help="Path to a JSON honey-file registry ({'honeyfiles': [...]} or a bare list)")
    parser.add_argument("--include-delete-test", action="store_true", help="Also delete+recreate each honey file (off by default)")
    parser.add_argument("--simulate-mass-encryption", action="store_true", help="Run the scratch-directory mass-encryption-like simulation")
    parser.add_argument("--measure-directory-order", action="store_true", help="PathPredict spec S7: measure real directory-listing order vs alphabetical order")
    parser.add_argument("--file-count", type=int, default=50, help="Number of synthetic files for the mass-encryption simulation / directory-order measurement")
    parser.add_argument("--files-per-second", type=float, default=10.0, help="Rate for the mass-encryption simulation")
    parser.add_argument("--encryption-style", choices=("overwrite-rename", "copy-delete"), default="overwrite-rename",
                        help="overwrite-rename (default): create, overwrite with random data, rename to .locked, in three passes; "
                             "copy-delete: per file, write an encrypted .locked copy and delete the original (scratch files only)")
    parser.add_argument("--cleanup", action="store_true", help="Remove the scratch directory and exit")
    args = parser.parse_args()

    check_target_is_safe(args.target_dir)

    if args.cleanup:
        cleanup(args.target_dir)
        return

    if not args.honeyfiles and not args.simulate_mass_encryption and not args.measure_directory_order:
        sys.exit("Nothing to do — pass --honeyfiles and/or --simulate-mass-encryption and/or --measure-directory-order")

    if args.honeyfiles:
        run_honeyfile_tests(args.honeyfiles, args.include_delete_test)

    if args.simulate_mass_encryption:
        run_mass_encryption_simulation(args.target_dir, args.file_count, args.files_per_second, args.encryption_style)

    if args.measure_directory_order:
        run_directory_order_measurement(args.target_dir, args.file_count)


if __name__ == "__main__":
    main()
