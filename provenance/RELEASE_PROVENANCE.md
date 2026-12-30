# Round 66 source provenance

The reference archive is `DualSwitch_Round66_UDP.zip`. Its SHA-256 digest is `a55567f225bc21ebf3871b14d498c031a2f17c2c4747bdc1e930570ce168856f`. All 595 entries in its original checksum list were verified. The enclosing archive directory was removed for this layout.

The release retains the four language trees, interoperability fixtures, tests, tools, profiles, packet and overflow specifications, Rust toolchain file and four UDP result tables. Each retained file matches the original bytes. The four shell launchers come from the separate Round 66 launcher package. No Round 67 changes were backported.

[Launcher summaries](../evidence/launcher-runs.csv) were derived from the three local logs. The [author’s essay](../docs/About_this_project.md) is the author’s updated Markdown version, including the corrected 1.40 V DRAM setting. Private work notes, full logs, source patches, raw screenshots, original document metadata and development history are excluded.

[SHA256SUMS.txt](../SHA256SUMS.txt) covers the files in this release except the checksum list itself. Verify a fresh copy from the project root with `sha256sum -c SHA256SUMS.txt`. A digest checks file consistency. It cannot establish authorship. Regenerate the list after editing or integrating the draft.

The [Round 53 documentation](https://github.com/akefadel-lang/DualSwitch/tree/round-53-docs) records the previous public snapshot. The [source inventory](../SOURCE_MANIFEST.txt) lists the files in this release.
