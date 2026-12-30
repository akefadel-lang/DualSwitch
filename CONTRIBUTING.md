# Contributing to DualSwitch

Use a pull request for a focused change. Describe the behavior you observed, the change and how you tested it. Submit only work you are entitled to distribute under the project’s [GPL-3.0-only license](LICENSE). Preserve attribution, identify modifications and record their dates. Keep sensitive findings out of public pull requests.

For a reproducible measurement, record the revision, build flags, CPU features exposed to the process, worker count, duration and record size. For UDP runs also record the receive buffer, sent and accepted counts, queue depth and socket drops. Label loopback results separately from physical network tests.

For implementation changes, run both [interop matrices](BUILD_AND_TEST.md) before and after the change. Include the relevant regression test. Check automated suggestions against the source and verify suspected failures. Use the [private reporting guidance](SECURITY.md) for sensitive findings.
