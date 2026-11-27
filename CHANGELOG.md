# Changelog

## 0.2.0 - 2026-11-27

- New `redbg demo`: makes two sample runs and diffs them, so a first run needs no Recorder script.
- New `--ignore-arg`: ignore volatile arguments (request ids, timestamps) when diffing two runs.
- Plain errors instead of a bare argparse message when run with no arguments or a bad path.
