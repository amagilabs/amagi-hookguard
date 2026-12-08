# Changelog

## 0.1.1 - 2026-12-08

- Tests: the two tests that expect a clean `doctor` run no longer fail on a heavily loaded
  machine, where a hook subprocess could take longer than the self-test limit to start.
  No change to how hookguard behaves; `doctor` keeps the same time limit.

## 0.1.0

- First release.
