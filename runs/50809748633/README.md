# CI failure logs — run 50809748633 (attempt 1)

- workflow: CI / job: macos
- ref: refs/pull/45/merge — commit: 850a803ae3486c88e5241c7b9479a34ed6153c5f
- run: https://github.com/WLDEUS/Parabellum/actions/runs/50809748633
- each *.log holds the last 400 lines of one step; newest (failing) step first:
  - swift-test.log
  - swift-build.log
  - 00-environment.log
  - cargo-build.log
  - cargo-test-macos.log
  - scan-worker.log
