# TODO

- `net/controller.py`: `save_detect_params()` assumes `DETECT_PARAMS_FILE` is always present in the environment. If it is unset, file writing will fail at runtime.
- `net/handleTCP.py`: `sendpfast(pkts)` does not pass the configured interface explicitly, which may make behavior depend on the host default interface.
- `detect/dynamicThreshold.py`: `if self.prev_threshold:` treats `0` as “not initialized”, so the guard behaves differently when the previous threshold is exactly zero.
- `detect/evaluation.py`: precision/recall/F1 calculations do not specify zero-division handling, so some datasets may raise warnings or produce undefined metrics.
- `net/ddos.py`: `num_batches` and `packets_per_batch` are computed but never used, which suggests leftover control-flow from an earlier batching strategy.
