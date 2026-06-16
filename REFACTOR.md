# Refactor Summary

## Goals

- Improve readability and maintainability without changing behavior, interfaces, parameters, or output formats.
- Keep the repository suitable for paper release and reviewer inspection.
- Record suspicious implementation details in `TODO.md` instead of fixing them in this refactor branch.

## Main Changes

- Clarified entry points and shared infrastructure:
  - extracted constants and helper functions in `main.py`, `script.py`, `config/config.py`, and `log/log.py`;
  - simplified repeated filesystem and experiment iteration logic.
- Reorganized the detection pipeline:
  - separated packet cleaning, entropy computation, threshold updates, and result persistence into smaller functions;
  - added high-level algorithm comments to the core detector and Holt-Winters implementation;
  - preserved all thresholds, default values, result columns, and prediction logic.
- Simplified network and traffic modules:
  - removed large blocks of dead commented code from traffic-generation scripts;
  - centralized repeated constants for MAC addresses, batch sizes, and payload markers;
  - extracted repeated host-thread orchestration and packet-response helpers.
- Improved repository documentation:
  - rewrote `README.md` to describe setup, execution flow, and module responsibilities;
  - added `TODO.md` to capture likely bugs and design risks that were intentionally not fixed.

## Notes

- The branch keeps the original command-line usage and file formats intact.
- Potential bugs discovered during review are documented only in `TODO.md`, per the refactor constraint.
