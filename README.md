# DDoS Detection Experiment Repository

This repository contains the code used to build the Mininet-based topology, generate normal and attack traffic, collect packet windows, and replay offline detection experiments.

## Environment

Run the project in a `sudo`-capable environment.

Install Python dependencies:

```bash
sudo pip3 install -r requirements.txt
```

Install system tools:

```bash
sudo apt install mininet
sudo apt install tshark
sudo apt install tcpreplay
```

## Quick Start

Start the controller and Mininet experiment:

```bash
./start.sh
```

After `./start.sh` finishes, replay experiments and compute evaluation outputs:

```bash
python3 script.py
```

## Repository Layout

- `main.py`: online experiment entry point.
- `script.py`: offline replay and evaluation entry point.
- `config/`: YAML configuration and typed access helpers.
- `detect/`: detection logic, adaptive thresholds, and evaluation utilities.
- `net/`: topology, controller, traffic generation, and packet collection.
- `utils/`: parsing, cleaning, entropy computation, and auxiliary analysis scripts.
- `experiments/`: saved detector input windows for reproducible replay.
- `log/`: runtime logging outputs.

## Typical Workflow

1. Start the environment with `./start.sh`.
2. Let `main.py` generate normal traffic and attack traffic in the Mininet topology.
3. Allow the controller and collector to write experiment windows into `./experiments/`.
4. Replay saved windows with `python3 script.py`.
5. Inspect generated metrics and plots under `detect/` and logs under `log/`.
