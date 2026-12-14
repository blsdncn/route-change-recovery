# Troubleshooting

## Rebuilding the paper's results

**`ensurepip is not available`.** Python's virtual environment package is missing. On Ubuntu or Debian, run `sudo apt install python3-venv`, then try again.

**`No C compiler found` in `make cubic-check`.** Run `sudo apt install gcc libc6-dev`. This command also needs the network, because it downloads the picoquic source.

**A value does not match.** The last lines name the value, what the paper says and what the data gives. Check that `data/` is unchanged with `git status data/`.

**Start again.** `make clean` deletes `build/`. To rebuild the Python environment, delete `.venv/` and run the command again.

## Setting up the virtual machine

Start with `make doctor`. It checks everything the experiments need, and prints a fix for each problem.

**`Cannot access Docker daemon` right after setup.** Setup added you to the `docker` group, which takes effect at your next login. Log out and back in.

**A download or an image build failed.** Run `./setup.sh` again. It skips what is already done and checked.

**`Missing kernel module support`.** Some minimal cloud images leave these modules out. Run `./setup.sh`, which installs the matching `linux-modules-extra` package. If that package does not exist for your kernel, install Ubuntu's standard kernel with `sudo apt install linux-image-generic` and reboot.

**`client version 1.24 is too old`.** The testbed image has an older Docker client. Setup allows it in `/etc/docker/daemon.json`. Run `./setup.sh` again if that file was replaced.

**Wrong system or processor.** The experiments need x86-64 Ubuntu 26.04. Setup accepts another Ubuntu version with `--allow-unverified-os`, but we have not tested any.

## Running experiments

**`not enough disk space`.** The message says how much space you need for the remaining downloads. Retries take extra space. Ask for fewer downloads with `SENDER=` or `ROUNDS=`, or write to another disk with `RUNS=/path/to/disk`.

**`refusing to start: these already exist on this machine`.** Something from an earlier run is still there, or the machine already uses Open vSwitch. Reboot the throwaway virtual machine. Only remove containers you know belong to your earlier run.

**`another run is already using this machine`.** Only one run can work at a time. Wait for it, or stop it with Ctrl-C in its own terminal.

**Stopping a run.** Press Ctrl-C once and wait for the network cleanup to finish. Pressing it again does not stop the cleanup. Finished downloads are kept. If your SSH session closes during a run, the run can continue in the background until it is done. Until then, you cannot start another one.

**TShark cannot open a capture you can read.** On Ubuntu, AppArmor can prevent TShark from opening the file by name. To inspect it, pass the capture on standard input with `tshark -r - < path/to/capture.pcap`. The analysis already reads captures this way.

**Warnings after a download.** The download is kept. The machine paused or was slow, so its timing is less exact than in our study. That is fine for seeing the effect. The paper's rules would have repeated most of these downloads.

**`make demo` ends with `Error 1`.** At least one download was rejected three times. The others are still measured and plotted. `report.md` names it under Invalid. Run the demo again.

**Many timing stall warnings.** The virtual machine does not get the CPU when it needs it. Close other programs on the host and give the machine at least 4 CPUs. After at least 100 attempts, `POLICY=paper` stops the run if more than a quarter of the attempts stalled. Short pauses at [capture startup](experiments.md#two-policies-for-timing-stalls) can be allowed.

**Slow route switch warnings (`slow_switch`).** The commands that switch the route took longer than 25 ms. In the paper's runs they took about 2 ms. On a busy laptop in low-power mode they took 40 to 77 ms. Take the host out of power-saving mode, close other programs, or give the virtual machine more CPUs.

**Many rejected attempts.** In a test on a busy laptop in low-power mode, the testbed rejected 10 of 21 attempts as `capture_clock`, `capture_loss` or `readiness_timeout`. The retries made up for all but one download. Use the normal or performance power mode, and keep other work off the host during a run.

**A download was rejected.** `report.md` gives the reason, and every attempt's files stay in `raw/<download>/attempt-<n>/`.

| Reason | Meaning |
|---|---|
| `timing_stall` | The machine paused for longer than the limit. Only `POLICY=paper` rejects these |
| `capture_clock` | A capture's clock jumped, or its packets are too far out of order |
| `capture_loss` | A capture or log is missing or incomplete |
| `corrupt_event_stream` | The TCP client recorded an invalid or incomplete event |
| `fabric_bypass` | Packets still reached the client's old address after the switch |
| `ovs_flow_install` | The route or address change did not match the plan |
| `endpoint_failure` | The client or server failed |
| `wrong_file` | The downloaded file has the wrong size or hash |
| `readiness_timeout` | The server was not ready in time |
| `container_start` | The testbed did not start or did not finish |
| `unclean_teardown` | The network could not be cleaned up. The run stops |

**The recordings are complete, but the measurements or plots failed.** Nothing is lost. The message shows the command to try again.

**My times differ from the paper's.** That is expected on another machine. Compare the direction and the rough size of a difference, and use five rounds before you draw a conclusion.
