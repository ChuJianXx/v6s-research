# Optional sensor-frame controller prototype

## What this is

`optional_sync.c` is an original, standalone Thumb decision module. It contains
no MMIO addresses, sensor-register addresses, SPI operations, delays, HID code,
radio code, report generation, startup hooks, or firmware patching logic. It is
not part of either V6S binary and has not been tested on a mouse.

The phase controller design is informed by public Hyperdrako documentation and
source behavior, especially the separation between a measured MOTION edge, a
bounded PI controller, a fractional sigma-delta actuator, pause holdover,
single-owner SPI access, and a reversible mode switch. No Hyperdrako source code
is copied. Reference analyzed at commit
[`54d2896430812595195869ed84557678c38374e3`](https://gitlab.jaceee.dev/open/hyperdrako/-/tree/54d2896430812595195869ed84557678c38374e3).
The upstream repository snapshot has no LICENSE/COPYING/NOTICE file and its
root LICENSE URL returns 404, so this prototype only takes the published design
ideas and uses a separate implementation.

## Safety state model

The module reports `requested`, `effective`, `restoring`, `fault`, and a state
enum through each output. It starts `OFF`. Startup ticks do not read a sensor,
make reports, or propose actuator changes. Calibration includes explicit
capability bits for hardware-captured edge time, actuator, baseline readback,
and execution budget. An enable request with any missing bit is rejected.

The adapter must keep the physical baseline and must not claim it is known until
it has independently read it back. The current harness injects a baseline as a
fictional calibrated input. It does not establish a 3955 baseline or an SPI
register.

Actuator proposals are transactions. `SYNC_BEGIN` rechecks epoch, token, profile,
link and SPI safety before starting one. `SYNC_COMPLETE` must report completion
and matching readback. `SYNC_TIMEOUT` disables control but retains the physical
bus owner until the original operation is known to be quiescent. A disable during
an in-flight write records that write's eventual value, proposes the original
baseline, and only reports `OFF` after a matching restore readback. An old
proposal or completion cannot steer a new epoch. SPI busy and unsafe-write
conditions return immediately without waiting.

Loss of fresh edges enters a bounded `HOLD` state, then `PAUSED` with no idle
writes. A fresh sequence reacquires. If edge-age quality is poor for a full
calibrated window, the controller clears `effective`, records a fault, and
restores the baseline. The output state is diagnostic, not proof the hardware
responded. Firmware integration would need adapter-confirmed readback and should
distinguish requested settings from measured effective settings.

## Eligibility and limits

Only exact read intervals of 1, 2, 4, or 8 kHz are admitted. A candidate frame
period must divide the read interval into an integer number of frames. This
simple prototype explicitly declines 13 kHz and 40,000/3 Hz under its tested
250 µs read profile. It does not claim same-frequency 13K/20K locking. The
calibrated actuator quantum times frames-per-read must fit within one quarter of
a sensor frame. The controller changes a bounded fractional trim around a
calibrated baseline.

There is no V6S 3955 register mapping in this module. The existing V6S Motion
Sync command is a separate preset write. Reverse engineering has not proven that
its 0x0D:0x48 setting changes frame period, or that V6S 0x6E:0x07:0x42 shares the
1.25 µs actuator and edge semantics measured for Hyperdrako's PAW3950. The
capabilities therefore default to unverified and the adapter must refuse enable.

The current PI gains, target age, edge limits, baseline and calibration are
test inputs. They are not suggested hardware defaults. No execution-time,
interrupt-preemption, sensor-restart, RF, USB, report-gap or latency claim can be
drawn from the virtual oscillator tests.

## Reproduce offline tests

The controller is compiled for Thumb Cortex-M33 using Zig 0.14.1, then executed
in Unicorn. Python 3.12, `unicorn`, `capstone`, and `pyelftools` are required.
On the development machine, use the installed Codex Python and the temporary
dependency directory used for this experiment.

```powershell
$runtime = (Get-AppxPackage -Name '*CodexPrimaryRuntime*' | Select-Object -First 1).InstallLocation
$python = Join-Path $runtime 'dependencies\python\python.exe'
$env:PYTHONPATH = Join-Path $env:TEMP 'v6s-audit-deps'
$zig = Join-Path $env:TEMP 'v6s-audit-deps\ziglang\zig.exe'
& $python -B experiments/phase2/test_optional_sync.py --zig $zig --refresh --check
```

The JSON archive stores the exact compiled Thumb bytes, source hash, and test
results. It covers default-off behavior, unsupported hardware, switch/restore
transactions, stale asynchronous results, missing ACK, rejected writes,
nonblocking busy SPI, epoch/profile changes, stop/start holdover, randomized
state transitions, 1/2/4/8 kHz rational virtual plants, a 1.25 µs quantized
actuator, and a nonresponding actuator negative control.

The negative control has frame-age samples identical to free-running operation.
The module eventually fails open and requests a baseline restore. This is a
test of the state model and its injected virtual plant only.
