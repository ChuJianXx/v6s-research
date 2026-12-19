"""Replay the existing Motion Sync callback in pinned V21.21 code.

Only read-only firmware bytes and emulated RAM are mapped. Register-write
callbacks are intercepted before their bodies execute. No physical devices,
sensor reads, MMIO, USB, RF, firmware edits, or firmware image output.
"""
import argparse
import json
from pathlib import Path
from struct import pack, unpack_from

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_MCLASS, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_PC
from unicorn.arm_const import UC_ARM_REG_SP, UC_ARM_REG_LR

from verify_v6s import check, local, read_part

BASE = 0x1F000
RAM = 0x20000000
STACK = RAM + 0xF000
RETURN = BASE + 0x100
DRIVER = RAM + 0x1690
ACTIVE = RAM + 0xE105
PROFILE = RAM + 0x10E0
CALLBACK_WRAPPER = 0x284C4
TABLES = {0x6E: 0x38C70, 0x53: 0x38CE4}
WRITES = {0x6E: 0x34DC0, 0x53: 0x345F6}
RATES = (125, 250, 500, 1000, 2000, 4000, 8000)


def replay(blob, sensor_id, rate_hz, enabled):
    check(sensor_id in TABLES, 'Unsupported synthetic sensor branch')
    check(rate_hz in RATES, 'Unsupported synthetic report rate')
    check(type(enabled) is bool, 'Motion Sync state must be a boolean')
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    vm.mem_map(BASE, (len(blob) + 4095) // 4096 * 4096, UC_PROT_READ | UC_PROT_EXEC)
    vm.mem_write(BASE, blob)
    vm.mem_map(RAM, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
    vm.mem_write(DRIVER, pack('<I', TABLES[sensor_id]))
    vm.mem_write(ACTIVE, b'\x01')
    vm.mem_write(PROFILE + 0x160 + 0x10, bytes([RATES.index(rate_hz)]))
    calls = []

    def intercept(machine, address, size, context):
        calls.append([machine.reg_read(UC_ARM_REG_R0) & 255,
                      machine.reg_read(UC_ARM_REG_R1) & 255])
        machine.reg_write(UC_ARM_REG_R0, 0)
        machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))

    address = WRITES[sensor_id]
    vm.hook_add(UC_HOOK_CODE, intercept, begin=address, end=address)
    vm.reg_write(UC_ARM_REG_SP, STACK)
    vm.reg_write(UC_ARM_REG_LR, RETURN | 1)
    vm.reg_write(UC_ARM_REG_R0, int(enabled))
    vm.emu_start(CALLBACK_WRAPPER | 1, RETURN, count=3000)
    check(vm.reg_read(UC_ARM_REG_PC) == RETURN and vm.reg_read(UC_ARM_REG_SP) == STACK,
          'Motion Sync callback failed to return')
    return calls


def evaluate():
    blob, info = read_part(local()[1]['mouse'], 'mouse', 0)
    check(unpack_from('<I', blob, TABLES[0x6E] + 0x54 - BASE)[0] == 0x27E1D,
          '0x6E Motion Sync callback changed')
    check(unpack_from('<I', blob, TABLES[0x53] + 0x54 - BASE)[0] == 0x24531,
          '0x53 Motion Sync callback changed')
    cases = []
    for sensor_id in TABLES:
        for rate_hz in RATES:
            off = replay(blob, sensor_id, rate_hz, False)
            on = replay(blob, sensor_id, rate_hz, True)
            expected_off = [] if rate_hz == 1000 else [[0x7F, 0x0D], [0x48, 0xFC], [0x7F, 0]]
            expected_on = [] if rate_hz == 1000 else [[0x7F, 0x0D], [0x48, 0xFD], [0x7F, 0]]
            check(off == expected_off and on == expected_on, 'Motion Sync switch trace changed')
            cases.append(dict(sensor_id=hex(sensor_id), rate_hz=rate_hz,
                              off_write_calls=off, on_write_calls=on, different=off != on))
    return dict(
        source_mouse_nordic_sha256=info['sha256'],
        scope='Existing callback and synthetic RAM only. No physical sensor identity, frame rate, frame phase, or timing measurement.',
        input='HID command handling is outside this test. The callback receives the already decoded boolean.',
        cases=cases,
        conclusions={
            'sensor_0x6e_1khz_callback_has_no_register_write': all(
                not row['off_write_calls'] and not row['on_write_calls']
                for row in cases if row['sensor_id'] == '0x6e' and row['rate_hz'] == 1000),
            'sensor_0x6e_other_rate_callbacks_select_0x0d_0x48_fc_or_fd': all(
                row['off_write_calls'] == [[0x7F, 0x0D], [0x48, 0xFC], [0x7F, 0]] and
                row['on_write_calls'] == [[0x7F, 0x0D], [0x48, 0xFD], [0x7F, 0]]
                for row in cases if row['sensor_id'] == '0x6e' and row['rate_hz'] != 1000),
            'frame_period_actuator_certified': False,
            'physical_sensor_3955_identity_observed': False,
            'new_optional_frame_sync_enabled': False,
        },
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    options = parser.parse_args()
    text = json.dumps(evaluate(), ensure_ascii=False, indent=2) + '\n'
    if options.output:
        options.output.write_text(text, encoding='utf-8', newline='\n')
    else:
        print(text, end='')


if __name__ == '__main__':
    main()
