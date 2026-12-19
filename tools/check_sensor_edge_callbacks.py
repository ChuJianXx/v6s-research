"""Compare pinned sensor-driver GPIO callback slots in an isolated VM.

Callback purpose is inferred from instructions and remains a hypothesis. GPIO
driver calls are intercepted before execution. No GPIO, sensor, HID or MMIO.
"""
import argparse
import json
from pathlib import Path
from struct import pack, unpack_from

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn import UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2
from unicorn.arm_const import UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_PC, UC_ARM_REG_LR

from verify_v6s import local, read_part, check

BASE = 0x1F000
RAM = 0x20000000
RETURN = BASE + 0x100
TABLES = {0x6E: 0x38C70, 0x53: 0x38CE4}
GPIO_CALLS = {0x2E2D8: 'interrupt_configuration', 0x36F02: 'callback_registration',
              0x36EF6: 'port_read'}


def replay(blob, sensor, slot, raw_input=0):
    check(sensor in TABLES and slot in (0x68, 0x6C, 0x70), 'Unsupported synthetic callback')
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    vm.mem_map(BASE, (len(blob) + 4095) // 4096 * 4096, UC_PROT_READ | UC_PROT_EXEC)
    vm.mem_write(BASE, blob)
    vm.mem_map(RAM, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
    vm.mem_write(0x20001844, pack('<I', 4))
    calls = []

    def intercept(machine, address, size, context):
        args = [machine.reg_read(register) for register in
                (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
        calls.append(dict(function=GPIO_CALLS[address], args=[hex(value) for value in args]))
        if address == 0x36EF6:
            machine.mem_write(args[1], pack('<I', raw_input))
        machine.reg_write(UC_ARM_REG_R0, 0)
        machine.reg_write(UC_ARM_REG_PC, machine.reg_read(UC_ARM_REG_LR))

    for address in GPIO_CALLS:
        vm.hook_add(UC_HOOK_CODE, intercept, begin=address, end=address)
    entry = unpack_from('<I', blob, TABLES[sensor] + slot - BASE)[0]
    vm.reg_write(UC_ARM_REG_SP, RAM + 0xF000)
    vm.reg_write(UC_ARM_REG_LR, RETURN | 1)
    vm.emu_start(entry, RETURN, count=1000)
    check(vm.reg_read(UC_ARM_REG_PC) == RETURN and vm.reg_read(UC_ARM_REG_SP) == RAM + 0xF000,
          'Sensor callback failed to return')
    return dict(sensor_id=hex(sensor), table_slot=hex(slot), entry=hex(entry),
                synthetic_raw_input=raw_input, return_value=vm.reg_read(UC_ARM_REG_R0),
                intercepted_gpio_calls=calls)


def evaluate():
    blob, info = read_part(local()[1]['mouse'], 'mouse', 0)
    cases = [replay(blob, sensor, slot, raw)
             for sensor in TABLES for slot in (0x68, 0x6C, 0x70)
             for raw in ((0, 4) if slot == 0x70 else (0,))]
    primary = [case for case in cases if case['sensor_id'] == '0x6e']
    check(all(not case['intercepted_gpio_calls'] and case['return_value'] == 0 for case in primary),
          '0x6E callback behavior changed')
    fallback_reads = [case for case in cases if case['sensor_id'] == '0x53' and case['table_slot'] == '0x70']
    check([case['return_value'] for case in fallback_reads] == [1, 0],
          '0x53 synthetic polarity changed')
    check(all([call['function'] for call in case['intercepted_gpio_calls']] == ['port_read']
              for case in fallback_reads), '0x53 read callback changed')
    check(unpack_from('<I', blob, 0x24864 - BASE)[0] == 0x38008 and
          blob[0x2485A - BASE:0x2485E - BASE] == bytes.fromhex('c0f38000'),
          'GPIO-level extraction instruction changed')
    return dict(
        source_mouse_nordic_sha256=info['sha256'],
        scope='Synthetic GPIO data and isolated callback execution only. No physical GPIO or sensor measurements.',
        interpretation='Slots 0x68 and 0x6c are registration/configuration-like in the 0x53 branch. Slot 0x70 reads an inverted pin-2 level in that branch. Their physical purpose is not certified.',
        cases=cases,
        findings={
            'sensor_0x6e_selected_slots_do_not_capture_edges': all(
                not case['intercepted_gpio_calls'] for case in primary),
            'sensor_0x53_selected_read_slot_uses_gpio_bit2': all(
                case['synthetic_raw_input'] in (0, 4) and
                case['return_value'] == int(not (case['synthetic_raw_input'] & 4))
                for case in fallback_reads),
            'physical_motion_pin_confirmed': False,
            'sensor_0x6e_cannot_have_motion_pin': False,
            'frame_edge_capture_hardware_certified': False,
        },
    )


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    options = parser.parse_args()
    result = json.dumps(evaluate(), ensure_ascii=False, indent=2) + '\n'
    if options.output:
        options.output.write_text(result, encoding='utf-8', newline='\n')
    else:
        print(result, end='')
