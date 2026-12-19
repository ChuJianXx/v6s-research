"""Regression tests of the existing V21.21 callback in synthetic RAM only."""
import unittest

from check_motion_sync_switch import evaluate, replay
from verify_v6s import local, read_part


class MotionSyncSwitchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blob = read_part(local()[1]['mouse'], 'mouse', 0)[0]
        cls.report = evaluate()

    def test_covers_both_sensor_branches_and_all_report_rates(self):
        cases = self.report['cases']
        self.assertEqual(len(cases), 14)
        self.assertEqual({row['sensor_id'] for row in cases}, {'0x53', '0x6e'})
        for sensor in ('0x53', '0x6e'):
            self.assertEqual({row['rate_hz'] for row in cases if row['sensor_id'] == sensor},
                             {125, 250, 500, 1000, 2000, 4000, 8000})

    def test_1khz_callback_proposes_no_register_write(self):
        for row in self.report['cases']:
            if row['rate_hz'] == 1000:
                self.assertEqual(row['off_write_calls'], [])
                self.assertEqual(row['on_write_calls'], [])
                self.assertFalse(row['different'])

    def test_other_rates_change_only_one_mode_bit_and_restore_bank(self):
        for row in self.report['cases']:
            if row['rate_hz'] != 1000:
                before = row['off_write_calls']
                after = row['on_write_calls']
                self.assertEqual(before, [[0x7F, 0x0D], [0x48, 0xFC], [0x7F, 0]])
                self.assertEqual(after, [[0x7F, 0x0D], [0x48, 0xFD], [0x7F, 0]])
                self.assertEqual(before[1][1] ^ after[1][1], 1)
                self.assertTrue(row['different'])

    def test_no_measured_hardware_capability_is_certified(self):
        conclusion = self.report['conclusions']
        self.assertFalse(conclusion['frame_period_actuator_certified'])
        self.assertFalse(conclusion['physical_sensor_3955_identity_observed'])
        self.assertFalse(conclusion['new_optional_frame_sync_enabled'])

    def test_invalid_synthetic_inputs_are_rejected(self):
        for sensor, rate, state in ((0xFF, 2000, True), (0x6E, 3000, True), (0x6E, 2000, 2)):
            with self.subTest(sensor=sensor, rate=rate, state=state), self.assertRaises(ValueError):
                replay(self.blob, sensor, rate, state)


if __name__ == '__main__':
    unittest.main()
