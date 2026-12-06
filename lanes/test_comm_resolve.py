import unittest
from ghost_events import resolve_comm

class ResolveComm(unittest.TestCase):
    def test_numeric_with_exe(self):
        self.assertEqual(resolve_comm("9", "/usr/bin/bash"), "bash")
    def test_numeric_without_exe_stays(self):
        self.assertEqual(resolve_comm("9", ""), "9")
    def test_normal_name_untouched(self):
        self.assertEqual(resolve_comm("python3", "/usr/bin/python3.12"), "python3")
    def test_deleted_suffix_removed(self):
        self.assertEqual(resolve_comm("6", "/usr/lib/foo/helper (deleted)"), "helper")
    def test_memfd_name(self):
        self.assertEqual(resolve_comm("16", "/memfd:runc-dead (deleted)"), "memfd:runc-dead")
    def test_kernel_length_limit(self):
        self.assertEqual(len(resolve_comm("3", "/opt/averyveryverylongprogramname")), 15)
    def test_empty_comm(self):
        self.assertEqual(resolve_comm("", "/bin/x"), "")

if __name__ == "__main__":
    unittest.main()
