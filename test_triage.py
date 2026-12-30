import unittest
from triage import key

class VersionTests(unittest.TestCase):
    def newer(self, eco, a, b):
        self.assertGreater(key(eco, a), key(eco, b))
        self.assertLess(key(eco, b), key(eco, a))

    def test_1_ten_is_newer_than_nine(self):
        self.newer("jsreg", "1.10.0", "1.9.3")

    def test_2_patch_numbers(self):
        self.newer("jsreg", "2.0.10", "2.0.9")

    def test_3_final_is_newer_than_release_candidate(self):
        self.newer("jsreg", "2.4.0", "2.4.0-rc.2")

    def test_4_beta_10_is_newer_than_beta_9(self):
        self.newer("jsreg", "3.0.0-beta.10", "3.0.0-beta.9")

    def test_5_trailing_zero_is_equal(self):
        self.assertEqual(key("pyreg", "2.0"), key("pyreg", "2.0.0"))

    def test_6_post_release_is_newer(self):
        self.newer("pyreg", "1.4.post1", "1.4")

if __name__ == "__main__":
    unittest.main()
