import unittest
from app import analyze

class TestSecrets(unittest.TestCase):
    def test_redacts_aws_key(self):
        fake_key = 'AKIA' + '1234567890ABCDEF'
        result = analyze({'text':'key=' + fake_key})
        self.assertEqual(result['count'], 1)
        self.assertNotIn('AKIA1234567890ABCDEF', str(result))

if __name__ == '__main__': unittest.main()
