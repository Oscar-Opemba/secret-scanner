import unittest
from app import analyze

class TestSecretEdgeCases(unittest.TestCase):
    def test_caps_output(self):
        text = '\n'.join('token=' + ('x' * 20) for _ in range(250))
        result = analyze({'text':text})
        self.assertTrue(result['truncated'])
        self.assertEqual(result['count'], 200)

if __name__ == '__main__': unittest.main()
