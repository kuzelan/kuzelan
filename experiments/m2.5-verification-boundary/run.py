"""Check the SDK profiles and repeat the image substitution experiment."""

import argparse
import unittest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog="./kuzelan m2.5", description=__doc__)
    parser.add_argument("action", choices=["check"])
    parser.parse_args()
    unittest.main(module="test_image_substitution", argv=[parser.prog], verbosity=2)
