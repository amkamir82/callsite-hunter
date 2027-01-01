"""Tests for the Joern backend that need no Joern."""

import tempfile
import unittest
from pathlib import Path

from callsite_hunter.backends import joern


class FeatureFlagsTest(unittest.TestCase):
    def test_optional_features_but_not_platforms(self):
        code = ("#if HAVE_LIBZ\n#endif\n#if defined(ACME_TIFF_DELEGATE) && !defined(USE_WIN32_IO)\n#endif\n"
                "#ifdef BMP_SUPPORTED\n#endif\n#ifdef ACME_WINDOWS_SUPPORT\n#endif\n#ifdef _WIN32\n#endif\n"
                "int SUPPORT; /* HAVE_COMMENT */\n")
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.c").write_text(code)
            self.assertEqual(joern.feature_flags(Path(tmp)),
                             ["ACME_TIFF_DELEGATE", "BMP_SUPPORTED", "HAVE_LIBZ"])
