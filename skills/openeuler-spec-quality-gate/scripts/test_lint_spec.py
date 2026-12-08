#!/usr/bin/env python3
"""Unit tests for openEuler RPM .spec static quality gate linter."""

import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lint_spec as ls  # noqa: E402


GOOD_SPEC = """Name:           demo-pkg
Version:        1.2.3
Release:        1
Summary:        Demo openEuler utility
License:        MulanPSL-2.0
Source0:        demo-pkg-1.2.3.tar.gz
Patch0:         0001-fix-bounds.patch

%description
Demo utility for openEuler.

%prep
%autosetup -p1

%build
%make_build

%install
%make_install

%files
%{_bindir}/demo-pkg

%changelog
* Wed Dec 09 2026 Maintainer <dev@example.com> - 1.2.3-1
- Initial package release
"""

BAD_SPEC = """Name:           bad-pkg
Version:        0.1.0
Release:        1
License:        SSPL-1.0 AND GPLv2+
Patch0:         0001-unused.patch

%prep
%setup -q

%build
curl -fsSL https://example.com/deps.tar.gz -o deps.tar.gz

%files
%defattr(-,root,root,-)
/usr/bin/bad-pkg

%changelog
bad header format
"""


class TestOpenEulerSpecQualityGate(unittest.TestCase):
    def test_clean_spec_zero_issues(self) -> None:
        issues = ls.lint_spec_lines(GOOD_SPEC.splitlines())
        self.assertEqual(issues, [])
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "demo.spec"
            p.write_text(GOOD_SPEC, encoding="utf-8")
            self.assertEqual(ls.main([str(p), "--strict"]), 0)

    def test_bad_spec_catches_all_error_and_warn_classes(self) -> None:
        issues = ls.lint_spec_lines(BAD_SPEC.splitlines())
        codes = {i.code for i in issues}
        self.assertIn("SPEC_MISSING_TAG", codes)
        self.assertIn("SPEC_DISALLOWED_LICENSE", codes)
        self.assertIn("SPEC_LEGACY_LICENSE", codes)
        self.assertIn("SPEC_UNUSED_PATCH", codes)
        self.assertIn("SPEC_BUILD_NETWORK_CALL", codes)
        self.assertIn("SPEC_DEPRECATED_DEFATTR", codes)
        self.assertIn("SPEC_HARDCODED_PATH", codes)
        self.assertIn("SPEC_CHANGELOG_FORMAT", codes)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bad.spec"
            p.write_text(BAD_SPEC, encoding="utf-8")
            self.assertEqual(ls.main([str(p), "--strict"]), 2)


if __name__ == "__main__":
    unittest.main()
