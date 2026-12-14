"""Run all preliminary-study checks and exit nonzero on any mismatch."""

from __future__ import annotations

import sys

from . import checks


def main() -> int:
    results = checks()
    passed = 0
    for item in results:
        status = "PASS" if item["ok"] else "FAIL"
        if item["ok"]:
            passed += 1
        print(
            f"[{status}] {item['section']} | {item['claim']}: "
            f"paper={item['expected']} | computed={item['actual']}"
        )
    total = len(results)
    print(f"Preliminary checks: {passed}/{total} passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
