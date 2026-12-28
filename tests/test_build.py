import unittest

from build import collect, rules

PRODUCT = "a:signal:signal-desktop"
BUNDLE = "org.whispersystems.signal-desktop"


def entry(cpe, **bounds):
    return {"vulnerable": True, "criteria": f"cpe:2.3:{PRODUCT}:{cpe}", **bounds}


def cve(*matches, field="configurations", number="2099-1234"):
    return {"id": "CVE-" + number, field: [{"nodes": [{"operator": "OR", "cpeMatch": list(matches)}]}]}


class Fixture:
    def __init__(self, source, records):
        self.source = source
        self.records = records

    def pages(self, selector):
        if selector == PRODUCT:
            yield from self.records


class RulesTest(unittest.TestCase):
    def test_numeric_boundaries_and_platform(self):
        data = cve(
            entry("*:*:*:*:*:macos:*:*", versionStartIncluding="5.0", versionEndExcluding="6.2.0"),
            entry("6.0:*:*:*:*:windows:*:*"),
            entry("beta:*:*:*:*:*:*:*"),
            entry("*:*:*:*:*:*:*:*"),
        )
        self.assertEqual(list(rules(data, PRODUCT, "configurations")), [{
            "lower": {"version": [5], "inclusive": True},
            "upper": {"version": [6, 2], "inclusive": False},
        }])

    def test_preserves_enriched_source_and_dedupes(self):
        original = cve(entry("6.1:*:*:*:*:*:*:*"))
        enriched = cve(entry("6.0:*:*:*:*:*:*:*"), field="vcConfigurations")
        data = collect(
            {"macos": {BUNDLE: [PRODUCT]}}, {PRODUCT: [BUNDLE]},
            [Fixture("nvd", [original]), Fixture("vulncheck", [original, enriched])],
        )
        self.assertEqual(len(data["advisories"]), 1)
        self.assertEqual({(tuple(r["exact"]), r["source"]) for r in data["rules"]},
                         {((6, 1), "nvd"), ((6,), "vulncheck")})

    def test_does_not_flatten_product_dependencies(self):
        data = cve(entry("6.1:*:*:*:*:*:*:*"))
        data["configurations"][0]["operator"] = "AND"
        data["configurations"][0]["nodes"].append({"operator": "OR", "cpeMatch": []})
        self.assertEqual(list(rules(data, PRODUCT, "configurations")), [])


if __name__ == "__main__":
    unittest.main()
