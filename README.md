# Advisory Feed

A public macOS advisory feed for inventory tools, MDM servers, and anyone checking installed versions. Matching happens in the consumer. Building or downloading the feed requires no device inventory.

[Download the latest snapshot](https://github.com/misfitdev/advisory-feed/releases/latest/download/advisories.json.gz) · [Browse snapshots](https://github.com/misfitdev/advisory-feed/releases)

## Sources

The builder uses NIST NVD. When a VulnCheck Community token is configured, it also reads VulnCheck NVD++, including VulnCheck CPE enrichment. The `sources` field identifies the sources included in each snapshot. CPE product mappings are maintained in [products.json](products.json). Contributions should cite the app publisher for its bundle ID and the upstream CPE dictionary or advisory for the product identity.

Release tags use the snapshot UTC date and time, for example `2026-12-28T060335Z`. The download filename stays stable, while the JSON schema version tracks format changes. The scheduled GitHub Action publishes daily after all configured sources complete. A failed build leaves the latest release available. A repository maintainer can configure the optional Actions secrets `NVD_API_KEY` and `VULNCHECK_API_KEY`.

## Read the feed

Download and decompress `advisories.json.gz`. A snapshot is one JSON object with the following fields.

| Field | Meaning |
| --- | --- |
| `schema_version` | Format version, currently `1`. |
| `generated_at` | UTC publication timestamp for freshness checks. |
| `platform` | `macos`. |
| `sources` | Included source IDs and attribution. |
| `products` | Bundle ID to CPE product identifiers queried by the builder. |
| `advisories` | CVE ID, summary, CVSS when available, and metadata source. |
| `rules` | Positive applicability rules with CVE ID, bundle ID, source, and numeric bounds. |

Look up the installed bundle ID in `rules`. Compare numeric version components after stripping trailing zero components. Within a rule, apply every present condition: `exact`, `lower`, and `upper`. A bound includes its `version` and an `inclusive` flag. Any matching rule for that bundle and CVE is an advisory match. Keep the matching rule's source for display. One CVE can have multiple rules.

Use the bundle ID and the vendor's advertised product version. For example, macOS has no application bundle and is represented as `dev.irondm.inventory.macos`. A Brave version reported as `159.1.101.68` uses `1.101.68` for the upstream Brave CPE. A Zoom version like `7.1.9 (88375)` uses `7.1.9`. Other version formats need explicit handling before matching.

This first version covers exact numeric versions and numeric ranges on independent macOS-compatible CPE entries. Complex CPE conditions, OS build distinctions, and unsupported versions are outside the current matcher. A product entry with no rule is **uncovered**. A version with no matching rule has **no matches in this snapshot**. Slack and OrbStack have no verified app-to-CPE mapping in the initial dataset.

## Build locally

Requires Python 3.11 or later. Run `python3 -m unittest discover -s tests`, then `python3 build.py --out dist`. To add VulnCheck, provide `VULNCHECK_API_KEY` through the process environment. The build uses only public product identifiers in its requests.

## Reuse and attribution

The generator and original mapping contributions are MIT-licensed. Upstream data retains its source terms. This product uses data from the NIST National Vulnerability Database and is not endorsed or certified by NIST.

**Source: [VulnCheck NVD++](https://www.vulncheck.com/nvd2)** for records and rules attributed to VulnCheck. Display prominent public attribution wherever you provide data from VulnCheck. [VulnCheck attribution requirements](https://docs.vulncheck.com/community/nist-nvd/attribution)
