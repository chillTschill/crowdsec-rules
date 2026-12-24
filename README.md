# crowdsec-rules

Helm chart [`kubewaf-crowdsec`](charts/kubewaf-crowdsec) packages [CrowdSec hub](https://github.com/crowdsecurity/hub) AppSec rules as kubeWAF `CrowdSecCollection` resources. `crowdsecurity/crs` and `crowdsecurity/crs-4.31` are left out. kubeWAF already ships that baseline as `CRS`.

Chart releases are independent of kubeWAF. The OCI chart is `oci://ghcr.io/kubewaf-io/charts/kubewaf-crowdsec`. Git tags are `kubewaf-crowdsec-<version>`.

## Install

kubeWAF must already be installed. This chart does not install the operator or the CRDs.

```bash
helm install kubewaf-crowdsec oci://ghcr.io/kubewaf-io/charts/kubewaf-crowdsec --version 0.2.0
```

The chart installs curated `RuleSet` objects. Point a `WAFPolicy` at one of them.
A policy expands at most 128 objects. Virtual patching is larger than that, so it is split into `crowdsec-vpatch-1` and `crowdsec-vpatch-2`, and one `WAFPolicy` cannot enforce both. Name one curated `RuleSet` per policy: the other sets overlap, and a collection included twice fails to resolve.

Not every hub rule is packaged. [`skip.txt`](charts/kubewaf-crowdsec/skip.txt) lists the ones left out, including some virtual patches for well-known CVEs, with the reason for each. Check it before you rely on the chart for a specific CVE.

`make crowdsec-chart` regenerates `charts/kubewaf-crowdsec/files`, `groups.yaml`, `skip.txt`, and the e2e probes from the hub commit in `versions.env`.

## Compatibility

kubeWAF is a dependency, not a Helm subchart. The chart needs the `CrowdSecCollection` CRD `crowdseccollections.waf.kubewaf.io` and the `RuleSet` CRD `rulesets.waf.kubewaf.io`.

| Annotation | Value |
| --- | --- |
| `kubewaf.io/min-version` | `0.3.0-beta.3` |
| `kubewaf.io/requires-crd` | `crowdseccollections.waf.kubewaf.io` |

Install kubeWAF `0.3.0-beta.3` or newer (`oci://ghcr.io/kubewaf-io/charts/kubewaf`). `csc-convert` in that release copies appsec-rule labels onto collection metadata.

The hub commit is `kubewaf.io/hub-commit`.

## Updates

`.github/workflows/hub-update.yml` runs every four hours (`cron: 0 */4 * * *`) and on `workflow_dispatch`. It resolves `crowdsecurity/hub` `main` and regenerates the chart. No generated change, no pull request. A change updates `versions.env`, bumps the chart patch version, and opens or updates one pull request on `auto/hub-update`. The body has the hub SHA and the added, removed, and changed rule files. Auto-merge is squash and waits on the `e2e` check. The updater force-with-lease pushes that branch so the open PR stays a single commit.

Push to `main` runs `.github/workflows/release.yml`. It pushes the OCI chart only when that version is not already in GHCR, at the tag `helm push` writes (`ghcr.io/kubewaf-io/charts/kubewaf-crowdsec:<version>`). An existing version is left as it is. A missing GitHub release is created. Merging a chart version bump publishes that version.

`cmd/csc-convert` stays in kubeWAF. `CSC_CONVERT_VERSION` in `versions.env` pins the release it runs from.

## E2E

`test/e2e/run.sh` is the Kind test CI runs. It installs Envoy Gateway, kubeWAF, and this chart, then probes `test/e2e/probes.tsv` (195 requests at the current hub pin) in batches of 60. Each probe expects 403. `GET /` expects 200 while that batch is attached.

`KUBEWAF_SOURCE` in `versions.env`:

- `release` (current): `helm install` `oci://ghcr.io/kubewaf-io/charts/kubewaf` at `KUBEWAF_CHART_VERSION` (`0.3.0-beta.3`). An empty version selects the latest kubeWAF GitHub release.
- `ref`: build `CSC_CONVERT_VERSION` and install `charts/kubewaf` from that tree. Set `KUBEWAF_REF` to a 40-character commit to build a different one.

CI `workflow_dispatch` accepts `kubewaf_source`, `kubewaf_ref`, and `kubewaf_chart_version`. `test/e2e/platform-envoyproxy.yaml` is the Envoy config the test applies. It has to match the kubeWAF build under test.

