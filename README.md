# crowdsec-rules

Helm chart [`kubewaf-crowdsec`](charts/kubewaf-crowdsec) packages [CrowdSec hub](https://github.com/crowdsecurity/hub) AppSec rules as kubeWAF `CrowdSecCollection` resources. `crowdsecurity/crs` and `crowdsecurity/crs-4.31` are left out. kubeWAF already ships that baseline as `CRS`.

Chart releases are independent of kubeWAF. The OCI chart is `oci://ghcr.io/kubewaf-io/charts/kubewaf-crowdsec`. Git tags are `kubewaf-crowdsec-<version>`.

## Install

kubeWAF must already be installed. This chart does not install the operator or the CRDs.

```bash
helm install kubewaf-crowdsec oci://ghcr.io/kubewaf-io/charts/kubewaf-crowdsec --version 0.1.0
```

The chart installs curated `RuleSet` objects. Point a `WAFPolicy` at one of them. A policy expands at most 128 objects, so virtual patching is more than one `RuleSet`. `skip.txt` leaves out rules that do not admit.

`make crowdsec-chart` regenerates `charts/kubewaf-crowdsec/files`, `groups.yaml`, `skip.txt`, and the e2e probes from the hub commit in `versions.env`.

## Compatibility

kubeWAF is a dependency, not a Helm subchart. The chart needs the `CrowdSecCollection` CRD `crowdseccollections.waf.kubewaf.io` and the `RuleSet` CRD `rulesets.waf.kubewaf.io`.

| Annotation | Value |
| --- | --- |
| `kubewaf.io/min-version` | `0.2.0-beta.2` |
| `kubewaf.io/min-commit` | `eac6b67a32927f9abfb248d3b57398054242c329` |
| `kubewaf.io/requires-crd` | `crowdseccollections.waf.kubewaf.io` |

`0.2.0-beta.2` is the kubeWAF chart version on the branch that adds the CRD ([kubeWAF #210](https://github.com/kubewaf-io/kubewaf/pull/210)). The released `0.2.0-beta.2` tag does not include it. Until that PR is released, install kubeWAF from commit `eac6b67`. After the release, set `kubewaf.io/min-version` to that version.

The hub commit is `kubewaf.io/hub-commit`.

## Updates

`.github/workflows/hub-update.yml` runs every four hours (`cron: 0 */4 * * *`) and on `workflow_dispatch`. It resolves `crowdsecurity/hub` `main` and regenerates the chart. No generated change, no pull request. A change updates `versions.env`, bumps the chart patch version, and opens or updates one pull request on `auto/hub-update`. The body has the hub SHA and the added, removed, and changed rule files. Auto-merge is squash and waits on the `e2e` check. The updater force-with-lease pushes that branch so the open PR stays a single commit.

Push to `main` runs `.github/workflows/release.yml` when `charts/kubewaf-crowdsec` `version` has no `kubewaf-crowdsec-<version>` tag yet. It pushes the OCI chart, creates that tag, and opens a GitHub release whose notes are the hub SHA and the rule diff. An existing tag is skipped.

`cmd/csc-convert` stays in kubeWAF. `versions.env` pins `go run github.com/kubewaf-io/kubewaf/cmd/csc-convert@<version>`. Until #210 is released that pin is the pseudo-version of `eac6b67`. The public module proxy rejects the zip because kubeWAF testdata has case-colliding filenames (`strEq.seclang` and `streq.seclang`). `hack/generate.sh` builds a file proxy from that commit and drops those unused testdata names so the same `go run` command can load it.

## E2E

`test/e2e/run.sh` is the Kind test CI runs. It installs Envoy Gateway, kubeWAF, and this chart, then probes `test/e2e/probes.tsv` (195 requests at the current hub pin) in batches of 60. Each probe expects 403. `GET /` expects 200 while that batch is attached.

`KUBEWAF_SOURCE` in `versions.env`:

- `ref` (current): build the commit behind `CSC_CONVERT_VERSION` and install `charts/kubewaf` from that tree. Set `KUBEWAF_REF` to a 40-character commit to build a different one.
- `release`: `helm install` `KUBEWAF_CHART_OCI`. Empty `KUBEWAF_CHART_VERSION` selects the latest kubeWAF GitHub release.

CI `workflow_dispatch` accepts `kubewaf_source`, `kubewaf_ref`, and `kubewaf_chart_version`. `test/e2e/platform-envoyproxy.yaml` is the Envoy config the test applies. It has to match the kubeWAF build under test.

