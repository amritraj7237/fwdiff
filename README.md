# fwdiff

Compares the CycloneDX SBOMs of two firmware releases. It lists what was added, removed, upgraded or downgraded, and flags every component that cannot be looked up in a vulnerability database.

It never guesses. A component without a PURL or CPE is reported as unknown, with the reason, and never as clean.

## Run it

Needs Go 1.26 or newer. No C compiler and no database server are needed.

```
go run . testdata/openwrt-24.10.0-ath79-generic.bom.cdx.json testdata/openwrt-24.10.4-ath79-generic.bom.cdx.json
```

| Flag | Effect |
|---|---|
| `-full` | one row per component instead of grouping equal changes |
| `-json` | JSON instead of a table |
| `-db fw.db` | also save to a SQLite file |
| `-db postgres://user@host/db` | also save to PostgreSQL |

Exit codes: 0 done, 1 a file or the database could not be used, 2 wrong arguments.

## Real output: OpenWrt 24.10.0 against 24.10.4

The two files in `testdata/` are the unmodified SBOMs from downloads.openwrt.org for the `ath79/generic` target. A test fails if this block stops matching the program's output.

```
old  openwrt-24.10.0-ath79-generic  (140 components, 12 matchable)
new  openwrt-24.10.4-ath79-generic  (140 components, 51 matchable)

added 0, removed 0, upgraded 90, downgraded 0, order unknown 0, unchanged 50

COMPONENT                                  CHANGE    OLD                   NEW                   LOOKUP
base-files                                 upgraded  1655~6df0e3d02a       1665~29397011cc       no_identifier
ca-bundle                                  upgraded  20240203              20250419              no_identifier
jshn, libblobmsg-json and 2 more           upgraded  2024.03.29~eb9bcb64   2025.07.23~49056d17   no_identifier
jsonfilter                                 upgraded  2024.01.23~594cfa86   2025.04.18~8a86fb78   no_identifier
kernel, kmod-crypto-acompress and 38 more  upgraded  6.6.73                6.6.110               matchable
kmod-ath, kmod-ath9k and 4 more            upgraded  6.6.73                6.6.110               no_identifier
libmbedtls                                 upgraded  3.6.2                 3.6.5                 matchable
libnl-tiny                                 upgraded  2023.12.05~965c4bf4   2025.03.19~c0df580a   no_identifier
libubus, ubus and 1 more                   upgraded  2025.01.02~afa57cce   2025.10.17~60e04048   no_identifier
libucode, ucode and 7 more                 upgraded  2024.07.22~b610860d   2025.07.18~3f64c808   no_identifier
libudebug                                  upgraded  2023.12.06~6d3f51f9   2025.08.24~edeb4d6d   no_identifier
luci                                       upgraded  24.297.79519~bcd13b9  25.292.66247~75e41cb  no_identifier
luci-app-firewall                          upgraded  25.014.06885~bd39c63  25.292.66247~75e41cb  no_identifier
luci-app-package-manager                   upgraded  24.341.02353~276fef8  25.292.66247~75e41cb  no_identifier
luci-base                                  upgraded  25.014.55016~7046a1c  25.292.66247~75e41cb  no_identifier
luci-light                                 upgraded  23.024.33244~34dee82  25.292.66247~75e41cb  no_identifier
luci-mod-admin-full                        upgraded  19.253.48496~3f93650  25.292.66247~75e41cb  no_identifier
luci-mod-network                           upgraded  25.021.30718~36b6107  25.292.66247~75e41cb  no_identifier
luci-mod-status                            upgraded  25.009.65022~20bf9a4  25.292.66247~75e41cb  no_identifier
luci-mod-system                            upgraded  24.336.49068~ef16778  25.292.66247~75e41cb  no_identifier
luci-proto-ipv6                            upgraded  24.350.69236~8d13ea4  25.292.66247~75e41cb  no_identifier
luci-proto-ppp                             upgraded  25.009.71487~a88d4af  25.292.66247~75e41cb  no_identifier
luci-ssl                                   upgraded  24.328.43591~9e70c9a  25.292.66247~75e41cb  no_identifier
luci-theme-bootstrap                       upgraded  24.357.59015~779ca14  25.292.66247~75e41cb  no_identifier
netifd                                     upgraded  2024.12.17~ea01ed41   2025.05.23~7901e66c   no_identifier
odhcpd-ipv6only                            upgraded  2024.05.08~a2988231   2025.10.02~b14cf98c   no_identifier
rpcd, rpcd-mod-file and 2 more             upgraded  2024.09.17~9f4b86e7   2025.09.01~bba95191   no_identifier
uhttpd, uhttpd-mod-ubus                    upgraded  2023.06.25~34a8a74d   2025.07.06~7e64e8ba   no_identifier
wireless-regdb                             upgraded  2024.10.07            2025.07.10            no_identifier

NOT MATCHABLE in openwrt-24.10.4-ath79-generic: 89 of 140
These are unknown, not clean. No vulnerability lookup is possible for them.

no PURL or CPE (87)
  base-files, ca-bundle, cgi-io, firewall4, fstools, fwtool, getrandom, iwinfo, jshn,
  jsonfilter, kmod-ath, kmod-ath9k, kmod-ath9k-common, kmod-cfg80211, kmod-gpio-button-hotplug,
  kmod-mac80211, libblobmsg-json, libc, libgcc, libiwinfo-data, libiwinfo, libjson-script,
  liblucihttp-ucode, liblucihttp, libnl-tiny, libpthread, libubox, libubus, libuci, libuclient,
  libucode, libudebug, libustream-mbedtls, logd, luci, luci-app-firewall,
  luci-app-package-manager, luci-base, luci-light, luci-mod-admin-full, luci-mod-network,
  luci-mod-status, luci-mod-system, luci-proto-ipv6, luci-proto-ppp, luci-ssl,
  luci-theme-bootstrap, mtd, netifd, nftables-json, odhcp6c, odhcpd-ipv6only, openwrt-keyring,
  opkg, procd, procd-seccomp, procd-ujail, px5g-mbedtls, rpcd, rpcd-mod-file, rpcd-mod-iwinfo,
  rpcd-mod-luci, rpcd-mod-rrdns, rpcd-mod-ucode, swconfig, uboot-envtools, ubox, ubus, ubusd,
  uci, uclient-fetch, ucode, ucode-mod-fs, ucode-mod-html, ucode-mod-math, ucode-mod-nl80211,
  ucode-mod-rtnl, ucode-mod-ubus, ucode-mod-uci, ucode-mod-uloop, uhttpd, uhttpd-mod-ubus,
  urandom-seed, urngd, usign, wifi-scripts, wireless-regdb

CPE version is a git snapshot (2024.09.15~5ace39b0) (2)
  hostapd-common, wpad-basic-mbedtls

```

What stands out:

- **Matchable components went from 12 to 51 without a component being added.** 39 kernel modules gained a CPE between the two releases. A scanner may show new findings in 24.10.4 that come from better identifiers, not from new vulnerabilities.
- **40 components share one CPE**, `cpe:/o:linux:linux_kernel:6.6.110`. One kernel CVE could be counted 40 times unless results are grouped by CPE.
- **Two components have a CPE that still can't be compared.** Their version is a git snapshot, and advisory ranges are written in release numbers.

## Rules

| Situation | Result |
|---|---|
| No PURL and no CPE | `no_identifier` |
| PURL or CPE without a version, or with a git snapshot or Go's `(devel)` as its version | `unusable_version` |
| A number decides the order (`6.6.73` to `6.6.110`) | `upgraded` or `downgraded` |
| A pre-release meets its release (`2.86test3` to `2.86`) | `upgraded`, because a test build comes before the release |
| Only the commit hash differs, other letters decide (`9.9` and `9.9p1`), or dates replaced release numbers | `changed`, counted as "order unknown" |
| Several copies of one name changed | `removed` and `added`, because pairing them would be a guess |

## Database

[`internal/store/schema.sql`](internal/store/schema.sql) is one schema that runs on both SQLite and PostgreSQL. It has three tables: `release`, `component` and `component_change`. A release is identified by the SHA-256 of its SBOM, so loading the same file twice doesn't create duplicates. Each save is one transaction.

## Tests

```
go test ./...
```

The PostgreSQL tests are skipped unless `FWDIFF_TEST_POSTGRES` holds a connection URL:

```
FWDIFF_TEST_POSTGRES=postgres://user@localhost:5432/postgres go test ./internal/store
```

## What this cannot tell you

- **Whether a release is vulnerable.** It checks whether a lookup is possible. It doesn't query OSV or NVD.
- **Whether an identifier is right.** `matchable` means there is an identifier with a version, not that the database uses the same name.
- **What the SBOM leaves out.** The SBOM gives `kmod-mac80211` version `6.6.110`, while the release manifest says `6.6.110.6.12.52-r1`. Five wireless modules have this mismatch.
- **Whether a fix was backported.** OpenWrt can patch a package and only raise its `-r` revision, which these SBOMs don't record. For this pair I could compare 40 of the 50 unchanged components with the manifests, and none had a different revision.
- **Renames.** Components are paired by name, so a rename shows up as one removed and one added.
