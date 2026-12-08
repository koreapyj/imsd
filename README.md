# imsd

Single-process AP-side IMS user agent for Linux and OpenWrt devices with Qualcomm QMI modems.

`imsd` handles ISIM/USIM identity, IMS and on-demand MMS PDN bearers over `libqmi` (`qmi-proxy`), 3GPP Gm registration with IPsec sec-agree (TS 33.203), VoLTE calls with AMR-NB/WB ↔ Opus/G.722/G.711 transcoding, SMS, and MMS for LAN SIP clients (softphones and ATAs).

## Requirements

- Qualcomm QMI modem (`/dev/cdc-wdm*` with `qmi_wwan` or QRTR)
- Kernel XFRM / IPsec (`esp4`, `esp6`, `hmac(md5)`, `hmac(sha1)`, `ecb(cipher_null)`) and `nftables` (`meta ipsec`)
- QMAP multiplexing (`rmnet` or `qmi_wwan` `qmimux`) when sharing a single USB modem with a WAN data bearer

## Debian / Ubuntu

Build or install the `.deb` package (tested on Debian `trixie` and Ubuntu `resolute`):

```sh
dpkg-buildpackage -us -uc -b
sudo apt install ../imsd_*.deb
```

Configure `/etc/imsd/default.conf` (add LAN `listen` addresses under `[sip]` if clients are not on loopback) and start the service:

```sh
sudo systemctl enable --now imsd@default
```

Reload configuration after edits without dropping the process:

```sh
sudo systemctl reload imsd@default
```

## OpenWrt (25.12+)

### Install

Install the built `.apk` (all runtime dependencies — `libqmi`, `libqrtr-glib`, `glib2`, `libmnl0`, `kmod-rmnet`, `kmod-ipsec*`, `kmod-nft-xfrm`, `kmod-crypto-*`, `libopus`, `nftables-json` — come from official OpenWrt 25.12 feeds):

```sh
apk add --allow-untrusted /tmp/imsd-*.apk
fw4 reload
```

> When building `imsd` yourself in the OpenWrt SDK or buildroot, enable `CONFIG_LIBQMI_COLLECTION_FULL=y` (official OpenWrt 25.12 `libqmi` binary packages are already built with the full collection).

### Configure with UCI

`/etc/config/imsd` mirrors the INI sections and option names (`general`, `modem`, `sip`, `media`, `call`, `sms`, `mms`, `store`). `/etc/init.d/imsd` renders `/var/etc/imsd/default.conf` from UCI on `start` and `reload`.

`imsd` is disabled by default (`imsd.general.enabled='0'`). Minimal enablement:

```sh
uci set imsd.general.enabled='1'
# Optional: expose LAN SIP registrar / MMS proxy beyond loopback
# uci add_list imsd.sip.listen='192.168.1.1'
uci commit imsd
/etc/init.d/imsd enable
/etc/init.d/imsd start
```

Reload after UCI changes (sends `SIGHUP` after re-rendering `/var/etc/imsd/default.conf`):

```sh
/etc/init.d/imsd reload
```

### Coexisting with a WAN data bearer on the same QMI USB modem

A single `qmi_wwan` USB data endpoint cannot carry a non-QMAP `raw-ip` WAN bearer and a QMAP IMS bearer at the same time:

- **IMS-only modem (or WAN interface is down):** No WAN changes are needed. `imsd` automatically enables QMAPv1 (`qmimux`) on the idle `wwan*` device and connects the `ims` PDN.
- **Sharing one modem with OpenWrt `modemmanager` (25.12):** Stock OpenWrt `modemmanager` brings up `wwan0` in non-QMAP `raw-ip` mode by default, which causes `imsd` to refuse overwriting the active link (`QMAP not active on wwan0; enable multiplex=requested on WAN`). To run both on the same modem on OpenWrt 25.12:
  1. Enable QMAP multiplexing in `/etc/init.d/modemmanager` by adding `--test-multiplex-requested` to the `ModemManager-wrapper` command line.
  2. Work around OpenWrt `netifd` treating dots in `qmapmux0.0` as an 802.1Q VLAN by renaming `qmapmux*.*` to `qmapmux*_*` in `/lib/netifd/proto/modemmanager.sh` before `proto_init_update` (and restoring the original name before `mmcli --simple-disconnect` on teardown).
  3. Restart `modemmanager` and bring `wwan0` up before starting `imsd`. `imsd` will detect the sibling `rmnet` flags and attach `ims250` on the same `wwan0` parent without disturbing WAN routing.

## Building & Testing Locally

```sh
make test STRICT_TESTS=1
make test-asan STRICT_TESTS=1
make test-tsan STRICT_TESTS=1
```
