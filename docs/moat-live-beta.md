# Moat live beta

Proposed first release for people who administer a home or small-office network.

## Release sequence

1. **Live monitoring pilot.** Start with one network and one supported router or firewall. The owner runs Moat locally and can see when fresh traffic arrives, inspect alerts, and view their contributing records. Reuse the Next.js dashboard, FastAPI, and PostgreSQL.
2. **Approved device blocking.** After the pilot, add one firewall integration with explicit approval, a clear preview of the device and rule, an audit history, verification that the rule took effect, and a tested undo. Test on a disposable network before offering it to users.
3. **Public self-hosted beta.** Publish a versioned build, a supported-device list, and setup, upgrade, and recovery instructions. Keep each installation and its traffic on the operator’s network. A shared hosted service would need its own account isolation, data handling, and operating plan.

## First monitoring module

Start with a router that exports flow summaries. OPNsense with NetFlow v9 is the reference candidate because it has a built-in exporter. Use an established collector such as GoFlow2 to decode the exports. The collector receives summaries on the private network. Moat validates them, stores timestamps and byte and packet counts, and uses local device identifiers in the dashboard. Confirm the target device exports traffic with the internal device address visible, since a summary containing only the router’s public address cannot reliably identify that device. [OPNsense exporter](https://docs.opnsense.org/manual/netflow.html) · [GoFlow2](https://github.com/netsampler/goflow2)

The current Random Forest expects packet-size and packet-timing statistics that the standard NetFlow mapping does not supply. Missing measurements must stay missing. Start with one explainable alert, such as outbound bytes exceeding a configured threshold over a fixed window. Label it as a traffic observation and show the records that triggered it. Evaluate any live ML model separately on compatible data before publishing performance figures. [Current detector features](../pipeline/detector.py) · [GoFlow2 field mapping](https://github.com/netsampler/goflow2/blob/main/docs/protocols.md)

Show the last valid export time and report stale input so users can tell when monitoring has stopped. Keep packet contents out of scope. Keep real addresses and traffic summaries local, with external AI calls disabled for live data during the pilot. Set a bounded retention period and make clearing stored traffic possible from the operator’s installation.

## Pilot acceptance

- Onboard a supported exporter using the documented instructions. Observe a connection from an authorized test device and verify its timestamps, identity and byte counts in Moat.
- Generate ordinary test traffic above and below the configured limit. Verify that only the above-limit window alerts and that its evidence matches the stored records.
- Repeat with duplicate records, interrupted exports, and a Moat restart. Verify that counted traffic and alerts do not duplicate, the status goes stale during the interruption, and new records appear after recovery.
- Record the end-to-end alert delay and alert volume during normal pilot use. Publish these observations with the tested router and configuration.
- Verify the setup, upgrade and data removal instructions on a fresh installation before publishing the beta.

## Run the monitoring pilot

1. Use a machine on the network you administer for the collector and dashboard. Verify that the firewall’s selected export interface exposes internal source addresses for outbound traffic. Configure its NetFlow v9 exporter to send to the collector’s LAN address on UDP 2055. Restrict that port to the designated exporter at the host firewall. [Exporter setup](https://docs.opnsense.org/manual/how-tos/netflow_exporter.html)
2. Add `MOAT_LIVE_CIDR` to `.env.local-preview` with your internal IPv4 subnet, for example `192.168.10.0/24`. Optionally set `MOAT_LIVE_BYTES_PER_MINUTE` to change the default of 100,000,000 bytes. Start the stack with `python3 deployment/local_preview.py --build`.
3. Install [GoFlow2 v2.2.7](https://github.com/netsampler/goflow2/releases/tag/v2.2.7). Substitute the collector’s actual LAN address and run the following from the repository root:

   ```sh
   goflow2 -listen 'netflow://192.168.10.20:2055' -format json |
     python3 deployment/local_preview.py ingest
   ```

4. Open [localhost:3000](http://localhost:3000/) and choose **Live monitoring**. It reports when a valid outbound record last arrived. Status goes stale after three minutes without one, which can also happen on a quiet network. Alerts total bytes for records ending within the same completed minute, so export delay affects when alerts appear. The dashboard shows at most 20 alerts from the last hour and up to ten contributing records per alert.

The pilot counts unsampled IPv4 outbound summaries with a source in the chosen subnet and a destination outside it. It stores the internal source address, flow end and receive times, byte and packet counts, and a deduplication ID. Records expire after 24 hours while the enabled backend runs. To clear the stored live data, stop the collector pipeline and run `python3 deployment/local_preview.py clear-live` while the database and backend are running. This command deletes the live monitoring records.

Moat skips records with unknown sampling by default. Set `MOAT_LIVE_TRUST_UNSAMPLED_EXPORTER=1` only after verifying the designated firewall sends unsampled traffic and the listener accepts that firewall alone. The ingestion pipe runs in a separate temporary container and retries across PostgreSQL outages. Restart it after changing collector settings or rebuilding its image. A subnet change shows only data collected under the new subnet. Older preview rows without subnet provenance expire on the same retention schedule.

## OPNsense device blocking pilot

Use an isolated test network with an independent firewall console and one disposable IPv4 test device. In OPNsense, create an empty **External** alias named `MoatPilotBlock` and a rule that blocks traffic from that alias on the test interface before its matching allow rule. Use one operator account and one Moat audit database as the sole writer to the alias during normal testing. Reserve manual edits for recovery. Use the narrowest firewall privileges that allow listing and changing the alias and verify the role on the lab firewall. The command uses a private HTTPS origin and a trusted CA file. The firewall’s TLS certificate must list the management IP as an IP subject alternative name. Its API credentials are entered at an interactive terminal. [Firewall rules](https://docs.opnsense.org/manual/firewall.html) · [External aliases](https://docs.opnsense.org/manual/aliases.html) · [Firewall API](https://docs.opnsense.org/development/api/core/firewall.html)

Run the following with your lab firewall address, device address and CA file. Start with `inspect` and confirm the address is absent. Run `block` and verify a **new** routed connection from that device fails while a second device can still connect. Run `undo` and verify a new connection succeeds. Each write requires typing its action and exact address. Check the audit receipts in `~/.moat-firewall-pilot/audit.sqlite3`. The default HTTPS timeout is five seconds. Use `--timeout 55` for a slow emulated lab.

```sh
uv run --all-groups --locked python -m deployment.firewall_pilot block \
  --origin https://192.168.80.1 --ca /path/to/lab-ca.pem \
  --target 192.168.80.40 --test-target 192.168.80.40
```

The command verifies address membership in the active firewall table. Actual traffic filtering depends on rule placement, routing and existing connection state. External alias contents can disappear after a firewall reboot. Inspect the current table after restart. [OPNsense alias behavior](https://docs.opnsense.org/manual/aliases.html#external)

If the response is lost or verification fails, the command leaves a pending receipt and stops repeat writes for that address. In the independent OPNsense console, verify the earlier request has finished and remove the exact test address if it is still present. Use the same command with `reconcile` in place of `block` and add `--receipt <id>`. Reconciliation reads the firewall to confirm the address is absent and records a new audit entry. Use the same process if a verified block was removed outside Moat.

### Restricted operator role

Install the [Moat ACL template](../deployment/opnsense/ACL.xml) on the appliance at `/usr/local/opnsense/mvc/app/models/Moat/Pilot/ACL/ACL.xml`, with mode `0644` for the XML and `0755` for the new directories. On OPNsense 26.7 with the default PHP temporary directory, remove the generated `/var/lib/php/tmp/opnsense_acl_cache.json` from the firewall console if it exists. OPNsense rebuilds the cache on the next request. Assign **Moat: Pilot Block Alias** to a dedicated local user. Check that group membership grants no broader firewall or administrative access, then generate an API key for that user. Check the effective role after firmware upgrades. [Custom privileges](https://docs.opnsense.org/development/components/acl.html) · [Generate an API key](https://docs.opnsense.org/development/how-tos/api.html)

The privilege permits listing active table names and reading, adding, or deleting entries in `MoatPilotBlock`. OPNsense matches the request path, so the API key can change any address in that one table. The operator command separately checks the test-device address and waits for explicit confirmation before changing it. [OPNsense authorization matching](https://github.com/opnsense/core/blob/26.7/src/opnsense/mvc/app/models/OPNsense/Core/ACL.php#L197-L215)

### Oracle lab result, 7 December 2026

Verified the block and undo implementation against OPNsense Community Edition 26.7 (amd64), booted under QEMU on `oracle-vm` in a container with Docker networking disabled. The installer image matched the checksum in the official release notes. The guest had a private LAN and a local HTTP test endpoint on its WAN side. OPNsense’s active packet filter showed a quick block rule on the LAN interface from `MoatPilotBlock` to that endpoint. Moat verified the lab certificate and management IP. [OPNsense 26.7 release and checksums](https://docs.opnsense.org/releases/CE_26.7.html)

| Step | Selected test client | Control client | Moat audit |
| --- | --- | --- | --- |
| Before block | HTTP 200 | HTTP 200 | Alias empty |
| After block | New TCP connection failed | HTTP 200 | Receipt 1 verified |
| After undo | HTTP 200 | HTTP 200 | Receipt 2 verified |

The first run exercised the API client and SQLite audit with a temporary lab administrator key and a 55-second HTTPS timeout under emulation. A second run used the full interactive operator command with a dedicated local user granted only **Moat: Pilot Block Alias**. It reproduced all three traffic results and recorded two verified receipts. OPNsense returned HTTP 403 for reading or adding an address to a separate alias, flushing the Moat alias, and reading user administration. The first request returned 403 on an allowed path while the previous ACL cache was still active. The restricted run passed after refreshing the cache at the path above.

### Fresh-install check

A fresh project checkout built the Docker images, generated local credentials, and started PostgreSQL, FastAPI, and the dashboard with the local preview command. Starting a replay from Orca completed all 171 fixture flows. Stopping and starting the services preserved the completed replay record.
