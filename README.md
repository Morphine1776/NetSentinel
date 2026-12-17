# NetSentinel

NetSentinel is an SNMP network monitor. A single process polls devices, listens for traps, evaluates alerts, and serves the dashboard.

It runs as a console app on Linux and Windows for development, and installs as a Windows Service for production.

## Architecture

```mermaid
flowchart LR
  devices[Network devices]
  sim[Loopback simulator]
  poll[Poll worker]
  traps[Trap listener]
  alerts[Alert evaluator]
  db[(SQLite)]
  web[Dashboard and REST API]
  mail[SMTP]

  devices -->|UDP 161| poll
  sim -->|UDP 1161| poll
  devices -->|traps| traps
  sim -->|traps| traps
  poll --> alerts
  poll --> db
  traps --> db
  alerts --> db
  alerts -.-> mail
  web --> db
```

| Piece | Role |
| --- | --- |
| `src/NetSentinel.Core` | Counter-delta and bandwidth math, alert evaluation. No I/O. |
| `src/NetSentinel.App` | Worker, SQLite, SNMP polling, trap receiver, Razor dashboard, REST API. |
| `src/NetSentinel.SimAgent` | SNMP v2c agent with moving interface counters, for dev and tests. |
| `tests/NetSentinel.Tests` | Unit tests plus an integration test against the simulator. |

Polling reads `sysDescr`, `sysUpTime`, and `sysName`, then walks the interface columns it uses (`ifDescr`, status, speed, and octet counters, plus `ifName`, `ifAlias`, and the 64-bit counters on v2c/v3). Each column is a GETBULK with 25 repetitions, the device timeout, and one retry. 64-bit `ifHCInOctets` / `ifHCOutOctets` are preferred. Bandwidth is `(delta octets × 8) / seconds`. A 32-bit or 64-bit wrap uses modulo arithmetic. If `sysUpTime` goes backwards and the counter decreases, the counter is treated as having restarted. A failed, timed-out, empty, or suspiciously short interface walk keeps the last table, including monitor flags, and does not change counter timestamps, so the next good poll does not turn the gap into a rate spike. That poll still reads `ifAdminStatus` and `ifOperStatus` for the known monitored ports, so a link going down is alerted without a full table. A port is hidden only after it is missing from three complete walks. Three failed interface walks in a row open a warning that interface data is unavailable. linkDown and linkUp traps still alert when the interface row is missing, using the name in the trap when it has one. Each device can also carry custom OIDs. Counter-typed custom OIDs get a per-second rate.

Reachability is two signals. SNMP success means the device is up. Ping is reported beside it and, on Linux without permission to open ICMP, shows as `n/a` instead of a false down.

Built-in alerts:

- Device down after N consecutive SNMP failures (default 2), and device up when it recovers.
- Interface down when `ifOperStatus` is down or lower-layer-down and the interface is not administratively down. Unmonitored interfaces are skipped, and an open interface alert closes when the port is unmonitored.
- Reboot when uptime decreases and most of the interfaces that were passing traffic also reset their inbound counters. Only the poller opens this alert, and only when reboot alerts are on for that device. An SNMP agent or management-plane restart, or a switch from one uptime clock to another, does not alert. The check prefers `hrSystemUptime`, then `snmpEngineTime` on v3, then `sysUpTime`. A failed or zero read is ignored, and a counter wrap is not a reset. The lower uptime has to be seen again on the next poll. Reboot alerts follow the same inheritable policy as the other settings and are on by default. Turn them off for one device with the Reboot alerts override. Turning them off also clears an open reboot alert on the next poll.
- HA state change (info) when a device's high-availability role changes, for example active to passive. The alert follows an inheritable policy and is on by default, and it can be turned off for one device: in that device's Policy section, check Override beside HA change alert and clear the box, or set the CSV `alert_on_ha` column to `no`. The first reading is stored and does not alert. A change between two known roles (active, passive, suspended, non-functional, and the rest) alerts on that poll. A change where either side is N/A waits until the same new value comes back on two consecutive successful HA reads, so one missed reply does not flap the role or send mail. A timed-out, unanswered, or failed HA read keeps the last role, peer, and vendor, raises no alert, and does not invent N/A. An answered `disabled` is a real N/A and uses that two-read wait.
- linkDown and linkUp traps open or clear the same interface-down alert when the port is monitored. The trap is still stored either way. An unmonitored port does not raise an alert.

Threshold rules cover response time, interface bitrates, utilization, and custom OID values or rates. A custom OID rule is named for the OID (`Inlet_A value`), not for one device, and it is checked on every device that has a custom OID with that name. The alert itself stays on the device that crossed the threshold. A rule can be limited to one location or one device; the default is every device. Optional SMTP mail fires when an alert opens or clears.

SQLite stores devices, current interface state, time series, traps, alerts, rules, and settings. Each interface has a `Monitored` flag (default on) and an optional manual override. Existing databases gain those columns, plus the per-device filter columns, the first time the app starts. A retention job deletes samples, traps, and resolved alerts older than the configured number of days. Open alerts are kept.

The dashboard is cookie-authenticated. Credentials live in `appsettings.json`, not in the database. Mutating API calls also require the `X-NetSentinel: 1` header.

## Requirements

- .NET 8 SDK to build. The console app and the Windows Service need the .NET 8 runtime unless you publish self-contained.
- Windows, for the service scripts. The app itself also runs on Linux.
- UDP access to device port 161. Trap port 162 needs an elevated process; development defaults to 1162.

## Configuration

`src/NetSentinel.App/appsettings.json`:

| Key | Default | Meaning |
| --- | --- | --- |
| `Urls` | `http://0.0.0.0:8741` | Dashboard bind address. |
| `Database:Path` | `data/netsentinel.db` | SQLite file, relative to the executable directory. |
| `Dashboard:Username` / `Password` | `admin` / `changeme` | Dashboard login. Change these before exposing the port. |
| `Snmp:TrapPort` | `1162` | Initial trap port. The settings page can change it later; the value is stored in SQLite and applied on startup and on save. |
| `Snmp:TimeoutMs` | `2000` | Per-request SNMP timeout. |
| `Snmp:Retries` | `1` | Extra attempts after a timeout. |
| `Snmp:MaxConcurrentPolls` | `8` | How many polls run at once. A slow device occupies one slot; the rest keep starting. |
| `Snmp:FailureThreshold` | `2` | Seed value for how many failed polls open a device-down alert. |
| `Retention:Days` | `30` | Seed value for how long samples are kept. |
| `Retention:CleanupIntervalMinutes` | `60` | How often the cleanup job runs. |
| `Backup:Enabled` | `true` | Nightly `VACUUM INTO` copy under `data/backups`. Missing keys keep these defaults. |
| `Backup:LocalTime` | `02:00` | Local time of the nightly backup. |
| `Backup:Keep` | `7` | How many nightly copies to keep. |

The settings page is the place to change retention, the failure threshold, the trap port, and SMTP after the first run. It also shows the last database backup and can write one immediately. On startup the service runs `PRAGMA quick_check`. A corrupt or read-only database is written to the Windows Application event log as source `NetSentinel` and the process stops. Restore by stopping the service, copying the newest file from `data/backups` over `netsentinel.db`, deleting the `-wal` and `-shm` files, and starting the service. Only monitor trunks and port-channels is an inheritable interface rule. It skips access ports when the device has Cisco trunk data, and leaves firewalls that report none on the other rules. A manual port checkbox still wins. SNMP communities and v3 passwords are stored in the SQLite file. Protect that file.

HA poll lines are written at Debug. To see them, set `"NetSentinel.Snmp.DevicePoller": "Debug"` under `Logging:LogLevel` in `appsettings.json`.

SNMP and interface-monitoring settings are a policy with three layers: Global, then Location, then Device. Each layer stores only the fields it overrides. A null field inherits. The most specific explicit value wins. A manual per-interface checkbox still wins over every layer. The poller reads the resolved values on each cycle, so a saved policy applies on the next poll without a service restart. On startup, and when a device is added or its interval changes, the first poll is placed at a random offset inside that interval. Later polls keep that offset, skipping any slots missed while a poll was running, with up to about 5 percent of jitter. Devices do not line up and poll together.

Global is seeded from the built-in defaults (v2c, community `public`, port 161, 60 second poll) and from `Snmp:TimeoutMs` and `Snmp:Retries` in `appsettings.json`. A location row is created the first time a device uses that location. The key is the location text trimmed and compared without case, the same key the device page groups on. Existing device rows are kept as device overrides, so an upgrade does not change how those devices are polled.

## Build and test

```bash
dotnet test NetSentinel.sln
```

Unit tests cover 32-bit and 64-bit counter deltas, wraps, reboot resets, utilization, alert rules, interface filter evaluation (including manual override precedence), policy resolution (global, location, device, and secrets), HA value parsing and HA-change alerts, the SQLite column upgrade, and how the device list groups locations and colors them. The integration test starts the simulator on an ephemeral port, polls it twice, and checks that `Gi0/0` reports about 100 Mbps inbound. A second test sends a trap and parses it.

## Run in the console

From the repository root:

```bash
dotnet run --project src/NetSentinel.App
```

Dashboard: <http://localhost:8741>

In Development the login page shows the default `admin` / `changeme` hint. `dotnet run` uses the Development environment. A Windows Service runs as Production and does not show that hint.

The database is created beside the built executable, typically `src/NetSentinel.App/bin/Debug/net8.0/data/netsentinel.db`.

You can also run the published executable directly. `UseWindowsService()` only hooks the service control manager when the process is actually started as a service, so double-clicking `NetSentinel.exe` is console mode.

### Loopback simulator

In another terminal:

```bash
dotnet run --project src/NetSentinel.SimAgent
```

| | |
| --- | --- |
| Agent | `udp://127.0.0.1:1161` community `public` |
| sysName | `sim-core-01` |
| Gi0/0 | about 100 Mbps in, 24 Mbps out, 1 Gbps link |
| Gi0/1 | lighter traffic |
| Gi0/2 | admin up, oper down |
| Custom OID | `1.3.6.1.4.1.99999.1.0` gauge, a temperature around 42 |
| Trap | one coldStart to `127.0.0.1:1162` shortly after start |

`sim-access-01` is the collapsed-edge example: Gi0/1 (`uplink`), Gi0/2 (`printer`, oper down), and Gi1/0/1 through Gi1/0/24. Most access ports have no ifAlias. Gi1/0/5 is `camera-lobby`, Gi1/0/10–12 have desk aliases, Gi1/0/21–22 are oper down, and Gi1/0/23–24 are administratively down. A filter of exclude `Gi1/0/*`, include `*uplink*`, or "only ports with an ifAlias" shows the difference on the device page.

Flags: `--port`, `--trap`, `--community`, `--no-trap`.

Add a device for `127.0.0.1`, port `1161`, v2c, community `public`. A 5 second poll interval is enough to see the charts move. Bandwidth needs two successful polls because it is a delta.

By default the simulator starts seven devices in five locations so the device page and the map have something to show. `sim-dist-02` and `sim-closet-01` bind a UDP port and do not answer SNMP, so the first poll marks them down. IDF-1 then has one device up and one down. Closet is entirely down. `sim-fw-01` and `sim-fw-02` are a Palo Alto HA pair in FMC: one answers `panSysHAState` with `active`, the other with `passive`. The other devices do not implement that OID, so their HA column stays N/A.

| sysName | UDP port | Location | SNMP |
| --- | --- | --- | --- |
| sim-core-01 | 1161 | MDF | answers |
| sim-dist-01 | 1163 | IDF-1 | answers |
| sim-dist-02 | 1165 | IDF-1 | silent |
| sim-access-01 | 1164 | IDF-2 | answers |
| sim-closet-01 | 1166 | Closet | silent |
| sim-fw-01 | 1167 | FMC | answers, HA active |
| sim-fw-02 | 1168 | FMC | answers, HA passive |

Core's Gi0/0 advertises dist, and Gi0/1 advertises access. Both sides advertise the link back. Pass `--single` (or `--port`) to run only the core device. Put the same location on the device form (or in the CSV `location` column) as the table above. The device page groups on that field, not on the SNMP `sysLocation` string by itself. A CSV with those names, hosts `127.0.0.1`, the ports above, locations, and parent `sim-core-01` on the switches is enough to load the lab. The running core device is matched by sysName after its first poll even if its display name is different.

## Using the dashboard

- **Devices.** Grouped by the location field into collapsible cards. Blank locations sit in Unassigned. Matching ignores case and surrounding spaces, so `MDF` and `mdf` are one group. Each card shows the location, the device count, and how many are up (for example `2/3 up`), plus a down count when something is down. The border is green when every device is reporting, amber when some are down, and red when every device is down or any device there has an open or acknowledged critical alert. A label and an icon repeat that state: All reporting, Some down, All down, Critical alert, or Waiting when nothing is down but not every device has reported (or one is paused). Critical and partial groups come first, then locations that are still waiting, then healthy ones, A–Z inside each band. Each card has a Policy link for that location. Expand all, collapse all, and which cards are open are remembered in this browser. Search matches name, IP, and location and opens the groups that hit. Down only hides devices that are up. Bubbles and a grouped list are both available, and the choice is remembered. Inside an expanded group, in both the bubble and list layouts, a narrow HA column sits immediately after Status. The pill is Active (green), Passive (blue), another state in amber with its text, or N/A in muted grey. A peer state, when the device reports one, is the tooltip. The device rows stay one compact line. On a wide screen the table uses the width of the page. On a narrow screen it scrolls sideways, and Status and HA stay pinned at the left. The list reloads from `GET /api/devices/board` about every 45 seconds without reloading the page. Add, edit, delete, import, and export are the same actions as before. Open a device for the interface table, the resolved policy, and charts. Ranges are 1 hour, 6 hours, 24 hours, and 7 days. Each interface row has a monitored checkbox. Select rows for "Monitor only selected", or unmonitor every down and admin-down port. "Clear manual overrides" lets the filters decide again. Unmonitored ports stay in the table only while "Show unmonitored" is on. They are still discovered, but polls do not keep bandwidth history for them and they do not raise interface or threshold alerts.
- **Policies.** Global defaults, then one editor per location. Uncheck Override to inherit. Secrets show as set or inherited and are never sent back to the browser.
- **Edit.** Name, host, location, and the policy fields. A new device inherits every policy field. The inherited value and its source (`from FMC`, `from Global`) are shown with Override off, and saving without checking Override stores inherit rather than a copy of that value. Check Override only for a value that should stay on this device. Each field has Reset, and Reset all to inherited clears every saved override. v3 secrets are write-only: leave the box blank to keep the stored secret. Adding a device whose IP and port are already used shows a warning and still saves. Custom OIDs are edited on the same form. Walk, on that form, discovers OIDs on the host and can fill a custom OID row.
- **Alerts.** Open and acknowledged items, plus history. Ack and resolve are manual, including Acknowledge selected, Resolve selected, Acknowledge all, and Resolve all for the current Open or All filter. Those bulk actions run in one database transaction and do not send email. A cleared condition still resolves the matching alert on the next poll. Resolving by hand while the condition is still true opens that same alert again on the next poll, using its existing dedup key rather than a second row.
- **Traps.** Newest first, with varbinds. v1 and v2c are stored as they arrive. v3 traps are decrypted when the username matches a configured device. Informs get a response so the sender does not retry.
- **Settings.** Retention, failure threshold, trap listener, SMTP, and threshold rules. Policy lives on its own page.
- **Interface filters.** On the device page, include and exclude patterns match ifName, ifDescr, and ifAlias (you can turn fields off). Syntax is a whole-string glob (`Gi1/0/*`, `*uplink*`, `?` for one character) or a regular expression. Separate alternatives with `;`. When a port matches both, exclude wins. Optional switches skip administratively down ports and ports with an empty ifAlias. A manual checkbox overrides the rules for that port. Filters are reapplied on each poll and when you save them, so newly discovered ports follow the policy.
- **Import.** Upload a CSV (template and export use the same columns). The preview lists ready rows, duplicates of devices you already have, and per-row errors. Choose skip or update for duplicates, then commit. Headers are case-insensitive and can appear in any order. Quoted commas are supported. The limit is 1,000 devices. A blank SNMP or filter cell means inherit. A missing optional column leaves that stored override alone on update. Optional columns: `if_include`, `if_exclude`, `if_pattern` (`glob` or `regex`), `if_match` (`name`, `descr`, `alias`), `if_exclude_admin_down`, `if_require_alias`, `timeout_ms`, `retries`, `unmonitor_down`, and `alert_on_ha`. Secret columns are write-only: a blank cell inherits, the word `set` keeps the stored secret on update, and any other value replaces it. The export writes `set` instead of the password.
- **Map.** Devices are nodes colored by live status. Edges come from LLDP (`lldpRemTable`) and CDP (`cdpCacheTable`) when the neighbor's sysName, chassis id, or management address matches one known device, plus the parent/uplink field and any manual link you add. A matched local interface shows link utilization when that port is monitored. "Show unmonitored" puts the percentage back. Drag a node to save its position. Group by the CSV group or location fields. Click a node to open the device. The map refreshes every 15 seconds.

REST endpoints under `/api` accept the same cookie and, for POST, PUT, and DELETE, the header `X-NetSentinel: 1`. `GET /health` is anonymous. `GET /api/devices/board` returns the location groups, health, and the same device rows the Devices page draws.

Interface monitoring:

| Method | Path | Body |
| --- | --- | --- |
| GET, PUT | `/api/devices/{id}/interface-policy` | include/exclude patterns, `syntax` (`glob` or `regex`), `matchName`, `matchDescr`, `matchAlias`, `excludeAdminDown`, `requireAlias` |
| PUT | `/api/devices/{id}/interfaces/{ifIndex}/monitored` | `{ "monitored": false }` sets a manual override. `{ "clearOverride": true }` follows the rules again. |
| POST | `/api/devices/{id}/interfaces/monitoring` | `{ "action": "only-selected" \| "unmonitor-down" \| "clear-overrides", "ifIndexes": [1, 2] }` |
| GET | `/api/devices/{id}/effective-settings` | Resolved SNMP, interface, and HA-alert values with the layer each one came from. Secrets are `set` or `inherited`. |
| GET, PUT | `/api/policies/global` | Global policy. PUT sends the same fields as the form. A blank secret keeps the stored one. |
| GET | `/api/policies/locations` | Every location policy. |
| GET, PUT | `/api/policies/locations/{key}` | One location. `unassigned` is the empty location. Null or an unchecked override inherits from Global. |
| POST | `/api/devices/{id}/walk` | `{ "baseOid": "1.3.6.1.2.1.99.1.1.1.4", "maxRows": 500 }` walks that device with its resolved SNMP settings. |
| POST | `/api/devices/walk` | Walk a host that is not saved yet. Send `host`, `location`, optional `deviceId`, `baseOid`, `maxRows`, and the policy override flags from the form. |

HA polling runs just after the system and sysObjectID reads, before the interface and neighbor walks. The HA GET is tried once more when it throws or times out. Palo Alto uses `panSysHAState` (`1.3.6.1.4.1.25461.2.1.2.1.11.0`, then the same OID without `.0`) and may also read `panSysHAPeerState` (`.12.0`) for the tooltip. Cisco redundancy framework uses `cRFStatusUnitState` (`1.3.6.1.4.1.9.9.176.1.1.2.0`). A device identified as Palo Alto is not also probed for the Cisco OIDs, and a Cisco device is not probed for the Palo Alto OIDs. Unknown devices try both. An answered `disabled` is N/A. A timeout, exception, `noSuchObject`, `noSuchInstance`, or `endOfMibView` keeps the last known role instead of inventing N/A, and it does not fail the rest of the poll. `Unmonitor all down / admin-down` is also a standing policy: ports that are oper-down or admin-down stay unmonitored until a manual checkbox says otherwise.

`GET /api/devices/{id}` includes every discovered interface, the policy, and `monitored` / `monitorOverride` on each row. `?monitoredOnly=true` drops the unmonitored rows. `GET /api/map?showUnmonitored=true` includes utilization for links whose local port is not monitored.

## Walk

On the device form, Custom OIDs has Walk. Pick a preset or type any numeric OID, then Walk. The request uses the host on the form and the resolved SNMP settings: a checked override, otherwise the location policy, otherwise global. v1 uses GETNEXT. v2c and v3 use GETBULK. The walk stops at the end of that subtree. It also stops at 500 rows (raise it up to 5000) or after 20 seconds, and the panel says when the result was cut short. Nothing in the response is a community or a v3 password.

Each row shows the OID, a label when one can be resolved, the SNMP type, the value, and whether the value is numeric. Add copies that OID into a custom OID row with a suggested name and a type guess: gauge for Integer32, Gauge32, and numeric strings, counter for Counter32 and Counter64. Edit the row if you want, then save the device as usual. An OID that is already on the form is marked Added. Filter the table to find one sensor in a long walk.

For sensor trees the label is the entity name (`entPhysicalName`) or, for Cisco ENVMON, the description column. The sensor type and scale are shown when the device has them (ENTITY-SENSOR-MIB columns `.1` and `.2`, and the Cisco entSensor equivalents). A missing name is skipped.

Presets:

| Preset | OID | What it is |
| --- | --- | --- |
| Palo Alto CPU (hrProcessorLoad) | `1.3.6.1.2.1.25.3.3.1.2` | `.1` management plane, `.2` data plane |
| Palo Alto session utilization | `1.3.6.1.4.1.25461.2.1.2.3.1` | Session table utilization |
| ENTITY-SENSOR-MIB values | `1.3.6.1.2.1.99.1.1.1.4` | Temperatures and other entity sensors |
| Cisco CPU (cpmCPUTotal) | `1.3.6.1.4.1.9.9.109.1.1.1.1` | `.7` is 1-minute, `.8` is 5-minute |
| Cisco ENVMON temperature | `1.3.6.1.4.1.9.9.13.1.3.1` | `.2` description, `.3` value |
| Cisco entSensorValue | `1.3.6.1.4.1.9.9.91.1.1.1.1.4` | Type `.1` (8 is celsius), scale `.2` |
| Cisco memory pool | `1.3.6.1.4.1.9.9.48.1.1.1` | Processor and I/O pool |
| system | `1.3.6.1.2.1.1` | sysDescr, sysName, and the rest of system |
| Full MIB-2 | `1.3.6.1.2.1` | Large. It will hit the row cap or the time limit |

A custom OID you add this way is polled with the device. Under Settings, a threshold rule lists each custom OID name once, as `name value` or `name rate`, without the device. The same rule applies to every device that has an OID with that name. A counter OID also gets a per-second rate. Scope defaults to all devices, or you can limit the rule to one location or one device. Edit loads that rule into the same form and saves over the same row. Changing the metric, operator, threshold, or interface filter closes its open alerts so the next poll can open a fresh one. A custom metric that no longer matches an OID name is marked metric not found.

`sim-core-01` and `sim-fw-01` answer a small ENTITY-SENSOR subtree (Inlet Temp and Exhaust Temp, with `entPhysicalName`) and two `hrProcessorLoad` rows, so Walk can be tried against the simulator.

## Windows Service

On the Windows machine that will run the service, in an elevated PowerShell:

```powershell
.\scripts\Install-Service.ps1
.\scripts\Install-Service.ps1 -DashboardPort 8741 -TrapPort 162 -SelfContained
.\scripts\Uninstall-Service.ps1
.\scripts\Uninstall-Service.ps1 -RemoveFiles
```

The install script:

1. Publishes `src/NetSentinel.App` in Release with `dotnet publish`.
2. Writes the dashboard URL and trap port into the published `appsettings.json`.
3. Copies the publish output to `C:\Program Files\NetSentinel`.
4. Registers a service named `NetSentinel` (`New-Service`) that restarts on failure, then starts it.
5. Opens the dashboard TCP port and the trap UDP port in Windows Firewall.

The machine that runs the script needs the .NET 8 SDK. The service host needs the .NET 8 runtime unless you pass `-SelfContained`.

After installation the dashboard is at `http://localhost:<DashboardPort>`. Sign in with the credentials in the published `appsettings.json`. The script leaves the shipped default (`admin` / `changeme`) in place; change it in that file and restart the service before other people can reach the port.

`TrapPort 162` is the usual production choice. The service runs as LocalSystem, which can bind that port. Development builds stay on 1162 so they do not need extra privileges.

Uninstall stops and deletes the service and the two firewall rules. Files stay unless you pass `-RemoveFiles`.

## Linux notes

The Windows Service package is a no-op outside Windows, so `dotnet run` is the development path. Binding UDP 162 requires root; use 1162 or another unprivileged port. ICMP ping may be unavailable without `CAP_NET_RAW`. SNMP polling does not need it.

## Security

This is an operations tool for a trusted network. The dashboard password is compared in constant time but is stored in config, and SNMP secrets are stored in SQLite. Do not publish port 8741 to the internet. Use a firewall, change the default password, and keep the database file readable only by the service account.
