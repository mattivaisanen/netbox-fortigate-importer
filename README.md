# netbox-fortigate-importer

A NetBox plugin that documents your FortiGate firewalls for you. Upload a
firewall's configuration file and the plugin fills in its interfaces, IP
addresses, VLANs, VPNs and more in NetBox. You see every change first and
decide what is saved. It is for anyone who keeps FortiGate firewalls in
NetBox and does not want to type them in by hand.

![A plan waiting for review: new, changed and removed objects with their decisions](docs/images/plan.png)

## What it does

- **Upload** a configuration by drag and drop or through the REST API:
  plain text, gzip or encrypted backups.
- **Match** it to its NetBox device by serial number or hostname, or let
  you choose the device or plan a new one.
- **Review** what would be created, changed, adopted (an existing object
  the importer starts managing) or removed, field by field. New objects
  start approved; changes, removals and conflicts wait for you.
- **Dry run** to check that everything would save, then **apply** in the
  background. An apply can be **rolled back**.
- **Follow the firewall over time**: a later import only proposes what
  changed. A value someone edited in NetBox is kept unless the firewall
  changed it too; then you decide.
- **Firewall Changes**: compare a firewall's own configuration between two
  imports, whatever NetBox has.
- **History in NetBox**: a journal entry for every apply and rollback, and
  a panel on every managed object that shows its FortiGate and its fields
  edited since.
- **Works with other plugins**: firewall objects with netbox-security,
  routing with netbox-routing, approvals with netbox-change-approval.

Everything it creates is listed in [docs/imported-data.md](docs/imported-data.md).

## What it reads

- Full configurations from hardware and VM models, with one or several
  VDOMs. Tested with configurations from FortiOS 5.4, 6.2, 7.2 and 7.4;
  other versions should work but are not tested.
- Encrypted backups, including the encryption used since FortiOS 7.2.9,
  7.4.4 and 7.6. You are asked for the password.
- A backup of a single VDOM without the global part is refused: back up the
  full configuration instead.

The file is read in memory and never saved. Passwords, pre-shared keys,
private keys, certificates and SNMP communities are dropped while reading.
Only the data the importer needs is kept.

## Requirements

- NetBox 4.7 or later (tested on 4.7.0 and 4.7.7). On an older NetBox the
  plugin is skipped with a warning and NetBox starts without it.
- NetBox's background worker (`manage.py rqworker`) for dry runs, applies
  and rollbacks.
- Optional plugins:

  | Plugin | Used for | Tested version |
  | --- | --- | --- |
  | netbox-security | Firewall objects | 1.6.8 |
  | netbox-routing | Static routes, BGP, OSPF, route filters | 0.5.1 |
  | netbox-change-approval | Imports go through approval for users without bypass | 0.5.4 |

  Other versions of these may fail or miss fields. NetBox logs a warning at
  startup when the installed version differs.

## Installation

In NetBox's Python environment:

```bash
pip install git+https://github.com/mattivaisanen/netbox-fortigate-importer.git@v0.12.0
```

Add it to `configuration.py`:

```python
PLUGINS = ['netbox_fortigate_importer']
```

Then create its tables and restart NetBox and its worker:

```bash
cd /opt/netbox/netbox && python manage.py migrate
```

A large import may take longer than NetBox allows a job by default. The
`job_timeout` setting (one hour unless you change it) sets the limit.

## Upgrading

```bash
pip install --upgrade git+https://github.com/mattivaisanen/netbox-fortigate-importer.git@v0.12.0
cd /opt/netbox/netbox && python manage.py migrate
```

Then restart NetBox and its worker.

## Uninstalling

While the plugin is still installed:

```bash
cd /opt/netbox/netbox
python manage.py prepare_fortigate_uninstall
python manage.py migrate netbox_fortigate_importer zero
```

Then take `netbox_fortigate_importer` out of `PLUGINS`, restart NetBox and
run `pip uninstall netbox-fortigate-importer`. The first command removes
the change log, journal and tag rows of the plugin's own records;
`--dry-run` shows what it would remove. Everything the imports created
stays in NetBox.

## Documentation

- [Settings, permissions and REST API](docs/configuration.md)
- [What it creates in NetBox](docs/imported-data.md)
- [Developer guide](DEVELOPER.md)
- [Changelog](CHANGELOG.md)

## License

Apache License 2.0, see [LICENSE](LICENSE). Test configurations from other
projects are listed with their licenses in
`netbox_fortigate_importer/tests/fixtures/third_party/README.md`.
