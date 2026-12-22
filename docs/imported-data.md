# What the importer creates in NetBox

Every object it creates gets the tag set in `import_tag`
(`fortigate-import` by default).

## With NetBox alone

- The device's platform (FortiOS), serial number, primary IP and a
  `fortigate` key in its config context (firmware, HA, DNS, NTP, SNMP,
  syslog, FortiAnalyzer/FortiManager).
- HA clusters as virtual chassis (import both units; the first one becomes
  the master), VDOMs as virtual device contexts, and a
  VRF per VDOM.
- Interfaces (physical, aggregate, hard/soft switch, VLAN, tunnel,
  loopback, VDOM link) with their VLANs, IP addresses and connected
  prefixes.
- VRRP groups, DHCP ranges and reservations, BGP AS numbers.
- IPsec VPNs: IKE and IPsec proposals and policies, profiles, tunnels and
  terminations. A tunnel between two imported FortiGates is one tunnel
  with both ends.

## With netbox-security

With [netbox-security](https://github.com/andy-shady-org/netbox-security)
installed, also the firewall's rules:

- Addresses (subnets, ranges, FQDNs), address groups, VIPs and VIP groups
  as addresses and address sets, scoped to the firewall (and VDOM) with
  netbox-security's identifier, so two FortiGates can both have "all".
- Custom services and service groups as applications and application sets.
- Zones, and interfaces that policies name directly, as security zones on
  their interfaces.
- Policies as security zone policies, in the firewall's order: one per
  source and destination interface pair.
- IP pools as NAT pools, VIPs as destination NAT rules, central SNAT or
  policy NAT as source NAT rules, on the device (or its VDOM).

## With netbox-routing

With [netbox-routing](https://github.com/DanSheps/netbox-routing)
installed, also its routing:

- Static routes on the device, in the VDOM's VRF (blackhole and SD-WAN
  routes too).
- Prefix lists and access lists (as prefix lists), AS path lists,
  community lists and route maps, linked to each other as on the firewall.
  Their names start with the firewall (and VDOM), since netbox-routing
  names are unique across NetBox.
- BGP: a router per AS on the device, a scope per VDOM, the neighbors with
  their route maps and prefix lists, and neighbor groups as peer templates.
  Neighbor addresses are found in IPAM or created there.
- OSPF: an instance per VDOM, its areas and the interfaces its networks
  cover.

BGP network statements, BGP BFD and OSPF costs have no netbox-routing
field and are listed in the plan's notes. Passwords and keys are never
imported.

## What is left out

Country, MAC and dynamic addresses, excluded group members, negated
fields, users and schedules have no netbox-security form: they are left
out or written into the description, and the plan's notes list them.
