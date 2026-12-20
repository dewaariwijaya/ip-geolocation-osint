# ip-geolocation-osint

A small, dependency-free Python tool that prints a public IP address report:
country, region, city, approximate coordinates, timezone, ISP, organisation,
ASN, and reverse DNS — plus plain-English findings for proxy/VPN, hosting,
and mobile-network addresses.

It uses the free [ip-api.com](https://ip-api.com) JSON endpoint (no API key
needed). Only the IP address you ask about is sent to that service. Private,
loopback, and other non-routable addresses are classified locally and are
never sent anywhere.

## Usage

No installation needed — Python 3 standard library only.

```bash
# Look up one or more public IPs (or hostnames, resolved first)
python3 ip_geolocation_osint.py 8.8.8.8
python3 ip_geolocation_osint.py 8.8.8.8 1.1.1.1
python3 ip_geolocation_osint.py example.com

# Look up a list from a file (one target per line, # comments allowed)
python3 ip_geolocation_osint.py --file samples/sample_ips.txt

# Machine-readable output
python3 ip_geolocation_osint.py 8.8.8.8 --json

# Offline synthetic samples (no network, invented data)
python3 ip_geolocation_osint.py --sample        # flagged hosting/proxy address
python3 ip_geolocation_osint.py --sample-clean  # unflagged residential address
```

Exit codes: `0` = no findings, `1` = at least one finding,
`2` = usage or lookup error.

## Example run

Live lookup of Google Public DNS (output captured 2026-12-21; values can
change as the API's database is updated):

```text
$ python3 ip_geolocation_osint.py 8.8.8.8
IP geolocation report for 8.8.8.8
  IP version:    IPv4
  Classification: public
  Location:      Ashburn, Virginia, United States (US)
  Coordinates:   39.03, -77.5 (approximate)
  Timezone:      America/New_York
  ISP:           Google LLC
  Organisation:  Google Public DNS
  ASN:           AS15169 Google LLC
  Reverse DNS:   dns.google
  Flags:         proxy/VPN, hosting
  Findings:
    - Proxy/VPN signal: the API flags this address as a proxy, VPN, or Tor exit, so its location may not reflect the user.
    - Hosting/datacenter address: this IP belongs to a hosting or cloud network, not a residential connection.
```

Offline sample (synthetic data, documentation-range address):

```text
$ python3 ip_geolocation_osint.py --sample-clean
IP geolocation report for 203.0.113.20 (synthetic sample data)
  IP version:    IPv4
  Classification: public (sample)
  Location:      Sample Town, Sample Region, Exampleland (EX)
  Coordinates:   34.7, 135.5 (approximate)
  Timezone:      Asia/Tokyo
  ISP:           Example Residential Broadband
  ASN:           AS64501 Example Broadband
  Reverse DNS:   bb203-0-113-20.example.net
  Flags:         (none)
  Findings:      none
```

## How to read the results

- **Geolocation is approximate.** It usually reflects where the network
  operator registered the address block, not a person or a street address.
  City-level results are often wrong, especially for mobile and VPN traffic.
- **ASN / ISP** tells you which network owns the address — often the most
  useful field when triaging a log line.
- **Proxy/hosting flags** are the API's best guess. A hosting flag on a
  supposed home user, or a proxy flag in an access log, is a reason to look
  closer, not proof of anything by itself.
- **Reverse DNS** is compared between your local resolver and the API; a
  mismatch is reported as a finding.

## Authorised use only

This tool is for education, defensive security, and public-data OSINT on
systems and data you own or are authorised to investigate — for example,
triaging addresses in your own server logs or checking your own public IP.
Do not use it to track, locate, or collect personal data about private
individuals. IP geolocation cannot identify a person, and this tool must not
be presented as if it can.

## Licence

MIT — see [LICENSE](LICENSE).
