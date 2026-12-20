#!/usr/bin/env python3
"""
ip-geolocation-osint — public IP geolocation and network report.

Looks up a public IP address (or a hostname, which is resolved first) in a
free public geolocation API and prints a tidy report: country, region, city,
coordinates, timezone, ISP, organisation, ASN, and reverse DNS. It also
flags signals worth a second look, such as proxy/VPN, hosting/datacenter,
and mobile-network addresses.

Data source: ip-api.com's free JSON endpoint (no API key). Only the IP
address you ask about is sent to that service. Private, loopback, and other
non-routable addresses are classified locally and never sent anywhere.

Educational / defensive OSINT only. IP geolocation is approximate: it
usually identifies the network's registered location, not a person or a
street address. See the "Authorised use only" section in README.md.

Python 3, standard library only.
"""

import argparse
import ipaddress
import json
import socket
import sys
import urllib.error
import urllib.parse
import urllib.request

API_URL = "http://ip-api.com/json/{ip}"
API_FIELDS = (
    "status,message,query,country,countryCode,regionName,city,zip,"
    "lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting"
)
USER_AGENT = "ip-geolocation-osint/1.0 (+https://github.com/dewaariwijaya/ip-geolocation-osint)"

# Synthetic, clearly-labelled offline samples. The addresses are from the
# TEST-NET-3 documentation range (203.0.113.0/24, RFC 5737) and the details
# are invented, so --sample never describes a real host.
SAMPLE_FLAGGED = {
    "query": "203.0.113.10",
    "status": "success",
    "country": "Exampleland",
    "countryCode": "EX",
    "regionName": "Sample Region",
    "city": "Sample City",
    "zip": "00000",
    "lat": 35.0,
    "lon": 139.0,
    "timezone": "Asia/Tokyo",
    "isp": "Example Cloud Hosting",
    "org": "Example Cloud Hosting",
    "as": "AS64500 Example Cloud",
    "asname": "EXAMPLE-CLOUD",
    "reverse": "host-203-0-113-10.example.net",
    "mobile": False,
    "proxy": True,
    "hosting": True,
    "_sample": True,
}

SAMPLE_CLEAN = {
    "query": "203.0.113.20",
    "status": "success",
    "country": "Exampleland",
    "countryCode": "EX",
    "regionName": "Sample Region",
    "city": "Sample Town",
    "zip": "00000",
    "lat": 34.7,
    "lon": 135.5,
    "timezone": "Asia/Tokyo",
    "isp": "Example Residential Broadband",
    "org": "Example Residential Broadband",
    "as": "AS64501 Example Broadband",
    "asname": "EXAMPLE-BROADBAND",
    "reverse": "bb203-0-113-20.example.net",
    "mobile": False,
    "proxy": False,
    "hosting": False,
    "_sample": True,
}


def classify(ip):
    """Return a short local classification of an ipaddress object."""
    if ip.is_loopback:
        return "loopback"
    if ip.is_private:
        return "private"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_reserved:
        return "reserved"
    if ip.is_unspecified:
        return "unspecified"
    return "public"


def resolve_target(target):
    """Return (ip_string, hostname_or_None). Raises ValueError on failure."""
    try:
        return str(ipaddress.ip_address(target)), None
    except ValueError:
        pass
    if all(char.isdigit() or char == "." for char in target):
        # Looks like an IPv4 address but is not a valid one (e.g. 999.1.1.1);
        # do not let a resolver reinterpret it as a hostname.
        raise ValueError(f"{target!r} is not a valid IP address")
    # Not an IP literal: treat it as a hostname and resolve it.
    try:
        infos = socket.getaddrinfo(target, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError) as exc:
        raise ValueError(f"could not resolve {target!r}: {exc}") from exc
    if not infos:
        raise ValueError(f"could not resolve {target!r}: no addresses returned")
    return infos[0][4][0], target


def reverse_dns(ip):
    """Best-effort PTR lookup; returns None when there is no name."""
    try:
        name, _aliases, _addrs = socket.gethostbyaddr(ip)
        return name
    except (socket.herror, socket.gaierror, OSError):
        return None


def fetch_report(ip, timeout=10):
    """Fetch the ip-api.com JSON report for a public IP. Raises RuntimeError."""
    query = urllib.parse.urlencode({"fields": API_FIELDS})
    url = API_URL.format(ip=urllib.parse.quote(ip)) + "?" + query
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"geolocation API returned HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"could not reach the geolocation API: {exc}") from exc
    try:
        data = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise RuntimeError("geolocation API returned invalid JSON") from exc
    if data.get("status") != "success":
        message = data.get("message") or "unknown error"
        raise RuntimeError(f"geolocation API could not report on {ip}: {message}")
    return data


def build_findings(data, rdns):
    """Turn raw report fields into plain-English findings."""
    findings = []
    if data.get("proxy"):
        findings.append(
            "Proxy/VPN signal: the API flags this address as a proxy, "
            "VPN, or Tor exit, so its location may not reflect the user."
        )
    if data.get("hosting"):
        findings.append(
            "Hosting/datacenter address: this IP belongs to a hosting or "
            "cloud network, not a residential connection."
        )
    if data.get("mobile"):
        findings.append(
            "Mobile network address: geolocation for mobile IPs is often "
            "only accurate to the carrier's regional gateway."
        )
    api_reverse = (data.get("reverse") or "").rstrip(".")
    if rdns and api_reverse and rdns.rstrip(".").lower() != api_reverse.lower():
        findings.append(
            f"Reverse DNS differs between sources: local lookup says "
            f"{rdns}, the API says {api_reverse}."
        )
    if not rdns and not api_reverse:
        findings.append("No reverse DNS (PTR) name is published for this address.")
    return findings


def report_dict(target, hostname, ip, kind, data, rdns, findings):
    return {
        "target": target,
        "hostname": hostname,
        "ip": ip,
        "ip_version": ipaddress.ip_address(ip).version,
        "classification": kind,
        "sample": bool(data and data.get("_sample")),
        "country": data.get("country") if data else None,
        "country_code": data.get("countryCode") if data else None,
        "region": data.get("regionName") if data else None,
        "city": data.get("city") if data else None,
        "zip": data.get("zip") if data else None,
        "latitude": data.get("lat") if data else None,
        "longitude": data.get("lon") if data else None,
        "timezone": data.get("timezone") if data else None,
        "isp": data.get("isp") if data else None,
        "organisation": data.get("org") if data else None,
        "asn": data.get("as") if data else None,
        "asn_name": data.get("asname") if data else None,
        "reverse_dns": rdns,
        "api_reverse_dns": (data.get("reverse") or None) if data else None,
        "mobile": data.get("mobile") if data else None,
        "proxy": data.get("proxy") if data else None,
        "hosting": data.get("hosting") if data else None,
        "findings": findings,
    }


def print_report(report):
    label = " (synthetic sample data)" if report["sample"] else ""
    print(f"IP geolocation report for {report['ip']}{label}")
    if report["hostname"]:
        print(f"  Hostname:      {report['hostname']}")
    print(f"  IP version:    IPv{report['ip_version']}")
    print(f"  Classification: {report['classification']}")
    if report["classification"] != "public" and not report["sample"]:
        print("  This address is not a public, routable IP, so it has no")
        print("  meaningful geolocation and was not sent to any API.")
        return
    location = ", ".join(
        part for part in (report["city"], report["region"], report["country"]) if part
    )
    if location:
        code = f" ({report['country_code']})" if report["country_code"] else ""
        print(f"  Location:      {location}{code}")
    if report["latitude"] is not None and report["longitude"] is not None:
        print(f"  Coordinates:   {report['latitude']}, {report['longitude']} (approximate)")
    if report["timezone"]:
        print(f"  Timezone:      {report['timezone']}")
    if report["isp"]:
        print(f"  ISP:           {report['isp']}")
    if report["organisation"] and report["organisation"] != report["isp"]:
        print(f"  Organisation:  {report['organisation']}")
    if report["asn"]:
        print(f"  ASN:           {report['asn']}")
    reverse = report["reverse_dns"] or report["api_reverse_dns"]
    print(f"  Reverse DNS:   {reverse or '(none)'}")
    flags = [
        name
        for name, value in (
            ("proxy/VPN", report["proxy"]),
            ("hosting", report["hosting"]),
            ("mobile", report["mobile"]),
        )
        if value
    ]
    print(f"  Flags:         {', '.join(flags) if flags else '(none)'}")
    if report["findings"]:
        print("  Findings:")
        for finding in report["findings"]:
            print(f"    - {finding}")
    else:
        print("  Findings:      none")


def lookup(target, timeout=10, sample_data=None):
    """Build one report dict for a target (or for offline sample data)."""
    if sample_data is not None:
        ip = sample_data["query"]
        rdns = sample_data.get("reverse")
        findings = build_findings(sample_data, rdns)
        return report_dict(target, None, ip, "public (sample)", sample_data, rdns, findings)
    ip, hostname = resolve_target(target)
    kind = classify(ipaddress.ip_address(ip))
    if kind != "public":
        return report_dict(target, hostname, ip, kind, None, None, [])
    data = fetch_report(ip, timeout=timeout)
    rdns = reverse_dns(ip)
    findings = build_findings(data, rdns)
    return report_dict(target, hostname, ip, kind, data, rdns, findings)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Public IP geolocation report (country, ASN, ISP, reverse DNS) "
            "from a free public API, with offline sample modes."
        )
    )
    parser.add_argument(
        "targets",
        nargs="*",
        help="public IP address(es) or hostname(s) to look up",
    )
    parser.add_argument(
        "--sample",
        action="store_true",
        help="offline synthetic sample: a flagged hosting/proxy address",
    )
    parser.add_argument(
        "--sample-clean",
        action="store_true",
        help="offline synthetic sample: an unflagged residential address",
    )
    parser.add_argument(
        "--file",
        metavar="PATH",
        help="read targets from a text file, one per line (# comments allowed)",
    )
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    parser.add_argument(
        "--timeout", type=float, default=10, help="API timeout in seconds (default 10)"
    )
    args = parser.parse_args(argv)

    modes = sum(bool(mode) for mode in (args.sample, args.sample_clean, args.file))
    if modes > 1 or (modes and args.targets):
        parser.error("use only one of: targets, --sample, --sample-clean, --file")

    if args.sample or args.sample_clean:
        data = SAMPLE_FLAGGED if args.sample else SAMPLE_CLEAN
        reports = [lookup(data["query"], sample_data=data)]
    else:
        targets = list(args.targets)
        if args.file:
            try:
                with open(args.file, encoding="utf-8") as handle:
                    targets = [
                        line.split("#", 1)[0].strip()
                        for line in handle
                        if line.split("#", 1)[0].strip()
                    ]
            except OSError as exc:
                print(f"error: cannot read {args.file}: {exc}", file=sys.stderr)
                return 2
            if not targets:
                print(f"error: no targets found in {args.file}", file=sys.stderr)
                return 2
        if not targets:
            parser.error("give at least one IP/hostname, or use --sample / --file")

        reports = []
        errors = 0
        for target in targets:
            try:
                reports.append(lookup(target, timeout=args.timeout))
            except ValueError as exc:
                print(f"error: {exc}", file=sys.stderr)
                errors += 1
            except RuntimeError as exc:
                print(f"error: {target}: {exc}", file=sys.stderr)
                errors += 1
        if not reports:
            return 2
        # Show what succeeded even if some targets failed; the exit code
        # below still reports the failure.
        lookup_errors = errors
        if args.json:
            print(json.dumps(reports, indent=2))
        else:
            for index, report in enumerate(reports):
                if index:
                    print()
                print_report(report)
        if lookup_errors:
            return 2
        return 1 if any(report["findings"] for report in reports) else 0

    if args.json:
        print(json.dumps(reports, indent=2))
    else:
        print_report(reports[0])
    return 1 if reports[0]["findings"] else 0


if __name__ == "__main__":
    sys.exit(main())
