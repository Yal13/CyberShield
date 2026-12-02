
import ipaddress
import json
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError


def lookup_ip(ip_input):
    # Validate the IP address first
    try:
        ip = ipaddress.ip_address(ip_input.strip())
    except ValueError:
        return {
            "success": False,
            "error": "Invalid IP address"
        }

    # External intelligence lookup is only for public IPs
    if not ip.is_global:
        return {
            "success": False,
            "error": "External intelligence lookup is available only for public IP addresses."
        }

    try:
        url = f"https://ipwho.is/{ip}"

        request = Request(
            url,
            headers={"User-Agent": "CyberShield-IP-Analyzer/1.0"}
        )

        with urlopen(request, timeout=10) as response:
            data = json.loads(response.read().decode("utf-8"))

        if not data.get("success"):
            return {
                "success": False,
                "error": data.get("message", "IP intelligence lookup failed")
            }

        connection = data.get("connection") or {}

        return {
            "success": True,
            "ip_address": str(ip),
            "ip_version": data.get("type"),
            "continent": data.get("continent"),
            "country": data.get("country"),
            "region": data.get("region"),
            "city": data.get("city"),
            "latitude": data.get("latitude"),
            "longitude": data.get("longitude"),
            "isp": connection.get("isp"),
            "organization": connection.get("org"),
            "asn": connection.get("asn"),
            "data_source": "ipwho.is"
        }

    except (HTTPError, URLError, TimeoutError, OSError, ValueError) as error:
        return {
            "success": False,
            "error": f"Intelligence service unavailable: {error}"
        }
