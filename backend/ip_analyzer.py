
import ipaddress


def analyze_ip(ip_input):
    """
    Validate and classify an IPv4 or IPv6 address.
    """

    try:
        ip = ipaddress.ip_address(ip_input.strip())

    except ValueError:
        return {
            "valid": False,
            "ip_address": ip_input,
            "error": "Invalid IP address format"
        }

    if ip.is_loopback:
        address_type = "Loopback"
    elif ip.is_private:
        address_type = "Private"
    elif ip.is_multicast:
        address_type = "Multicast"
    elif ip.is_link_local:
        address_type = "Link-local"
    elif ip.is_reserved:
        address_type = "Reserved"
    elif ip.is_unspecified:
        address_type = "Unspecified"
    elif ip.is_global:
        address_type = "Public"
    else:
        address_type = "Special-use or non-global"

    return {
        "valid": True,
        "ip_address": str(ip),
        "version": f"IPv{ip.version}",
        "address_type": address_type,
        "is_global": ip.is_global,
        "is_private": ip.is_private,
        "is_loopback": ip.is_loopback,
        "is_reserved": ip.is_reserved,
        "message": "IP address successfully validated"
    }
