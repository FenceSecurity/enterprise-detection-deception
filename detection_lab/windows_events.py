"""Normalize a single Windows Event XML record without querying a host."""

from __future__ import annotations

import xml.etree.ElementTree as ET


def normalize_xml(text: str) -> dict:
    """Preserve raw named fields and derive only source context and EventID type.

    4663 AccessList is retained as %% resource identifiers. AccessMask is not
    compared for equality: combined read+attribute masks are commonplace.
    """
    if len(text.encode("utf-8")) > 1024 * 1024:
        raise ValueError("Single event exceeds 1 MiB limit")
    if "<!DOCTYPE" in text.upper() or "<!ENTITY" in text.upper():
        raise ValueError("DTDs and XML entities are not accepted")
    root = ET.fromstring(text)
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    if root.tag != "{" + ns["e"] + "}Event":
        raise ValueError("Expected a single Windows Event XML document")
    channel = root.findtext("e:System/e:Channel", namespaces=ns)
    provider = root.find("e:System/e:Provider", ns)
    provider_name = provider.get("Name", "") if provider is not None else ""
    channel_services = {
        "Security": "security",
        "Microsoft-Windows-PowerShell/Operational": "powershell",
        "PowerShellCore/Operational": "powershell",
    }
    if channel not in channel_services:
        raise ValueError(f"Unsupported event channel: {channel}")
    event_id = root.findtext("e:System/e:EventID", namespaces=ns)
    if not event_id or not event_id.isdecimal():
        raise ValueError("EventID must be a positive decimal integer")
    event: dict = {
        "_source": {"product": "windows", "service": channel_services[channel]},
        "EventID": int(event_id),
        "Channel": channel,
        "Provider_Name": provider_name,
        "Computer": root.findtext("e:System/e:Computer", default="", namespaces=ns),
    }
    nodes = root.findall("e:EventData/e:Data", ns)
    for node in nodes:
        name = node.get("Name")
        if not name or name in event:
            raise ValueError("Missing, duplicate or reserved event field name")
        event[name] = node.text or ""
    # 1102 uses a namespaced UserData/LogFileCleared payload, not EventData.
    for node in root.findall("e:UserData/*/*", ns):
        name = node.tag.rsplit("}", 1)[-1]
        if name in event:
            raise ValueError("Duplicate or reserved UserData field name")
        event[name] = node.text or ""
    return event
