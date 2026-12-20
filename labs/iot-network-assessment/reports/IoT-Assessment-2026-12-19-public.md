# IoT Security Assessment: home network (2026-12-19) (public version)

## Key finding: the camera is off the main LAN

No IoT-type devices were found on the scanned main LAN.

**F-01 (camera on the main LAN): REMEDIATED.** Scan result: Camera-1 (type inferred) was on the main LAN on 2026-12-17 and was not seen on 2026-12-19.

Owner-supplied evidence that it is alive elsewhere (not tested by this scan): on 2026-12-19, the server's connection test to the camera's IoT network address succeeded on TCP 554 and 2020, and the video recorder was recording from it.

Also stated by the owner, not tested: the camera is reachable only from the server on TCP 554 and 2020.

Not identified (check whether they belong on the IoT network): Device-1.

This is a host-level finding; it is not counted in the per-port totals below.

## Summary

Discovery-only TCP scan of the home LAN (/24), top 1000 ports, no login attempts. **4** devices up, **16** open ports: **0 High**, **8 Medium**, **8 Low** (analyst ratings, per port; 1 of the Low ratings is an owner-confirmed service).
The tool's own rules rated them 4 High / 4 Medium / 8 Low. Where the ratings differ, the report shows the analyst rating first and the tool's in brackets (inferred findings and owner-confirmed services).

## Before and after

Baseline scan 2026-12-17 compared with verification scan 2026-12-19.

| Measure | Before | After |
|---|---|---|
| Devices up | 4 | 4 |
| Open ports | 19 | 16 |
| High | 0 | 0 |
| Medium | 13 | 8 |
| Low | 6 | 8 |

| Address | Seen before | Seen after | Change |
|---|---|---|---|
| A1 | Router-1 | Router-1 | same ports |
| A2 | Device-1 | Device-1 | same ports |
| A3 | - | Phone-1 | nothing seen before |
| A4 | Server-1 | Server-1 | same ports |
| A5 | Camera-1 | - | nothing seen after |

Rows compare addresses. The same address does not prove the same device.

## Device inventory

| Device | Type | Open ports | Worst risk |
|---|---|---|---|
| Router-1 | Router | 7 | Medium |
| Device-1 | Device | 2 | Medium |
| Phone-1 | Phone | 2 | Low |
| Server-1 | Server | 5 | Medium |

## Top 5 risks and fixes

| # | Device | Port / service | Risk | Evidence | Why | Fix |
|---|---|---|---|---|---|---|
| 1 | Router-1 | 80 http | Medium (tool: High) | inferred: router role | Possible admin page over plain HTTP: a password entered there could be sniffed. Analyst rating Medium: no login page was confirmed. | Use the HTTPS admin page if the device has one, change any default password, and only manage it from the main LAN or the VPN. |
| 2 | Router-1 | 3000 http | Medium (tool: High) | inferred: router role | Possible admin page over plain HTTP: a password entered there could be sniffed. Analyst rating Medium: no login page was confirmed. | Use the HTTPS admin page if the device has one, change any default password, and only manage it from the main LAN or the VPN. |
| 3 | Router-1 | 8080 http | Medium (tool: High) | inferred: banner keyword | Possible admin page over plain HTTP: a password entered there could be sniffed. Analyst rating Medium: no login page was confirmed. | Use the HTTPS admin page if the device has one, change any default password, and only manage it from the main LAN or the VPN. |
| 4 | Device-1 | 80 http | Medium (tool: High) | inferred: banner keyword | Possible admin page over plain HTTP: a password entered there could be sniffed. Analyst rating Medium: no login page was confirmed. | Use the HTTPS admin page if the device has one, change any default password, and only manage it from the main LAN or the VPN. |
| 5 | Router-1 | 8443 https-alt | Medium | unidentified | Service could not be identified. | Find out what this service is (check the device's manual/app). Turn it off if it isn't needed. |

Evidence: *probed* = nmap identified the service; *inferred* = rated from the device's role, a banner keyword or the port number, not confirmed (no page was opened, no login tried).

## Owner-confirmed services

- Server-1: port(s) 5001 rated Low because the owner confirmed them as expected services.
- Each is Low only while the scan sees the same service the owner pinned; the scan did not check their TLS or login settings.
- Server-1: port 5678 is listed as owner-confirmed, but nmap did not identify the service by probing; it is rated by the normal rules (Medium).

## Already in place (stated by owner, not tested by this scan)

- A camera is blocked from the internet at the consumer router.
- IoT devices have a separate network. This scan covered only the home LAN (/24).
- Remote access is through a VPN overlay with no open ports to the internet.

## Limits

- TCP only: UDP services (e.g. SSDP on UDP 1900, mDNS) are not seen.
- Host discovery without root checks only TCP 80 and 443; devices that silently drop both may be missed, so the device count is a minimum.
- No root: no MAC addresses or vendors. Device types marked (inferred) are guessed from hostnames and services.
- 'Possible admin page over plain HTTP' is inferred from the device's router role or a banner keyword; no page was opened, so a login form is not confirmed.
- A High re-scan (Check 3) confirms only that the port answered again.
- 'Gone' means not seen from the main LAN. The IoT network and its firewall rules were not scanned or tested.
