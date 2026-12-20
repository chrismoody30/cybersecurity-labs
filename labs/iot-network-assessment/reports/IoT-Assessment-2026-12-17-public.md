# IoT Security Assessment: home network (2026-12-17) (public version)

## Key finding: IoT segmentation is not finished

The owner states IoT devices have a separate network, but this scan of the main LAN found **1** IoT-type device(s) on it:

- **Camera-1** (Camera), open ports: 443, 554, 2020, 8443, 8800.

**Fix:** move these devices to the IoT network, then block IoT-to-main-LAN traffic (especially to router admin ports and server file shares). Re-scan the main LAN afterwards to confirm they are gone from it.

**F-01 (camera on the main LAN): OPEN.** Remediation planned by the owner, not yet verified: move the camera to the IoT network, allow one rule from the server to the camera on TCP 554 and 2020, then run a verification scan and compare it with this one (--diff).

Not identified (check whether they belong on the IoT network): Device-1.

This is a host-level finding; it is not counted in the per-port totals below.

## Summary

Discovery-only TCP scan of the home LAN (/24), top 1000 ports, no login attempts. **4** devices up, **19** open ports: **0 High**, **13 Medium**, **6 Low** (analyst ratings, per port; 1 of the Low ratings is an owner-confirmed service).
The tool's own rules rated them 4 High / 9 Medium / 6 Low. Where the ratings differ, the report shows the analyst rating first and the tool's in brackets (inferred findings and owner-confirmed services).

## Device inventory

| Device | Type | Open ports | Worst risk |
|---|---|---|---|
| Router-1 | Router | 7 | Medium |
| Device-1 | Device | 2 | Medium |
| Server-1 | Server | 5 | Medium |
| Camera-1 | Camera (inferred) | 5 | Medium |

## Top 5 risks and fixes

| # | Device | Port / service | Risk | Evidence | Why | Fix |
|---|---|---|---|---|---|---|
| 1 | Router-1 | 80 http | Medium (tool: High) | inferred: router role | Possible admin page over plain HTTP: a password entered there could be sniffed. Analyst rating Medium: no login page was confirmed. | Use the HTTPS admin page if the device has one, change any default password, and only manage it from the main LAN or the VPN. |
| 2 | Router-1 | 3000 http | Medium (tool: High) | inferred: router role | Possible admin page over plain HTTP: a password entered there could be sniffed. Analyst rating Medium: no login page was confirmed. | Use the HTTPS admin page if the device has one, change any default password, and only manage it from the main LAN or the VPN. |
| 3 | Router-1 | 8080 http | Medium (tool: High) | inferred: banner keyword | Possible admin page over plain HTTP: a password entered there could be sniffed. Analyst rating Medium: no login page was confirmed. | Use the HTTPS admin page if the device has one, change any default password, and only manage it from the main LAN or the VPN. |
| 4 | Device-1 | 80 http | Medium (tool: High) | inferred: banner keyword | Possible admin page over plain HTTP: a password entered there could be sniffed. Analyst rating Medium: no login page was confirmed. | Use the HTTPS admin page if the device has one, change any default password, and only manage it from the main LAN or the VPN. |
| 5 | Camera-1 | 554 rtsp | Medium | probed | RTSP video stream: camera feed may be viewable on the LAN. | Turn the RTSP/camera account off if you don't use it. If you do, give it a long unique password and keep the camera on the IoT network. |

Evidence: *probed* = nmap identified the service; *inferred* = rated from the device's role, a banner keyword or the port number, not confirmed (no page was opened, no login tried).

## Owner-confirmed services

- Server-1: port(s) 5001 rated Low because the owner confirmed them as expected services.
- Each is Low only while the scan sees the same service the owner pinned; the scan did not check their TLS or login settings.
- Server-1: port 5678 is listed as owner-confirmed, but nmap did not identify the service by probing; it is rated by the normal rules (Medium).

## Already in place (stated by owner, not tested by this scan)

- A camera is blocked from the internet at the consumer router.
- IoT devices have a separate network. This scan of the home LAN (/24) found 1 IoT-type device(s) on the main LAN, so segmentation is not finished (see Key finding).
- Remote access is through a VPN overlay with no open ports to the internet.

## Limits

- TCP only: UDP services (e.g. SSDP on UDP 1900, mDNS) are not seen.
- Host discovery without root checks only TCP 80 and 443; devices that silently drop both may be missed, so the device count is a minimum.
- No root: no MAC addresses or vendors. Device types marked (inferred) are guessed from hostnames and services.
- 'Possible admin page over plain HTTP' is inferred from the device's router role or a banner keyword; no page was opened, so a login form is not confirmed.
- A High re-scan (Check 3) confirms only that the port answered again.
