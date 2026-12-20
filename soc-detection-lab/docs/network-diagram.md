# SOC Detection Lab — Network Diagram

All lab traffic is confined to **VMnet10 ("LabNet")**, a custom host-only VMware virtual network (`10.10.10.0/24`) with **DHCP off, NAT off, no gateway, and no DNS**. Every lab machine uses a static IP on `10.10.10.0/24`.

## Topology

```mermaid
flowchart TB
    subgraph Host["Host PC — Windows 11 Home (VMware Workstation 17.6.4)"]
        HostLabNIC["Host Adapter: VMnet10<br/>10.10.10.1/24 (DHCP Off)"]
        HostNatNIC["Host Adapter: VMnet8<br/>192.168.75.1/24 (Setup NAT)"]
    end

    subgraph LabNet["VMnet10 'LabNet' — Isolated Host-Only Switch (10.10.10.0/24 | No DHCP | No NAT | No Gateway | No DNS)"]
        Switch(("VMnet10 Virtual Switch"))
    end

    subgraph SetupNAT["VMnet8 — VMware NAT (192.168.75.0/24 | Setup Downloads Only)"]
        NatSwitch(("VMnet8 NAT Switch"))
    end

    subgraph VMs["Lab Virtual Machines"]
        Wazuh["Wazuh SIEM VM<br/>Ubuntu Server 24.04.5 + Wazuh 4.14.11<br/>4 vCPU | 8 GB RAM | 60 GB NVMe<br/>NIC2 LabNet: 10.10.10.10/24"]
        Win11["Victim VM<br/>Windows 11 Enterprise Eval 26H2<br/>Sysmon 15.22 + Wazuh Agent<br/>LabNet: 10.10.10.20/24"]
        Kali["Attacker VM<br/>Kali Linux 2026.4<br/>Attack Traffic Generator<br/>LabNet: 10.10.10.50/24"]
    end

    HostLabNIC <-->|"SSH (22) & Dashboard HTTPS (443)"| Switch
    Switch <-->|"Static 10.10.10.10/24"| Wazuh
    Switch <-->|"Static 10.10.10.20/24"| Win11
    Switch <-->|"Static 10.10.10.50/24"| Kali

    Win11 -->|"Sysmon + Windows Logs<br/>Wazuh Agent TCP 1514 / 1515"| Wazuh
    Win11 -.->|"Planned test (T1105): HTTP TCP 8000<br/>(victim fetches test file from Kali)"| Kali
    Kali -.->|"Planned tests (e.g. T1110.001)<br/>SMB/RDP currently disabled on victim"| Win11

    HostNatNIC -.-> NatSwitch
    NatSwitch -.->|"Temporary NIC1 (setup only)<br/>Disconnected 2026-12-15"| Wazuh
```

> **Note:** Dashed lines show either planned test flows or the temporary `VMnet8` NAT link used only during initial setup (now disconnected on Wazuh, Kali, and removed on Win11 so no lab VM is dual-homed). `VMnet0` (bridged) and `VMnet1` (`192.168.109.0/24`) are unused by the lab.

---

## IP Addressing & Expected Traffic Flows

| Source | Destination | Protocol / Port | Status & Purpose |
|---|---|---|---|
| Host PC (`10.10.10.1`) | Wazuh (`10.10.10.10`) | TCP `22` | Active — Key-only SSH administration (`socadmin`) |
| Host PC (`10.10.10.1`) | Wazuh (`10.10.10.10`) | TCP `443` | Active — Wazuh Dashboard Web UI (HTTPS) |
| Win11 Victim (`10.10.10.20`) | Wazuh (`10.10.10.10`) | TCP `1515` | Active — Wazuh Agent enrollment |
| Win11 Victim (`10.10.10.20`) | Wazuh (`10.10.10.10`) | TCP `1514` | Active — Wazuh Agent encrypted log shipping (Sysmon + Windows Event Logs) |
| Win11 Victim (`10.10.10.20`) | Kali (`10.10.10.50`) | TCP `8000` | Planned test (`T1105`) — Victim initiates HTTP fetch of benign test file from Kali lab server |
| Kali (`10.10.10.50`) | Win11 Victim (`10.10.10.20`) | TCP `445` / `3389` / `135` | Planned test (`T1110.001`) — SMB and RDP are currently **disabled** on the victim |
