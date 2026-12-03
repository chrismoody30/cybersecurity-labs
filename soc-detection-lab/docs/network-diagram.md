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
    Kali -->|"Simulated Attacks<br/>(HTTP 8000, SMB 445, RDP 3389)"| Win11

    HostNatNIC -.-> NatSwitch
    NatSwitch -.->|"Temporary NIC1 (DHCP 192.168.75.x)<br/>Disconnect after Wazuh setup"| Wazuh
```

> **Note:** Dashed lines represent the temporary `VMnet8` NAT connection used strictly for initial OS/Wazuh package downloads. Disconnect Wazuh NIC1 after installation so no lab VM is dual-homed during attack simulations. `VMnet0` (bridged) and `VMnet1` (`192.168.109.0/24`) are unused by the lab.

---

## IP Addressing & Expected Traffic Flows

| Source | Destination | Protocol / Port | Purpose |
|---|---|---|---|
| Host PC (`10.10.10.1`) | Wazuh (`10.10.10.10`) | TCP `22` | Key-only SSH administration (`socadmin`) |
| Host PC (`10.10.10.1`) | Wazuh (`10.10.10.10`) | TCP `443` | Wazuh Dashboard Web UI (HTTPS) |
| Win11 Victim (`10.10.10.20`) | Wazuh (`10.10.10.10`) | TCP `1515` | Wazuh Agent initial enrollment |
| Win11 Victim (`10.10.10.20`) | Wazuh (`10.10.10.10`) | TCP `1514` | Wazuh Agent encrypted log shipping (Sysmon + Windows Event Logs) |
| Kali (`10.10.10.50`) | Win11 Victim (`10.10.10.20`) | TCP `445` / `3389` / `135` | Simulated reconnaissance & brute-force tests |
| Win11 Victim (`10.10.10.20`) | Kali (`10.10.10.50`) | TCP `8000` | Simulated LOLBin download (`certutil.exe`) from Kali lab HTTP server |
