# Network diagram — before / after segmentation

Host-only lab `192.168.56.0/24` (no internet route). Diagrams are Mermaid (render on GitHub)
with an ASCII fallback.

## Before — flat segment, target fully exposed

```mermaid
graph LR
    S[Scanner host<br/>192.168.56.10]
    T[Metasploitable2<br/>192.168.56.101]
    H[Ubuntu server<br/>192.168.56.102]
    S -->|"21 ftp, 22 ssh, 23 telnet,<br/>80 http, 445 smb, 3306 mysql"| T
    S --- H
```

```
 Scanner ──┬── ftp(21) ssh(22) telnet(23) http(80) smb(445) mysql(3306) ──> Metasploitable2
           └── (flat) ───────────────────────────────────────────────────> Ubuntu server
 attack surface: 6 open ports, 5 findings (1 critical, 3 high, 1 low) — score 35.0
```

## After — deny-by-default nftables, only SSH reachable

```mermaid
graph LR
    S[Scanner host<br/>192.168.56.10]
    FW{{nftables<br/>deny-by-default}}
    T[Metasploitable2<br/>192.168.56.101]
    S --> FW
    FW -->|"22 ssh only"| T
    FW -. "21,23,80,445,3306 dropped" .-> T
```

```
 Scanner ──> [ nftables: policy drop ] ──ssh(22)──> Metasploitable2
                       │ drops 21, 23, 80, 445, 3306 (logged)
 attack surface: 1 open port, 0 findings — score 1.0   (↓ 97.1%)
```

Numbers above come from the committed example run (`../examples/`).
