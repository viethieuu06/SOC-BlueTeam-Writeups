# PsExec Hunt — CyberDefenders Writeup

- **Platform:** CyberDefenders
- **Category:** Network Forensics
- **Difficulty:** Easy
- **Artifact:** PCAP provided with the lab
- **Tool:** Wireshark
- **Status:** In progress
- **Time zone:** UTC unless otherwise stated
- **Lab:** https://cyberdefenders.org/blueteam-ctf-challenges/psexec-hunt/

## Scenario and scope

An IDS alert flagged suspicious lateral movement involving PsExec. The task is to use the packet capture to work out where the attacker started, which hosts they moved to, which account they used, and how PsExec used SMB shares to deploy and control its service on the target.

The seven sections below follow the lab questions. **Evidence note:** the PCAP and my own screenshots are not included yet. The concrete values below were cross-checked against the public references at the end. Packet numbers should be checked against the local PCAP before adding screenshots.

## Background: how PsExec moves over SMB

Knowing how PsExec normally behaves makes the capture easier to read:

1. The client authenticates to the target over SMB (TCP 445), usually with NTLM or Kerberos.
2. It connects to the `ADMIN$` share (which maps to `C:\Windows`) and writes the service binary `PSEXESVC.exe`.
3. It connects to `IPC$` and uses named pipes to talk to the Service Control Manager (`svcctl`), which creates and starts the service.
4. Input and output for the remote command then pass through more named pipes over `IPC$`.

So in the PCAP we expect: an SMB session setup, a Tree Connect to `ADMIN$`, a Create/Write for `PSEXESVC.exe`, and Tree Connect plus named-pipe traffic over `IPC$`.

## Q1. What is the IP address of the machine where the attacker gained initial access?

### Analysis

Start with **Statistics → Protocol Hierarchy** to confirm that SMB2 makes up a large share of the traffic. Then open **Statistics → Conversations → IPv4** (or **Endpoints**) to find the most active hosts.

Next, find out which host starts the SMB sessions. The SMB2 Negotiate and Session Setup requests show who is acting as the client:

```wireshark
smb2.cmd == 0 || smb2.cmd == 1
```

`10.0.0.130` sends the Negotiate Protocol Request and Session Setup Request to `10.0.0.133` on TCP 445. Later in the capture, the same host also starts the PsExec activity against other machines. Both facts point to `10.0.0.130` as the host the attacker is working from.

Traffic volume alone does not prove which host is malicious. Here the evidence is that the SMB sessions, the file write and the share connections all start from this address.

### Evidence to add



### Answer

```text
10.0.0.130
```

## Q2. What is the hostname of the first machine the attacker pivoted to?

### Analysis

During NTLM authentication, the server's **Challenge** message (NTLMSSP type 2) includes its own NetBIOS and DNS names. Filter for it:

```wireshark
ntlmssp.messagetype == 0x00000002
```

Select the Session Setup Response from `10.0.0.133`, then expand **SMB2 → Session Setup Response → Security Blob → NTLM Secure Service Provider → Target Info**. The `NetBIOS Computer Name` field reads `SALES-PC`.

A quicker alternative is to add `ntlmssp.challenge.target_name` as a column.

### Evidence to add



### Answer

```text
SALES-PC
```

## Q3. What username did the attacker use to authenticate?

### Analysis

The client's **Authenticate** message (NTLMSSP type 3) is in the Session Setup Request that follows:

```wireshark
ntlmssp.messagetype == 0x00000003
```

Expand **Security Blob → NTLM Secure Service Provider**:

- `User name`: `ssales`
- `Host name` (Workstation): `HR-PC`, which is the hostname of `10.0.0.130`

The account was used from HR-PC, but its name suggests it belongs to the Sales department. That pattern suggests the credentials may have been stolen. The PCAP only shows that the account was used. It does not show how the attacker got it.

### Evidence to add



### Answer

```text
ssales
```

## Q4. What is the name of the service executable the attacker set up on the target?

### Analysis

Look for SMB2 Create requests (`smb2.cmd == 5`) that name the file:

```wireshark
smb2.cmd == 5 && smb2.filename contains "PSEXESVC"
```

The Create Request from `10.0.0.130` to `10.0.0.133` opens `PSEXESVC.exe`, and the Write Requests after it carry the binary's contents. **File → Export Objects → SMB** lists the same file, which is a good way to confirm it.

`PSEXESVC.exe` is the default name of the service that Sysinternals PsExec installs on the remote host. Seeing this name strongly indicates PsExec, or a tool that copies its behavior.

### Evidence to add



### Answer

```text
PSEXESVC.exe
```

## Q5. Which network share did PsExec use to install the service on the target?

### Analysis

Look at the Tree Connect requests (`smb2.cmd == 3`):

```wireshark
smb2.cmd == 3
```

The Tree ID in the Create Request for `PSEXESVC.exe` from Q4 points to the tree `\\10.0.0.133\ADMIN$`. You can also click the Tree ID field in the Create Request to see which share it belongs to.

`ADMIN$` is a hidden administrative share that maps to `C:\Windows`. Writing to it requires local administrator rights on the target, so the `ssales` account must have had those rights on SALES-PC.

### Evidence to add



### Answer

```text
ADMIN$
```

## Q6. Which network share did PsExec use for communication?

### Analysis

Using the same `smb2.cmd == 3` filter, there is also a Tree Connect Request to `\\10.0.0.133\IPC$`.

`IPC$` does not store files. It is used for inter-process communication through named pipes. PsExec uses it to:

- talk to the Service Control Manager over DCE/RPC (`svcctl`) to create and start the PSEXESVC service;
- send the remote command's stdin, stdout and stderr through its own named pipes.

To see the named pipes that were opened:

```wireshark
smb2.cmd == 5 && smb2.tree contains "IPC$"
```

### Evidence to add



### Answer

```text
IPC$
```

## Q7. What is the hostname of the second machine the attacker targeted?

### Analysis

Look for SMB sessions from `10.0.0.130` to hosts other than SALES-PC:

```wireshark
ip.src == 10.0.0.130 && smb2.cmd == 0 && ip.dst != 10.0.0.133
```

A Negotiate Protocol Request goes to `10.0.0.131`. The NTLM Challenge in its Session Setup Response (filter `ntlmssp.challenge.target_name`) reveals the hostname `MARKETING-PC`.

**Check whether the login succeeded:** CyberDefenders' official walkthrough says the Session Setup to this host returned `STATUS_LOGON_FAILURE`, meaning the attempt failed. Confirm this in the PCAP:

```wireshark
ip.addr == 10.0.0.131 && smb2.nt_status == 0xc000006d
```

If this status appears and there are no Tree Connect or Create requests to `10.0.0.131` afterwards, MARKETING-PC was **targeted** but not compromised. The question only asks for the hostname, but the writeup should still record the difference between an attempt and a success.

### Evidence to add



### Answer

```text
MARKETING-PC
```

## Hosts and indicators

| Type | Value | Notes |
| --- | --- | --- |
| IP / Host | `10.0.0.130` / `HR-PC` | Source of the lateral movement |
| IP / Host | `10.0.0.133` / `SALES-PC` | First pivot, PsExec service deployed |
| IP / Host | `10.0.0.131` / `MARKETING-PC` | Second target (verify whether authentication succeeded) |
| Account | `ssales` | Used over NTLM from HR-PC |
| File | `PSEXESVC.exe` | Written via `ADMIN$` |
| Share | `ADMIN$` | Service binary upload |
| Share | `IPC$` | Named pipes / SCM communication |

## Attack sequence

| Order | Observation | Why it matters |
| --- | --- | --- |
| 1 | `10.0.0.130` negotiates SMB2 with `10.0.0.133` on TCP 445 | Start of lateral movement |
| 2 | NTLM authentication as `ssales` from workstation `HR-PC` | A valid account is being used from an unexpected host |
| 3 | Tree Connect to `IPC$` and `ADMIN$` on SALES-PC | Access to admin shares means admin rights on the target |
| 4 | `PSEXESVC.exe` created and written via `ADMIN$` | PsExec service binary deployed |
| 5 | Named-pipe traffic over `IPC$` | Service creation/start and remote command I/O |
| 6 | SMB session from `10.0.0.130` to `10.0.0.131` (MARKETING-PC) | Attempt to spread further |

## MITRE ATT&CK

| Technique | ID | Evidence |
| --- | --- | --- |
| Remote Services: SMB/Windows Admin Shares | T1021.002 | Tree Connect to `ADMIN$` / `IPC$` |
| System Services: Service Execution | T1569.002 | `PSEXESVC.exe` deployed and run as a service |
| Lateral Tool Transfer | T1570 | Service binary copied to the target over SMB |
| Valid Accounts | T1078 | `ssales` used for authentication |

## Conclusion and lessons learned

The attacker used the `ssales` account from HR-PC to authenticate to SALES-PC over SMB. They wrote `PSEXESVC.exe` through `ADMIN$` and controlled the service through named pipes over `IPC$`, which is the typical PsExec pattern. They then targeted MARKETING-PC.

In NTLM traffic, the Challenge and Authenticate messages give a lot of information for free: the target hostname, the username and the client workstation. Combined with the Tree Connect and Create requests, they let you rebuild the whole movement chain without decrypting anything.

For a real incident, I would:

- reset the `ssales` password and check where else the account has logged in;
- check whether `ssales` really needs local admin rights on other machines;
- search endpoint logs for Event ID 7045 (new service installed) with the name `PSEXESVC`, and Event ID 4624 logon type 3 from HR-PC;
- isolate HR-PC to find out how the attacker got in at the start;
- restrict access to admin shares and SMB between workstations.

The main lesson is to keep "the attacker tried" separate from "the attacker succeeded": a Negotiate or Session Setup request alone does not prove that a host was compromised.

## References

- [CyberDefenders PsExec Hunt lab](https://cyberdefenders.org/blueteam-ctf-challenges/psexec-hunt/)
- [CyberDefenders PsExec Hunt walkthrough](https://cyberdefenders.org/walkthroughs/psexec-hunt/), used to cross-check answers and the logon status on MARKETING-PC
- [PsExec Hunt analysis by El OMARI Zakaria](https://zakaria-elomari.github.io/posts/cyberdefenders-psexec-hunt-network-forensics/), used to cross-check NTLMSSP fields and share usage
- [Microsoft Sysinternals: PsExec](https://learn.microsoft.com/en-us/sysinternals/downloads/psexec)
- [MITRE ATT&CK T1021.002](https://attack.mitre.org/techniques/T1021/002/)
