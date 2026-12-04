# JetBrains — CyberDefenders Writeup

- **Platform:** CyberDefenders
- **Category:** Network Forensics
- **Tool:** Wireshark
- **Status:** Completed
- **Evidence:** `Capture.pcap`
- **Time zone:** UTC unless otherwise stated

## Scenario

An attacker exploited a JetBrains TeamCity server, uploaded a plugin containing a JSP webshell, and used it to issue commands. This investigation follows the network evidence to identify the source, determine the vulnerable service version, and reconstruct the subsequent activity.

The sections below follow the lab questions. Screenshots document the investigation, while external references support the vulnerability identification and MITRE ATT&CK mapping. Where a screenshot does not establish a conclusion on its own, that limitation is stated explicitly.

## Q1. What is the attacker's IP address?

### Analysis

Start by examining HTTP POST requests:

```wireshark
http.request.method == "POST"
```

The source `23.158.56.196` appears in repeated login submissions and requests associated with account creation, plugin upload, and webshell access. The account-management request shown in the packet list uses an unusual rewritten URL, rather than a normal application route.

Repeated login attempts alone do not prove compromise. The stronger evidence is the combination of the crafted request, subsequent upload, and command-bearing requests from the same source. These events link the source to the attack sequence; they do not establish that every other source in the capture is benign.

To inspect both requests and responses involving this address:

```wireshark
http && ip.addr == 23.158.56.196
```

### Evidence

![HTTP POST requests from the suspected attacker](https://github.com/user-attachments/assets/32577f80-0b60-4b5d-a4b3-5f3b99882d31)

*HTTP POST requests showing the source address and suspicious application activity.*

### Answer

```text
23.158.56.196
```

## Q2. What version of the web server service is running?

### Analysis

Filter for requests that refer to the server-information API:

```wireshark
ip.src == 23.158.56.196 && http.request.uri contains "/app/rest/server"
```

Select the request and use **Follow → TCP Stream** or **Follow → HTTP Stream**. The request's **Response in frame** link also locates the corresponding response.

In TCP stream `364`, the XML response contains a `server` element with:

```text
version="2023.11.3 (build 147512)"
```

The application version is **2023.11.3** and the build number is **147512**. The version is in the XML response body; `HTTP/1.1` is the HTTP protocol version, not the TeamCity version.

### Evidence

![TeamCity version in the XML response](https://github.com/user-attachments/assets/bc25553d-e3ce-41de-8a58-99f6c625d2a8)

*The XML response identifies TeamCity 2023.11.3, build 147512.*

### Answer

```text
2023.11.3
```

## Q3. Which CVE corresponds to the exploited vulnerability?

### Analysis

The server version and the crafted requests must both match the vulnerability description. A version number alone is insufficient because a release may be affected by several vulnerabilities.

JetBrains documents that **CVE-2024-27198** affects TeamCity On-Premises versions through **2023.11.3** and was fixed in **2023.11.4**. Rapid7's technical analysis describes an authentication bypass through an alternate path, matching the rewritten API requests visible in this capture.

This issue should not be described simply as path traversal. The vendor distinguishes the authentication bypass in **CVE-2024-27198** from the path-traversal issue tracked as **CVE-2024-27199**.

### Supporting References

- [JetBrains security advisory](https://blog.jetbrains.com/teamcity/2024/03/additional-critical-security-issues-affecting-teamcity-on-premises-cve-2024-27198-and-cve-2024-27199-update-to-2023-11-4-now/)
- [Rapid7 technical analysis of CVE-2024-27198](https://www.rapid7.com/blog/post/ra-cve-2024-27198-analysis/)
- [NVD: CVE-2024-27198](https://nvd.nist.gov/vuln/detail/CVE-2024-27198)

### Answer

```text
CVE-2024-27198
```

## Q4. What credentials did the attacker use for successful HTTP Basic Authentication?

### Analysis

Two different events need to be distinguished:

1. **Account creation:** a POST to the user-management API submits a username, password, and requested role in JSON. The response returns the created user.
2. **HTTP Basic Authentication:** a later request sends credentials in the `Authorization: Basic` header. The associated response must be examined to determine whether they were accepted.

The existing screenshot shows the **account-creation JSON and its response**, including the `SYSTEM_ADMIN` role requested by the attacker. It establishes the provisioned credential pair, but does not independently demonstrate a successful Basic Authentication exchange.

To inspect that exchange in the PCAP:

```wireshark
ip.src == 23.158.56.196 && http.authbasic
```

Expand **Hypertext Transfer Protocol → Authorization: Basic** and read the **Credentials** field. Then inspect the associated response and the returned protected resource. A `200` status alone is not conclusive if the application returns an error in the body.

Copy the username directly from the decoded field when verifying the result: the screenshot font can make the digit `1` and lowercase `l` difficult to distinguish. The pair below preserves the value recorded in this writeup; a screenshot of the successful Basic Authentication request and response is still needed to fully support the wording of this question.

### Evidence

![Account-creation request and response](https://github.com/user-attachments/assets/1283ced6-7cec-4d22-93b2-2dea519a936a)

*Account-creation evidence. This image should not be presented as a screenshot of the Basic Authentication header.*

### Recorded Credential Pair

```text
c9loyemw:CL5vzdwLuK
```

## Q5. What is the name of the uploaded webshell file?

### Analysis

Locate the plugin-upload request:

```wireshark
ip.src == 23.158.56.196 && http.request.method == "POST" && http.request.uri contains "pluginUpload"
```

Follow the request to `/admin/pluginUpload.html` and inspect the multipart form-data. The `filename` attribute in the upload part's `Content-Disposition` header identifies the uploaded archive as **NSt8bHTg.zip**.

The uploaded ZIP and the deployed JSP are different artifacts:

| Artifact | Value |
| --- | --- |
| Uploaded plugin archive | `NSt8bHTg.zip` |
| Deployed webshell endpoint | `/plugins/NSt8bHTg/NSt8bHTg.jsp` |

The later requests carrying a `cmd` parameter establish how the JSP is used. The filename alone would not be sufficient to classify an arbitrary plugin as malicious.

### Evidence

![Plugin upload filename in multipart form data](https://github.com/user-attachments/assets/e88abb76-d70f-435b-8c54-afb844ccf974)

*The multipart upload identifies the plugin archive filename.*

### Answer

```text
NSt8bHTg.zip
```

## Q6. When did the attacker execute the first command through the webshell?

### Analysis

Filter for POST requests to the deployed webshell:

```wireshark
ip.src == 23.158.56.196 && http.request.method == "POST" && http.request.uri contains "NSt8bHTg.jsp"
```

Sort the packet list by **Time** in ascending order. For each early request, inspect **HTML Form URL Encoded → Form item: cmd**. The first identified command is:

```text
cmd=ls
```

The screenshot shows this request followed by a response with the date **30 June 2024, 08:03:57 GMT**. This supports the lab answer at minute precision: **2024-06-30 08:03 UTC**.

For precise packet timing, display the request timestamp in UTC using **View → Time Display Format**, or inspect the frame's UTC arrival time where available. The HTTP `Date` header is the server's response time and should be used as corroboration, rather than treated as an exact process-execution timestamp.

The same command appears more than once in the capture. Finding any occurrence of `ls` is not enough; the earliest command-bearing request must be selected.

### Evidence

![First webshell command and associated response date](https://github.com/user-attachments/assets/260acb9b-6f56-42f4-90b0-9f3fa1b0f077)

*The stream shows `cmd=ls` and the associated response dated 08:03:57 GMT.*

### Answer

```text
2024-06-30 08:03
```

## Q7. What new username and password did the attacker write into the credentials file?

### Analysis

Review the `cmd` values in webshell POST requests in chronological order. A command that reads a file and a command that changes it provide different evidence:

- `cat` reads the content present at that time.
- A shell write using `echo` and output redirection can replace the content.

After discovering the filename in the command data, narrow the search:

```wireshark
ip.src == 23.158.56.196 && http.request.method == "POST" && http contains "Creds.txt"
```

The write operation targets `/tmp/Creds.txt` and supplies these new values:

| Field | New Value |
| --- | --- |
| Username | `a1l4m` |
| Password | `youarecompromised` |

These are the replacement values in the file, not the earlier content returned by a read operation. The file write does not, by itself, prove that a TeamCity or operating-system account password was changed.

### Evidence

![Credentials file investigation](https://github.com/user-attachments/assets/652efc07-cc08-4afa-8486-c38cfce597fb)

*File-related activity used to locate the credentials artifact.*

![Decoded command modifying the credentials file](https://github.com/user-attachments/assets/bc5a1fa4-7716-408a-b14b-993996b95c7e)

*The decoded form data shows the write operation and the replacement values.*

### Answer

```text
a1l4m:youarecompromised
```

## Q8. Which MITRE ATT&CK sub-technique describes the file-write action in Q7?

### Analysis

The attacker changes information already stored in a local file, affecting its integrity. This matches **Stored Data Manipulation**.

The ATT&CK hierarchy is:

| Level | Classification |
| --- | --- |
| Tactic | Impact |
| Technique | Data Manipulation — `T1565` |
| Sub-technique | Stored Data Manipulation — `T1565.001` |

`T1565` is a **technique ID**, not the ID of the Impact tactic. The mapping is based on the file modification in Q7, rather than merely on the presence of a webshell.

### Supporting Reference

[MITRE ATT&CK: T1565.001 — Stored Data Manipulation](https://attack.mitre.org/techniques/T1565/001/)

### Answer

```text
T1565.001
```

## Q9. Which Docker command mounted the host filesystem and invoked chroot?

### Analysis

Search webshell POST requests for Docker-related commands:

```wireshark
ip.src == 23.158.56.196 && http.request.method == "POST" && http contains "docker"
```

Expand **HTML Form URL Encoded** and read the full `cmd` value. The screenshot shows:

```text
docker run --rm -it -v /:/host ubuntu chroot /host
```

The options must be explained using the exact command in the evidence:

| Component | Meaning |
| --- | --- |
| `docker run` | Creates and starts a container |
| `--rm` | Removes the container after it exits |
| `-it` | Keeps standard input open and requests a pseudo-TTY |
| `-v /:/host` | Bind-mounts the Docker daemon host's root directory at `/host` inside the container |
| `ubuntu` | Selects the Ubuntu image |
| `chroot /host` | Changes the root directory used by the invoked process to the mounted filesystem |

This is an attempt to access the Docker host's filesystem. The request screenshot proves that the command was submitted; it does not, on its own, prove a successful container escape. The response and command output would be needed to establish the outcome. In particular, a successful HTTP response does not guarantee that the Docker command succeeded.

### Evidence

![Docker command in the decoded HTTP form data](https://github.com/user-attachments/assets/f3cf01da-4a6c-4072-b28d-d0345bf697eb)

*The decoded `cmd` field shows `ubuntu`, `/host`, and the complete command.*

### Answer

```text
docker run --rm -it -v /:/host ubuntu chroot /host
```

## Lessons Learned

- **Begin broadly, then refine the filter.** Discover a filename or endpoint in the evidence before using it as a search term.
- **Apply display filters explicitly.** A green filter bar indicates valid syntax; pressing Enter applies it.
- **Distinguish requests from responses.** Requests contain submitted credentials, uploads, and commands; responses provide results or errors.
- **Search the correct stream.** The Find field in Follow Stream searches only that connection, not the entire capture.
- **Inspect POST bodies.** Filtering only the URI for a command parameter can miss commands carried in form data.
- **Separate account creation from authentication.** A successful user-creation response does not independently prove a later Basic Authentication login.
- **Use timestamps consistently.** Record the time zone, find the earliest relevant request, and distinguish packet timestamps from HTTP response dates.
- **Separate reads from writes.** Reading a credentials file reveals its current content; the write operation identifies the replacement values.
- **Match explanations to the evidence.** Application version, image name, mount point, and ATT&CK hierarchy must agree with the screenshots.
- **Keep outcome claims proportional to the evidence.** A submitted command establishes an attempted action; its result requires additional evidence.

## References

1. [CyberDefenders — JetBrains Lab](https://cyberdefenders.org/blueteam-ctf-challenges/jetbrains/)
2. [JetBrains — TeamCity security advisory for CVE-2024-27198 and CVE-2024-27199](https://blog.jetbrains.com/teamcity/2024/03/additional-critical-security-issues-affecting-teamcity-on-premises-cve-2024-27198-and-cve-2024-27199-update-to-2023-11-4-now/)
3. [Rapid7 — Technical analysis of CVE-2024-27198](https://www.rapid7.com/blog/post/ra-cve-2024-27198-analysis/)
4. [NVD — CVE-2024-27198](https://nvd.nist.gov/vuln/detail/CVE-2024-27198)
5. [Wireshark — HTTP display filter reference](https://www.wireshark.org/docs/dfref/h/http.html)
6. [Wireshark — Following protocol streams](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvFollowStreamSection.html)
7. [Wireshark — Time display formats](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkTimeFormatsSection.html)
8. [MITRE ATT&CK — Stored Data Manipulation](https://attack.mitre.org/techniques/T1565/001/)
9. [Docker — docker container run](https://docs.docker.com/reference/cli/docker/container/run/)
