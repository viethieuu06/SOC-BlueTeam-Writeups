# AWSRaid — CyberDefenders Writeup

- **Category:** Cloud Forensics
- **Difficulty:** Easy
- **Tool:** Splunk
- **Log Source:** AWS CloudTrail
- **Status:** Completed
- **Author:** Nguyen Viet Hieu (`@viethieuu06`)
- **Link:** https://cyberdefenders.org/blueteam-ctf-challenges/awsraid/

## Scenario

An organization uses AWS to host important data and applications. Suspicious activities indicate unauthorized access and possible data theft.

This investigation examines AWS CloudTrail logs in Splunk to identify the compromised account, investigate S3 object access, and trace changes to bucket security and IAM accounts.

## Investigation Preparation

### Discovering the Index

Before filtering for a particular user or action, identify which indexes contain searchable data:

```spl
index=*
| stats count by index
```

Explanation:

- `index=*` searches the indexes accessible to the current search.
- `|` passes the search results to the next command.
- `stats count by index` groups the events by index and counts them.

The investigation queries below use the lab index `aws_cloudtrail`.

For this historical dataset, select **All time** in the time picker to avoid excluding older events.

### Understanding the Log Structure

Inspect a few events before building more specific searches:

```spl
index="aws_cloudtrail"
| head 5
```

Open an event in the **Events** view and examine its JSON structure.

| Field | Meaning |
| --- | --- |
| `eventTime` | Event timestamp in UTC |
| `eventSource` | AWS service handling the request |
| `eventName` | Recorded action |
| `userIdentity.userName` | Acting IAM username, when present |
| `sourceIPAddress` | Source recorded for the request |
| `requestParameters` | Target resources and requested settings |
| `responseElements` | Returned response information, when present |
| `errorCode` / `errorMessage` | Recorded error information |
| `eventID` | Identifier for locating the specific event |

To discover the actions present in the dataset:

```spl
index="aws_cloudtrail"
| stats count by eventSource eventName
| sort - count
```

This provides an overview of the available activities. Relevant event names should be selected from the data and interpreted using AWS documentation.

The queries assume JSON fields have been extracted. If a field is empty in the results, check the raw event before concluding that the value is missing. The `spath` command can help extract fields from JSON.

## Q1. Which User Account Was Compromised?

### Investigation Approach

Console authentication is a useful starting point because it links usernames, source addresses, authentication outcomes, and MFA information.

AWS records console sign-ins as `ConsoleLogin` events.

First, inspect the individual login events:

```spl
index="aws_cloudtrail" eventName="ConsoleLogin"
| table eventTime userIdentity.userName sourceIPAddress responseElements.ConsoleLogin additionalEventData.MFAUsed
| sort 0 eventTime
```

The important fields are:

- `userIdentity.userName`: the account attempting to authenticate.
- `sourceIPAddress`: the source of the request.
- `responseElements.ConsoleLogin`: whether authentication succeeded or failed.
- `additionalEventData.MFAUsed`: whether MFA was used.

A grouped search makes authentication patterns easier to compare:

```spl
index="aws_cloudtrail" eventName="ConsoleLogin"
| stats count by userIdentity.userName sourceIPAddress responseElements.ConsoleLogin
| sort - count
```

Unusual source addresses, repeated failures, or successful authentication after failures are investigation leads. None of these observations alone proves compromise.

The account identified in this investigation was `helpdesk.luke`. Its subsequent activities can be examined with:

```spl
index="aws_cloudtrail" userIdentity.userName="helpdesk.luke"
| table eventTime eventSource eventName sourceIPAddress errorCode
| sort 0 eventTime
```

This connects authentication activity with the S3 and IAM actions investigated in the following questions.

### Evidence

<img width="3110" height="1722" alt="image" src="https://github.com/user-attachments/assets/5cb60385-21b7-4b44-b2d8-c5591f10f7a9" />


### Answer

```text
helpdesk.luke
```

## Q2. What Was the UTC Timestamp of the Attacker’s First Access to an S3 Object?

### Investigation Approach

An S3 **bucket** stores objects. An **object** is a stored item, such as a document, archive, or design file. Its **key** identifies the item within the bucket.

The question asks about object access, so the relevant action is `GetObject`, which retrieves an object from S3.

Filter the compromised account’s object-retrieval events:

```spl
index="aws_cloudtrail" userIdentity.userName="helpdesk.luke" eventSource="s3.amazonaws.com" eventName="GetObject"
| table eventTime sourceIPAddress requestParameters.bucketName requestParameters.key errorCode errorMessage eventID
| sort 0 eventTime
```

The fields answer different parts of the investigation:

| Field | Investigation Question |
| --- | --- |
| `eventTime` | When did the request occur? |
| `requestParameters.bucketName` | Which bucket contained the object? |
| `requestParameters.key` | Which object was requested? |
| `errorCode` / `errorMessage` | Was an error recorded? |

Sorting by `eventTime` places the earliest events first. The `0` in `sort 0` removes the command’s normal result limit.

Inspect the earliest matching event for errors. A failed `GetObject` request represents attempted access and should not automatically be described as successful retrieval.

The submitted answer for the first identified access was **2023-11-02 at 09:55 UTC**.

Use the original `eventTime` when reporting UTC. Splunk’s displayed `_time` can depend on timestamp parsing and timezone settings.

### Evidence

<img width="3108" height="1736" alt="image" src="https://github.com/user-attachments/assets/0a8cbae1-ee91-41f7-8dfa-53c00fadb3fe" />


### Answer

```text
2023-11-02 09:55 UTC
```

> The answer above preserves the minute-level timestamp submitted for the challenge. The evidence screenshot should retain the full timestamp recorded in the event.

## Q3. Which Accessed S3 Bucket Contained a DWG File?

### Investigation Approach

The file extension belongs to the object key. Therefore, search the compromised user’s `GetObject` events and inspect `requestParameters.key`.

```spl
index="aws_cloudtrail" userIdentity.userName="helpdesk.luke" eventName="GetObject"
| where match('requestParameters.key', "(?i)[.]dwg$")
| table eventTime sourceIPAddress requestParameters.bucketName requestParameters.key errorCode eventID
| sort 0 eventTime
```

The matching expression means:

- `(?i)`: ignore letter case.
- `[.]`: match a literal period.
- `dwg$`: require the key to end with the DWG extension.

The dotted field name is enclosed in single quotes because it is referenced inside an evaluation expression.

Read the bucket name and object key from the **same event**. This establishes which bucket contained the requested DWG object.

The identified bucket was `product-designs-repository31183937`.

### Evidence

<img width="3106" height="1702" alt="image" src="https://github.com/user-attachments/assets/db01d7fe-5eb5-4b07-8762-abd871b504a6" />

### Answer

```text
product-designs-repository31183937
```

## Q4. Which S3 Bucket Had Its Configuration Changed to Allow Public Access?

### Investigation Approach

This question concerns a configuration change rather than a file read.

Review the compromised account’s recorded actions:

```spl
index="aws_cloudtrail" userIdentity.userName="helpdesk.luke"
| stats count by eventName
| sort count
```

The relevant action in this dataset is `PutBucketPublicAccessBlock`.

Filter for that event:

```spl
index="aws_cloudtrail" userIdentity.userName="helpdesk.luke" eventName="PutBucketPublicAccessBlock"
| sort 0 eventTime
```

Open the matching event and examine:

1. `requestParameters.bucketName`.
2. The public-access settings inside `requestParameters`.
3. The actor and source address.
4. Any recorded error information.

S3 Block Public Access includes four settings:

| Setting | Purpose |
| --- | --- |
| `BlockPublicAcls` | Blocks requests that set public ACLs |
| `IgnorePublicAcls` | Ignores public access granted through ACLs |
| `BlockPublicPolicy` | Rejects new public bucket policies |
| `RestrictPublicBuckets` | Restricts access associated with public bucket policies |

Inspect the actual values in the event. The operation name alone does not establish whether protection was strengthened or weakened.

The bucket identified for this question was `backup-and-restore98825501`.

Disabling bucket-level protection does not independently prove that anonymous access became possible. Effective exposure also depends on applicable policies, ACLs, and higher-level restrictions.

### Evidence

<img width="3106" height="1728" alt="image" src="https://github.com/user-attachments/assets/bb1d5fc3-fcc1-4318-b9ff-1c388c97a1c7" />


### Answer

```text
backup-and-restore98825501
```

## Q5. What Was the Username of the Account Created by the Attacker?

### Investigation Approach

After examining storage activity, pivot to IAM account changes.

The `CreateUser` action creates a new IAM user:

```spl
index="aws_cloudtrail" userIdentity.userName="helpdesk.luke" eventName="CreateUser"
| table eventTime userIdentity.userName sourceIPAddress requestParameters.userName responseElements.user.userName errorCode eventID
| sort 0 eventTime
```

The main distinction is between the **actor** and the **target**:

| Field | Meaning |
| --- | --- |
| `userIdentity.userName` | Existing identity performing the request |
| `requestParameters.userName` | Username requested for the new account |
| `responseElements.user.userName` | Created username returned in the response, when available |

The question asks for the new account, not the compromised identity used to create it.

The newly created user was `marketing.mark`.

In the context of unauthorized activity, creating another identity is consistent with an attempt to maintain access. Account creation alone does not prove the account has usable credentials or particular permissions; these require separate evidence.

### Evidence

<img width="3112" height="1728" alt="image" src="https://github.com/user-attachments/assets/10e82e66-430f-459b-af39-b77d1f588b8f" />


### Answer

```text
marketing.mark
```

## Q6. Which Group Was the Newly Created Account Added To?

### Investigation Approach

Account creation and group membership changes are separate actions.

The `AddUserToGroup` event identifies both the target user and the destination group:

```spl
index="aws_cloudtrail" eventName="AddUserToGroup" requestParameters.userName="marketing.mark"
| table eventTime userIdentity.userName sourceIPAddress requestParameters.userName requestParameters.groupName errorCode errorMessage eventID
| sort 0 eventTime
```

This query follows `marketing.mark` as the **target account**, while retaining the identity that performed the change.

Read `requestParameters.groupName` from the matching event. The submitted answer was `admins`.

A group’s name does not independently establish its effective permissions. Confirming administrative access would require reviewing the group’s policies and other applicable permission controls.

Also, a null `responseElements` value is not automatically evidence of failure. AWS’s successful `AddUserToGroup` CloudTrail example contains a null response value; error information and operation semantics must be considered.

### Evidence

<img width="3106" height="1728" alt="image" src="https://github.com/user-attachments/assets/06bc72f3-341d-41bb-992c-c04a47a8194a" />

### Answer

```text
admins
```

## Findings Summary

| Finding | Result |
| --- | --- |
| Compromised IAM account | `helpdesk.luke` |
| First identified S3 object access, UTC | `2023-11-02 09:55` |
| Accessed bucket containing a DWG file | `product-designs-repository31183937` |
| Bucket with the public-access configuration change | `backup-and-restore98825501` |
| Newly created IAM account | `marketing.mark` |
| Destination group, as submitted | `admins` |

## Correlating the Activities

The principal actions can be viewed together:

```spl
index="aws_cloudtrail" userIdentity.userName="helpdesk.luke"
    (eventName="ConsoleLogin" OR eventName="GetObject" OR eventName="PutBucketPublicAccessBlock" OR eventName="CreateUser" OR eventName="AddUserToGroup")
| table eventTime eventName sourceIPAddress requestParameters.bucketName requestParameters.key requestParameters.userName requestParameters.groupName errorCode eventID
| sort 0 eventTime
```

This helps connect authentication, object access, storage configuration changes, account creation, and group membership changes.

The search is scoped to one acting IAM username. A broader investigation should also follow additional identities, sessions, and credentials discovered in the evidence.

<!-- Optional screenshot: the correlated activity timeline. -->

## Evidence Limitations

- The findings do not establish how the original credentials were obtained.
- The earliest event found is limited by the available logs and search scope.
- Successful object retrieval does not by itself establish the total amount of data stolen or its eventual destination.
- A public-access configuration change must be interpreted alongside the actual settings and effective access policies.
- A group name is not a substitute for checking its permissions.

## Defensive Recommendations

- Review and revoke unauthorized credentials and sessions associated with the affected identities.
- Investigate the objects accessed and assess whether sensitive information requires further containment.
- Restore intended S3 protections and review bucket policies and ACLs.
- Audit the new account’s credentials, memberships, and policies.
- Monitor unexpected user creation, group membership changes, and weakened storage protections.
- Verify S3 object-level logging coverage. CloudTrail does not collect data events by default.

## Lessons Learned

- Discover the index and inspect raw events before building incident-specific searches.
- Derive filters from actual field names and values rather than guessing them.
- Use aggregated results to identify patterns and individual events to support conclusions.
- Distinguish the acting identity in `userIdentity` from the target in `requestParameters`.
- Preserve UTC timestamps and their original precision.
- Explain both what the evidence supports and what remains uncertain.

## References
