---
title: "Nextcloud: a federated share that makes the server knock on your internal network"
date: 2026-12-20 12:00:00 +0200
description: "Nextcloud ships a local-address guard that stops its HTTP client from reaching loopback and private hosts. It works, but only on the Guzzle code path. The WebDAV storage behind federated shares uses a *second* HTTP client that never got the same option, so a malicious federated server can point `PROPFIND`/`MKCOL`/`DELETE` at an internal address and Nextcloud will oblige. SSRF into the internal network, from an incoming share."
tags: [Security Research]
draft: false
lang: en
ref: nextcloud_ocm_ssrf

---

# Introduction

Nextcloud has a perfectly good control that stops its HTTP client from talking to internal addresses, meaning loopback, link-local and RFC1918. You can watch it work. The catch is that the WebDAV storage used for federated shares talks through a *different* HTTP client, and that one was never handed the local-address option. So when a user accepts an incoming federated (OCM) share, the remote server gets to choose the host Nextcloud connects to, and that host can be `127.0.0.1`, `169.254.169.254`, or anything on the internal network. One path refuses the target; the other reaches it. The whole story is that asymmetry, so let me walk you through it.

This is a Server-Side Request Forgery, not a remote code execution, and I'll keep flagging where its severity actually caps out.

![cover](/assets/img/nextcloud_ocm_ssrf/cover.png)

# Summary

- [What Nextcloud and OCM are](#what-nextcloud-and-ocm-are)
- [The root cause: one class, two HTTP clients](#the-root-cause-one-class-two-http-clients)
- [The flaw: a remote share picks the host](#the-flaw-a-remote-share-picks-the-host)
- [What this is not](#what-this-is-not)
- [The fix](#the-fix)
- [The lab](#the-lab)
- [Takeaway](#takeaway)

# What Nextcloud and OCM are

Skip ahead if you already run Nextcloud; this is just to get everyone level.

Nextcloud is a self-hosted file-sync-and-share platform written in PHP. An admin runs it on their own box, and it ships a large set of bundled apps. Two pieces matter here.

**External storage / the DAV client.** Nextcloud can mount remote storage backends. The WebDAV backend lives in `lib/private/Files/Storage/DAV.php`, and it is the shared plumbing behind both admin-configured "external storage" mounts and, as we'll see, federated shares.

**Federated sharing (OCM).** Open Cloud Mesh is the protocol that lets two servers share files with each other. When a remote server shares a folder with a user on your instance, it sends an OCM message to your `/ocm/shares` endpoint. Your server stores a pending share; when the user accepts it, Nextcloud mounts the remote folder as an `External\Storage` (`apps/files_sharing/lib/External/Storage.php`), which is a thin wrapper over the DAV storage above.

And here's the thing that makes this interesting: before it can mount anything, your server asks the remote server where its WebDAV endpoint actually is. It does OCM *discovery* against the remote and reads the host out of the answer. So the remote end gets a say in which host your server connects to, and that influence over the destination is exactly where the attack surface opens up.

---

# The root cause: one class, two HTTP clients

Nextcloud is careful about outbound requests. There's a dedicated guard (`OC\Net\IpAddressClassifier` together with `OC\Security\RemoteHostValidator`) that classifies a target as "local" (loopback, link-local, RFC1918, reserved) and refuses it unless the admin explicitly opts in with `allow_local_remote_servers`, or, for DAV storage specifically, `davstorage_allow_local_address`. Both default to `false`. The documentation even says `davstorage_allow_local_address` governs "the file access of federated shares".

The DAV storage reads that setting. `lib/private/Files/Storage/DAV.php:229`:

```php
$this->allowLocalAddress = Server::get(IConfig::class)
    ->getSystemValueBool('davstorage_allow_local_address', false);
```

And it uses it, but only on its Guzzle requests. `lib/private/Files/Storage/DAV.php:345`, inside the `GET`/`PUT`/token paths:

```php
'nextcloud' => ['allow_local_address' => $this->allowLocalAddress],
```

Now look at how the *other* client, the one that handles `PROPFIND`, `MKCOL`, `DELETE`, `MOVE`, `COPY` and `PROPPATCH`, gets built. `lib/private/Files/Storage/DAV.php:258`:

```php
$settings = [
    'baseUri'  => $this->createBaseUri(),
    'userName' => $this->user,
    'password' => $this->password,
];
// ... optional authType / bearerToken / proxy ...
$this->client = new BearerAuthAwareSabreClient($settings);   // :275
```

That `$settings` array has no `allow_local_address` entry. The Sabre/curl client is created without it, so it performs no local-address check at all. The setting the admin trusts covers only one of the two clients.

Where does the host come from? `apps/files_sharing/lib/External/Storage.php` does OCM discovery and takes the host straight from the remote's answer. `:97` then `:113`:

```php
$remote = $ocmProvider->getEndPoint();          // from remote discovery JSON
// ...
$host = parse_url($remote, PHP_URL_HOST);        // :113, no validation
```

So the host is remote-controlled, and the client that uses it has no guard. Put those two facts next to each other and you have an SSRF.

One honest caveat I found while reproducing this, because it matters: OCM *discovery* itself goes through the guarded Guzzle client, and that client also does DNS pinning. It refuses a bare IP literal and refuses a name that resolves to a local address. So the attacker's discovery host has to be a normal, publicly-resolvable name, which a real attacker just gets by owning a domain. The discovery *response* then points the WebDAV `endPoint` at the internal host, and that part rides the unguarded Sabre client. The guard protects the lookup and leaves the destination open.

---

# The flaw: a remote share picks the host

## Prerequisites

| # | Prerequisite | How realistic |
|---|---|---|
| 1 | Federated sharing enabled | On by default. |
| 2 | A user accepts an incoming federated share from the attacker's server | Normal workflow. The attacker needs no account on the victim instance, because the OCM receive endpoint is unauthenticated. Alternatively, *any* authenticated user can add a remote share pointing at a server they control and trigger it themselves. |
| 3 | The operator relies on the default local-address protection | This is the default. The whole point is that this default does not actually cover the DAV verbs. |

## The limits of those prerequisites

Let me set out the ceilings on this before anyone else does.

It needs a user action (or an insider). In the external-attacker framing, a user has to accept the share, so this is `UI:R`. In the insider framing, any logged-in user adds the remote share to their own account and there's no interaction, but they need an account, so `PR:L`. Those two trade off and land on the same CVSS. I score it `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`, CVSS 3.1 **6.0, Medium**, and I think Medium is right.

It is SSRF *into* the internal network, not RCE and not arbitrary data theft. The attacker controls the host, port, scheme and path, and the HTTP verb is one of the DAV verbs. They do **not** control the request body or arbitrary headers, and `GET`/`PUT` to internal hosts stay blocked by the guarded client. That rules out the thing everyone reaches for first, since cloud metadata credential theft needs a plain `GET` with specific headers, and the response body of a non-DAV service isn't parsed back. The only credential sent is the attacker's own share secret. What you realistically get is internal host/port discovery (via connection result and timing), reaching internal-only HTTP services, limited readback from services that actually speak WebDAV (parsed `PROPFIND` listings), and the state-changing DAV verbs against verb-tolerant internal endpoints.

Prerequisite 1 is a real limit: an instance with federation disabled isn't affected.

## Technical operations

Everything below ran against Nextcloud 35.0.4.3 in the lab described at the end. I kept it to three containers: the victim Nextcloud, a malicious OCM server, and an internal-only listener standing in for "some service on the internal network". The listener lives at `10.88.0.10`, a private address the guard is supposed to protect.

**Step 0. Prove the guard is actually on.** First confirm the control exists and sits at its protective default; without that, nothing downstream means anything.

```powershell
docker exec -u www-data nc-victim php occ status | Select-String versionstring
docker exec -u www-data nc-victim php occ config:system:get allow_local_remote_servers       # empty = default false
docker exec -u www-data nc-victim php occ config:system:get davstorage_allow_local_address    # empty = default false
```

Expected: `versionstring: 35.0.4`, and both settings empty, meaning the local-address guard is sitting at its default and protecting state.

![Version and guard at default](/assets/img/nextcloud_ocm_ssrf/01-version-guard.png)
*Nextcloud 35.0.4 with both local-address settings unset (default `false`). The control the attack defeats is on.*

**Step 1. The malicious server publishes discovery and sends a share.** The attacker's OCM discovery advertises a WebDAV `endPoint` of `http://10.88.0.10:80/ocm` (the internal host) and no public key, so the unsigned OCM message is accepted. It then posts a share to user `admin`.

```powershell
docker exec nc-victim curl -s http://attacker.ocm.example/trigger
```

Expected:

```
201 {"recipientDisplayName":"admin","recipientUserId":"admin"}
```

![OCM share accepted, HTTP 201](/assets/img/nextcloud_ocm_ssrf/02-ocm-share-201.png)
*The attacker's server sends the federated share; the victim accepts the OCM message with HTTP 201 and stores it as pending.*

**Step 2. The user accepts the share.** In the web UI, the incoming share shows up as a notification.

![Incoming federated share notification](/assets/img/nextcloud_ocm_ssrf/03-incoming-share.png)
*"You received ssrf-share as a remote share from attacker@http://attacker.ocm.example", with the accept prompt alongside it.*

Clicking **Accept** then shows "Failed to perform action". That looks like the attack failed. It didn't.

![Failed to perform action](/assets/img/nextcloud_ocm_ssrf/04-failed-action.png)
*The UI reports a failure, but the WebDAV request to the internal host has already gone out by this point.*

Here's what's happening, and it's worth understanding because it's counter-intuitive. Accepting the share mounts the storage, which fires the WebDAV `PROPFIND` at the internal host. That is the SSRF, and it is already done. A *later* step in the same flow runs OCM discovery against that same internal host through the **guarded** client, which correctly refuses it, and *that* refusal is what the UI surfaces. So the error message is actually the safe client doing its job, moments after the unsafe client already reached the target. The share is still accepted and visible.

![Files view with the pending federated mounts](/assets/img/nextcloud_ocm_ssrf/05-files-pending.png)
*The accepted federated shares are present in Files.*

**Step 3. The internal host received the request.** The listener logs it:

```powershell
docker logs nc-internal-listener | Select-String 10.88.0.10 | Select-Object -Last 2
```

Expected:

```
PROPFIND /public.php/webdav/ Host=10.88.0.10 UA=sabre-dav/4.7.0 from=10.88.0.2
```

`from=10.88.0.2` is the Nextcloud server. The host and path came from the attacker's discovery document. This is the SSRF: an internal address, reached by the server, chosen by the remote end.

![Internal listener receives the PROPFIND](/assets/img/nextcloud_ocm_ssrf/06-listener-propfind.png)
*The internal-only listener records a `PROPFIND` from the Nextcloud server (`from=10.88.0.2`) to `10.88.0.10`, with the Sabre user-agent.*

**Step 4. The same host, refused by the other client.** This is the part that turns "a request went somewhere" into "a guard was bypassed". Nextcloud's own log shows the guarded client refusing the exact host the Sabre client just reached:

```powershell
docker exec nc-victim cat /var/www/html/data/nextcloud.log | Select-String "violates local access rules" | Select-Object -Last 1
```

Expected:

```
Host 10.88.0.10 was not connected to because it violates local access rules
```

![Server log: guarded client refuses the same host](/assets/img/nextcloud_ocm_ssrf/07-server-log-blocked.png)
*Nextcloud's own log: the guarded client refuses `10.88.0.10` as a local address, the same host the Sabre client reached one step earlier.*

**Step 5. The asymmetry in isolation.** To remove any doubt that the two clients disagree, a one-file check runs a plain `GET` to the same host through the guarded client:

```powershell
docker cp guard-check.php nc-victim:/var/www/html/guard-check.php
docker exec -u www-data nc-victim php /var/www/html/guard-check.php
```

Expected:

```
GET http://10.88.0.10/ => BLOCKED by guard: OCP\Http\Client\LocalServerException: Host "10.88.0.10" violates local access rules
```

![Guarded GET blocked for the same host](/assets/img/nextcloud_ocm_ssrf/08-guard-check.png)
*Same host, same config: the guarded (Guzzle) client refuses the `GET`, while the Sabre client sent its `PROPFIND` through. One control, applied to one of the two clients.*

That's the finding in one frame. The guard works. It just isn't on the client that federated shares use.

---

# What this is not

A maintainer's first instinct will be to ask whether this is just normal behaviour dressed up. Fair question, so here are the obvious objections, answered up front.

**It's not "the admin configured external storage, so of course it connects."** The same `DAV::init()` sink is reachable via an admin-configured WebDAV external storage, and that admin-only variant is lower severity on its own. The point of this report is the *federated* path: the host is chosen by a remote server, and the trigger is a user accepting a share, or any authenticated user self-serving it. That's not an admin pointing a mount somewhere on purpose.

**It's not a case of "the local-address guard doesn't exist."** It very much exists, it's on by default, and Step 4 and Step 5 show it actively refusing the target on the Guzzle path. The bug is precisely that it's applied inconsistently: present on `GET`/`PUT`/discovery, absent on the Sabre verbs. A control that only covers some of a component's egress isn't covering the component.

**It's not RCE, metadata theft, or a data breach, and I won't dress it up as one.** The verb is a DAV verb, the body isn't attacker-controlled, and `GET`/`PUT` to internal hosts remain blocked. I'm reporting internal-network SSRF with limited readback, and scoring it Medium accordingly.

**It's not a Denial-of-Service report.** Nothing here is about exhausting the server.

One thing I did *not* exhaustively do: I didn't trawl every past advisory to prove this exact gap was never filed. I read the 35.0.4 source, confirmed the gap is present there, and reproduced it live. If it overlaps a known issue, the file/line pointers should make that quick to confirm.

---

# The fix

The targeted fix is in the shared sink, `lib/private/Files/Storage/DAV.php`, in `init()`, before the Sabre client is created:

```php
if (!$this->allowLocalAddress) {
    $host = parse_url($settings['baseUri'], PHP_URL_HOST);
    if (!is_string($host)
        || !Server::get(\OCP\Security\IRemoteHostValidator::class)->isValid($host)) {
        throw new StorageNotAvailableException('Host violates local access rules');
    }
}
```

That puts the guard the Guzzle requests already have onto the Sabre client too, so both of the component's egress paths honour the same setting. Because the fix is in `DAV::init()`, it covers both federated shares and admin-configured WebDAV mounts at once.

Two things to harden around it:

1. Pin the resolved IP (`CURLOPT_RESOLVE`) or disable Sabre redirects, so the check can't be walked around with DNS rebinding or a redirect to an internal host after the fact.
2. In `apps/files_sharing/lib/External/Storage.php`, validate the discovery `endPoint` host. At a minimum, require it to match the host of the cloud ID the share actually came from, so a remote can't redirect you to an unrelated address.

The structural point is the same as the one-line fix implies: when a component makes outbound requests through more than one client, the egress guard has to live somewhere every client passes through, rather than being re-applied by hand on each path.

---

# The lab

Everything above ran against Nextcloud 35.0.4.3 in Docker. Defensive work is my day job, so building something I could second-guess mattered to me here.

Three containers on two user-defined networks. The internal listener sits on a private `10.88.0.0/24` network, a stand-in for "something on the internal network", and the victim classifies it as local, which is exactly why the guarded client refuses it. The malicious OCM server sits on a `203.0.113.0/24` (TEST-NET) address, which the classifier does *not* treat as local, so OCM discovery to it passes the guard the way a real public attacker host would. I verified that split with Nextcloud's own `IpAddressClassifier`, rather than assuming it: `10.88.0.10` and `169.254.169.254` classify as local, `203.0.113.10` does not.

The DNS detail is worth stating plainly because it shaped the lab: the guarded discovery client does DNS pinning and refuses bare IPs and names that resolve locally, so the attacker is addressed by a resolvable name (`attacker.ocm.example`) that maps to the TEST-NET address. A real attacker simply owns a domain, so this isn't a weakening of the test, it's what makes it faithful.

No host ports were published except the victim admin UI on loopback for the manual accept step. Every credential, hostname and secret in this article belongs to the throwaway lab: the admin password and the OCM share secret are fixture values. The victim side is entirely lab-local, nothing real was touched, and no customer or third-party system appears anywhere here.

---

# Takeaway

What stays with me about this one is how close the control already was. Nextcloud didn't forget to think about SSRF. It built a local-address classifier, wired it into its HTTP client, defaulted it on, and documented it as applying to federated shares. The gap is that the component behind federated shares speaks through two HTTP clients, and the guard was only put on one of them.

The general shape here is not unique to Nextcloud. A security control enforced per-call-site, rather than at a single choke point every call passes through, is one refactor or one new code path away from a hole. Here the two clients even live in the *same file*, a few dozen lines apart, and still disagree. The real fix isn't "add the check to the Sabre client", it's "make it impossible to build an outbound request from this class without the check." A convention is not a control, and the space between the two is exactly where this bug sat.

---

*A note on method: I used an LLM as a reading and tooling aid, to help me trace the DAV code paths, stand up the OCM and listener containers, and shape this write-up. The claims don't ride on that. Every file-and-line reference was checked against the Nextcloud 35.0.4 source, the SSRF was run end to end in the lab, and the bypass is pinned down by a control that shows the guarded client rejecting the very host the Sabre client had just reached.*
