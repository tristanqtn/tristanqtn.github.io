---
title: "Wiki.js: reading the body of a password-protected page through the search box"
date: 2026-12-23 12:00:00 +0200
description: "Wiki.js lets you password-protect a page so its body stays hidden, yet still lets everyone find it by title. The search query that enforces this ANDs two conditions, and only one of them was ever taught about the password. The other always matches the full body vector, so a single `NOT` operator turns the search box into a yes/no oracle over the hidden text: which words a secret page contains, and enough of each word to reconstruct it. Anonymous, pure HTTP, on a public wiki."
tags: [Security Research]
draft: false
lang: en
ref: wikijs_search_password_oracle

---

# Introduction

Wiki.js has a nice little feature: you can put a password on a single page. The page still shows up in navigation and in search by its title and description, so people know it exists and what it is about, but the body stays sealed until you type the password. It is the wiki equivalent of a locked drawer with a label on the front.

The label is deliberate. The body is supposed to be the secret. What I am going to show you is that on Wiki.js 3.11.0 the search box leaks the body of those locked pages, one word at a time, to anyone who can search, and on a public wiki that means an anonymous visitor. No password, no session, no clever payload. Just the ordinary search endpoint and the `-` (NOT) operator that the search box already supports.

This is an information-disclosure bug, not code execution, and I will keep pointing at where its severity actually caps out. But "read the contents of the page the password was protecting" is exactly the thing the feature exists to prevent, so it is worth the walk.

I found this during a source audit of `requarks/wiki` and confirmed every step below against the shipped `ghcr.io/requarks/wiki:3` image (3.11.0) in a throwaway lab. All data in this post is dummy data.

![cover](/assets/img/wikijs_search_password_oracle/cover.png)

# Summary

- [How Wiki.js protects a page](#how-wikijs-protects-a-page)
- [The two conditions, and the one that was never told about the password](#the-two-conditions-and-the-one-that-was-never-told-about-the-password)
- [What actually sits in the index](#what-actually-sits-in-the-index)
- [The leak: one NOT operator](#the-leak-one-not-operator)
- [Weaponising it, part 1: which words are in the page](#weaponising-it-part-1-which-words-are-in-the-page)
- [Weaponising it, part 2: reconstructing a word the hard way](#weaponising-it-part-2-reconstructing-a-word-the-hard-way)
- [What this is not](#what-this-is-not)
- [The fix](#the-fix)
- [The lab](#the-lab)
- [Takeaway](#takeaway)

# How Wiki.js protects a page

Skip ahead if you already run Wiki.js; this is just to get everyone level.

Wiki.js is a self-hosted wiki, and version 3 stores its content in PostgreSQL and uses Postgres full-text search to power the search box. Every searchable page has a `tsvector` column, `p.ts`, built from three parts of the page with different weights: the title gets weight `A`, the description weight `B`, and the rendered body weight `C`. Search queries run against that vector with `to_tsquery`.

A page can carry a password. The contract the developers wrote down — in the source comments, no less — is precise and sensible:

> A protected page is findable by name, not by what it says — for every searcher, including whoever could open it without the password: a search result is not the page, and one rule for everybody is what keeps the results from depending on who is asking.

In other words: a password page should match a search on its **title or description** (the parts everyone can see anyway), and must never match on its **body** (the part behind the password). If a distinctive phrase from the body could surface the page, the password would be pointless — the search box would confirm the phrase is in there.

They even implemented a tidy mechanism for it. Postgres `ts_filter` can drop selected weights from a vector, so `ts_filter(p.ts, '{a,b}')` is "the same page but with only its title and description". Match the query against *that*, and the body can never tip the result.

![A visitor hitting the protected page gets the password gate, not the body](/assets/img/wikijs_search_password_oracle/01-locked-page.png)

So far so good. The problem is where they applied it.

# The two conditions, and the one that was never told about the password

Here is the relevant part of the WHERE clause the search builds, from `backend/models/search.ts`:

```ts
const tsQuery = sql`to_tsquery(${dict}, ${toTsQueryText(terms)})`

const conditions = [sql`p."siteId" = ${siteId}`, sql`p."isSearchable" = true`]
if (hasQuery) {
  conditions.push(sql`p.ts @@ ${tsQuery}`)                                   // (1)
}
// ...
if (hasQuery) {
  conditions.push(
    sql`(p.password IS NULL OR ts_filter(p.ts, '{a,b}') @@ ${tsQuery})`      // (2)
  )
}
```

Both conditions are pushed into the same list and joined with `AND`. So for a password-protected page to appear in the results, **both** of these must be true:

1. `p.ts @@ tsQuery` — the query matches the **full** vector, body included.
2. `p.password IS NULL OR ts_filter(p.ts, '{a,b}') @@ tsQuery` — for a password page, the query matches **title or description only**.

Condition (2) is the fix. And it works — for the case they were thinking about. A positive search for a body word, say `zebracode`, satisfies condition (1) but fails condition (2) (the word is not in the title or description), so the `AND` is false and the page is correctly withheld. The ranking code a few lines down got the same careful treatment: a protected page is ranked with `ts_filter(p.ts, '{a,b}')` too, so its score never reflects a body hit.

But look at condition (1). It matches the full vector `p.ts` — title, description **and body** — for every row, unconditionally. It was never taught about the password. The developers hardened the positive-match path and the ranking, and left the raw full-text predicate matching the full body for everyone.

On its own, condition (1) matching the body is harmless, because condition (2) gates the final result. The two only disagree when the query can be true on the body but false on the title/description in a way that *removes* the page rather than adds it. And `to_tsquery` has exactly the operator for that: negation.

# What actually sits in the index

Before the attack, one detail worth nailing down, because it surprised me: the body half of `p.ts` is built from the page's **rendered HTML**, and it is populated regardless of the password. The password gates *viewing* the page, not *indexing* it. So the secret body is sitting right there in the vector.

Here is the `ts` column for my test page — title "Payroll Q4", description "Payroll overview", and a body that mentions Globex, a merger, and a vault passphrase:

```text
'confidenti':13C 'globex':11C 'intern':5C 'merger':9C 'note':7C
'overview':4B 'passphras':15C 'payrol':1A,3B,6C 'q4':2A 'vault':14C 'zebracod':16C
```

Note the weights: `payrol` is in `A` (title) and `B` (description); everything the password is meant to hide — `globex`, `merger`, `vault`, `passphras`, `zebracod` — sits in `C`. Condition (2)'s `ts_filter(p.ts,'{a,b}')` throws all of those `C` lexemes away. Condition (1)'s `p.ts` keeps them.

Also note the lexemes are **stemmed**: `confidential` became `confidenti`, `zebracode` became `zebracod`. The English dictionary does that. Hold onto it; it matters at the end.

# The leak: one NOT operator

Wiki.js's search parser turns a leading `-` on a term into a `to_tsquery` negation, and a trailing `*` into a prefix match. So the query `Payroll -zebracode` becomes, roughly, `payrol & !zebracod`.

Read that against the two conditions, for our password page:

- Condition (1): `p.ts @@ (payrol & !zebracod)` — "payrol is somewhere in the full vector **and** zebracod is nowhere in the full vector". Since `zebracod` *is* in the body, `!zebracod` is false, so condition (1) is **false** and the page drops out.
- With a word that is **not** in the body, say `Payroll -acme`: `!acme` is true, condition (1) is true, condition (2) is true (payrol is in the title), the page **stays**.

So the page's presence in the result set now depends on whether the negated word is in the hidden body. That is the whole oracle. Here it is live, anonymous, against the lab:

```text
== the control WORKS: a positive body search is withheld from anon ==
  query "zebracode"      -> listed: no   (body term, must stay hidden)
  query "Globex"         -> listed: no   (body term, must stay hidden)
  query "Payroll"        -> listed: YES  (title term, public)

== the LEAK: NOT (-term) turns the hidden body into a yes/no oracle ==
  "Payroll -zebracode" (body HAS it)   -> listed: no   => word present
  "Payroll -globex"    (body HAS it)   -> listed: no   => word present
  "Payroll -acme"      (body lacks it) -> listed: YES  => word absent
  "Payroll -lawsuit"   (body lacks it) -> listed: YES  => word absent
```

The first block is the control doing its job: you cannot search *for* a body word and find the page. The second block is the bug: you can search for the page's title *minus* a body word and the page tells you, by appearing or not, whether that word is in the body. The raw responses are a plain result array versus an empty one:

```text
# Payroll -acme   (word absent -> page present)
{"results":[{"path":"payroll","title":"Payroll Q4", ... }],"totalHits":1}

# Payroll -zebracode   (word present -> page withheld)
{"results":[],"totalHits":0}
```

You anchor on a word you know is in the title or description (here, "Payroll"), so condition (2) is always satisfied and the page's fate rests entirely on condition (1) and your negated probe. One request, one bit of the body.

# Weaponising it, part 1: which words are in the page

One bit per request is plenty. The first and most realistic attack is a membership test: take a wordlist of terms you care about and ask the oracle which ones the sealed page contains. Codenames, customer names, the word "layoffs", a CVE id, the name of a competitor in a document that is not supposed to mention them yet.

```text
== dictionary membership: which sensitive words are in the doc? ==
  [IN DOC]  globex
  [absent]  acme
  [absent]  initech
  [absent]  umbrella
  [IN DOC]  merger
  [absent]  lawsuit
  [absent]  layoffs
  [IN DOC]  zebracode
  [absent]  acquisition
  [absent]  bankruptcy
```

The page's body really is "The merger with Globex is confidential. Vault passphrase zebracode." The oracle recovered exactly the three terms that are in it, from a blind wordlist, as an anonymous user, without ever opening the page. For a lot of real-world secrets — "does this embargoed page name our acquisition target" — that single answer *is* the breach.

![The PoC confirming the oracle and harvesting the body against a wordlist](/assets/img/wikijs_search_password_oracle/02-oracle-run.png)

# Weaponising it, part 2: reconstructing a word the hard way

If you do not know the word, the `*` prefix operator lets you narrow it. `Payroll -zeb*` is "payrol and nothing starting with zeb", which withholds the page when the body has any word starting with `zeb`. So you walk the alphabet one position at a time:

```text
== prefix narrowing (-pfx*) recovers an unknown token ==
  z(hit) ze(hit) zeb(hit) zebr(hit) zebra(hit) zebrac(hit) zebrad(miss) zebrax(miss)
  => 'zebrac*' hits, 'zebrad*' / 'zebrax*' miss: body lexeme starts 'zebrac...'
```

![Prefix narrowing from a seed, stopping honestly where the stemmer collapses characters](/assets/img/wikijs_search_password_oracle/03-prefix-walk.png)

"hit" means the page dropped out, i.e. the prefix is present in the body. You extend the prefix letter by letter, 26 requests per character, and reconstruct the token. This is where the stemmer from earlier comes back to bite the attacker a little: Postgres stems both the stored word and your probe, so `zebracode` lives in the index as `zebracod`, and a probe like `zebrace:*` is itself stemmed down to `zebrac:*`. You recover the **stemmed lexeme**, not always the literal source word. For prose that is usually enough to read the page; for a high-entropy secret indexed under a non-stemming configuration it is exact. Either way the body is no longer secret.

Cost is trivial: membership is one request per candidate word, reconstruction is ~26 per character, all `GET`s against a public endpoint, all cacheable to parallelise. Nothing here trips a rate limit designed for humans typing in a search box.

# What this is not

Let me cap the severity honestly.

- **It is not a bypass of page *permissions*.** Page ACLs (the rule engine) are enforced separately and correctly, per row, before paging. This is specifically the *password* overlay on a page the searcher is otherwise allowed to find. On a public wiki that overlap is "every anonymous visitor"; on a locked-down private wiki it is "any user who can use search but was not given the page password".
- **It only reads what is in the body vector.** Stop-words, and anything the renderer drops before indexing, are not recoverable. And you recover lexemes, stemmed, not formatting.

Medium, in my book: a real defeat of a control people rely on, reachable with no authentication on a common configuration, but bounded to disclosure of page text rather than credentials or code. If your password pages hold genuine secrets in their bodies, treat it as higher for yourself.

# The fix

It is a one-line fix, and the codebase already contains the tool. Condition (1) needs the same `ts_filter` treatment condition (2) and the ranking already got, so that a password page is only ever matched on its title and description:

```ts
// before: full vector for every row, body included
conditions.push(sql`p.ts @@ ${tsQuery}`)

// after: body is dropped for protected pages, exactly as (2) and the rank already do
conditions.push(
  sql`(CASE WHEN p.password IS NULL THEN p.ts ELSE ts_filter(p.ts, '{a,b}') END) @@ ${tsQuery}`
)
```

With that, condition (1) and condition (2) agree, and negation has nothing extra to pull from. The body vector is simply never consulted for a protected page, on any operator, positive or negated. (The deeper design question — whether a password page's body belongs in a shared index at all — is worth asking too, but the minimal correct fix is to match it the way the rest of the query already promises to.)

# The lab

Everything above is reproducible against the stock image. Minimal `docker-compose.yml`:

```yaml
services:
  db:
    image: postgres:17
    environment: { POSTGRES_DB: wiki, POSTGRES_USER: wiki, POSTGRES_PASSWORD: wikidummypass }
  wiki:
    image: ghcr.io/requarks/wiki:3   # 3.11.0
    depends_on: [db]
    environment:
      DB_TYPE: postgres
      DB_HOST: db
      DB_USER: wiki
      DB_PASS: wikidummypass
      DB_NAME: wiki
      ADMIN_EMAIL: admin@example.com
      ADMIN_PASS: DummyAdminPass123
    ports: ["127.0.0.1:3000:3000"]
```

Then, step by step:

1. **Make it a public wiki.** Give the Guests group `read:pages` (this is the ordinary "anyone can read" configuration). The group rule cache is in memory, so restart the `wiki` container after changing it.
2. **Publish a password-protected page.** `POST /_api/sites/:siteId/pages` with `"password": "pagepw-dummy"`, `"isSearchable": true`, a `render` containing a secret body word, and a benign title/description. (The body is indexed from `render`; the password only gates viewing.)
3. **Confirm the control.** As an anonymous client, `GET /_api/sites/:siteId/pages/search?locale=en&query=<body-word>` — the page does **not** appear. Good.
4. **Fire the oracle.** `query=<title-word>%20-<body-word>` returns zero results when the body word is present, and the page when it is absent. That difference is the leak.
5. **Harvest.** Loop a wordlist through step 4 for membership, or walk `-<prefix>*` for reconstruction.

Login, for reference, is `PUT /_api/sites/:siteId/auth/login` with `{strategyId, username, password}`. The whole thing runs offline on loopback; no traffic ever leaves the box.

The proof-of-concept is here: [`poc/wikijs-search-password-oracle.sh`](/files/poc/wikijs-search-password-oracle.sh.html) ([raw](/raw/poc/wikijs-search-password-oracle.sh)). It discovers the `siteId` from the hostname, confirms the oracle, and then either tests a wordlist for membership or walks a prefix to recover a body lexeme:

```console
$ ./wikijs-search-password-oracle.sh -u http://127.0.0.1:3000 -t payroll -a Payroll -w words.txt
[*] target http://127.0.0.1  site 77236355-...  page /payroll  anchor 'Payroll'
[+] oracle live: 'Payroll -Payroll' withholds the page (anchor is in the full vector)
[*] membership over words.txt:
    IN BODY   globex
    -         acme
    IN BODY   merger
    IN BODY   zebracode

$ ./wikijs-search-password-oracle.sh -u http://127.0.0.1:3000 -t payroll -a Payroll -s zeb
[*] extending prefix 'zeb*' (recovers the stemmed lexeme):
[=] 'zeb*' confirmed; next char ambiguous after stemming: [rs]
```

One `GET` per probe, no password, no session. Point it at a target you are allowed to test.

# Takeaway

The interesting part of this bug is not the SQL, it is the shape of the mistake. Someone understood the threat perfectly — the source comments describe the password-search oracle and explain exactly how `ts_filter` prevents it — and then hardened two of the three places the body vector is used. The positive-match predicate got the filter. The ranking got the filter. The raw `p.ts @@ tsQuery` membership predicate did not, and a query language with a `NOT` operator was all it took to reach through the gap.

When you re-implement one access rule next to another, the two will eventually disagree, and an attacker's whole job is to find the input where they do. If a control is worth applying to the "yes" path, it is worth applying to every path that can turn into a "no" about the same data. Grep for every place the sensitive column is read, not just the obvious one.
