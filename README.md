# Login Hunter

**Automated recon and credential-testing tool for authorized penetration testing — find exposed login pages at scale and validate whether default or weak credentials work.**

## The Problem

During a penetration test, manually scanning hundreds of IP ranges for exposed login pages, checking which are alive, and testing credential lists against each is a multi-day grind. Security teams need that loop automated so they can spend time on findings, not logistics.

## What It Does

Login Hunter connects to the Censys search API to query for hosts matching a target profile (service name, vendor, CVE, country code), filters the returned IP list for reachable hosts via parallel HTTP probing, then uses Selenium to visit each discovered login form and attempt a configurable set of username/password combinations. Successful logins — IP, path, and credentials — are saved to Excel for reporting.

## My Role

Solo end-to-end build. I designed the full pipeline: Censys API integration with dynamic query construction, multithreaded alive-IP checker with a shared-state lock, Selenium form-automation engine with a broad field-name vocabulary, and the thread-pool stop-event to avoid wasting cycles once a valid login is found.

## Tech Stack

`Python` · `Censys API` · `Selenium WebDriver` · `pandas` · `openpyxl` · `threading`

## The Hard Part

Login forms vary wildly: field names differ (`user`, `username`, `email`, `login`), some pages use AJAX submission, others do a full redirect. I built a vocabulary of ~30 common field-name variants for both username and password fields and iterated through them in the Selenium driver until a writable element was found. Post-login success detection checks the resulting URL for common admin/dashboard path fragments — no universal "logged in" indicator exists, so pattern matching is the only portable approach.

## Outcome

A working pipeline that reduces manual IP-to-login-attempt work from hours to minutes on a target range. Comes with both a full credential set (common usernames/passwords) and a short list for quick testing. Saves alive IPs and confirmed vulnerabilities to `alive_ips.xlsx` and `vulnerable_ips.xlsx`.

## Constraint

Requires a Censys account with API ID and secret configured. Designed and tested against authorized targets only — running this against systems you do not own is illegal.

## What I Learned

Threading shared mutable state in Python needs explicit locking even for simple list appends — the GIL does not protect you across `append` calls interleaved with other thread work. Also learned that Censys's query syntax gives you surprisingly precise targeting (CVE + service + region combinations) that makes recon fast when you know what you're after.

---

> **Disclaimer:** This tool is for authorized security testing only. Unauthorized use against systems you do not own or have explicit permission to test is illegal.
