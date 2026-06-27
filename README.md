```
        _                 _         _   _             _
        | |               (_)       | | | |           | |
        | |     ___   __ _ _ _ __   | |_| |_   _ _ __ | |_ ___ _ __
        | |    / _ \ / _` | | '_ \  |  _  | | | | '_ \| __/ _ \ '__|
        | |___| (_) | (_| | | | | | | | | | |_| | | | | ||  __/ |
        \_____/\___/ \__, |_|_| |_| \_| |_/\__,_|_| |_|\__\___|_|
                    __/ |
                   |___/
```

# Login Hunter

**An end-to-end attack-surface reconnaissance and weak-credential validation engine — turn a single Censys search into a vetted list of internet-exposed login portals and prove which ones still accept default or weak credentials, fully automated and massively parallel.**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Censys](https://img.shields.io/badge/recon-Censys_API-orange)
![Selenium](https://img.shields.io/badge/automation-Selenium-43B02A)
![Concurrency](https://img.shields.io/badge/model-multithreaded-success)
![Use](https://img.shields.io/badge/scope-authorized_testing_only-red)

---

## The Problem

A real penetration test or red-team engagement begins with the most tedious phase of all: *find every login portal the target has exposed to the internet, work out which ones are actually reachable, and then determine which of them fall to default or weak credentials.* Done by hand this is days of work — pivoting through Censys/Shodan results, copy-pasting IPs into a browser, guessing at the shape of each login form, and manually trying `admin/admin`. Login Hunter compresses that entire kill-chain — **discovery → liveness → form-fingerprinting → credential validation → reporting** — into a single command.

## What It Does

You describe a target profile in plain prompts (software product, vendor, exposed service, country, CVE, Censys label). Login Hunter then:

1. **Discovers** matching hosts through the Censys Hosts Search API and harvests their reverse-DNS hostnames.
2. **Triages liveness** by firing concurrent HTTP probes at every candidate and keeping only the ones that respond.
3. **Locates the login portal** on each live host by probing a dictionary of common login paths (`/login`, `/admin/login`, `/signin`, `/session/login`, …) over both HTTPS and HTTP.
4. **Fingerprints the form** — automatically identifies the username and password input fields from a vocabulary of ~17 real-world field-name conventions, because no two login forms name their inputs the same way.
5. **Validates credentials** by driving a real headless browser through every username/password combination, detecting success by watching for a post-auth redirect to an authenticated route.
6. **Reports** every live host and every confirmed weak credential (IP, login path, the exact field names, and the working username/password) to clean Excel workbooks for the engagement writeup.

```text
Enter software product: GitLab
Enter software vendor/company (can leave blank):
Specific service (leave empty if need all): HTTP
The number pages you want (per page 100): 3
Enter country code (leave empty for all): US
Add a label, default set to 'login-page' ...:

services.service_name:HTTP AND location.country_code:US AND services.software.product:GitLab AND labels:login-page
Alive URL: 203.0.113.9
Valid login path found: https://203.0.113.9/users/sign_in
Username field found: login, Password field found: password
Successful login for IP: 203.0.113.9, username: root, password: password123
Vulnerable IPs saved to 'vulnerable_ips.xlsx'.
```

## My Role

**Solo, end-to-end.** I designed and built every stage: the Censys query layer, the concurrency model, the login-path prober, the Selenium form-fingerprinting engine, the early-exit credential loop, and the Excel reporting. This was also my CS50 final project. The architecture decisions below — the field-name vocabulary, the batched thread pool, the redirect-based success oracle — are all mine.

## Tech Stack

`Python` · `Censys Search API` · `Selenium WebDriver` (headless Chrome) · `requests` · `pandas` / `openpyxl` · `threading` · `urllib3`

## The Hard Technical Challenges

This project is interesting precisely because the "happy path" almost never holds — every host is different. Four problems had to be solved for it to work at scale:

**1. Login forms have no standard. — Solved with a field-name vocabulary + live DOM probing.**
There is no universal way to identify the username and password inputs on an arbitrary login page: one site uses `name="email"`, the next `name="user_login"`, a third `name="uname"`. I built a vocabulary of ~17 username conventions and ~17 password conventions and let Selenium probe the live DOM (`By.NAME`, with bounded `WebDriverWait`) for the first matching pair. This turns "I have no idea what this form looks like" into a reliable, automatic fingerprint that works across wildly different applications.

**2. "Did the login succeed?" has no universal signal. — Solved with a redirect-based oracle.**
HTTP 200 means nothing — a failed login also returns 200. The reliable cross-application signal is the *post-authentication redirect*: a successful login almost always lands you on `/dashboard`, `/admin`, `/account`, `/home`, etc. After each attempt I inspect `driver.current_url` against a set of authenticated-route fragments. This makes the success detector portable across applications I've never seen, without per-target tuning.

**3. Brute force is embarrassingly parallel but resource-bounded. — Solved with a batched thread pool + stop-event.**
Naively spawning a browser per credential per host melts the machine. I built a two-level batched thread pool (`batch_size=8`): IPs are processed in waves, and within each host, usernames are tried in parallel batches. Crucially, a `threading.Event` is shared across every worker on a host — the instant one thread confirms a valid login, it *sets the event*, and every other thread for that host checks it and bails out mid-loop. No wasted attempts once the answer is found.

**4. Liveness checking is the long pole. — Solved with full concurrency + a shared lock.**
Sequentially probing hundreds of harvested hostnames would dominate runtime. Every candidate is checked on its own thread with a tight 2-second timeout; survivors are appended to a shared list guarded by a `threading.Lock`, because the GIL does **not** make `list.append` safe across the interleaving these threads actually do.

## Architecture

```
 user profile (product / vendor / service / CVE / region / label)
        │
        ▼
 ┌──────────────┐   dynamic AND-query
 │  Censys API  │──────────────────────►  hosts + reverse-DNS names
 └──────────────┘
        │
        ▼
 ┌──────────────────────────┐  threaded, 2s timeout, lock-guarded
 │  liveness probe (HTTP)   │──────────────────►  alive hosts only
 └──────────────────────────┘
        │
        ▼
 ┌──────────────────────────┐  HTTPS→HTTP, dictionary of login paths
 │  login-path prober       │──────────────────►  real login URL
 └──────────────────────────┘
        │
        ▼
 ┌──────────────────────────┐  field-name vocabulary, live DOM probe
 │  Selenium form engine    │  batched threads + shared stop-event
 │  + credential validation │──────────────────►  confirmed creds
 └──────────────────────────┘
        │
        ▼
 alive_ips.xlsx   +   vulnerable_ips.xlsx  (IP, path, fields, user, pass)
```

## Outcome

A working reconnaissance-to-validation pipeline that collapses a multi-day manual workflow into one command, and scales across hundreds of hosts concurrently rather than one browser tab at a time. Ships with two credential sets — a full wordlist and a trimmed `short-*` list for fast iteration — and produces engagement-ready Excel reports (`alive_ips.xlsx`, `vulnerable_ips.xlsx`). Built and submitted as a CS50 final project.

## Constraints I Worked Under

- **No standard input shape** — every target application names its form fields, login paths, and success routes differently; the tool has to adapt at runtime with zero per-target configuration.
- **A single workstation** — the batched thread-pool design exists because spawning unbounded browser instances is not viable on one machine.
- **Requires a Censys account** — API ID and secret must be configured in the environment before the discovery stage will run.

## What I Learned / Would Do Differently

- **Concurrency correctness in Python is subtle.** I learned the hard way that the GIL does not make shared-list mutation safe across these threads — the explicit `Lock` is load-bearing, not decorative.
- **Portability beats cleverness for detection oracles.** The redirect-based success check is dumb and simple, and that's exactly why it generalizes across applications where a per-target heuristic would not.
- **What I'd change:** swap the thread-per-task model for an `asyncio` + `aiohttp` liveness pass (far lower overhead than threads for I/O) and replace per-attempt Selenium navigation with direct authenticated POST requests where the form structure allows — reserving the full browser only for JavaScript-driven logins. I'd also add proxy rotation and request throttling to stay within rules-of-engagement rate limits.

## Usage

```bash
pip install -r requirements.txt

# Configure your Censys credentials first:
#   censys config         (or set CENSYS_API_ID / CENSYS_API_SECRET)

python loginhunter.py
```

You'll be prompted for the target profile and (optionally) custom username/password files. Defaults to the bundled `short-usernames.txt` / `short-passwords.txt` for quick testing; point it at the full lists for a real run.

---

> ## ⚠️ Legal & Ethical Use
>
> Login Hunter is an **offensive-security tool intended exclusively for authorized penetration testing, security research, and educational use.** Running credential-validation or brute-force activity against systems you do not own or lack **explicit written permission** to test is illegal in most jurisdictions and unethical everywhere. You are solely responsible for ensuring every target is in scope. The author assumes no liability for misuse.
