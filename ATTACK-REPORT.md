# Attack report, version 1.3.2

Tested on 28 December 2026 against a private copy. No outside system was attacked.

**Result**

| Round | Version attacked | Checks that got through or caused a problem | Now |
|---|---|---|---|
| 1 | 1.0 | 54 of 77 | All fixed in 1.1 |
| 2 | 1.1 | 26 of 31 | All fixed in 1.2 |
| 3 | 1.2 | 24 of 36 | All fixed in 1.3 |

Version 1.3.2 passes all 192 automated tests on SQLite and on PostgreSQL, and 15 of 15 live network attacks on each. The checks were written to look for weak points, so the share that failed says little about ordinary use. But every round so far has found new problems, so more probably remain.

The problems are getting less severe: round 1 let agents get around block rules, while round 3 mostly found ways to disguise data, sign-in weaknesses and rough edges.

## Round 3: found in 1.2, fixed in 1.3

| Problem in 1.2 | How serious | Fix in 1.3 |
|---|---|---|
| An agent could fetch hidden data in small slices and put it together | High | Slices are no longer allowed |
| Card numbers written with dots, slashes, new lines or double spaces were missed | High | Found and hidden. Lists of years are no longer mistaken for cards |
| Ordinary passwords such as `password=...` were not recognised as secrets | High | Recognised in text and in named fields |
| A new approval request could push the list down just as someone clicked Approve | Medium | Oldest first, so buttons stay in place |
| Sign-in codes could be guessed slowly from many computers | Medium | Stops after 10 wrong codes an hour, with an alert after 5 |
| A thief with an open browser could turn on two-step sign-in and lock the person out | Medium | Needs the password |
| A connected system could pretend to be AstraGate to the Python helper | Medium | The helper checks a header that only AstraGate can send |
| Very long decimals were rounded on the way through | Medium | Sent unchanged |
| Other websites could send some requests to the dashboard | Low | Refused |
| Company sign-in showed whether an email address exists | Low | Same reaction for the whole company domain |
| Any host name was accepted | Low | Only the configured ones |
| Invalid answer codes, Arabic or Chinese file names, line-by-line JSON and numbers beyond range were mishandled | Low | Handled or refused cleanly |

**Held without changes:** fake certificates were refused. The server was killed 8 times in the middle of work on each database, and no request that reached a system was missing from the log. With the database switched off, nothing was let through, and it recovered by itself.

**Testing the tests:** 26 protections were broken on purpose, one at a time. The tests noticed 18. Tests were added for the other 8, and now all 26 are noticed.

## Round 2: found in 1.1, fixed in 1.2

| Problem in 1.1 | How serious | Fix in 1.2 |
|---|---|---|
| A temporary password kept working after a person moved to company sign-in, so someone who left could still get in | High | It is removed at the first company sign-in and otherwise ends after 7 days. You can now also require company sign-in |
| On PostgreSQL, stopping an agent could fail under heavy use, because of a database clash | High | Locks are always taken in the same order. No clash in repeated runs |
| A badly written rule with many wildcards could freeze the server | High | New matcher that is always quick |
| Data and traps inside zip, Office, gzip and two-byte text files were missed | High | These files are opened and checked |
| A system could send back the saved credential in another encoding, in a header or in a file | High | All of these are checked |
| Renaming an agent or connection silently disconnected its rules, block rules included | High | Rules follow the new name |
| The same field in the address and the body, or in two spellings, could show the rule a different value than the system used | High | Refused, or treated as unknown |
| "Equals" rules could be dodged with spaces or invisible letters, and odd numbers such as `1_0` were accepted | High | Block rules look past these. Allow rules need an exact match |
| A tool could change again while an admin was reviewing it, and the unseen version was accepted | Medium | Only the version on the screen can be accepted |
| An approval didn't cover all headers, or show every MCP field | Medium | Both are covered and shown |
| A time rule with the same start and end did nothing | Low | Refused with an explanation |
| The optional log copy could be read by other users of the server | Low | Private file |

Also new: installed packages are checked against exact fingerprints, so a swapped package is refused.

## Round 1: found in 1.0, fixed in 1.1

| Problem in 1.0 | How serious | Fix in 1.1 |
|---|---|---|
| Stolen data or a trap could be disguised (base64 in layers, zip, HTML codes, invisible or look-alike letters, Hindi and Arabic digits) | High | Up to four layers are unpacked before checking |
| Data could be carried out in request headers | High | Forwarded headers are checked too |
| Odd MCP method names could avoid a block rule if a broad allow rule existed | High | Only known MCP methods are accepted |
| Look-alike addresses such as `/admin ` or `/admin.` could avoid a block rule | High | Unusual addresses are refused |
| Another character set could make the system read a different message than the one checked | High | The character set is removed |
| A request built to be slow to check, or many slow ones, could freeze the server | High | Faster checks, time limits, and separate workers for agents and the dashboard |
| Strangers could lock the owner out by guessing passwords | Medium | Places where a person signed in before keep working |
| Hidden characters could mislead the person approving | Medium | They are shown as codes |
| One agent could bury other approval requests | Medium | At most 20 waiting per agent |
| The server log recorded full addresses, including the chat webhook | Medium | Not recorded any more |
| A poisoned description on a new MCP tool was accepted | Medium | Held for review |
| Text in an alert could add links to chat messages | Low | Made harmless |
| Some strange inputs caused an error page (nothing was let through) | Low | Clean refusals |

Also new in 1.1: answers that try to give an agent orders (prompt injection) raise an alert, or are blocked if you choose that in Settings.

## What was attacked

- **Web and API:** SQL injection (also with sqlmap), script injection, request smuggling, forged and stolen sessions, cross-site requests, raising your own rights, reading another company's data, reaching internal and cloud addresses, file path tricks, and random hostile input to the dashboard and agent endpoints.
- **AI agents:** goal hijack through answers, tool misuse, poisoned and changed tools, stolen keys, hiding data, tricking the approver, runaway agents.
- **Permissions:** every dashboard action tried by every role, and by another company.
- **Overload:** 400 half-open connections, 200 slow requests at once, a file that unpacks to 300 MB, very slow-to-check bodies.
- **Races:** double use of an approval, the rate limit, two owners removing each other, stopping agents during heavy use.

## What still gets through

No test covers every attack that exists. These are known limits:

- Data an agent encrypts, rewrites in words, splits over several requests, or puts inside images. A card number split over several fields is not found either.
- Files protected with a password, and text inside PDF pages in unusual fonts.
- Prompt injection in other languages or in clever wording. The check looks for common English patterns.
- An action that a rule allows but that is still harmful. Keep allow rules narrow.
- One owner who creates a second account to approve their own request. Check People from time to time.
- An agent with a direct route around the gateway.
- Very large floods from many computers. Use a DDoS protection service in front.
- Weak points in the server's operating system, Docker, or a staff member's own computer.
- New weaknesses found in the future in the packages it uses.

**Windows:** the whole suite also runs on Windows 11 with `test-windows.bat`. The first run there, with 1.3.1, passed every automated test and the crash test. It found one error message in the web server library when a broken request arrived on a closing connection. Nothing got through, and 1.3.2 handles it.

**Not tested:** the Docker setup, real Microsoft, Google or Okta sign-in, long-running use, and large clusters. An independent security company should test it before it protects a real customer.

## Repeat it yourself

```
pip install pytest && python -m pytest tests
python tests/attack_live.py
python tests/attack_crash.py
```

Only run these against your own copy.
