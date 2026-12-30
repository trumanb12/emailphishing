# Phishing Email Analyzer

A Python command-line tool that reads an email file (`.eml`), looks for common phishing signs, and gives a risk score with the reason for every point. It uses only the standard library.

**Status:** in progress

## Checks

- [ ] SPF, DKIM and DMARC failures
- [ ] Reply-To domain that differs from the sender
- [ ] Links that show one site but open another
- [ ] Lookalike sender domains (`n0rthbank` vs `northbank`)
- [ ] Urgent or threatening language

## Run it

```
python analyzer.py samples/phish_password_reset.eml
python -m unittest
```

## Scoring

| Score | Verdict |
|---|---|
| 0-29 | Low risk |
| 30-59 | Suspicious |
| 60-100 | High risk |

## Limitations

- The point values are my judgment, not based on data.
- It reads the `Authentication-Results` header but does not verify SPF, DKIM or DMARC itself. An attacker can fake that header, so it should only be trusted when your own mail server added it.
- It does not open links or scan attachments.

## What I learned

_To do: write this in your own words as you go._

## Credits

Claude (AI) wrote the starter code: the parsing helpers, scoring, sample emails and tests. All emails and companies in `samples/` are made up.
