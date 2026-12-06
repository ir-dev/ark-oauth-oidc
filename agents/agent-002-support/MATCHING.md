# Matching an observation to the lexicon

Every implementation (the server, and the .NET, Python, Node, browser and Rust clients) follows these
rules exactly, and `lexicon/cases.json` holds the cases each of them must pass. There is no regular
expression and no model in it, so the same text gives the same answer in every language.

## Input: an observation

| Field | Type | Meaning |
|---|---|---|
| `text` | string | Whatever was seen: an error message, a URL from the address bar, a log line, a response body. Several pasted together is fine. |
| `status` | integer, optional | The HTTP status, when known. |
| `library` | string, optional | `server`, `dotnet`, `python`, `node`, `browser` or `rust`: where it was seen. |

## Steps

1. **Decode.** `decoded` is `text` with every `%XX` (two hex digits, value below 0x80) replaced by
   that ASCII character. Everything else is left as it is; `+` stays `+`.
2. **Haystack.** `hay` is `text`, a newline, then `decoded`, lower-cased without regard to locale.
3. **A term occurs** when its lower-cased form is a substring of `hay`. Terms in the lexicon are
   ASCII (the checks refuse any other), so the few characters whose lower case differs between
   languages (U+0130, final sigma) can never decide a match.
4. **A status occurs** when the observation's `status` equals it. With no `status` given, it occurs
   when its digits appear in `hay` with no digit directly before or after them.
5. **A signal matches** when all of these hold: every `all` term occurs; `any` is absent or one of
   its terms occurs; no `none` term occurs; `status` is absent or occurs. A signal with neither
   `all`, `any` nor `status` never matches.
6. **A skill is skipped** when the observation names a `library` and the skill's `libraries` holds
   neither it nor `*`.
7. **Score.** The highest `weight` among the skill's matching signals (5 where a signal names none),
   plus 1 for each further matching signal, at most 3. No matching signal: the skill is not a match.
8. **Order.** Higher score first, then `id` in ascending ordinal order. The first 5 are returned
   unless the caller asks for another number.
9. **Confidence.** `high` from 8, `medium` from 5, otherwise `low`.

## Output: a report

```json
{
  "lexicon_version": 1,
  "matches": [
    { "id": "…", "title": "…", "confidence": "high", "score": 9, "area": "…", "side": "…", "severity": "…",
      "looks_like": "…", "cause": "…", "confirm": [ … ], "probe": null, "fix": [ … ], "avoid": [ … ],
      "standards": [ … ], "docs": [ … ] }
  ]
}
```

Field names are these in every language, whatever its naming habit. A field with no value (`probe`
most often) is written as `null` by some implementations and left out by others; a reader treats
the two alike. `matches` is empty when nothing
matched; an implementation then says so and points at the full list, and never guesses.

## As text

For a person, each match is written in this order: number, title, confidence and id on one line;
then `Looks like`, `Cause`, each `Confirm` step (with `run` and `expect` when present), each `Fix`
step with who makes it (and the setting for the observation's library, or every library when none
was named), `Avoid`, and `Docs`.

## Writing a signal

* Prefer a string the software itself prints: an error code, a fixed phrase of a message, a path.
* A signal should not match an unrelated observation. Two short common words are not a signal.
* `weight` 9 or 10: the text can mean nothing else. 7 or 8: very likely. 5: worth showing.
* Add a case to `lexicon/cases.json` for every skill, taken from a real observation where one exists.
